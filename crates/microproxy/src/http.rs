//! The little HTTP/1.x the proxy speaks: request heads, chunked bodies, the
//! hop-by-hop header filter, absolute-form URL splitting, and replies (HTTP/1.0 status lines, an HTML
//! error page) --- the model reads these bodies, so they are the spec: they
//! change only deliberately.

use std::io::{BufRead, Read, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// one chunk-size or trailer line: bounded, as http.server bounds header lines
const MAX_LINE: usize = 65_536;
const MAX_HEADERS: usize = 100;
/// a request body is buffered whole before forwarding, so it is capped: a
/// sandboxed client must not be able to exhaust the proxy's memory. plain-HTTP
/// bodies are rare (model traffic goes through CONNECT, never buffered)
pub const MAX_BODY: usize = 8 * 1024 * 1024;
/// the request-body bytes buffered across every connection at once: the
/// per-request cap alone still lets a flood of connections hold MAX_BODY each
pub const MAX_BUFFERED: usize = 128 * 1024 * 1024;

static BUFFERED: Budget = Budget::new(MAX_BUFFERED);

/// bytes shared out under a cap: a claim past it is refused, not queued
pub struct Budget {
    cap:  usize,
    used: AtomicUsize,
}

impl Budget {
    pub const fn new(cap: usize) -> Budget {
        Budget { cap, used: AtomicUsize::new(0) }
    }

    fn claim(&self, n: usize) -> bool {
        // add first, give back on overshoot: a racing claim may be refused
        // spuriously, never granted past the cap
        let before = self.used.fetch_add(n, Ordering::SeqCst);
        let fits = before.checked_add(n).is_some_and(|total| total <= self.cap);
        if !fits {
            self.used.fetch_sub(n, Ordering::SeqCst);
        }
        fits
    }
}

/// a buffered request body and its claim on the budget, given back on drop
pub struct Body<'a> {
    pub bytes: Vec<u8>,
    budget:    &'a Budget,
    claimed:   usize,
}

impl Body<'_> {
    fn claim(&mut self, n: usize) -> bool {
        let claimed = self.budget.claim(n);
        if claimed {
            self.claimed += n;
        }
        claimed
    }
}

impl Drop for Body<'_> {
    fn drop(&mut self) {
        self.budget.used.fetch_sub(self.claimed, Ordering::SeqCst);
    }
}

pub struct Request {
    pub method: String,
    pub target: String,
    /// in arrival order, original spelling
    pub headers: Vec<(String, String)>,
}

impl Request {
    /// the first value of a header, case-insensitively (email.message's `get`)
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
}

pub enum ReadError {
    /// the client went away before a request line
    Closed,
    Bad(u16, String),
}

fn read_line(reader: &mut impl BufRead) -> std::io::Result<Vec<u8>> {
    let mut line = Vec::new();
    reader.by_ref().take(MAX_LINE as u64 + 1).read_until(b'\n', &mut line)?;
    Ok(line)
}

pub fn read_request(reader: &mut impl BufRead) -> Result<Request, ReadError> {
    let line = read_line(reader).map_err(|_| ReadError::Closed)?;
    if line.is_empty() {
        return Err(ReadError::Closed);
    }
    if line.len() > MAX_LINE {
        return Err(ReadError::Bad(414, "Request-URI Too Long".into()));
    }
    let text = String::from_utf8_lossy(&line);
    let text = text.trim_end_matches(['\r', '\n']);
    let words: Vec<&str> = text.split_whitespace().collect();
    if words.len() != 3 || !words[2].starts_with("HTTP/") {
        return Err(ReadError::Bad(400, format!("Bad request syntax ({})", microprotocol_util::pyfmt::repr_str(text))));
    }
    let mut headers = Vec::new();
    loop {
        let line = read_line(reader).map_err(|_| ReadError::Closed)?;
        if line.len() > MAX_LINE {
            return Err(ReadError::Bad(431, "Line too long".into()));
        }
        let text = String::from_utf8_lossy(&line);
        let text = text.trim_end_matches(['\r', '\n']);
        if text.is_empty() {
            break;
        }
        if let Some((k, v)) = text.split_once(':') {
            // forwarded headers are rebuilt line by line: a bare CR (or a NUL) inside
            // one would reach the upstream as a second header --- a Host the proxy
            // did not judge, say. http.client refuses such a value too
            if text.contains(['\r', '\0']) {
                return Err(ReadError::Bad(400, format!("Bad header ({})", microprotocol_util::pyfmt::repr_str(k.trim()))));
            }
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
        if headers.len() > MAX_HEADERS {
            return Err(ReadError::Bad(431, "Too many headers".into()));
        }
    }
    Ok(Request { method: words[0].to_string(), target: words[1].to_string(), headers })
}

/// the client's request body, de-chunked when it arrived chunked: it is
/// forwarded with a rebuilt Content-Length (Transfer-Encoding is hop-by-hop).
/// trailers are read and discarded. an error carries the reply's status code:
/// 413 for a body over MAX_BODY, 503 while the proxy holds MAX_BUFFERED of
/// bodies already, 400 for a malformed one, 431 for too many trailers.
pub fn request_body(reader: &mut impl BufRead, request: &Request) -> Result<Body<'static>, (u16, String)> {
    read_body(reader, request, MAX_BODY, &BUFFERED)
}

fn read_body<'a>(reader: &mut impl BufRead, request: &Request, cap: usize, budget: &'a Budget)
                 -> Result<Body<'a>, (u16, String)> {
    let malformed = |e: String| (400, format!("malformed request body: {e}"));
    let too_large = || (413, format!("request body exceeds the proxy's {cap}-byte cap"));
    let busy = || (503, format!("the proxy is already buffering its {}-byte limit of request bodies; retry shortly",
                                budget.cap));
    let mut body = Body { bytes: Vec::new(), budget, claimed: 0 };
    let chunked = request.header("Transfer-Encoding").unwrap_or("").to_lowercase().contains("chunked");
    if !chunked {
        let length: usize = request.header("Content-Length").filter(|v| !v.is_empty())
            .map(|v| v.trim().parse().map_err(|_| malformed(format!("invalid literal for int() with base 10: '{v}'"))))
            .transpose()?
            .unwrap_or(0);
        if length > cap {
            return Err(too_large());
        }
        if !body.claim(length) {
            return Err(busy());
        }
        body.bytes.reserve_exact(length);
        reader.by_ref().take(length as u64).read_to_end(&mut body.bytes).map_err(|e| malformed(e.to_string()))?;
        return Ok(body);
    }
    loop {
        let line = read_line(reader).map_err(|e| malformed(e.to_string()))?;
        let size = chunk_size(&line).map_err(malformed)?;
        if size == 0 {
            break;
        }
        if size > cap - body.bytes.len() {
            return Err(too_large());
        }
        if !body.claim(size) {
            return Err(busy());
        }
        let mut chunk = Vec::new();
        reader.by_ref().take(size as u64).read_to_end(&mut chunk).map_err(|e| malformed(e.to_string()))?;
        if chunk.len() < size {
            return Err(malformed("chunked body ended mid-chunk".into()));
        }
        body.bytes.extend_from_slice(&chunk);
        read_line(reader).map_err(|e| malformed(e.to_string()))?; // the CRLF closing each chunk
    }
    for _ in 0..=MAX_HEADERS {
        // trailer fields, up to the blank line that ends the message
        let line = read_line(reader).map_err(|e| malformed(e.to_string()))?;
        if line.iter().all(u8::is_ascii_whitespace) {
            return Ok(body);
        }
    }
    Err((431, "Too many trailers".into()))
}

/// one chunk-size line (hex, optional `;ext`); an error on EOF or garbage.
pub fn chunk_size(line: &[u8]) -> Result<usize, String> {
    let digits = line.split(|b| *b == b';').next().unwrap_or(&[]);
    let digits = String::from_utf8_lossy(digits).trim().to_string();
    if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_hexdigit()) {
        let shown: Vec<u8> = line.iter().take(40).copied().collect();
        return Err(format!("bad chunk-size line {}", bytes_repr(&shown)));
    }
    usize::from_str_radix(&digits, 16).map_err(|e| e.to_string())
}

fn bytes_repr(bytes: &[u8]) -> String {
    // quoted with " when the bytes hold a ' but no ", else with '
    let quote = if bytes.contains(&b'\'') && !bytes.contains(&b'"') { '"' } else { '\'' };
    let mut out = format!("b{quote}");
    for b in bytes {
        match b {
            b'\\' => out.push_str("\\\\"),
            b'\'' if quote == '\'' => out.push_str("\\'"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            0x20..=0x7e => out.push(*b as char),
            _ => out.push_str(&format!("\\x{b:02x}")),
        }
    }
    out.push(quote);
    out
}

/// hop-by-hop headers (RFC 9110 7.6.1) never cross a proxy; Content-Length and
/// Host are rebuilt from the forwarded request itself.
const HOP_BY_HOP: [&str; 8] = ["connection", "keep-alive", "te", "trailer", "transfer-encoding", "upgrade",
                               "content-length", "host"];

/// the client's headers minus proxy-*, the hop-by-hop set, and any header the
/// client's own Connection header names --- a repeated name keeps its last value.
pub fn forwardable_headers(items: &[(String, String)], connection: &str) -> Vec<(String, String)> {
    let named: Vec<String> = connection.split(',').map(|t| t.trim().to_lowercase()).filter(|t| !t.is_empty()).collect();
    let mut out: Vec<(String, String)> = Vec::new();
    for (k, v) in items {
        let lower = k.to_lowercase();
        if lower.starts_with("proxy-") || HOP_BY_HOP.contains(&lower.as_str()) || named.contains(&lower) {
            continue;
        }
        match out.iter_mut().find(|(existing, _)| existing == k) {
            Some(slot) => slot.1 = v.clone(),
            None => out.push((k.clone(), v.clone())),
        }
    }
    out
}

/// `urllib.parse.urlsplit` for absolute-form request targets
pub struct UrlParts {
    pub scheme: String,
    pub hostname: Option<String>,
    /// Err: a port that is not a number
    pub port: Result<Option<u16>, ()>,
    pub path: String,
    pub query: String,
}

pub fn urlsplit(url: &str) -> UrlParts {
    let (scheme, rest) = match url.split_once(':') {
        Some((s, r)) if !s.is_empty()
            && s.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
            && s.chars().all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c)) => (s.to_lowercase(), r),
        _ => (String::new(), url),
    };
    let rest = rest.split('#').next().unwrap_or("");
    let (netloc, after) = match rest.strip_prefix("//") {
        Some(r) => {
            let end = r.find(['/', '?']).unwrap_or(r.len());
            (Some(&r[..end]), &r[end..])
        }
        None => (None, rest),
    };
    let (path, query) = after.split_once('?').unwrap_or((after, ""));
    let mut hostname = None;
    let mut port = Ok(None);
    if let Some(netloc) = netloc {
        let hostport = netloc.rsplit_once('@').map(|(_, h)| h).unwrap_or(netloc);
        let (host, port_text) = if let Some(r) = hostport.strip_prefix('[') {
            let (h, a) = r.split_once(']').unwrap_or((r, ""));
            (h, a.strip_prefix(':'))
        } else {
            match hostport.split_once(':') {
                Some((h, p)) => (h, Some(p)),
                None => (hostport, None),
            }
        };
        if !host.is_empty() {
            // ASCII only: a Unicode lowering can turn a refused host into an ASCII one
            // (the Kelvin sign into 'k'), and such a host must reach the 400 intact
            hostname = Some(host.to_ascii_lowercase());
        }
        port = match port_text {
            None | Some("") => Ok(None),
            Some(p) if p.chars().all(|c| c.is_ascii_digit()) => p.parse::<u16>().map(Some).map_err(|_| ()),
            Some(_) => Err(()),
        };
    }
    UrlParts { scheme, hostname, port, path: path.to_string(), query: query.to_string() }
}

fn reason_phrase(code: u16) -> (&'static str, &'static str) {
    match code {
        200 => ("OK", "Request fulfilled, document follows"),
        400 => ("Bad Request", "Bad request syntax or unsupported method"),
        403 => ("Forbidden", "Request forbidden -- authorization will not help"),
        413 => ("Request Entity Too Large", "Entity is too large."),
        414 => ("Request-URI Too Long", "URI is too long."),
        431 => ("Request Header Fields Too Large", "The server is unwilling to process the request because its header fields are too large."),
        501 => ("Not Implemented", "Server does not support this operation"),
        502 => ("Bad Gateway", "Invalid responses from another server/proxy."),
        503 => ("Service Unavailable", "The server cannot process the request due to a high load"),
        _ => ("Error", "Error"),
    }
}

/// an HTTP-date (RFC 9110), as http.server's Date header
pub fn http_date(now: SystemTime) -> String {
    let secs = now.duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) as i64;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    let weekday = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"][days.rem_euclid(7) as usize];
    let month = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"][(m - 1) as usize];
    format!("{weekday}, {d:02} {month} {y} {:02}:{:02}:{:02} GMT", rem / 3600, rem % 3600 / 60, rem % 60)
}

/// days since 1970-01-01 -> (year, month, day), Howard Hinnant's algorithm
pub fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn status_head(code: u16, phrase: &str) -> String {
    format!("HTTP/1.0 {code} {phrase}\r\nServer: fx-microproxy/{} (protocol {})\r\nDate: {}\r\n",
            crate::VERSION, microprotocol_sandbox::proxy_wire::PROXY_PROTOCOL, http_date(SystemTime::now()))
}

/// a text/plain reply (the denial body the model reads)
pub fn send_plain(conn: &mut impl Write, code: u16, text: &str) {
    let (phrase, _) = reason_phrase(code);
    let head = format!("{}Content-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\n\r\n",
                       status_head(code, phrase), text.len());
    let _ = conn.write_all(head.as_bytes());
    let _ = conn.write_all(text.as_bytes());
    let _ = conn.flush();
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

/// http.server's send_error: the message doubles as the reason phrase, and the
/// body is its stock HTML error page.
pub fn send_error(conn: &mut impl Write, code: u16, message: Option<&str>) {
    let (short, explain) = reason_phrase(code);
    let message = message.unwrap_or(short);
    let phrase: String = message.chars().map(|c| if c == '\r' || c == '\n' { ' ' } else { c }).collect();
    let body = format!(
        "<!DOCTYPE HTML>\n<html lang=\"en\">\n    <head>\n        <meta charset=\"utf-8\">\n        \
         <title>Error response</title>\n    </head>\n    <body>\n        <h1>Error response</h1>\n        \
         <p>Error code: {code}</p>\n        <p>Message: {}.</p>\n        <p>Error code explanation: {code} - {}.</p>\n    \
         </body>\n</html>\n", html_escape(message), html_escape(explain));
    let head = format!("{}Connection: close\r\nContent-Type: text/html;charset=utf-8\r\nContent-Length: {}\r\n\r\n",
                       status_head(code, &phrase), body.len());
    let _ = conn.write_all(head.as_bytes());
    let _ = conn.write_all(body.as_bytes());
    let _ = conn.flush();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chunked() -> Request {
        Request { method: "POST".into(), target: "/".into(), headers: vec![("Transfer-Encoding".into(), "chunked".into())] }
    }

    fn sized(length: &str) -> Request {
        Request { method: "POST".into(), target: "/".into(), headers: vec![("Content-Length".into(), length.into())] }
    }

    fn read<'a>(r: &Request, wire: &[u8], cap: usize, budget: &'a Budget) -> Result<Body<'a>, (u16, String)> {
        read_body(&mut std::io::Cursor::new(wire.to_vec()), r, cap, budget)
    }

    #[test]
    fn body_cap() {
        let budget = Budget::new(1024);
        let body = |r: &Request, wire: &[u8], cap| read(r, wire, cap, &budget).map(|b| b.bytes.clone());
        assert_eq!(body(&sized("4"), b"abcd", 4).unwrap(), b"abcd");
        assert_eq!(body(&sized("5"), b"abcde", 4).unwrap_err().0, 413);
        assert_eq!(body(&sized("x"), b"", 4).unwrap_err().0, 400);
        assert_eq!(body(&chunked(), b"2\r\nab\r\n2\r\ncd\r\n0\r\n\r\n", 4).unwrap(), b"abcd");
        assert_eq!(body(&chunked(), b"2\r\nab\r\n3\r\ncde\r\n0\r\n\r\n", 4).unwrap_err().0, 413);
        assert_eq!(body(&chunked(), b"zz\r\n", 4).unwrap_err().0, 400);
        assert_eq!(budget.used.load(Ordering::SeqCst), 0, "every claim is given back");
        assert!(request_body(&mut std::io::Cursor::new(Vec::new()), &sized(&(MAX_BODY + 1).to_string())).is_err());
        assert_eq!((MAX_BODY, MAX_BUFFERED), (8 << 20, 128 << 20));
    }

    #[test]
    fn bodies_share_one_budget_and_give_it_back() {
        let budget = Budget::new(6);
        let Ok(held) = read(&sized("4"), b"abcd", 8, &budget) else { panic!("within the budget") };
        assert_eq!(read(&sized("3"), b"abc", 8, &budget).err().map(|e| e.0), Some(503), "4 + 3 passes 6");
        assert_eq!(read(&chunked(), b"2\r\nab\r\n1\r\nc\r\n0\r\n\r\n", 8, &budget).err().map(|e| e.0), Some(503));
        assert_eq!(budget.used.load(Ordering::SeqCst), 4, "a refused chunked body gives back what it took");
        drop(held);
        assert_eq!(read(&sized("3"), b"abc", 8, &budget).ok().map(|b| b.bytes.clone()), Some(b"abc".to_vec()));
        assert_eq!(budget.used.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn trailers_are_bounded() {
        let budget = Budget::new(64);
        let few: String = (0..MAX_HEADERS).map(|i| format!("T-{i}: v\r\n")).collect();
        let wire = format!("1\r\na\r\n0\r\n{few}\r\n");
        assert_eq!(read(&chunked(), wire.as_bytes(), 8, &budget).ok().map(|b| b.bytes.clone()), Some(b"a".to_vec()));
        let many: String = (0..=MAX_HEADERS).map(|i| format!("T-{i}: v\r\n")).collect();
        let wire = format!("1\r\na\r\n0\r\n{many}\r\n");
        assert_eq!(read(&chunked(), wire.as_bytes(), 8, &budget).err(), Some((431, "Too many trailers".to_string())));
    }

    #[test]
    fn urlsplit_lowers_hostnames_in_ascii_only() {
        assert_eq!(urlsplit("http://API.Example.com/").hostname.as_deref(), Some("api.example.com"));
        assert_eq!(urlsplit("http://\u{212A}ick.com/").hostname.as_deref(), Some("\u{212A}ick.com"));
    }

    #[test]
    fn a_header_holding_a_bare_cr_or_nul_is_refused() {
        let head = |wire: &[u8]| read_request(&mut std::io::Cursor::new(wire.to_vec()));
        for wire in [&b"GET http://a.test/ HTTP/1.1\r\nX-A: v\rHost: b.test\r\n\r\n"[..],
                     b"GET http://a.test/ HTTP/1.1\r\nX\rHost: b.test\r\n\r\n",
                     b"GET http://a.test/ HTTP/1.1\r\nX-A: v\0w\r\n\r\n"] {
            match head(wire) {
                Err(ReadError::Bad(400, message)) => assert!(message.starts_with("Bad header ('X"), "{message}"),
                _ => panic!("accepted {wire:?}"),
            }
        }
        let Ok(fine) = head(b"GET http://a.test/ HTTP/1.1\r\nX-A: v w\r\n\r\n") else { panic!("a plain header passes") };
        assert_eq!(fine.header("x-a"), Some("v w"));
    }

    #[test]
    fn header_takes_the_first_value() {
        let r = Request { method: "GET".into(), target: "/".into(),
                          headers: vec![("X-A".into(), "1".into()), ("x-a".into(), "2".into())] };
        assert_eq!(r.header("x-A"), Some("1"));
    }
}

