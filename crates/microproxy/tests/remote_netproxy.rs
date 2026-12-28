//! The proxy end to end through `microproxy::start`: real requests through a
//! serving proxy against local origins, and the reports its reporter gets.
//! (The handler internals are unit-tested in src/tests.rs; the
//! `fx-microproxy` process --- its ready line, its report lines, its
//! stdin lifetime --- in tests/bin.rs.)

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::Duration;

use serde_json::{json, Value};

/// a serving proxy: its port, and the reports its reporter got
struct Proxy {
    port:    u16,
    reports: Arc<Mutex<Vec<Value>>>,
}

impl Proxy {
    fn start(rules: Value) -> Proxy {
        let rules = microprotocol_sandbox::policy::rules_from_json(&rules.to_string()).expect("rules");
        let reports = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&reports);
        let port = microproxy::start(rules, Arc::new(move |r: &Value| sink.lock().unwrap().push(r.clone()))).expect("start");
        Proxy { port, reports }
    }

    /// the reports so far
    fn finish(self) -> Vec<Value> {
        self.reports.lock().unwrap().clone()
    }
}

fn allow(host: &str) -> Value {
    json!({"action": "allow", "op": "network", "host": host, "port": null})
}

/// one raw request through the proxy; the whole reply
fn exchange(port: u16, request: &[u8]) -> String {
    let mut conn = TcpStream::connect(("127.0.0.1", port)).unwrap();
    conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    conn.write_all(request).unwrap();
    let mut out = Vec::new();
    let _ = conn.read_to_end(&mut out);
    String::from_utf8_lossy(&out).into_owned()
}

fn get(proxy: u16, url: &str) -> String {
    exchange(proxy, format!("GET {url} HTTP/1.1\r\nHost: x\r\nAccept: */*\r\n\r\n").as_bytes())
}

fn status(reply: &str) -> u16 {
    reply.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0)
}

fn body(reply: &str) -> &str {
    reply.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("")
}

struct Seen {
    head: String,
    body: Vec<u8>,
}

/// a local origin: every request's head and Content-Length body is reported,
/// and answered with `reply(method)`
fn origin(reply: fn(&str) -> Vec<u8>) -> (u16, mpsc::Receiver<Seen>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            let tx = tx.clone();
            thread::spawn(move || {
                let mut reader = BufReader::new(conn.try_clone().unwrap());
                let mut head = String::new();
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    head.push_str(&line);
                }
                let method = head.split_whitespace().next().unwrap_or("").to_string();
                let length: usize = head.lines().filter_map(|l| l.split_once(':'))
                    .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                    .and_then(|(_, v)| v.trim().parse().ok()).unwrap_or(0);
                let mut body = vec![0u8; if method == "HEAD" { 0 } else { length }];
                let _ = reader.read_exact(&mut body);
                let mut conn = conn;
                let _ = conn.write_all(&reply(&method));
                let _ = tx.send(Seen { head, body });
            });
        }
    });
    (port, rx)
}

fn json_origin(_: &str) -> Vec<u8> {
    let body = r#"{"origin": "ok"}"#;
    format!("HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len()).into_bytes()
}

// --- requests through a serving proxy ------------------------------------------------------

#[test]
fn proxy_forwards_allowed_hosts() {
    let (origin, _) = origin(json_origin);
    let proxy = Proxy::start(json!([allow("127.0.0.1")]));
    let reply = get(proxy.port, &format!("http://127.0.0.1:{origin}/"));
    assert_eq!(status(&reply), 200, "{reply}");
    assert_eq!(serde_json::from_str::<Value>(body(&reply)).unwrap(), json!({"origin": "ok"}));
    assert_eq!(proxy.finish(), [json!({"event": "allowed", "host": "127.0.0.1", "port": origin})]);
}

#[test]
fn only_enforcement_decisions_are_reported() {
    // malformed and unsupported requests are answered, never reported: the
    // reporter sees allow/deny decisions only (the console must never guess)
    let (origin, _) = origin(json_origin);
    let proxy = Proxy::start(json!([allow("127.0.0.1")]));
    get(proxy.port, &format!("http://127.0.0.1:{origin}/"));
    get(proxy.port, "http://nope.example/");
    exchange(proxy.port, b"TRACE http://127.0.0.1/ HTTP/1.1\r\n\r\n");
    exchange(proxy.port, b"nonsense\r\n\r\n");
    let reports = proxy.finish();
    assert_eq!(reports.len(), 2, "{reports:?}");
    for report in reports {
        assert!(report["event"] == "allowed" || report["event"] == "denied");
    }
}

#[test]
fn proxy_denies_unlisted_hosts() {
    let proxy = Proxy::start(json!([allow("127.0.0.1")]));
    let reply = get(proxy.port, "http://nope.example/");
    assert_eq!(status(&reply), 403);
    assert!(body(&reply).contains("sandbox network rules"), "{reply}");
    assert!(reply.contains("Content-Type: text/plain; charset=utf-8\r\n"));
    let reports = proxy.finish();
    assert_eq!(reports[0], json!({"event": "denied", "host": "nope.example", "port": 80,
                              "reason": body(&reply)}));
}

#[test]
fn proxy_refuses_tunnels_into_itself() {
    // 127.0.0.1 IS allowed --- the own-port loop guard must still refuse, or a
    // request to the proxy's own port would recurse forever
    let proxy = Proxy::start(json!([allow("127.0.0.1")]));
    assert_eq!(status(&get(proxy.port, &format!("http://127.0.0.1:{}/", proxy.port))), 403);
    let connect = exchange(proxy.port, format!("CONNECT 127.0.0.1:{} HTTP/1.1\r\n\r\n", proxy.port).as_bytes());
    assert_eq!(status(&connect), 403);
}

/// a session's pair through `start_session`: (enforcing, open, the reports)
fn session(rules: Value) -> (u16, u16, Arc<Mutex<Vec<Value>>>) {
    let rules = microprotocol_sandbox::policy::rules_from_json(&rules.to_string()).expect("rules");
    let reports = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&reports);
    let ports = microproxy::start_session(Some(rules), Arc::new(move |r: &Value| sink.lock().unwrap().push(r.clone())));
    (ports.enforcing.expect("asked for").expect("enforcing"), ports.open.expect("open"), reports)
}

#[test]
fn the_open_listener_allows_what_the_rules_deny_and_marks_it() {
    // an all-deny chain: the enforcing listener refuses a loopback origin, the
    // open one (unsandboxed children) reaches it --- reported, marked
    let (origin, _) = origin(json_origin);
    let (enforcing, open, reports) = session(json!([]));
    assert_eq!(status(&get(enforcing, &format!("http://127.0.0.1:{origin}/"))), 403);
    let reply = get(open, &format!("http://127.0.0.1:{origin}/"));
    assert_eq!(status(&reply), 200, "{reply}");
    let reports = reports.lock().unwrap().clone();
    assert_eq!(reports.len(), 2, "{reports:?}");
    assert_eq!(reports[0]["event"], "denied");
    assert!(reports[0].get("unsandboxed").is_none());
    assert_eq!(reports[1], json!({"event": "allowed", "host": "127.0.0.1", "port": origin, "unsandboxed": true}));
}

#[test]
fn neither_listener_reaches_the_other() {
    // a chain allowing loopback must not let a sandboxed child chain through
    // the open listener; the open one refuses both ports too
    let (enforcing, open, _) = session(json!([allow("127.0.0.1")]));
    for (via, target) in [(enforcing, open), (enforcing, enforcing), (open, enforcing), (open, open)] {
        let reply = exchange(via, format!("CONNECT 127.0.0.1:{target} HTTP/1.1\r\n\r\n").as_bytes());
        assert_eq!(status(&reply), 403, "{via} -> {target}: {reply}");
        assert!(body(&reply).contains("session proxy itself"), "{reply}");
    }
}

/// a session with a core listener: (tools, core, the reports)
fn session_with_core(rules: Value, core_rules: Value) -> (u16, u16, Arc<Mutex<Vec<Value>>>) {
    let parse = |v: Value| microprotocol_sandbox::policy::rules_from_json(&v.to_string()).expect("rules");
    let reports = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&reports);
    let ports = microproxy::start_session_with_core(Some(parse(rules)), Some(parse(core_rules)),
                                                    Arc::new(move |r: &Value| sink.lock().unwrap().push(r.clone())));
    (ports.enforcing.expect("asked for").expect("tools"), ports.core.expect("asked for").expect("core"), reports)
}

#[test]
fn the_core_listener_serves_only_the_core_rules_and_the_tools_listener_only_theirs() {
    let (origin, _) = origin(json_origin);
    let (tools, core, reports) = session_with_core(json!([allow("127.0.0.1")]), json!([allow("localhost")]));
    // each reaches its own host
    assert_eq!(status(&get(tools, &format!("http://127.0.0.1:{origin}/"))), 200);
    assert_eq!(status(&get(core, &format!("http://localhost:{origin}/"))), 200);
    // neither sees the other's rules
    assert_eq!(status(&get(tools, &format!("http://localhost:{origin}/"))), 403);
    let reply = get(core, &format!("http://127.0.0.1:{origin}/"));
    assert_eq!(status(&reply), 403);
    assert!(body(&reply).contains("harness network rules"), "{reply}");
    let reports = reports.lock().unwrap().clone();
    let listeners: Vec<(&str, Option<&str>)> = reports.iter()
        .map(|r| (r["event"].as_str().unwrap(), r["listener"].as_str())).collect();
    assert_eq!(listeners, [("allowed", None), ("allowed", Some("core")), ("denied", None), ("denied", Some("core"))]);
}

#[test]
fn no_listener_of_the_session_reaches_another() {
    // the rules allow loopback and localhost on both: the own-port guard still refuses every port
    let (tools, core, _) = session_with_core(json!([allow("127.0.0.1"), allow("localhost")]),
                                             json!([allow("127.0.0.1"), allow("localhost")]));
    for (via, target) in [(tools, core), (core, tools), (tools, tools), (core, core)] {
        let reply = exchange(via, format!("CONNECT 127.0.0.1:{target} HTTP/1.1\r\n\r\n").as_bytes());
        assert_eq!(status(&reply), 403, "{via} -> {target}: {reply}");
        assert!(body(&reply).contains("session proxy itself"), "{reply}");
    }
}

#[test]
fn a_session_without_rules_runs_the_open_listener_alone() {
    let ports = microproxy::start_session(None, Arc::new(|_: &Value| {}));
    assert!(ports.enforcing.is_none());
    let (origin, _) = origin(json_origin);
    assert_eq!(status(&get(ports.open.expect("open"), &format!("http://127.0.0.1:{origin}/"))), 200);
}

#[test]
fn https_only_rules_deny_plain_http() {
    let proxy = Proxy::start(json!([{"action": "allow", "op": "network", "host": "127.0.0.1", "port": 443}]));
    let reply = get(proxy.port, "http://127.0.0.1:1/");
    assert_eq!(status(&reply), 403);
    assert!(body(&reply).contains("port 1"), "{reply}");
}

#[test]
fn proxy_without_allow_rules_denies_everything() {
    let (origin, _) = origin(json_origin);
    let proxy = Proxy::start(json!([]));
    let reply = get(proxy.port, &format!("http://127.0.0.1:{origin}/"));
    assert_eq!(status(&reply), 403);
    assert!(body(&reply).contains("sandbox network rules"));
}

#[test]
fn proxy_connect_non_numeric_port_is_a_client_error() {
    // regression (OPUS-025-a): a controlled 400, not a crashed handler
    let proxy = Proxy::start(json!([allow("allowed.example")]));
    let reply = exchange(proxy.port, b"CONNECT allowed.example:abc HTTP/1.1\r\nHost: allowed.example:abc\r\n\r\n");
    let first = reply.lines().next().unwrap();
    assert!(first.contains("400") && first.contains("invalid CONNECT port"), "{first}");
}

fn chunked_origin(_: &str) -> Vec<u8> {
    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n\
      8\r\n{\"origin\r\n8\r\n\": \"ok\"}\r\n0\r\n\r\n".to_vec()
}

#[test]
fn proxy_forwards_with_chunked_upstream_reply() {
    // regression (OPUS-025-b): the upstream reply is relayed as it arrives,
    // byte for byte --- a chunked reply reaches the client still chunked
    let (origin, _) = origin(chunked_origin);
    let proxy = Proxy::start(json!([allow("127.0.0.1")]));
    let reply = get(proxy.port, &format!("http://127.0.0.1:{origin}/"));
    assert_eq!(reply.as_bytes(), chunked_origin("GET").as_slice());
}

fn no_content(_: &str) -> Vec<u8> {
    b"HTTP/1.0 204 No Content\r\n\r\n".to_vec()
}

#[test]
fn proxy_forwards_every_common_method_with_one_content_length() {
    // methods beyond GET/POST forward, carrying their body, and the upstream sees
    // exactly one Content-Length (the client's copy is dropped)
    let (origin, seen) = origin(no_content);
    let proxy = Proxy::start(json!([allow("127.0.0.1")]));
    for method in ["HEAD", "PUT", "PATCH", "DELETE", "OPTIONS", "POST", "GET"] {
        let reply = exchange(proxy.port, format!("{method} http://127.0.0.1:{origin}/x HTTP/1.1\r\nHost: x\r\n\
                                                 Content-Length: 5\r\n\r\nhello").as_bytes());
        assert_eq!(status(&reply), 204, "{method}: {reply}");
        let got = seen.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(got.head.starts_with(&format!("{method} /x HTTP/1.1\r\n")), "{}", got.head);
        let lengths: Vec<&str> = got.head.lines().filter(|l| l.to_lowercase().starts_with("content-length:")).collect();
        assert_eq!(lengths, ["Content-Length: 5"], "{method}");
        if method != "HEAD" {
            assert_eq!(got.body, b"hello", "{method}");
        }
    }
}
