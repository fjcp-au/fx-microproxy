//! Live-socket tests: the proxy's handlers against local upstreams.
//! Loopback upstreams need an exact rule naming them (the private-target rule).
//!
//! The server carries its resolver and connector as fields, so the tests
//! stand in for DNS and the network (the console side lives in microharness-core's
//! tools/netproxy.rs, `start` end to end in tests/remote_netproxy.rs, and
//! the `fx-microproxy` binary --- its handshake, reports and lifetime --- in
//! tests/bin.rs).

use super::*;
use crate::matcher::{names_private, names_this_machine, network_allowed};
use std::cell::RefCell;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Mutex;
use std::time::UNIX_EPOCH;

thread_local! {
    /// the reports this thread's handlers made (the reporter gets them too)
    pub static REPORTS: RefCell<Vec<Value>> = const { RefCell::new(Vec::new()) };
}

fn take_reports() -> Vec<Value> {
    REPORTS.with(|r| r.borrow_mut().drain(..).collect())
}

/// a reporter that drops every report (the tests read REPORTS)
fn quiet() -> Reporter {
    Arc::new(|_| {})
}

fn start(rules: Vec<SandboxRule>) -> u16 {
    serve_with(|port| Server::new(rules, vec![port], quiet()))
}

/// a SERVING proxy built by `make` (given its own port)
fn serve_with(make: impl FnOnce(u16) -> Server) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = Arc::new(make(port));
    thread::spawn(move || serve(&listener, server, MAX_CONNECTIONS));
    port
}

/// an upstream that records the request it got and answers `reply`
fn upstream(reply: &'static str) -> (u16, std::sync::mpsc::Receiver<Vec<u8>>) {
    upstream_on("127.0.0.1", reply)
}

/// an upstream listening on `ip` (port picked by the OS)
fn upstream_on(ip: &str, reply: &'static str) -> (u16, std::sync::mpsc::Receiver<Vec<u8>>) {
    let listener = TcpListener::bind((ip, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let (mut conn, _) = listener.accept().unwrap();
        conn.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
        let mut got = Vec::new();
        let mut buf = [0u8; 4096];
        while let Ok(n) = conn.read(&mut buf) {
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
        }
        conn.write_all(reply.as_bytes()).unwrap();
        tx.send(got).unwrap();
    });
    (port, rx)
}

fn exchange(port: u16, request: &str) -> String {
    let mut conn = TcpStream::connect(("127.0.0.1", port)).unwrap();
    conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    conn.write_all(request.as_bytes()).unwrap();
    let mut out = String::new();
    let _ = conn.read_to_string(&mut out);
    out
}

fn allow(host: &str, port: Option<u16>) -> SandboxRule {
    SandboxRule::new("allow", "network").with_host(host, port)
}

#[test]
fn outside_denies_with_rule_hint() {
    let port = start(vec![allow("*", None)]);
    let reply = exchange(port, "GET http://127.0.0.1:9/x HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
    assert!(reply.starts_with("HTTP/1.0 403 Forbidden\r\n"), "{reply}");
    assert!(reply.contains("no allow matches '127.0.0.1' port 9"));
}

#[test]
fn outside_forwards_plain_http_with_rebuilt_headers() {
    let (up, rx) = upstream("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi");
    let port = start(vec![allow("127.0.0.1", Some(up))]);
    let reply = exchange(port, &format!(
        "POST http://127.0.0.1:{up}/p?q=1 HTTP/1.1\r\nHost: wrong\r\nProxy-Authorization: x\r\nConnection: keep-alive, X-Drop\r\n\
         X-Drop: 1\r\nX-Keep: 2\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2;ext\r\nde\r\n0\r\nTrailer: t\r\n\r\n"));
    assert!(reply.ends_with("hi"), "{reply}");
    let got = String::from_utf8(rx.recv().unwrap()).unwrap();
    assert!(got.starts_with(&format!("POST /p?q=1 HTTP/1.1\r\nHost: 127.0.0.1:{up}\r\nX-Keep: 2\r\nContent-Length: 5\r\nConnection: close\r\n\r\nabcde")), "{got}");
    assert!(!got.contains("Proxy-") && !got.contains("X-Drop"));
}

#[test]
fn outside_tunnels_connect() {
    // the proxy connects to the FIRST address 'localhost'
    // resolves to: ::1 on macOS, 127.0.0.1 on Linux --- listen there
    let first = std::net::ToSocketAddrs::to_socket_addrs(&("localhost", 0)).unwrap().next().unwrap().ip().to_string();
    let (up, rx) = upstream_on(&first, "pong");
    let port = start(vec![allow("localhost", Some(up))]);
    let mut conn = TcpStream::connect(("127.0.0.1", port)).unwrap();
    conn.write_all(format!("CONNECT localhost:{up} HTTP/1.1\r\n\r\n").as_bytes()).unwrap();
    let mut reader = BufReader::new(conn.try_clone().unwrap());
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    assert_eq!(line, "HTTP/1.1 200 Connection Established\r\n");
    reader.read_line(&mut line).unwrap();
    conn.write_all(b"ping").unwrap();
    let mut out = String::new();
    reader.read_to_string(&mut out).unwrap();
    assert_eq!(out, "pong");
    assert_eq!(rx.recv().unwrap(), b"ping");
}

#[test]
fn outside_refuses_recursion_and_bad_methods() {
    let port = start(vec![allow("localhost", None)]);
    let reply = exchange(port, &format!("CONNECT localhost:{port} HTTP/1.1\r\n\r\n"));
    assert!(reply.starts_with("HTTP/1.0 403"), "{reply}");
    let reply = exchange(port, "TRACE http://localhost/ HTTP/1.1\r\n\r\n");
    assert!(reply.starts_with("HTTP/1.0 501 Unsupported method ('TRACE')"), "{reply}");
    let reply = exchange(port, "GET /relative HTTP/1.1\r\n\r\n");
    assert!(reply.starts_with("HTTP/1.0 502 the proxy forwards http and https only"), "{reply}");
}

#[test]
fn outside_caps_body_and_connections() {
    let port = start(vec![allow("127.0.0.1", None)]);
    let reply = exchange(port, &format!("POST http://127.0.0.1:9/ HTTP/1.1\r\nContent-Length: {}\r\n\r\n", http::MAX_BODY + 1));
    assert!(reply.starts_with("HTTP/1.0 413 "), "{reply}");

    // a capacity of one: a held connection makes the next one a 503
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = Arc::new(Server::new(vec![], vec![port], quiet()));
    thread::spawn(move || serve(&listener, server, 1));
    let held = TcpStream::connect(("127.0.0.1", port)).unwrap();
    thread::sleep(Duration::from_millis(100));
    let reply = exchange(port, "GET http://x/ HTTP/1.1\r\n\r\n");
    assert!(reply.starts_with("HTTP/1.0 503 "), "{reply}");
    drop(held);
    thread::sleep(Duration::from_millis(100));
    let reply = exchange(port, "GET http://x/ HTTP/1.1\r\n\r\n");
    assert!(reply.starts_with("HTTP/1.0 403 "), "slot released: {reply}");
}

#[test]
fn rebinding_guard() {
    // a loopback name passes the guard: the request itself named it
    assert!(resolve_upstream("localhost", system_resolve("localhost", 80), false).is_ok(), "named private passes");
    assert!(resolve_upstream("127.0.0.1", system_resolve("127.0.0.1", 80), false).is_ok());
}

#[test]
fn chunk_sizes() {
    assert_eq!(http::chunk_size(b"1a;x=y\r\n").unwrap(), 26);
    assert_eq!(http::chunk_size(b"zz\r\n").unwrap_err(), "bad chunk-size line b'zz\\r\\n'");
    assert!(http::chunk_size(b"").is_err());
}

#[test]
fn urlsplit_shapes() {
    let p = http::urlsplit("HTTP://User@Example.COM:8080/a/b?c=d#frag");
    assert_eq!((p.scheme.as_str(), p.hostname.as_deref(), p.port, p.path.as_str(), p.query.as_str()),
               ("http", Some("example.com"), Ok(Some(8080)), "/a/b", "c=d"));
    let p = http::urlsplit("http://[::1]/");
    assert_eq!(p.hostname.as_deref(), Some("::1"));
    assert_eq!(http::urlsplit("http://x:abc/").port, Err(()));
}

#[test]
fn dates() {
    assert_eq!(http::http_date(UNIX_EPOCH), "Thu, 01 Jan 1970 00:00:00 GMT");
    assert_eq!(http::civil_from_days(20_000), (2024, 10, 4));
}

// =====================================================================================
// the matcher, the rebinding guard and the handler paths

fn rule(action: &str, host: &str, port: Option<u16>) -> SandboxRule {
    SandboxRule::new(action, "network").with_host(host, port)
}

fn allowed(rules: &[SandboxRule], host: &str, port: u16) -> bool {
    network_allowed(rules, host, Some(port))
}

// --- network_allowed: the chain matcher ------------------------------------------------

#[test]
fn exact_host_allows_only_that_host() {
    let rules = [rule("allow", "api.fireworks.ai", None)];
    assert!(allowed(&rules, "api.fireworks.ai", 443));
    assert!(!allowed(&rules, "evil.fireworks.ai", 443));
    assert!(!allowed(&rules, "api.fireworks.ai.evil.com", 443));
}

#[test]
fn wildcard_covers_subdomains_not_the_apex() {
    let rules = [rule("allow", "*.github.com", None)];
    assert!(allowed(&rules, "api.github.com", 443));
    assert!(allowed(&rules, "a.b.github.com", 443));
    assert!(!allowed(&rules, "github.com", 443)); // apex needs its own rule
    assert!(!allowed(&rules, "notgithub.com", 443));
}

#[test]
fn star_host_matches_every_public_host() {
    let rules = [rule("allow", "*", None)];
    assert!(allowed(&rules, "anything.com", 443));
    assert!(allowed(&rules, "93.184.216.34", 443)); // a public literal is fine
}

#[test]
fn wildcard_allows_never_open_loopback_or_private_targets() {
    for host in ["127.0.0.1", "127.0.0.2", "localhost", "LOCALHOST.", "::1", "0.0.0.0", "10.1.2.3", "192.168.1.1",
                 "100.100.1.1", "169.254.1.1"] {
        for wildcard in [rule("allow", "*", None), SandboxRule::new("allow", "*"), SandboxRule::new("allow", "network")] {
            assert!(!allowed(std::slice::from_ref(&wildcard), host, 8080), "{host} via {wildcard:?}");
        }
    }
}

#[test]
fn an_exact_rule_opens_a_private_target_and_wildcard_denies_still_match() {
    let rules = [rule("allow", "localhost", Some(8123)), rule("allow", "192.168.1.5", None), rule("allow", "*", None)];
    assert!(allowed(&rules, "localhost", 8123));
    assert!(!allowed(&rules, "localhost", 9000)); // the exact rule is port-scoped
    assert!(allowed(&rules, "192.168.1.5", 22));
    assert!(!allowed(&rules, "192.168.1.6", 22));
    assert!(!allowed(&[rule("deny", "*", None), rule("allow", "localhost", None)], "localhost", 80));
}

#[test]
fn names_this_machine_covers_every_spelling_of_the_proxy() {
    for host in ["localhost", "127.0.0.1", "127.9.9.9", "::1", "0.0.0.0", "::", "::ffff:127.0.0.1", "::FFFF:7f00:2",
                 "::ffff:0.0.0.0"] {
        assert!(names_this_machine(host), "{host}");
    }
    for host in ["192.168.1.1", "example.com", "93.184.216.34"] {
        assert!(!names_this_machine(host), "{host}");
    }
}

#[test]
fn first_match_wins_including_denies() {
    let rules = [rule("deny", "*.bad.example", None), rule("allow", "*.example", None)];
    assert!(!allowed(&rules, "x.bad.example", 443)); // deny first
    assert!(allowed(&rules, "x.example", 443));
}

#[test]
fn no_match_denies_and_empty_chain_denies() {
    assert!(!allowed(&[rule("allow", "api.x.com", None)], "y.com", 443));
    assert!(!allowed(&[], "y.com", 443));
}

#[test]
fn star_op_rules_match_any_host() {
    assert!(allowed(&[SandboxRule::new("allow", "*")], "anything.com", 443));
    assert!(!allowed(&[SandboxRule::new("deny", "*")], "anything.com", 443));
}

#[test]
fn files_rules_are_ignored_by_the_matcher() {
    assert!(!allowed(&[SandboxRule::new("deny", "files-read").with_path("~/")], "anything.com", 443));
    // ignored outright: a files allow does not open the network either
    assert!(!allowed(&[SandboxRule::new("allow", "files-read").with_path("/")], "anything.com", 443));
}

#[test]
fn matching_is_case_insensitive_and_tolerates_trailing_dot() {
    let rules = [rule("allow", "API.Example.com", None)];
    assert!(allowed(&rules, "api.EXAMPLE.com.", 443));
    assert!(!allowed(&rules, "api.example.co", 443));
}

#[test]
fn port_scoped_rules_match_only_that_port() {
    let rules = [rule("allow", "api.x.com", Some(443))];
    assert!(allowed(&rules, "api.x.com", 443));
    assert!(!allowed(&rules, "api.x.com", 80));
    assert!(!allowed(&rules, "api.x.com", 8443));
}

#[test]
fn port_agnostic_rules_match_any_port() {
    let rules = [rule("allow", "api.x.com", None)];
    for port in [80, 443, 8443] {
        assert!(allowed(&rules, "api.x.com", port));
    }
}

#[test]
fn network_allowed_refuses_an_empty_host() {
    assert!(!allowed(&[rule("allow", "*", None)], "", 80));
    assert!(!allowed(&[rule("allow", "*", None)], ".", 80)); // only a trailing dot: empty too
}

// --- the DNS-rebinding pivot guard ---------------------------------------------------

fn record(address: &str, port: u16) -> SocketAddr {
    SocketAddr::new(address.parse().unwrap(), port)
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

#[test]
fn resolve_upstream_passes_public_and_named_private() {
    assert_eq!(resolve_upstream("example.net", Ok(vec![record("93.184.216.34", 443)]), false), Ok(vec![ip("93.184.216.34")]));
    let loopback = || Ok(vec![record("127.0.0.1", 80), record("::1", 80)]);
    // the name itself is loopback: every address passes, in resolver order
    assert_eq!(resolve_upstream("localhost", loopback(), false), Ok(vec![ip("127.0.0.1"), ip("::1")]));
    assert_eq!(resolve_upstream("127.0.0.1", loopback(), false), Ok(vec![ip("127.0.0.1"), ip("::1")]));
}

#[test]
fn resolve_upstream_keeps_every_public_address_and_drops_private_ones() {
    let mixed = Ok(vec![record("2606:2800:220:1::1", 443), record("127.0.0.1", 443), record("93.184.216.34", 443)]);
    assert_eq!(resolve_upstream("allowed.example", mixed, false), Ok(vec![ip("2606:2800:220:1::1"), ip("93.184.216.34")]));
}

#[test]
fn host_authority_brackets_ipv6_and_omits_default_ports() {
    assert_eq!(host_authority("example.com", 443), "example.com");
    assert_eq!(host_authority("example.com", 8080), "example.com:8080");
    assert_eq!(host_authority("::1", 80), "[::1]");
    assert_eq!(host_authority("2001:db8::1", 8080), "[2001:db8::1]:8080");
}

#[test]
fn resolve_upstream_refuses_rebinding_pivot() {
    // an allowed host resolving into loopback/private space gets refused: the chain
    // judged a public hostname, not whatever DNS now maps it to
    for address in ["127.0.0.1", "::1", "192.168.1.10", "10.0.0.5", "100.100.1.1", "224.0.0.1"] {
        let refusal = resolve_upstream("allowed.example", Ok(vec![record(address, 443)]), false).unwrap_err();
        assert_eq!(refusal, format!("'allowed.example' resolves to {address} (loopback/private) --- refusing a \
                                     DNS-rebinding pivot the network rules did not name"));
    }
}

#[test]
fn resolve_upstream_refuses_carrier_grade_nat() {
    // regression (OPUS-007): 100.64.0.0/10 (Tailscale's range) is not globally
    // routable --- a tailnet address must not pass the guard
    assert!(resolve_upstream("allowed.example", Ok(vec![record("100.64.0.1", 443)]), false).is_err());
    assert!(!is_global(ip("100.64.0.1")) && names_private("100.64.0.1"));
}

#[test]
fn resolve_upstream_refuses_unresolvable() {
    let refusal = resolve_upstream("nope.invalid", Err(std::io::Error::other("nodename nor servname")), false).unwrap_err();
    assert_eq!(refusal, "could not resolve 'nope.invalid': nodename nor servname");
    // the real resolver: an .invalid name never resolves
    assert!(resolve_upstream("nope.invalid", system_resolve("nope.invalid", 443), false).is_err());
}

#[test]
fn resolve_upstream_no_addresses() {
    assert_eq!(resolve_upstream("empty.example", Ok(vec![]), false), Err("could not resolve 'empty.example': no addresses".into()));
}

// --- fake DNS / connections for the handler paths ---------------------------------------

/// allowed.example -> a public address; every other name through the real resolver
fn dns_public(host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
    if host == "allowed.example" {
        return Ok(vec![record("93.184.216.34", port)]);
    }
    system_resolve(host, port)
}

/// allowed.example -> loopback: a rebinding pivot
fn dns_loopback(host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
    if host == "allowed.example" {
        return Ok(vec![record("127.0.0.1", port)]);
    }
    system_resolve(host, port)
}

/// allowed.example -> a LAN address
fn dns_lan(host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
    if host == "allowed.example" {
        return Ok(vec![record("192.168.1.1", port)]);
    }
    system_resolve(host, port)
}

/// allowed.example -> an IPv6 address first, then the public IPv4 one
fn dns_dual_stack(host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
    if host == "allowed.example" {
        return Ok(vec![record("2606:2800:220:1::1", port), record("93.184.216.34", port)]);
    }
    system_resolve(host, port)
}

/// no IPv6 route: every v6 connect fails, v4 goes through the remap
fn connect_v4_only(address: &SocketAddr, timeout: Duration) -> std::io::Result<TcpStream> {
    if address.is_ipv6() {
        CREATED.lock().unwrap().push(*address);
        return Err(std::io::Error::other("no route to host"));
    }
    connect_remap(address, timeout)
}

fn connect_refused(_: &SocketAddr, _: Duration) -> std::io::Result<TcpStream> {
    Err(std::io::Error::other("network unreachable"))
}

/// (requested address, the local port standing in for it); every test uses its
/// own requested port
static REMAP: Mutex<Vec<(SocketAddr, u16)>> = Mutex::new(Vec::new());
/// every address connect_remap was asked for
static CREATED: Mutex<Vec<SocketAddr>> = Mutex::new(Vec::new());

fn connect_remap(address: &SocketAddr, timeout: Duration) -> std::io::Result<TcpStream> {
    CREATED.lock().unwrap().push(*address);
    let local = REMAP.lock().unwrap().iter().find(|(a, _)| a == address).map(|(_, p)| *p);
    match local {
        Some(port) => TcpStream::connect(("127.0.0.1", port)),
        None => system_connect(address, timeout),
    }
}

fn created(address: &str, port: u16) -> usize {
    CREATED.lock().unwrap().iter().filter(|a| **a == record(address, port)).count()
}

fn server(rules: Vec<SandboxRule>, resolve: Resolve, connect: Connect) -> Server {
    Server { rules, kind: Kind::Tools, own_ports: vec![9999], resolve, connect, spawn: system_spawn, reporter: quiet(),
             report_unlisted: false, reads: Mutex::new(Reads::default()) }
}

/// [`server`] as the core listener
fn core_server(rules: Vec<SandboxRule>, resolve: Resolve, connect: Connect) -> Server {
    Server { kind: Kind::Core, ..server(rules, resolve, connect) }
}

/// a connected (client, proxy-side) pair
fn pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (conn, _) = listener.accept().unwrap();
    client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    (client, conn)
}

/// drive one request through `handle` on this thread; (the client's reply, the reports)
fn drive(server: &Server, request: &[u8]) -> (String, Vec<Value>) {
    take_reports();
    let (mut client, conn) = pair();
    client.write_all(request).unwrap();
    client.shutdown(Shutdown::Write).unwrap(); // the request ends here: a body read meets EOF
    handle(server, conn);
    let mut out = Vec::new();
    let _ = client.read_to_end(&mut out);
    (String::from_utf8_lossy(&out).into_owned(), take_reports())
}

fn status_line(reply: &str) -> &str {
    reply.lines().next().unwrap_or("")
}

#[test]
fn outside_proxy_refuses_tunnel_to_private_resolution() {
    // end to end through a serving proxy: the CONNECT's host is allowed, its DNS
    // points into loopback --- the pivot guard refuses before any connection
    let port = serve_with(|port| Server { own_ports: vec![port], ..server(vec![rule("allow", "allowed.example", None)], dns_loopback, connect_remap) });
    let reply = exchange(port, "CONNECT allowed.example:443 HTTP/1.1\r\nHost: allowed.example\r\n\r\n");
    assert!(status_line(&reply).contains("403") && reply.contains("pivot"), "{reply}");
    assert_eq!(created("127.0.0.1", 443), 0);
}

#[test]
fn outside_proxy_tunnels_to_the_judged_address() {
    // the chain judges the hostname, then the connection goes to the resolved
    // address --- never to a second resolution of the name
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    REMAP.lock().unwrap().push((record("93.184.216.34", 443), origin.local_addr().unwrap().port()));
    let port = serve_with(|port| Server { own_ports: vec![port], ..server(vec![rule("allow", "allowed.example", None)], dns_public, connect_remap) });
    let mut client = TcpStream::connect(("127.0.0.1", port)).unwrap();
    client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    client.write_all(b"CONNECT allowed.example:443 HTTP/1.1\r\nHost: allowed.example\r\n\r\n").unwrap();
    let mut status = [0u8; 39];
    client.read_exact(&mut status).unwrap();
    assert_eq!(&status, b"HTTP/1.1 200 Connection Established\r\n\r\n");
    assert_eq!(created("93.184.216.34", 443), 1);
    let (mut up, _) = origin.accept().unwrap();
    up.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi").unwrap();
    drop(up);
    let mut payload = Vec::new();
    let _ = client.read_to_end(&mut payload);
    assert!(payload.ends_with(b"hi"), "{payload:?}");
}

// --- handler paths, driven directly ------------------------------------------------------

#[test]
fn report_hands_the_reporter_one_structured_object() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&seen);
    let srv = Server { reporter: Arc::new(move |r: &Value| sink.lock().unwrap().push(r.clone())), ..server(vec![], dns_public, connect_refused) };
    report(&srv, "denied", "h", 1, "why");
    report(&srv, "allowed", "h", 2, "");
    assert_eq!(*seen.lock().unwrap(), vec![json!({"event": "denied", "host": "h", "port": 1, "reason": "why"}),
                                           json!({"event": "allowed", "host": "h", "port": 2})]);
}

#[test]
fn outside_start_serves_on_the_port_it_returns() {
    let port = super::start(vec![], quiet()).expect("binds");
    let reply = exchange(port, "GET http://x.example/ HTTP/1.1\r\n\r\n");
    assert!(reply.starts_with("HTTP/1.0 403 "), "an empty chain denies: {reply}");
}

#[test]
fn denial_reason_carries_the_add_a_rule_hint() {
    let multi = denial_reason("api.example.com", 443);
    assert!(multi.contains("\"api.example.com\"") && multi.contains("\"*.example.com\""));
    let single = denial_reason("localhost", 8080);
    assert!(single.contains("localhost") && !single.contains("subdomain"));
    for literal in ["10.0.0.5", "[::1]"] {
        assert!(!denial_reason(literal, 80).contains("subdomain"), "{literal}");
    }
}

#[test]
fn outside_handler_connect_rejects_a_non_numeric_port() {
    let (reply, _) = drive(&server(vec![], dns_public, connect_refused), b"CONNECT h.test:abc HTTP/1.1\r\n\r\n");
    assert!(reply.starts_with("HTTP/1.0 400 invalid CONNECT port 'abc'\r\n"), "{reply}");
    assert!(reply.contains("<p>Message: invalid CONNECT port &#x27;abc&#x27;.</p>") || reply.contains("<p>Message: invalid CONNECT port 'abc'.</p>"), "{reply}");
}

#[test]
fn outside_handler_connect_denied_by_the_chain() {
    let (reply, reports) = drive(&server(vec![], dns_public, connect_refused), b"CONNECT nope.example:443 HTTP/1.1\r\n\r\n");
    assert!(reply.starts_with("HTTP/1.0 403 Forbidden\r\n"), "{reply}");
    assert!(reply.ends_with(&denial_reason("nope.example", 443)), "{reply}");
    let last = reports.last().unwrap();
    assert_eq!((last["event"].as_str(), last["host"].as_str()), (Some("denied"), Some("nope.example")));
}

#[test]
fn outside_handler_connect_refuses_a_private_resolution() {
    // the refusal is reported as denied --- never an 'allowed' line first (the
    // activity feed once showed both for one refused connection)
    let srv = server(vec![rule("allow", "allowed.example", None)], dns_loopback, connect_remap);
    let (reply, reports) = drive(&srv, b"CONNECT allowed.example:443 HTTP/1.1\r\n\r\n");
    assert!(reply.starts_with("HTTP/1.0 403 ") && reply.contains("pivot"), "{reply}");
    let events: Vec<&str> = reports.iter().map(|r| r["event"].as_str().unwrap()).collect();
    assert_eq!(events, ["denied"]);
}

#[test]
fn outside_handler_connect_502_when_upstream_unreachable() {
    let srv = server(vec![rule("allow", "allowed.example", None)], dns_public, connect_refused);
    let (reply, reports) = drive(&srv, b"CONNECT allowed.example:443 HTTP/1.1\r\n\r\n");
    assert!(reply.starts_with("HTTP/1.0 502 upstream unreachable: network unreachable\r\n"), "{reply}");
    assert_eq!(reports[0]["event"], "allowed");
}

#[test]
fn outside_handler_connect_tunnels_to_the_checked_address() {
    // the CONNECT happy path: 200-established on the client socket, then the
    // relay between the connection and the CHECKED upstream; bytes pipelined
    // behind the CONNECT head reach the upstream too
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    REMAP.lock().unwrap().push((record("93.184.216.34", 8443), origin.local_addr().unwrap().port()));
    let srv = server(vec![rule("allow", "allowed.example", None)], dns_public, connect_remap);
    let (mut client, conn) = pair();
    client.write_all(b"CONNECT allowed.example:8443 HTTP/1.1\r\n\r\nearly").unwrap();
    let handler = thread::spawn(move || handle(&srv, conn));
    let (mut up, _) = origin.accept().unwrap();
    let mut early = [0u8; 5];
    up.read_exact(&mut early).unwrap();
    assert_eq!(&early, b"early");
    up.write_all(b"from upstream").unwrap();
    drop(up); // the upstream closes: the relay ends and closes the client side
    let mut out = String::new();
    let _ = client.read_to_string(&mut out);
    assert_eq!(out, "HTTP/1.1 200 Connection Established\r\n\r\nfrom upstream");
    handler.join().unwrap();
    assert_eq!(created("93.184.216.34", 8443), 1);
}

/// a relay between two connected pairs: (client, upstream, the relay's thread)
fn relayed(idle_limit: Duration) -> (TcpStream, TcpStream, thread::JoinHandle<()>) {
    let (client, conn) = pair();
    let (upstream, up) = pair();
    (client, upstream, thread::spawn(move || relay(conn, up, idle_limit, system_spawn, None).unwrap()))
}

#[test]
fn outside_relay_closes_a_silent_tunnel_after_the_idle_limit() {
    let started = Instant::now();
    let (mut client, mut upstream, relay) = relayed(Duration::from_millis(300));
    let mut rest = Vec::new();
    assert_eq!(client.read_to_end(&mut rest).unwrap_or(0), 0, "closed, nothing sent");
    assert_eq!(upstream.read_to_end(&mut rest).unwrap_or(0), 0);
    relay.join().unwrap();
    let took = started.elapsed();
    assert!(took >= Duration::from_millis(300) && took < Duration::from_secs(3), "{took:?}");
}

#[test]
fn outside_relay_keeps_a_tunnel_open_while_either_direction_flows() {
    // only the client speaks: the upstream-to-client direction is silent far
    // past the limit, yet the tunnel stays open until the client goes quiet too
    let limit = Duration::from_millis(300);
    let (mut client, mut upstream, relay) = relayed(limit);
    let started = Instant::now();
    for _ in 0..8 {
        thread::sleep(Duration::from_millis(100));
        client.write_all(b"x").unwrap();
        let mut got = [0u8; 1];
        upstream.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"x");
    }
    assert!(started.elapsed() > limit * 2);
    let quiet_from = Instant::now();
    let mut rest = Vec::new();
    assert_eq!(client.read_to_end(&mut rest).unwrap_or(0), 0);
    relay.join().unwrap();
    assert!(quiet_from.elapsed() >= limit - Duration::from_millis(50), "{:?}", quiet_from.elapsed());
}

#[test]
fn idle_remaining_counts_down_from_the_last_traffic() {
    let idle = Idle { limit: Duration::from_millis(50), last: Mutex::new(Instant::now()) };
    assert!(idle.remaining().is_some_and(|left| left <= Duration::from_millis(50)));
    thread::sleep(Duration::from_millis(60));
    assert_eq!(idle.remaining(), None);
    idle.touch();
    assert!(idle.remaining().is_some());
}

fn spawn_refused(_: Box<dyn FnOnce() + Send>) -> std::io::Result<thread::JoinHandle<()>> {
    Err(std::io::Error::other("no threads left"))
}

#[test]
fn outside_relay_closes_the_tunnel_when_its_second_thread_cannot_start() {
    let (mut client, conn) = pair();
    let (mut upstream, up) = pair();
    let refused = relay(conn, up, TUNNEL_IDLE_LIMIT, spawn_refused, None);
    assert_eq!(refused.unwrap_err().to_string(), "no threads left");
    let mut rest = Vec::new();
    assert_eq!(client.read_to_end(&mut rest).unwrap_or(0), 0);
    assert_eq!(upstream.read_to_end(&mut rest).unwrap_or(0), 0);
}

#[test]
fn outside_a_tunnel_whose_relay_cannot_start_is_reported_as_a_warning() {
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    REMAP.lock().unwrap().push((record("93.184.216.34", 8444), origin.local_addr().unwrap().port()));
    let srv = Server { spawn: spawn_refused,
                       ..server(vec![rule("allow", "allowed.example", None)], dns_public, connect_remap) };
    let (reply, reports) = drive(&srv, b"CONNECT allowed.example:8444 HTTP/1.1\r\n\r\n");
    assert!(reply.starts_with("HTTP/1.1 200 Connection Established"), "{reply}");
    let events: Vec<(&str, &str)> = reports.iter()
        .map(|r| (r["event"].as_str().unwrap(), r["reason"].as_str().unwrap_or(""))).collect();
    assert_eq!(events, [("allowed", ""),
                        ("warning", "could not start a relay thread (no threads left) --- the tunnel was closed")]);
    assert_eq!(reports[1]["host"], "allowed.example");
}

#[test]
fn outside_dispatch_refuses_with_503_when_no_thread_can_start() {
    let srv = Arc::new(Server { spawn: spawn_refused, ..server(vec![], dns_public, connect_refused) });
    let live = Arc::new(AtomicUsize::new(1)); // the slot serve would have taken
    let (mut client, conn) = pair();
    dispatch(&srv, conn, Slot(Arc::clone(&live)));
    let mut reply = String::new();
    let _ = client.read_to_string(&mut reply);
    assert!(reply.starts_with("HTTP/1.0 503 the proxy could not start a thread for this connection (no threads left)\r\n"),
            "{reply}");
    assert_eq!(live.load(Ordering::SeqCst), 0, "the slot went back");
    assert_eq!(take_reports(), [json!({"event": "warning",
        "reason": "could not start a thread for a connection (no threads left) --- it was refused with 503"})]);
}

#[test]
fn outside_dispatch_hands_the_connection_to_its_thread() {
    let srv = Arc::new(server(vec![], dns_public, connect_refused));
    let live = Arc::new(AtomicUsize::new(1));
    let (mut client, conn) = pair();
    dispatch(&srv, conn, Slot(Arc::clone(&live)));
    client.write_all(b"CONNECT nope.example:443 HTTP/1.1\r\n\r\n").unwrap();
    let mut reply = String::new();
    let _ = client.read_to_string(&mut reply);
    assert!(reply.starts_with("HTTP/1.0 403 "), "{reply}");
}

#[test]
fn outside_forwarded_writes_are_bounded() {
    let (_client, conn) = pair();
    bound_writes(&conn).unwrap();
    assert_eq!(conn.write_timeout().unwrap(), Some(STALLED_WRITE_TIMEOUT));
}

#[test]
fn the_soft_descriptor_limit_is_raised_as_far_as_it_goes() {
    let before = {
        let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        // SAFETY: getrlimit only writes the struct it is given
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) }, 0);
        limit
    };
    let after = raise_fd_limit().expect("getrlimit works");
    assert!(after >= before.rlim_cur && after <= before.rlim_max, "{after} vs {}..{}", before.rlim_cur, before.rlim_max);
    assert_eq!(raise_fd_limit(), Some(after), "a second raise finds nothing more to do");
}

#[test]
fn outside_hosts_outside_printable_ascii_are_refused_with_400() {
    let srv = server(vec![rule("allow", "*", None)], dns_public, connect_refused);
    for request in ["CONNECT \u{212A}ick.com:443 HTTP/1.1\r\n\r\n", "GET http://\u{212A}ick.com/ HTTP/1.1\r\n\r\n",
                    "CONNECT a\u{1b}[2Jb.com:443 HTTP/1.1\r\n\r\n"] {
        let (reply, reports) = drive(&srv, request.as_bytes());
        assert!(reply.starts_with("HTTP/1.0 400 invalid host "), "{reply}");
        assert!(reports.is_empty(), "refused before judgement: {reports:?}");
    }
    assert!(matcher::valid_host("api.example.com") && matcher::valid_host("::1"));
    assert!(!matcher::valid_host("caf\u{e9}.example") && !matcher::valid_host("a\tb"));
}

#[test]
fn the_tunnel_idle_limit_outlasts_plain_http_upstream_silence() {
    assert!(TUNNEL_IDLE_LIMIT >= UPSTREAM_READ_TIMEOUT);
}

#[test]
fn outside_handler_forward_rejects_non_http_schemes() {
    let srv = server(vec![rule("allow", "*", None)], dns_public, connect_refused);
    let (reply, _) = drive(&srv, b"GET ftp://h.test/x HTTP/1.1\r\n\r\n");
    assert!(reply.starts_with("HTTP/1.0 502 the proxy forwards http and https only\r\n"), "{reply}");
    let (reply, _) = drive(&srv, b"GET http://h.test:99999/x HTTP/1.1\r\n\r\n"); // a port out of range
    assert!(reply.starts_with("HTTP/1.0 502 the proxy forwards http and https only\r\n"), "{reply}");
}

#[test]
fn outside_handler_forward_denied_by_the_chain() {
    let (reply, reports) = drive(&server(vec![], dns_public, connect_refused), b"GET http://nope.example/x HTTP/1.1\r\n\r\n");
    assert!(reply.starts_with("HTTP/1.0 403 Forbidden\r\n"), "{reply}");
    assert_eq!(reports.last().unwrap()["event"], "denied");
}

#[test]
fn outside_handler_forward_refuses_a_private_resolution() {
    let srv = server(vec![rule("allow", "allowed.example", None)], dns_lan, connect_remap);
    let (reply, _) = drive(&srv, b"GET http://allowed.example/x HTTP/1.1\r\n\r\n");
    assert!(reply.starts_with("HTTP/1.0 403 ") && reply.contains("pivot"), "{reply}");
    assert_eq!(created("192.168.1.1", 80), 0);
}

// --- `private = true`: a rule opening a private hostname --------------------------------

fn private_rule(host: &str) -> SandboxRule {
    rule("allow", host, None).with_private()
}

#[test]
fn private_resolution_needs_the_deciding_rule_exact_and_marked() {
    use crate::matcher::private_resolution_allowed as opens;
    assert!(opens(&[private_rule("nas.local")], "NAS.local.", Some(443)));
    assert!(!opens(&[rule("allow", "nas.local", None)], "nas.local", Some(443)), "no marker");
    // the marker on a wildcard is ignored: the guard stays on
    for wildcard in [private_rule("*.local"), private_rule("*"), SandboxRule::new("allow", "network").with_private()] {
        assert!(!opens(std::slice::from_ref(&wildcard), "nas.local", Some(443)), "{wildcard:?}");
    }
    // first match wins: an earlier unmarked allow or a deny decides it
    assert!(!opens(&[rule("allow", "nas.local", None), private_rule("nas.local")], "nas.local", Some(443)));
    assert!(!opens(&[rule("deny", "*", None), private_rule("nas.local")], "nas.local", Some(443)));
    // the marker opens only the host it names
    assert!(!opens(&[private_rule("nas.local"), rule("allow", "*", None)], "allowed.example", Some(443)));
}

#[test]
fn outside_handler_forward_keeps_a_private_resolution_the_rule_marks() {
    // passing the guard reaches the (refused) connect: a 502, not the 403 pivot refusal
    let srv = server(vec![private_rule("allowed.example")], dns_lan, connect_refused);
    let (reply, reports) = drive(&srv, b"GET http://allowed.example/x HTTP/1.1\r\n\r\n");
    assert!(reply.starts_with("HTTP/1.0 502 upstream failed"), "{reply}");
    assert_eq!(reports[0]["event"], "allowed");
}

#[test]
fn outside_handler_forward_refuses_a_private_resolution_without_an_exact_marked_rule() {
    // a wildcard carrying the marker, and a public host beside a marked private one
    for rules in [vec![private_rule("*.example")], vec![private_rule("nas.local"), rule("allow", "allowed.example", None)]] {
        let srv = server(rules, dns_lan, connect_refused);
        let (reply, _) = drive(&srv, b"GET http://allowed.example/x HTTP/1.1\r\n\r\n");
        assert!(reply.starts_with("HTTP/1.0 403 ") && reply.contains("pivot"), "{reply}");
    }
}

#[test]
fn outside_proxy_tunnels_to_a_private_resolution_the_rule_marks() {
    // allowed.example -> 127.0.0.1 (dns_loopback), port 4431 for this test alone
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    REMAP.lock().unwrap().push((record("127.0.0.1", 4431), origin.local_addr().unwrap().port()));
    thread::spawn(move || drop(origin.accept())); // accept, then close: the tunnel ends
    let port = serve_with(|port| Server { own_ports: vec![port], ..server(vec![private_rule("allowed.example")], dns_loopback, connect_remap) });
    let reply = exchange(port, "CONNECT allowed.example:4431 HTTP/1.1\r\nHost: allowed.example\r\n\r\n");
    assert!(status_line(&reply).contains("200"), "{reply}");
    assert_eq!(created("127.0.0.1", 4431), 1);
}

#[test]
fn outside_handler_forward_502_when_upstream_fails() {
    let srv = server(vec![rule("allow", "allowed.example", None)], dns_public, connect_refused);
    let (reply, _) = drive(&srv, b"GET http://allowed.example/x HTTP/1.1\r\n\r\n");
    assert!(reply.starts_with("HTTP/1.0 502 upstream failed: network unreachable\r\n"), "{reply}");
}

/// an upstream standing in for 93.184.216.34:`port`: it records what it got
/// (until the client side goes quiet) and answers `reply`
fn fake_public_upstream(port: u16, reply: &'static [u8]) -> std::sync::mpsc::Receiver<Vec<u8>> {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    REMAP.lock().unwrap().push((record("93.184.216.34", port), listener.local_addr().unwrap().port()));
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let (mut conn, _) = listener.accept().unwrap();
        conn.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
        let mut got = Vec::new();
        let mut buf = [0u8; 4096];
        while let Ok(n) = conn.read(&mut buf) {
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
        }
        let _ = conn.write_all(reply);
        tx.send(got).unwrap();
    });
    rx
}

#[test]
fn outside_handler_forward_sends_the_built_wire() {
    // plain HTTP: the rebuilt wire (proxy-/connection headers dropped) goes to the
    // CHECKED address --- never a second DNS hit --- then the reply relays one way:
    // a pipelined follow-up never reaches the upstream (the _pipe test's case)
    let rx = fake_public_upstream(8080, b"HTTP/1.1 200 OK\r\n\r\nbody");
    let srv = server(vec![rule("allow", "allowed.example", None)], dns_public, connect_remap);
    let (reply, _) = drive(&srv, b"GET http://allowed.example:8080/p?q HTTP/1.1\r\nProxy-Authorization: x\r\n\
                                  Connection: close\r\nX-Keep: y\r\n\r\nGET http://other.example/ HTTP/1.1\r\n\r\n");
    assert_eq!(reply, "HTTP/1.1 200 OK\r\n\r\nbody");
    let wire = String::from_utf8(rx.recv().unwrap()).unwrap();
    assert!(wire.starts_with("GET /p?q HTTP/1.1\r\nHost: allowed.example:8080\r\n"), "{wire}");
    assert!(wire.contains("X-Keep: y") && !wire.contains("Proxy-"), "{wire}");
    assert!(wire.matches("Connection:").count() == 1 && wire.contains("Connection: close\r\n"), "{wire}");
    assert!(!wire.contains("other.example"), "{wire}");
    assert_eq!(created("93.184.216.34", 8080), 1);
}

#[test]
fn outside_handler_forward_falls_back_past_an_unreachable_address() {
    let rx = fake_public_upstream(8082, b"HTTP/1.1 200 OK\r\n\r\nv4");
    let srv = server(vec![rule("allow", "allowed.example", None)], dns_dual_stack, connect_v4_only);
    let (reply, _) = drive(&srv, b"GET http://allowed.example:8082/ HTTP/1.1\r\n\r\n");
    assert_eq!(reply, "HTTP/1.1 200 OK\r\n\r\nv4");
    assert!(rx.recv().unwrap().starts_with(b"GET / HTTP/1.1\r\nHost: allowed.example:8082\r\n"));
    assert_eq!(created("2606:2800:220:1::1", 8082), 1);
    assert_eq!(created("93.184.216.34", 8082), 1);
}

#[test]
fn outside_handler_forward_dechunks_a_chunked_request_body() {
    // Transfer-Encoding is hop-by-hop and dropped, so a chunked body is decoded
    // and re-sent with a Content-Length
    let rx = fake_public_upstream(8081, b"HTTP/1.1 204 No Content\r\n\r\n");
    let srv = server(vec![rule("allow", "allowed.example", None)], dns_public, connect_remap);
    let (_, _) = drive(&srv, b"POST http://allowed.example:8081/p HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n\
                             5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: t\r\n\r\n");
    let wire = rx.recv().unwrap();
    let split = wire.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let (head, payload) = (String::from_utf8_lossy(&wire[..split]).into_owned(), &wire[split + 4..]);
    assert_eq!(payload, b"hello world");
    assert!(head.contains("Content-Length: 11") && !head.contains("Transfer-Encoding"), "{head}");
}

#[test]
fn outside_handler_forward_rejects_a_malformed_chunked_body() {
    let srv = server(vec![rule("allow", "allowed.example", None)], dns_public, connect_remap);
    for (body, port) in [(&b"5\r\nhel"[..], 8091u16), (b"zz\r\n", 8092), (b"", 8093)] {
        let mut request = format!("POST http://allowed.example:{port}/p HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n").into_bytes();
        request.extend_from_slice(body);
        let (reply, _) = drive(&srv, &request);
        assert!(reply.starts_with("HTTP/1.0 400 malformed request body: "), "{reply}");
        assert_eq!(created("93.184.216.34", port), 0, "nothing sent upstream");
    }
    // a Content-Length that is not a number is malformed too
    let (reply, _) = drive(&srv, b"POST http://allowed.example:8094/p HTTP/1.1\r\nContent-Length: abc\r\n\r\n");
    assert!(reply.starts_with("HTTP/1.0 400 malformed request body: invalid literal for int() with base 10: 'abc'"), "{reply}");
}

#[test]
fn outside_handler_into_self_denies_the_proxies_own_port() {
    // the recursion gate: a CONNECT at the proxy's own loopback port is denied
    // even though the chain would allow it
    let srv = server(vec![rule("allow", "*", None), rule("allow", "localhost", None)], dns_public, connect_refused);
    assert!(srv.denied("localhost", 9999) && !srv.denied("localhost", 9998));
    let (reply, _) = drive(&srv, b"CONNECT localhost:9999 HTTP/1.1\r\n\r\n");
    assert!(reply.starts_with("HTTP/1.0 403 Forbidden\r\n"), "{reply}");
}

#[test]
fn the_open_listener_judges_nothing_but_the_session_ports() {
    let srv = Server::open(vec![9999, 9998], quiet());
    for (host, port) in [("example.com", 443), ("localhost", 22), ("10.0.0.1", 80), ("127.0.0.1", 9997)] {
        assert!(!srv.denied(host, port), "{host}:{port}");
    }
    assert!(srv.denied("localhost", 9999) && srv.denied("127.0.0.1", 9998));
    // the enforcing listener refuses the open one's port even when loopback is allowed
    let enforcing = Server::new(vec![rule("allow", "127.0.0.1", None)], vec![9999, 9998], quiet());
    assert!(enforcing.denied("127.0.0.1", 9998) && !enforcing.denied("127.0.0.1", 9997));
}

#[test]
fn the_open_listener_keeps_private_resolutions() {
    // its children could reach them directly: no rebinding guard to apply
    let lan = || Ok(vec![record("192.168.1.1", 443), record("93.184.216.34", 443)]);
    assert_eq!(resolve_upstream("allowed.example", lan(), true), Ok(vec![ip("192.168.1.1"), ip("93.184.216.34")]));
    assert_eq!(resolve_upstream("allowed.example", lan(), false), Ok(vec![ip("93.184.216.34")]));
    assert!(resolve_upstream("nope.invalid", Err(std::io::Error::other("x")), true).is_err());
}

#[test]
fn open_reports_are_marked_unsandboxed() {
    take_reports();
    report(&Server::open(vec![1], quiet()), "allowed", "example.com", 443, "");
    report(&server(vec![], dns_public, connect_refused), "allowed", "example.com", 443, "");
    assert_eq!(take_reports(), [json!({"event": "allowed", "host": "example.com", "port": 443, "unsandboxed": true}),
                                json!({"event": "allowed", "host": "example.com", "port": 443})]);
}

#[test]
fn outside_handler_open_tunnel_follows_a_private_resolution() {
    // through the handler: the open listener reports the tunnel and tries the
    // loopback address the enforcing one would refuse as a pivot
    let srv = Server { resolve: dns_loopback, connect: connect_refused, ..Server::open(vec![9999], quiet()) };
    let (reply, reports) = drive(&srv, b"CONNECT allowed.example:443 HTTP/1.1\r\n\r\n");
    assert!(reply.starts_with("HTTP/1.0 502 "), "{reply}");
    assert_eq!(reports, [json!({"event": "allowed", "host": "allowed.example", "port": 443, "unsandboxed": true})]);
    let (reply, reports) = drive(&srv, b"CONNECT localhost:9999 HTTP/1.1\r\n\r\n");
    assert!(reply.starts_with("HTTP/1.0 403 "), "{reply}");
    assert!(reports[0]["reason"].as_str().unwrap().contains("session proxy itself"), "{reports:?}");
}

#[test]
fn connect_target_parses_names_and_ipv6_literals() {
    for (target, host, port) in [("example.com:443", "example.com", "443"), ("example.com", "example.com", ""),
                                 ("[::1]:8443", "::1", "8443"), ("[2001:db8::1]", "2001:db8::1", ""),
                                 ("2001:db8::1", "2001:db8::1", "")] {
        assert_eq!(connect_target(target), (host.to_string(), port.to_string()), "{target}");
    }
}

#[test]
fn forwardable_headers_drop_hop_by_hop_and_connection_named() {
    let items: Vec<(String, String)> = [("Accept", "*/*"), ("Proxy-Authorization", "x"), ("Connection", "keep-alive, X-Secret"),
                                        ("Keep-Alive", "300"), ("X-Secret", "s"), ("Content-Length", "5"), ("Host", "h"),
                                        ("Transfer-Encoding", "chunked")]
        .iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    assert_eq!(http::forwardable_headers(&items, "keep-alive, X-Secret"), vec![("Accept".to_string(), "*/*".to_string())]);
    // a repeated name keeps its last value, in first-seen position
    let twice: Vec<(String, String)> = vec![("A".into(), "1".into()), ("B".into(), "2".into()), ("A".into(), "3".into())];
    assert_eq!(http::forwardable_headers(&twice, ""), vec![("A".into(), "3".into()), ("B".into(), "2".into())]);
}

// --- relay / pipe ---------------------------------------------------------------------------

#[test]
fn outside_relay_shuttles_bytes_and_ends_on_eof() {
    // bytes cross both ways; one side's EOF ends the relay and both relayed
    // sockets are shut down
    let (mut left_peer, left) = pair();
    let (mut right_peer, right) = pair();
    let relay_thread = thread::spawn(move || relay(left, right, TUNNEL_IDLE_LIMIT, system_spawn, None).unwrap());
    left_peer.write_all(b"ping").unwrap();
    let mut got = [0u8; 4];
    right_peer.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"ping");
    right_peer.write_all(b"pong").unwrap();
    left_peer.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"pong");
    left_peer.shutdown(Shutdown::Write).unwrap(); // EOF from one side
    relay_thread.join().unwrap();
    let mut rest = Vec::new();
    assert_eq!(right_peer.read_to_end(&mut rest).unwrap(), 0, "the relay closed its end");
    assert_eq!(left_peer.read_to_end(&mut rest).unwrap(), 0);
}

#[test]
fn outside_relay_ends_on_a_dead_socket() {
    // a socket that is already shut down ends the shuttle at once; both ends close
    let (_left_peer, left) = pair();
    let (mut right_peer, right) = pair();
    left.shutdown(Shutdown::Both).unwrap();
    relay(left, right, TUNNEL_IDLE_LIMIT, system_spawn, None).unwrap();
    let mut rest = Vec::new();
    assert_eq!(right_peer.read_to_end(&mut rest).unwrap(), 0);
}

#[test]
fn outside_pipe_swallows_upstream_errors() {
    // an upstream that drops the connection without a byte: the client gets an
    // empty, closed reply --- never a crash, never a second response
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    REMAP.lock().unwrap().push((record("93.184.216.34", 8099), listener.local_addr().unwrap().port()));
    thread::spawn(move || drop(listener.accept()));
    let srv = server(vec![rule("allow", "allowed.example", None)], dns_public, connect_remap);
    let (reply, _) = drive(&srv, b"GET http://allowed.example:8099/ HTTP/1.1\r\n\r\n");
    assert_eq!(reply, "");
}

// --- binding ----------------------------------------------------------------------------------

#[test]
fn server_bind_failure_after_twenty_attempts() {
    let mut attempts = 0;
    let bound = bind_listener(|| {
        attempts += 1;
        Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
    });
    assert!(bound.is_none());
    assert_eq!(attempts, BIND_ATTEMPTS);
}

#[test]
fn outside_server_bind_succeeds_after_a_denied_attempt() {
    let mut attempts = 0;
    let bound = bind_listener(|| {
        attempts += 1;
        if attempts == 1 {
            return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        }
        TcpListener::bind("127.0.0.1:0")
    });
    let listener = bound.expect("the retry binds");
    assert!(listener.local_addr().unwrap().port() > 0);
    assert_eq!(attempts, 2);
    let srv = Server::new(vec![rule("allow", "*", None)], vec![listener.local_addr().unwrap().port()], quiet());
    assert_eq!(srv.rules, vec![rule("allow", "*", None)]);
}

// --- http.rs odds and ends the handler tests do not reach ------------------------------------

#[test]
fn outside_http_request_head_errors() {
    let srv = server(vec![], dns_public, connect_refused);
    let (reply, _) = drive(&srv, b"garbage\r\n\r\n");
    assert!(reply.starts_with("HTTP/1.0 400 Bad request syntax ('garbage')\r\n"), "{reply}");
    let long = format!("GET http://x/{} HTTP/1.1\r\n\r\n", "a".repeat(70_000));
    let (reply, _) = drive(&srv, long.as_bytes());
    assert!(reply.starts_with("HTTP/1.0 414 Request-URI Too Long\r\n"), "{reply}");
    let long_header = format!("GET http://x/ HTTP/1.1\r\nX: {}\r\n\r\n", "a".repeat(70_000));
    let (reply, _) = drive(&srv, long_header.as_bytes());
    assert!(reply.starts_with("HTTP/1.0 431 Line too long\r\n"), "{reply}");
    let many: String = (0..102).map(|i| format!("X-{i}: v\r\n")).collect();
    let (reply, _) = drive(&srv, format!("GET http://x/ HTTP/1.1\r\n{many}\r\n").as_bytes());
    assert!(reply.starts_with("HTTP/1.0 431 Too many headers\r\n"), "{reply}");
    let (reply, _) = drive(&srv, b""); // a client that goes away says nothing and gets nothing
    assert_eq!(reply, "");
}

#[test]
fn http_replies_and_headers() {
    let mut out = Vec::new();
    http::send_error(&mut out, 400, None);
    let text = String::from_utf8(out).unwrap();
    assert!(text.starts_with("HTTP/1.0 400 Bad Request\r\nServer: fx-microproxy/"), "{text}");
    assert!(text.contains("<p>Message: Bad Request.</p>") && text.contains("Bad request syntax or unsupported method."));
    let mut out = Vec::new();
    http::send_error(&mut out, 418, Some("<odd>\r\nline"));
    let text = String::from_utf8(out).unwrap();
    assert!(text.starts_with("HTTP/1.0 418 <odd>  line\r\n"), "{text}");
    assert!(text.contains("&lt;odd&gt;") && text.contains("418 - Error."), "{text}");
    for code in [200, 403, 414, 431, 501, 502] {
        let mut out = Vec::new();
        http::send_error(&mut out, code, None);
        assert!(String::from_utf8(out).unwrap().starts_with(&format!("HTTP/1.0 {code} ")));
    }
    let request = http::Request { method: "GET".into(), target: "/".into(),
                                  headers: vec![("Host".into(), "a".into()), ("host".into(), "b".into())] };
    assert_eq!(request.header("HOST"), Some("a"));
    assert_eq!(request.header("nope"), None);
    let p = http::urlsplit("/relative?x=1");
    assert_eq!((p.scheme.as_str(), p.hostname, p.port, p.path.as_str(), p.query.as_str()), ("", None, Ok(None), "/relative", "x=1"));
    let p = http::urlsplit("http://[::1:8080/");
    assert!(p.hostname.is_some(), "an unclosed bracket does not crash");
    let p = http::urlsplit("http://:80/");
    assert_eq!((p.hostname, p.port), (None, Ok(Some(80))));
    assert!(http::chunk_size(b"ffffffffffffffffffff\r\n").is_err(), "an overflowing size");
    assert_eq!(http::chunk_size(b"\x01\xff\r\n").unwrap_err(), "bad chunk-size line b'\\x01\\xff\\r\\n'");
    // double quotes when the bytes hold a ' and no "
    assert_eq!(http::chunk_size(b"'\\\t\r\n").unwrap_err(), r#"bad chunk-size line b"'\\\t\r\n""#);
    assert_eq!(http::chunk_size(b"'\"\r\n").unwrap_err(), r#"bad chunk-size line b'\'"\r\n'"#);
}

#[test]
fn matcher_odds_and_ends() {
    assert!(names_private("fe80::1%eth0"), "a zoned link-local literal");
    assert!(is_global(ip("::ffff:8.8.8.8")) && !is_global(ip("::ffff:10.0.0.1")));
    assert!(is_global(ip("2001:4:112::1")), "an exception inside 2001::/23");
    assert!(is_multicast(ip("ff02::1")) && !is_multicast(ip("8.8.8.8")));
    assert!(is_global(ip("192.0.0.9")) && !is_global(ip("192.0.0.8")));
    assert!(!names_this_machine("not a host") && names_this_machine("LOCALHOST."));

}

// --- the binary's own logic (no sockets) ---------------------------------------------------

#[test]
fn argv_is_only_ever_the_version() {
    // the rules never ride argv: a --rules flag is refused, not half-read
    for argv in [&["--rules", "[]"][..], &["--version", "x"][..], &["x"][..]] {
        let argv: Vec<String> = argv.iter().map(|a| a.to_string()).collect();
        assert_eq!(main(&argv), 2, "{argv:?}");
    }
    assert_eq!(main(&["--version".into()]), 0);
    assert_eq!(main(&["--check-data".into()]), 0, "keeps no data: always current");
    assert_eq!(main(&["--check-data".into(), "x".into()]), 2);
}

#[test]
fn the_log_level_and_agent_come_from_the_environment() {
    let none = log_options(None, None).unwrap();
    assert_eq!((none.level, none.agent, none.stderr), (microprotocol_log::Level::Info, None, true), "info, no agent, stderr kept");
    let set = log_options(Some("debug"), Some("arch/x".into())).unwrap();
    assert_eq!((set.level, set.agent), (microprotocol_log::Level::Debug, Some("arch/x".into())));
    let empty = log_options(Some(""), Some(String::new())).unwrap();
    assert_eq!((empty.level, empty.agent), (microprotocol_log::Level::Info, None), "an empty variable is unset");
    // an unknown level refuses to start, naming the value
    assert!(log_options(Some("loud"), None).unwrap_err().contains("`loud`"));
}

#[test]
fn reports_become_log_lines_by_event() {
    use tracing::Level;
    let line = |row: Value| report_log_line(&row);
    assert_eq!(line(json!({"event": "denied", "host": "a.test", "port": 443, "reason": "no rule"})),
               (Level::WARN, "denied a.test:443 on the tools listener: no rule".to_string()));
    assert_eq!(line(json!({"event": "allowed", "host": "a.test", "port": 80, "reason": "ignored"})),
               (Level::DEBUG, "allowed a.test:80 on the tools listener".to_string()), "an allowed read: debug, no reason");
    assert_eq!(line(json!({"event": "allowed", "host": "a.test", "port": 80, "unsandboxed": true})),
               (Level::DEBUG, "allowed a.test:80 on the open listener".to_string()));
    assert_eq!(line(json!({"event": "allowed", "host": "a.test", "port": 80, "listener": "core"})).1,
               "allowed a.test:80 on the core listener");
    // a warning with no host leaves the endpoint out
    assert_eq!(line(json!({"event": "warning", "reason": "could not start a thread"})),
               (Level::WARN, "warning on the tools listener: could not start a thread".to_string()));
    assert_eq!(line(json!({"event": "warning", "host": "a.test", "reason": "x"})).1, "warning a.test on the tools listener: x");
    log_report(&json!({"event": "denied"})); // a bare report never panics
}

#[test]
fn the_rules_come_first_on_stdin() {
    let chain = vec![SandboxRule::new("allow", "network").with_host("a.example", None)];
    let line = format!("{}\n", microprotocol_sandbox::proxy_wire::rules_line(&chain));
    let mut input = std::io::Cursor::new(format!("{line}the rest is the lifetime"));
    assert_eq!(read_rules(&mut input).unwrap(), Some((chain, vec![], false)), "no core_rules: none");
    let mut rest = String::new();
    input.read_to_string(&mut rest).unwrap();
    assert_eq!(rest, "the rest is the lifetime", "the lifetime reader starts after the rules line");
    assert_eq!(read_rules(&mut std::io::empty()).unwrap(), None, "EOF first: the harness already left");
    // the core's rules ride the same line, and stay apart from the tools'
    let core = vec![SandboxRule::new("allow", "network").with_host("api.example", Some(443))];
    let tools = vec![SandboxRule::new("allow", "network").with_host("a.example", None)];
    let line = format!("{}\n", microprotocol_sandbox::proxy_wire::rules_line_with_core(&tools, &core));
    assert_eq!(read_rules(&mut std::io::Cursor::new(line)).unwrap(), Some((tools, core, false)));
    let e = read_rules(&mut std::io::Cursor::new("[]\n")).unwrap_err();
    assert!(e.contains("expected a rules line"), "{e}");
}

#[test]
fn ready_names_the_ports_that_started_and_reports_the_rest() {
    let both = Ports { enforcing: Some(Ok(1)), core: None, open: Ok(2) };
    assert_eq!(ready_lines(&both), [r#"{"type":"ready","protocol":2,"port":1,"open_port":2}"#], "no core_port: an old harness sees nothing new");
    let open_only = Ports { enforcing: None, core: None, open: Ok(2) };
    assert_eq!(ready_lines(&open_only), [r#"{"type":"ready","protocol":2,"open_port":2}"#]);
    let with_core = Ports { enforcing: Some(Ok(1)), core: Some(Ok(3)), open: Ok(2) };
    assert_eq!(ready_lines(&with_core), [r#"{"type":"ready","protocol":2,"port":1,"open_port":2,"core_port":3}"#]);
    let neither = Ports { enforcing: Some(Err(std::io::Error::other("no bind"))), core: Some(Err(std::io::Error::other("no bind"))),
                          open: Err(std::io::Error::other("no bind")) };
    let lines = ready_lines(&neither);
    assert_eq!(lines[0], r#"{"type":"ready","protocol":2}"#);
    let reasons: Vec<String> = lines[1..].iter()
        .map(|l| microprotocol_sandbox::proxy_wire::report_from_line(l).unwrap()["reason"].as_str().unwrap().to_string()).collect();
    assert_eq!(reasons, ["the harness's own network proxy could not start (no bind) --- the cores have no listener of their own",
                         "the network proxy could not start (no bind) --- sandboxed network access will be denied",
                         "the open network proxy could not start (no bind) --- unsandboxed tools will reach the network \
                          directly, unreported"]);
    let core_fatal = microprotocol_sandbox::proxy_wire::report_from_line(&lines[1]).unwrap();
    assert_eq!((core_fatal["event"].as_str(), core_fatal["listener"].as_str()), (Some("fatal"), Some("core")));
}

/// a writer the test can read back
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn outside_a_session_says_ready_first_and_ends_with_its_lifetime() {
    // an all-deny chain: no enforcing listener. lifetime is already at EOF,
    // so serve_session returns at once
    let out = Captured::default();
    serve_session(vec![], vec![], false, out.clone(), std::io::empty());
    let text = String::from_utf8(out.0.lock().unwrap().clone()).unwrap();
    let ready = microprotocol_sandbox::proxy_wire::Ready::from_line(text.lines().next().unwrap()).expect("the ready line first");
    assert_eq!((ready.port, ready.core_port), (None, None), "{text}");
    // core rules, even all-deny ones, get a listener of their own: a harness that
    // found no core_port would fall back to the tools' port
    let out = Captured::default();
    serve_session(vec![], vec![rule("deny", "*", None)], false, out.clone(), std::io::empty());
    let text = String::from_utf8(out.0.lock().unwrap().clone()).unwrap();
    let ready = microprotocol_sandbox::proxy_wire::Ready::from_line(text.lines().next().unwrap()).expect("the ready line first");
    assert_eq!((ready.port, ready.core_port.is_some(), ready.open_port.is_some()), (None, true, true), "{text}");
}

// --- the core listener ---------------------------------------------------------------------

#[test]
fn outside_the_core_and_tools_listeners_each_judge_only_their_own_rules() {
    let core = Server::core(vec![rule("allow", "allowed.example", Some(443))], vec![9999], quiet());
    let tools = Server::new(vec![rule("allow", "exa.example", Some(443))], vec![9999], quiet());
    assert!(!core.denied("allowed.example", 443) && core.denied("exa.example", 443));
    assert!(!tools.denied("exa.example", 443) && tools.denied("allowed.example", 443));
    // through the handler: the same two requests, each refused where it is not ruled in
    let core = core_server(vec![rule("allow", "allowed.example", Some(443))], dns_public, connect_refused);
    let tools = server(vec![rule("allow", "exa.example", Some(443))], dns_public, connect_refused);
    let (reply, reports) = drive(&core, b"CONNECT exa.example:443 HTTP/1.1\r\n\r\n");
    assert!(reply.starts_with("HTTP/1.0 403 ") && reply.contains("[harness] rules"), "{reply}");
    assert_eq!((reports[0]["event"].as_str(), reports[0]["listener"].as_str()), (Some("denied"), Some("core")), "{reports:?}");
    let (reply, reports) = drive(&tools, b"CONNECT allowed.example:443 HTTP/1.1\r\n\r\n");
    assert!(reply.starts_with("HTTP/1.0 403 ") && reply.contains("[toolbox] rules"), "{reply}");
    assert_eq!(reports[0].get("listener"), None, "a tools report carries no listener: {reports:?}");
    // where it is ruled in, the core listener allows it and says whose decision it was
    let (reply, reports) = drive(&core, b"CONNECT allowed.example:443 HTTP/1.1\r\n\r\n");
    assert!(reply.starts_with("HTTP/1.0 502 "), "upstream refused, not the rules: {reply}");
    assert_eq!(reports, [json!({"event": "allowed", "host": "allowed.example", "port": 443, "listener": "core"})]);
}

#[test]
fn the_core_listener_refuses_every_session_port_too() {
    let core = Server::core(vec![rule("allow", "*", None), rule("allow", "localhost", None)], vec![9999, 9998, 9997], quiet());
    for port in [9999, 9998, 9997] {
        assert!(core.denied("localhost", port) && core.denied("127.0.0.1", port), "{port}");
    }
    assert!(!core.denied("localhost", 9996));
}

#[test]
fn outside_the_private_marker_opens_a_private_address_to_its_exact_host_on_the_core_listener() {
    // a LAN model server: the marked exact host reaches the (refused) connect --- a 502, not the pivot 403
    let marked = core_server(vec![private_rule("allowed.example")], dns_lan, connect_refused);
    let (reply, reports) = drive(&marked, b"CONNECT allowed.example:443 HTTP/1.1\r\n\r\n");
    assert!(reply.starts_with("HTTP/1.0 502 "), "{reply}");
    assert_eq!(reports[0]["event"], "allowed");
    let (reply, _) = drive(&marked, b"GET http://allowed.example/x HTTP/1.1\r\n\r\n");
    assert!(reply.starts_with("HTTP/1.0 502 upstream failed"), "{reply}");
    // the same address under a rule that is not marked: refused as a rebinding pivot
    let unmarked = core_server(vec![rule("allow", "allowed.example", None)], dns_lan, connect_refused);
    let (reply, reports) = drive(&unmarked, b"CONNECT allowed.example:443 HTTP/1.1\r\n\r\n");
    assert!(reply.starts_with("HTTP/1.0 403 ") && reply.contains("pivot"), "{reply}");
    assert_eq!((reports[0]["event"].as_str(), reports[0]["listener"].as_str()), (Some("denied"), Some("core")));
    // a wildcard carrying the marker is no exact host
    let wildcard = core_server(vec![private_rule("*.example")], dns_lan, connect_refused);
    let (reply, _) = drive(&wildcard, b"CONNECT allowed.example:443 HTTP/1.1\r\n\r\n");
    assert!(reply.starts_with("HTTP/1.0 403 ") && reply.contains("pivot"), "{reply}");
}


// ---- reads outside the allow list: reported, capped ----

/// how many names `dns_examples` was asked to resolve
static RESOLVED: AtomicUsize = AtomicUsize::new(0);

/// `aNN.example` -> 93.184.216.NN, `loop.example` -> loopback, `lan.example` -> a LAN address,
/// anything else does not resolve
fn dns_examples(host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
    RESOLVED.fetch_add(1, Ordering::SeqCst);
    match host {
        "loop.example" => Ok(vec![record("127.0.0.1", port)]),
        "lan.example" => Ok(vec![record("192.168.1.1", port)]),
        _ => match host.strip_prefix('a').and_then(|n| n.strip_suffix(".example")).and_then(|n| n.parse::<u8>().ok()) {
            Some(n) => Ok(vec![record(&format!("93.184.216.{n}"), port)]),
            None => Err(std::io::Error::other("no such host")),
        },
    }
}

/// the tools' listener with `report_unlisted` on and the rules given
fn reporting(rules: Vec<SandboxRule>) -> Server {
    Server { report_unlisted: true, ..server(rules, dns_examples, connect_remap) }
}

fn reasons(reports: &[Value]) -> Vec<(String, String)> {
    reports.iter().map(|r| (r["event"].as_str().unwrap_or("").to_string(), r["reason"].as_str().unwrap_or("").to_string())).collect()
}

fn pair_of(event: &str, reason: &str) -> (String, String) {
    (event.to_string(), reason.to_string())
}

#[test]
fn reads_count_towards_the_cap_and_the_window_frees_them() {
    let mut reads = Reads::default();
    let t0 = Instant::now();
    for _ in 0..READ_CAP {
        assert!(matches!(reads.admit(t0), Admit::Counted));
    }
    assert!(matches!(reads.admit(t0), Admit::Refused { first: true }));
    assert!(matches!(reads.admit(t0), Admit::Refused { first: false }));
    let later = t0 + READ_WINDOW + Duration::from_secs(1);
    assert!(matches!(reads.admit(later), Admit::Counted));
    // a refusal in a later window is a first again
    for _ in 1..READ_CAP {
        assert!(matches!(reads.admit(later), Admit::Counted));
    }
    assert!(matches!(reads.admit(later), Admit::Refused { first: true }));
}

#[test]
fn send_cap_passes_what_is_left_and_marks_the_cut() {
    let cut = Arc::new(AtomicBool::new(false));
    let mut cap = SendCap { left: 10, cut: Arc::clone(&cut) };
    assert_eq!(cap.take(4), 4);
    assert_eq!(cap.take(6), 6);
    assert!(!cut.load(Ordering::SeqCst), "exactly the cap is no cut");
    assert_eq!(cap.take(1), 0);
    assert!(cut.load(Ordering::SeqCst));
    let cut = Arc::new(AtomicBool::new(false));
    let mut cap = SendCap { left: SEND_CAP, cut: Arc::clone(&cut) };
    assert_eq!(cap.take(65_536), SEND_CAP);
    assert!(cut.load(Ordering::SeqCst));
}

#[test]
fn the_gate_reports_unlisted_hosts_on_web_ports_only() {
    let chain = vec![rule("deny", "bad.example", None), rule("allow", "ok.example", None)];
    let on = reporting(chain.clone());
    assert!(matches!(on.gate("ok.example", 443), Gate::Go));
    assert!(matches!(on.gate("ok.example", 8443), Gate::Go), "an allow stays as written");
    assert!(matches!(on.gate("bad.example", 443), Gate::Refused));
    assert!(matches!(on.gate("new.example", 443), Gate::Reported));
    assert!(matches!(on.gate("new.example", 80), Gate::Reported));
    assert!(matches!(on.gate("new.example", 8443), Gate::Refused));
    assert!(matches!(on.gate("", 443), Gate::Refused));
    assert!(matches!(on.gate("localhost", 9999), Gate::Refused), "never the proxy itself");
    // with the setting off, or on another listener, an unlisted host is refused as before
    let off = server(chain.clone(), dns_examples, connect_remap);
    assert!(matches!(off.gate("new.example", 443), Gate::Refused));
    let core = Server { kind: Kind::Core, ..reporting(chain) };
    assert!(matches!(core.gate("new.example", 443), Gate::Refused));
}

#[test]
fn the_gate_refuses_the_sixty_first_read_and_alerts_once() {
    let srv = reporting(vec![]);
    for _ in 0..READ_CAP {
        assert!(matches!(srv.gate("new.example", 443), Gate::Reported));
    }
    assert!(matches!(srv.gate("new.example", 443), Gate::ReadCap { first: true }));
    assert!(matches!(srv.gate("other.example", 80), Gate::ReadCap { first: false }));
    // an allowed host is not a read
    let srv = Server { rules: vec![rule("allow", "ok.example", None)], ..srv };
    assert!(matches!(srv.gate("ok.example", 443), Gate::Go));
}

#[test]
fn a_reported_plain_request_is_a_small_get_or_head() {
    let request = |method: &str, target: &str, headers: &[(&str, &str)]| Request {
        method: method.into(),
        target: target.into(),
        headers: headers.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
    };
    let url = |n: usize| format!("http://a1.example/{}", "x".repeat(n - "http://a1.example/".len()));
    assert!(reported_request_fits(&request("GET", "http://a1.example/", &[("Host", "a1.example")])));
    assert!(reported_request_fits(&request("HEAD", "http://a1.example/", &[("Content-Length", "0")])));
    assert!(reported_request_fits(&request("GET", &url(URL_CAP), &[])));
    assert!(!reported_request_fits(&request("GET", &url(URL_CAP + 1), &[])));
    assert!(!reported_request_fits(&request("POST", "http://a1.example/", &[])));
    assert!(!reported_request_fits(&request("GET", "http://a1.example/", &[("Content-Length", "5")])));
    assert!(!reported_request_fits(&request("GET", "http://a1.example/", &[("Upgrade", "websocket")])));
    assert!(!reported_request_fits(&request("GET", "http://a1.example/", &[("transfer-encoding", "chunked")])));
    assert!(!reported_request_fits(&request("GET", "http://a1.example/", &[("X-Big", &"y".repeat(SEND_CAP))])));
}

#[test]
fn the_proxy_lists_its_feature() {
    assert_eq!(main(&["--features".to_string()]), 0);
    assert_eq!(PROXY_FEATURE_REPORT_UNLISTED, "report-unlisted");
}

#[test]
fn the_rules_line_carries_report_unlisted() {
    let line = microprotocol_sandbox::proxy_wire::rules_line_full(&[rule("allow", "ok.example", None)], &[], true);
    let (rules, core, report) = read_rules(&mut BufReader::new(format!("{line}\n").as_bytes())).unwrap().unwrap();
    assert_eq!((rules.len(), core.len(), report), (1, 0, true));
    let line = microprotocol_sandbox::proxy_wire::rules_line(&[]);
    let (_, _, report) = read_rules(&mut BufReader::new(format!("{line}\n").as_bytes())).unwrap().unwrap();
    assert!(!report);
}

#[test]
fn outside_an_unlisted_connect_is_refused_when_the_setting_is_off() {
    let (reply, reports) = drive(&server(vec![], dns_examples, connect_remap), b"CONNECT a1.example:443 HTTP/1.1\r\n\r\n");
    assert!(reply.starts_with("HTTP/1.0 403 "), "{reply}");
    assert_eq!(reasons(&reports)[0].0, "denied");
}

#[test]
fn outside_a_deny_rule_and_port_8443_still_refuse_an_unlisted_read() {
    let srv = reporting(vec![rule("deny", "a2.example", None)]);
    for target in ["a2.example:443", "a3.example:8443"] {
        let (reply, reports) = drive(&srv, format!("CONNECT {target} HTTP/1.1\r\n\r\n").as_bytes());
        assert!(reply.starts_with("HTTP/1.0 403 "), "{reply}");
        assert_eq!(reasons(&reports)[0].0, "denied", "{target}");
    }
    assert_eq!(srv.reads.lock().unwrap().at.len(), 0, "a refusal is not a read");
}

#[test]
fn outside_a_name_that_does_not_resolve_or_hits_a_private_address_still_counts() {
    let srv = reporting(vec![]);
    for host in ["gone.example", "loop.example", "lan.example", "127.0.0.1"] {
        let (reply, reports) = drive(&srv, format!("CONNECT {host}:443 HTTP/1.1\r\n\r\n").as_bytes());
        assert!(reply.starts_with("HTTP/1.0 403 "), "{host}: {reply}");
        assert_eq!(reasons(&reports)[0].0, "denied", "{host}");
    }
    assert_eq!(srv.reads.lock().unwrap().at.len(), 4);
    // the connect failing counts too
    let srv = Server { connect: connect_refused, ..reporting(vec![]) };
    let (reply, _) = drive(&srv, b"CONNECT a4.example:443 HTTP/1.1\r\n\r\n");
    assert!(reply.starts_with("HTTP/1.0 502 "), "{reply}");
    assert_eq!(srv.reads.lock().unwrap().at.len(), 1);
}

#[test]
fn outside_past_the_cap_a_host_is_not_even_looked_up() {
    let srv = reporting(vec![]);
    for _ in 0..READ_CAP {
        drive(&srv, b"CONNECT gone.example:443 HTTP/1.1\r\n\r\n");
    }
    let looked_up = RESOLVED.load(Ordering::SeqCst);
    let (reply, reports) = drive(&srv, b"CONNECT a5.example:443 HTTP/1.1\r\n\r\n");
    assert!(reply.starts_with("HTTP/1.0 403 ") || reply.starts_with("HTTP/1.1 403 "), "{reply}");
    assert!(reply.contains("read-cap"), "{reply}");
    assert_eq!(reasons(&reports), vec![pair_of("denied", REASON_READ_CAP)]);
    let (_, reports) = drive(&srv, b"CONNECT a5.example:443 HTTP/1.1\r\n\r\n");
    assert_eq!(reasons(&reports), vec![pair_of("denied", "read-cap-again")]);
    assert_eq!(RESOLVED.load(Ordering::SeqCst), looked_up, "the refused hosts were never resolved");
}

/// a reported tunnel to `a<NN>.example:443` that gets `payload` (the head's first bytes included)
/// and then EOF: (what the origin received, the proxy's reports, the origin's reply)
fn through_a_tunnel(srv: Server, host: &str, address: &str, payload: &[u8]) -> (Vec<u8>, Vec<Value>) {
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    REMAP.lock().unwrap().push((record(address, 443), origin.local_addr().unwrap().port()));
    let (mut client, conn) = pair();
    let handler = thread::spawn(move || {
        take_reports();
        handle(&srv, conn);
        take_reports()
    });
    let mut first = format!("CONNECT {host}:443 HTTP/1.1\r\n\r\n").into_bytes();
    first.extend_from_slice(&payload[..payload.len().min(100)]);
    let _ = client.write_all(&first);
    let _ = client.write_all(&payload[payload.len().min(100)..]);
    let _ = client.shutdown(Shutdown::Write);
    let (mut up, _) = origin.accept().unwrap();
    up.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut got = Vec::new();
    let _ = up.read_to_end(&mut got);
    drop(up);
    let mut sink = Vec::new();
    let _ = client.read_to_end(&mut sink);
    (got, handler.join().unwrap())
}

#[test]
fn outside_a_reported_tunnel_is_reported_and_small_sends_pass_whole() {
    let (got, reports) = through_a_tunnel(reporting(vec![]), "a10.example", "93.184.216.10", &[7u8; SEND_CAP]);
    assert_eq!(got.len(), SEND_CAP, "exactly the cap is no cut");
    assert_eq!(reasons(&reports), vec![pair_of("reported", "")]);
    assert_eq!((reports[0]["host"].as_str(), reports[0]["port"].as_u64()), (Some("a10.example"), Some(443)));
}

#[test]
fn outside_a_reported_tunnel_forwards_at_most_the_cap_whatever_the_write() {
    // one 64 KB write, the first 100 bytes pipelined behind the CONNECT head
    let (got, reports) = through_a_tunnel(reporting(vec![]), "a11.example", "93.184.216.11", &vec![7u8; 65_536]);
    assert_eq!(got.len(), SEND_CAP);
    assert_eq!(reasons(&reports), vec![pair_of("reported", ""), pair_of("denied", REASON_SEND_CAP)]);
}

#[test]
fn outside_a_pipelined_head_alone_over_the_cap_is_cut_too() {
    let srv = reporting(vec![]);
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    REMAP.lock().unwrap().push((record("93.184.216.12", 443), origin.local_addr().unwrap().port()));
    let (mut client, conn) = pair();
    let handler = thread::spawn(move || {
        take_reports();
        handle(&srv, conn);
        take_reports()
    });
    let mut first = b"CONNECT a12.example:443 HTTP/1.1\r\n\r\n".to_vec();
    first.extend_from_slice(&[1u8; 3000]);
    client.write_all(&first).unwrap();
    let (mut up, _) = origin.accept().unwrap();
    up.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut got = Vec::new();
    let _ = up.read_to_end(&mut got);
    assert!(got.len() <= 3000);
    drop(up);
    let _ = client.shutdown(Shutdown::Both);
    handler.join().unwrap();
}

#[test]
fn outside_an_allowed_host_has_no_byte_cap() {
    let srv = server(vec![rule("allow", "a13.example", None)], dns_examples, connect_remap);
    let (got, reports) = through_a_tunnel(srv, "a13.example", "93.184.216.13", &vec![7u8; 65_536]);
    assert_eq!(got.len(), 65_536);
    assert_eq!(reasons(&reports), vec![pair_of("allowed", "")]);
}

#[test]
fn outside_a_reported_plain_request_that_is_not_small_is_cut_with_send_cap() {
    let srv = reporting(vec![]);
    let long = "x".repeat(URL_CAP);
    let cases = [
        "POST http://a20.example/ HTTP/1.1\r\nContent-Length: 0\r\n\r\n".to_string(),
        "PUT http://a20.example/ HTTP/1.1\r\n\r\n".to_string(),
        "GET http://a20.example/ HTTP/1.1\r\nContent-Length: 4\r\n\r\nbody".to_string(),
        format!("GET http://a20.example/{long} HTTP/1.1\r\n\r\n"),
        "GET http://a20.example/ HTTP/1.1\r\nUpgrade: websocket\r\n\r\n".to_string(),
        "GET http://a20.example/ HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n".to_string(),
    ];
    for case in &cases {
        let (reply, reports) = drive(&srv, case.as_bytes());
        assert!(reply.starts_with("HTTP/1.0 403 ") || reply.starts_with("HTTP/1.1 403 "), "{case}: {reply}");
        assert_eq!(reasons(&reports), vec![pair_of("denied", REASON_SEND_CAP)], "{case}");
    }
}

#[test]
fn outside_a_small_get_to_an_unlisted_host_is_forwarded_and_reported() {
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    REMAP.lock().unwrap().push((record("93.184.216.21", 80), origin.local_addr().unwrap().port()));
    let upstream = thread::spawn(move || {
        let (mut up, _) = origin.accept().unwrap();
        up.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut got = [0u8; 4096];
        let n = up.read(&mut got).unwrap();
        up.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi").unwrap();
        String::from_utf8_lossy(&got[..n]).into_owned()
    });
    let (reply, reports) = drive(&reporting(vec![]), b"GET http://a21.example/path?q=1 HTTP/1.1\r\nHost: a21.example\r\n\r\n");
    assert!(reply.ends_with("hi"), "{reply}");
    assert!(upstream.join().unwrap().starts_with("GET /path?q=1 HTTP/1.1\r\nHost: a21.example\r\n"));
    assert_eq!(reasons(&reports), vec![pair_of("reported", "")]);
}
