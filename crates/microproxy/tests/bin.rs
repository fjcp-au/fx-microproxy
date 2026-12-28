//! `fx-microproxy` as the harness runs it: the network rules as its stdin's
//! first line, the proxy protocol on its stdout, its lifetime the rest of
//! its stdin. (The listeners end to end
//! are in remote_netproxy.rs; the harness's controller in microharness-core's
//! tools/netproxy.rs.) The listener tests bind 127.0.0.1: outside the sandbox only.

use std::io::{BufRead, BufReader, Lines, Read, Write};
use std::net::TcpStream;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

use microprotocol_sandbox::proxy_wire::{report_from_line, Ready, PROXY_PROTOCOL};
use serde_json::{json, Value};

const EXE: &str = env!("CARGO_BIN_EXE_fx-microproxy");

struct Proxy {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Lines<BufReader<ChildStdout>>,
    ready: Ready,
}

impl Proxy {
    fn start(rules: Value) -> Proxy {
        Proxy::start_with(json!({"type": "rules", "protocol": PROXY_PROTOCOL, "rules": rules}))
    }

    /// the harness's own rules ride the same line as `core_rules`
    fn start_with_core(rules: Value, core_rules: Value) -> Proxy {
        Proxy::start_with(json!({"type": "rules", "protocol": PROXY_PROTOCOL, "rules": rules, "core_rules": core_rules}))
    }

    fn start_with(line: Value) -> Proxy {
        let mut child = Command::new(EXE).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
        let mut stdin = child.stdin.take();
        writeln!(stdin.as_mut().unwrap(), "{line}").unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let ready = Ready::from_line(&lines.next().unwrap().unwrap()).expect("the ready line first");
        Proxy { child, stdin, lines, ready }
    }

    fn next_report(&mut self) -> Value {
        report_from_line(&self.lines.next().unwrap().unwrap()).expect("a report line")
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        drop(self.stdin.take()); // its shutdown, should a kill not land
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn get(port: u16, url: &str) -> String {
    let mut conn = TcpStream::connect(("127.0.0.1", port)).unwrap();
    conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    conn.write_all(format!("GET {url} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes()).unwrap();
    let mut reply = String::new();
    let _ = conn.read_to_string(&mut reply);
    reply
}

/// the proxy run with `argv` and `input` on its stdin: (exit code, stdout, stderr)
fn run(argv: &[&str], input: &str) -> (Option<i32>, String, String) {
    let mut child = Command::new(EXE).args(argv).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped())
        .spawn().unwrap();
    let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
    let out = child.wait_with_output().unwrap();
    (out.status.code(), String::from_utf8_lossy(&out.stdout).into(), String::from_utf8_lossy(&out.stderr).into())
}

#[test]
fn version_and_bad_arguments() {
    let (code, out, _) = run(&["--version"], "");
    assert_eq!((code, out), (Some(0), format!("fx-microproxy {} (protocol version {})\n", env!("CARGO_PKG_VERSION"), microprotocol_sandbox::proxy_wire::PROXY_PROTOCOL)));
    // keeps no data: --check-data prints nothing and exits 0
    assert_eq!(run(&["--check-data"], ""), (Some(0), String::new(), String::new()));
    // the rules never ride argv: a --rules flag is refused
    for argv in [&["--rules", "[]"][..], &["--nope"][..]] {
        let (code, out, err) = run(argv, "");
        assert_eq!(code, Some(2), "{argv:?}");
        assert!(out.is_empty(), "no ready line: {argv:?}");
        assert!(err.starts_with("fx-microproxy: usage: "), "{argv:?}: {err}");
    }
}

#[test]
fn a_bad_rules_line_is_refused_and_a_silent_harness_ends_it() {
    let (code, out, err) = run(&[], "[]\n");
    assert_eq!(code, Some(2));
    assert!(out.is_empty() && err.contains("expected a rules line"), "{out} / {err}");
    let (code, out, _) = run(&[], r#"{"type":"rules","protocol":1,"rules":[]}"#);
    assert_eq!((code, out.as_str()), (Some(2), ""), "another protocol");
    let (code, out, err) = run(&[], "");
    assert_eq!((code, out.as_str()), (Some(0), ""), "EOF before the rules: nothing to serve");
    assert!(err.contains(" info pid ") && err.contains("started: version") && err.contains("stopped"), "stderr keeps the log lines: {err}");
}

#[test]
fn outside_the_rules_stay_off_the_command_line() {
    let proxy = Proxy::start(json!([{"action": "allow", "op": "network", "host": "secret-host.example", "port": null}]));
    let ps = Command::new("ps").args(["-ww", "-o", "command=", "-p", &proxy.child.id().to_string()]).output().unwrap();
    let command = String::from_utf8_lossy(&ps.stdout);
    assert!(command.trim_end().ends_with("fx-microproxy") && !command.contains("secret-host"), "{command}");
}

#[test]
fn outside_an_all_deny_chain_gets_only_the_open_listener() {
    let proxy = Proxy::start(json!([]));
    assert_eq!(proxy.ready.port, None);
    assert!(proxy.ready.open_port.is_some());
    assert_eq!(proxy.ready.core_port, None, "no core_rules: no core_port, so an old harness sees nothing new");
}

fn allow(host: &str, port: Value) -> Value {
    json!({"action": "allow", "op": "network", "host": host, "port": port})
}

#[test]
fn outside_one_rules_line_starts_both_listeners_and_each_refuses_the_others_host() {
    let mut proxy = Proxy::start_with_core(json!([allow("tools.example", Value::Null)]), json!([allow("127.0.0.1", json!(1))]));
    let (port, core, open) = (proxy.ready.port.unwrap(), proxy.ready.core_port.expect("a core listener"), proxy.ready.open_port.unwrap());
    assert!(port != core && core != open && port != open);
    // the core's host is no tools host: the tools listener refuses it
    assert!(get(port, "http://127.0.0.1:1/").starts_with("HTTP/1.0 403 "));
    let report = proxy.next_report();
    assert_eq!((report["event"].as_str(), report["host"].as_str()), (Some("denied"), Some("127.0.0.1")));
    assert!(report.get("listener").is_none() && report.get("unsandboxed").is_none(), "{report}");
    assert!(report["reason"].as_str().unwrap().contains("[toolbox] rules"), "{report}");
    // and the tools' host is no core host: the core listener refuses it, naming [harness] rules
    let reply = get(core, "http://tools.example/");
    assert!(reply.starts_with("HTTP/1.0 403 ") && reply.contains("[harness] rules"), "{reply}");
    let report = proxy.next_report();
    assert_eq!((report["event"].as_str(), report["host"].as_str(), report["listener"].as_str()),
               (Some("denied"), Some("tools.example"), Some("core")));
    // the core's own host goes through it (the origin refuses: 502, not the rules), reported as the core's
    assert!(get(core, "http://127.0.0.1:1/").starts_with("HTTP/1.0 502 "));
    assert_eq!(proxy.next_report(), json!({"event": "allowed", "host": "127.0.0.1", "port": 1, "listener": "core"}));
}

#[test]
fn outside_core_rules_that_deny_everything_still_get_a_core_listener() {
    let proxy = Proxy::start_with_core(json!([]), json!([{"action": "deny", "op": "network", "host": "*", "port": null}]));
    assert_eq!(proxy.ready.port, None);
    assert!(proxy.ready.core_port.is_some() && proxy.ready.open_port.is_some());
    let empty = Proxy::start_with_core(json!([]), json!([]));
    assert_eq!(empty.ready.core_port, None, "empty core_rules: none");
}

#[test]
fn outside_the_enforcing_listener_reports_its_denials() {
    let mut proxy = Proxy::start(json!([{"action": "allow", "op": "network", "host": "allowed.example", "port": null}]));
    let port = proxy.ready.port.expect("an enforcing listener");
    assert_ne!(Some(port), proxy.ready.open_port);
    assert!(get(port, "http://denied.example/").starts_with("HTTP/1.0 403 "));
    let report = proxy.next_report();
    assert_eq!((report["event"].as_str(), report["host"].as_str(), report["port"].as_u64()),
               (Some("denied"), Some("denied.example"), Some(80)));
    assert!(report.get("unsandboxed").is_none(), "{report}");
}

#[test]
fn outside_the_open_listener_lets_through_and_marks_its_reports() {
    let mut proxy = Proxy::start(json!([]));
    let open = proxy.ready.open_port.unwrap();
    assert!(get(open, "http://127.0.0.1:1/").starts_with("HTTP/1.0 502 "), "upstream refused, not the rules");
    assert_eq!(proxy.next_report(), json!({"event": "allowed", "host": "127.0.0.1", "port": 1, "unsandboxed": true}));
}

#[test]
fn outside_the_proxy_dies_with_its_stdin() {
    // the harness's death closes the pipe: the proxy goes, and its ports with it
    let mut proxy = Proxy::start(json!([{"action": "allow", "op": "network", "host": "a.example", "port": null}]));
    let (port, open) = (proxy.ready.port.unwrap(), proxy.ready.open_port.unwrap());
    drop(proxy.stdin.take());
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && proxy.child.try_wait().unwrap().is_none() {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(proxy.child.try_wait().unwrap().and_then(|s| s.code()), Some(0), "exited by itself");
    for port in [port, open] {
        assert!(TcpStream::connect(("127.0.0.1", port)).is_err(), "port {port} outlived the proxy");
    }
}
