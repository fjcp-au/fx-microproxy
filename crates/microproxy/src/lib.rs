//! The session proxy: one enforcement surface for the sandbox network chain.
//!
//! Seatbelt cannot scope network rules by host (filters reject IP literals,
//! and an unported 'localhost' fails to compile) but 'localhost:PORT' compiles
//! AND enforces --- so the kernel confines sandboxed children to this proxy and
//! this proxy enforces the host part of the [toolbox] rules chain,
//! first-match-wins, deny on no match. HTTP CONNECT for TLS tunnels,
//! absolute-form forwarding for plain HTTP; no MITM --- the proxy sees
//! hostnames, never content.
//!
//! Its own process, `fx-microproxy` (`main` below): the harness spawns one per
//! session, as a sibling of the toolbox --- a toolbox crash must not cut off a
//! core's model traffic. It speaks the proxy protocol
//! (`microprotocol_sandbox::proxy_wire`): the session's network rules arrive as the
//! first line on stdin (never argv, which `ps` shows to anyone); on stdout go
//! the ready line naming its ports, then one line per enforcement report,
//! which the harness shows on its console. EOF on stdin ends it. The listeners themselves are a library
//! (`start_session`): each binds 127.0.0.1 on an ephemeral port and serves on
//! its own threads until the process ends, reporting to the caller's
//! `Reporter`.
//!
//! `start_session` adds a second, OPEN listener for the session's unsandboxed
//! children: no rules, no private-target guard --- they could reach all of it
//! directly --- so its job is visibility: every request is reported, marked
//! `"unsandboxed": true`. Each listener refuses requests aimed back at any
//! of the session's ports: a sandboxed child whose rules allow loopback must
//! not chain through the open listener.
//!
//! `start_session_with_core` adds a third, CORE listener, for the harness's
//! own traffic (the cores' model-API calls): it applies only the `core_rules`,
//! and the tools listener only the `rules`, so neither sees the other's. Its
//! reports carry `"listener": "core"` (a tools report has no marker, an open
//! one says `"unsandboxed": true`), and its denials name `[harness] rules`.

mod http;
mod matcher;

use std::collections::VecDeque;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use microprotocol_sandbox::proxy_wire::{report_line, report_unlisted_from_line, rules_and_core_from_line, warning_report, Ready,
                                        PROXY_FEATURE_REPORT_UNLISTED, PROXY_PROTOCOL, REASON_READ_CAP, REASON_SEND_CAP,
                                        REPORT_EVENT_REPORTED};
use microprotocol_util::pyfmt::repr_str;
use microprotocol::PROXY_BIN;
use microprotocol_sandbox::policy::{could_allow_network, SandboxRule};
use serde_json::{json, Map, Value};

use http::{ReadError, Request};
use matcher::{connect_target, core_denial_reason, denial_reason, is_global, is_multicast, names_private, names_this_machine, verdict,
              private_resolution_allowed, valid_host, Verdict};

/// this repository's release version; `microprotocol::VERSION` is
/// fx-microprotocol's, which versions on its own
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// upstream silence before a plain-HTTP reply is abandoned
const UPSTREAM_READ_TIMEOUT: Duration = Duration::from_secs(300);
/// client silence while its request head (and a forwarded body) is read: a
/// client that never finishes a request must not hold a slot forever
const CLIENT_READ_TIMEOUT: Duration = Duration::from_secs(30);
/// silence both ways before an established CONNECT tunnel is closed: a silent
/// tunnel must not hold its slots forever. twice the plain-HTTP upstream
/// silence, so a tunnel never gives up sooner than a forwarded request would;
/// long-polls (typically under 2 min) and streaming APIs (SSE and websocket
/// keepalives every 15-60 s, model streams' pings) all speak well within it
const TUNNEL_IDLE_LIMIT: Duration = Duration::from_secs(600);
/// a peer that takes none of what is written to it for this long has gone:
/// a client that stops reading a reply, an upstream that stops reading a body
const STALLED_WRITE_TIMEOUT: Duration = Duration::from_secs(300);
/// concurrent connections (each a thread; a CONNECT tunnel holds two)
const MAX_CONNECTIONS: usize = 256;
/// the pause after a failed accept: out of descriptors, most likely, and an
/// immediate retry would fail the same way, spinning the CPU
const ACCEPT_RETRY_PAUSE: Duration = Duration::from_millis(50);
/// macOS refuses a soft descriptor limit past OPEN_MAX when the hard one is unlimited
const OPEN_MAX: libc::rlim_t = 10_240;
/// ephemeral-port binds: expected to succeed first try
const BIND_ATTEMPTS: usize = 20;
/// the only ports a read outside the allow list may use
const REPORTED_PORTS: [u16; 2] = [443, 80];
/// reported reads (connections to hosts no rule names) allowed in `READ_WINDOW`
const READ_CAP: usize = 60;
const READ_WINDOW: Duration = Duration::from_secs(3600);
/// bytes a client may send on one reported connection; the server never gets more
const SEND_CAP: usize = 4096;
/// the longest URL (and, with the headers, the request head) of a reported plain-HTTP request
const URL_CAP: usize = 1024;

/// where enforcement reports go: one JSON object per report
/// (`{"event": "allowed"|"denied", "host", "port", "reason"?, "unsandboxed"?}`)
pub type Reporter = Arc<dyn Fn(&Value) + Send + Sync>;

/// `fx-microproxy`: read the session's network rules from stdin's first line,
/// then the session's listeners --- the enforcing one only when the rules
/// could allow network traffic (an all-deny chain needs none), the open one
/// always --- announced on stdout, served until stdin closes. The exit code:
/// 0, or 2 for arguments or a first line it cannot take (said on stderr).
/// `--check-data` prints nothing and exits 0: the proxy keeps no data, so it is always current.
/// `FX_LOG_LEVEL` and `FX_LOG_AGENT` (both optional, from the harness) set its log line's
/// level and agent; it logs to `$(user-state)/logs/fx-microproxy/`, and to stderr
pub fn main(argv: &[String]) -> i32 {
    match argv {
        [] => {}
        [flag] if flag == "--version" => {
            println!("{PROXY_BIN} {VERSION} (protocol version {PROXY_PROTOCOL})");
            return 0;
        }
        [flag] if flag == "--check-data" => return 0,
        [flag] if flag == "--features" => {
            println!("{PROXY_FEATURE_REPORT_UNLISTED}");
            return 0;
        }
        _ => {
            eprintln!("{PROXY_BIN}: usage: {PROXY_BIN} [--version] [--check-data] [--features] --- the rules come on stdin; it keeps no data: --check-data is always current");
            return 2;
        }
    }
    let options = match log_options(std::env::var("FX_LOG_LEVEL").ok().as_deref(), std::env::var("FX_LOG_AGENT").ok()) {
        Ok(options) => options,
        Err(e) => {
            eprintln!("{PROXY_BIN}: {e}");
            return 2;
        }
    };
    // a log that cannot be opened is dropped, never the proxy's error
    let _ = microprotocol_log::init(PROXY_BIN, options);
    tracing::info!("started: version {VERSION} (protocol version {PROXY_PROTOCOL})");
    let mut stdin = BufReader::new(std::io::stdin());
    match read_rules(&mut stdin) {
        Ok(Some((rules, core_rules, report_unlisted))) => {
            raise_fd_limit();
            serve_session(rules, core_rules, report_unlisted, std::io::stdout(), stdin);
        }
        Ok(None) => {} // the harness left before saying anything: nothing to serve
        Err(e) => {
            microprotocol_log::critical!("{e}");
            return 2;
        }
    }
    tracing::info!("stopped");
    0
}

/// the log's options from the harness's `FX_LOG_LEVEL` and `FX_LOG_AGENT` (the level's "flag" input
/// of `resolve`; no config key); an unknown level is an error naming it. stderr keeps every line
fn log_options(level: Option<&str>, agent: Option<String>) -> Result<microprotocol_log::Options, String> {
    let level = microprotocol_log::resolve(level.filter(|l| !l.is_empty()), None).map_err(|e| e.to_string())?;
    let mut options = microprotocol_log::Options::new(level).stderr(true);
    if let Some(agent) = agent.filter(|a| !a.is_empty()) {
        options = options.agent(agent);
    }
    Ok(options)
}

/// raise the soft open-file limit to the hard one, best effort; the soft limit
/// after. each tunnel holds five descriptors (client, its clone, upstream, the
/// relay's two clones), so macOS's default soft limit of 256 would run out
/// long before the connection cap
fn raise_fd_limit() -> Option<libc::rlim_t> {
    let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: getrlimit and setrlimit only read and write the struct they are given
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        return None;
    }
    for target in [limit.rlim_max, limit.rlim_max.min(OPEN_MAX)] {
        if target <= limit.rlim_cur {
            break;
        }
        let raised = libc::rlimit { rlim_cur: target, rlim_max: limit.rlim_max };
        // SAFETY: as above
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raised) } == 0 {
            return Some(target);
        }
    }
    Some(limit.rlim_cur)
}

/// the rules line's contents: the tools' rules, the core's, and `report_unlisted`
type RuleLists = (Vec<SandboxRule>, Vec<SandboxRule>, bool);

/// the rules line --- the tools' rules, the core's and `report_unlisted` --- or None at EOF
fn read_rules(input: &mut impl BufRead) -> Result<Option<RuleLists>, String> {
    let mut line = String::new();
    match input.read_line(&mut line) {
        Ok(0) => Ok(None),
        Ok(_) => {
            let (rules, core_rules) = rules_and_core_from_line(&line)?;
            Ok(Some((rules, core_rules, report_unlisted_from_line(&line)?)))
        }
        Err(e) => Err(format!("cannot read the rules line: {e}")),
    }
}

/// start the listeners, say ready (and any that could not start) on `out`,
/// then relay reports there until `lifetime` reaches EOF
fn serve_session(rules: Vec<SandboxRule>, core_rules: Vec<SandboxRule>, report_unlisted: bool,
                 out: impl Write + Send + 'static, mut lifetime: impl Read) {
    let out = Arc::new(Mutex::new(out));
    let sink = Arc::clone(&out);
    let reporter: Reporter = Arc::new(move |report: &Value| say(&sink, &report_line(report)));
    {
        // held until ready is out: no report may precede it
        let mut out = out.lock().unwrap_or_else(|e| e.into_inner());
        // the core listener whenever core rules were sent, even all-deny ones: a harness
        // that finds no core_port falls back to the tools' port, and must not
        // with `report_unlisted` the tools' listener is needed even for an all-deny chain: it lets unlisted hosts through
        let tools = (report_unlisted || could_allow_network(&rules)).then_some(rules);
        let ports = start_session_full(tools, (!core_rules.is_empty()).then_some(core_rules), report_unlisted, reporter);
        log_ports(&ports);
        for line in ready_lines(&ports) {
            let _ = writeln!(out, "{line}");
        }
        let _ = out.flush();
    }
    let _ = std::io::copy(&mut lifetime, &mut std::io::sink());
}

/// what is listening, and where, at info; a listener that could not start at error
fn log_ports(ports: &Ports) {
    let listeners = [("tools", ports.enforcing.as_ref()), ("core", ports.core.as_ref()), ("open", Some(&ports.open))];
    for (name, port) in listeners {
        match port {
            Some(Ok(port)) => tracing::info!("listening: the {name} listener on port {port}"),
            Some(Err(e)) => tracing::error!("the {name} listener could not start: {e}"),
            None => {}
        }
    }
}

/// the ready line, then a fatal report for each listener that could not start
fn ready_lines(ports: &Ports) -> Vec<String> {
    let enforcing = ports.enforcing.as_ref().and_then(|r| r.as_ref().ok()).copied();
    let core = ports.core.as_ref().and_then(|r| r.as_ref().ok()).copied();
    let mut lines = vec![Ready::new(enforcing, ports.open.as_ref().ok().copied()).with_core_port(core).to_line()];
    if let Some(Err(e)) = &ports.core {
        lines.push(report_line(&json!({"event": "fatal", "listener": "core",
            "reason": format!("the harness's own network proxy could not start ({e}) --- the cores have no listener of their own")})));
    }
    if let Some(Err(e)) = &ports.enforcing {
        lines.push(report_line(&json!({"event": "fatal",
            "reason": format!("the network proxy could not start ({e}) --- sandboxed network access will be denied")})));
    }
    if let Err(e) = &ports.open {
        lines.push(report_line(&json!({"event": "fatal",
            "reason": format!("the open network proxy could not start ({e}) --- unsandboxed tools will reach the \
                               network directly, unreported")})));
    }
    lines
}

fn say(out: &Mutex<impl Write>, line: &str) {
    let mut out = out.lock().unwrap_or_else(|e| e.into_inner());
    let _ = writeln!(out, "{line}");
    let _ = out.flush();
}

/// bind 127.0.0.1 on an ephemeral port and serve the chain on background
/// threads for the rest of the process; the port, or why it could not bind
pub fn start(rules: Vec<SandboxRule>, reporter: Reporter) -> std::io::Result<u16> {
    start_session(Some(rules), reporter).enforcing.unwrap_or_else(|| Err(std::io::Error::other("no listener")))
}

/// the ports `start_session` serves on, or why each could not start
pub struct Ports {
    /// the rules chain's listener (None: none was asked for)
    pub enforcing: Option<std::io::Result<u16>>,
    /// the core listener, for the harness's own traffic (None: no core rules)
    pub core: Option<std::io::Result<u16>>,
    /// the open listener for unsandboxed children
    pub open: std::io::Result<u16>,
}

/// the session's listeners: the enforcing one when `rules` is given, and the
/// open one always; both serve until the process ends
pub fn start_session(rules: Option<Vec<SandboxRule>>, reporter: Reporter) -> Ports {
    start_session_with_core(rules, None, reporter)
}

/// [`start_session`] with the core listener too when `core_rules` is given:
/// the harness's own rules, for the cores' traffic, judged apart from `rules`
pub fn start_session_with_core(rules: Option<Vec<SandboxRule>>, core_rules: Option<Vec<SandboxRule>>,
                               reporter: Reporter) -> Ports {
    start_session_full(rules, core_rules, false, reporter)
}

/// [`start_session_with_core`] with `report_unlisted`: the tools' listener lets a request to a host no
/// rule names go ahead (ports 443 and 80, capped and reported); deny rules still refuse
pub fn start_session_full(rules: Option<Vec<SandboxRule>>, core_rules: Option<Vec<SandboxRule>>, report_unlisted: bool,
                          reporter: Reporter) -> Ports {
    let bind = || -> std::io::Result<(TcpListener, u16)> {
        let listener = bind_listener(|| TcpListener::bind("127.0.0.1:0"))
            .ok_or_else(|| std::io::Error::other("could not bind 127.0.0.1"))?;
        let port = listener.local_addr()?.port();
        Ok((listener, port))
    };
    let enforcing = rules.map(|rules| bind().map(|bound| (bound, rules)));
    let core = core_rules.map(|rules| bind().map(|bound| (bound, rules)));
    let open = bind();
    let own_ports: Vec<u16> = enforcing.iter().flatten().map(|((_, port), _)| *port)
        .chain(core.iter().flatten().map(|((_, port), _)| *port))
        .chain(open.iter().map(|(_, port)| *port)).collect();
    let launch = |listener: TcpListener, port: u16, server: Server| -> std::io::Result<u16> {
        let server = Arc::new(server);
        thread::Builder::new().name("fx-netproxy".into()).spawn(move || serve(&listener, server, MAX_CONNECTIONS))?;
        Ok(port)
    };
    let enforcing = enforcing.map(|bound| bound.and_then(|((listener, port), rules)| {
        launch(listener, port, Server { report_unlisted, ..Server::new(rules, own_ports.clone(), Arc::clone(&reporter)) })
    }));
    let core = core.map(|bound| bound.and_then(|((listener, port), rules)| {
        launch(listener, port, Server::core(rules, own_ports.clone(), Arc::clone(&reporter)))
    }));
    let open = open.and_then(|(listener, port)| launch(listener, port, Server::open(own_ports.clone(), reporter)));
    Ports { enforcing, core, open }
}

/// name resolution (getaddrinfo) --- a field on the server so the judge can be
/// exercised against any DNS answer
type Resolve = fn(&str, u16) -> std::io::Result<Vec<SocketAddr>>;
/// opening the upstream connection to the checked address
type Connect = fn(&SocketAddr, Duration) -> std::io::Result<TcpStream>;
/// starting a thread --- a field on the server so a refusal can be exercised
type Spawn = fn(Box<dyn FnOnce() + Send>) -> std::io::Result<thread::JoinHandle<()>>;

fn system_spawn(work: Box<dyn FnOnce() + Send>) -> std::io::Result<thread::JoinHandle<()>> {
    thread::Builder::new().spawn(work)
}

fn system_resolve(host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
    Ok((host, port).to_socket_addrs()?.collect())
}

fn system_connect(address: &SocketAddr, timeout: Duration) -> std::io::Result<TcpStream> {
    TcpStream::connect_timeout(address, timeout)
}

/// which of the session's listeners a server is
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    /// the AI's tools, judged by the `[toolbox]` rules
    Tools,
    /// the harness's own traffic (the cores), judged by the `core_rules`
    Core,
    /// the unsandboxed children: no rules, no private-target guard, reports marked
    Open,
}

struct Server {
    rules: Vec<SandboxRule>,
    kind: Kind,
    /// the session's listening ports: the recursion-refusal gate
    own_ports: Vec<u16>,
    resolve: Resolve,
    connect: Connect,
    spawn: Spawn,
    reporter: Reporter,
    /// the tools' listener only: let a host no rule names go ahead, capped and reported
    report_unlisted: bool,
    /// the reported reads of the last hour (their cap)
    reads: Mutex<Reads>,
}

/// the times of the reported reads in `READ_WINDOW`, and when the cap last refused one
#[derive(Default)]
struct Reads {
    at: VecDeque<Instant>,
    refused: Option<Instant>,
}

enum Admit {
    Counted,
    /// over the cap; `first` is the first refusal in the window
    Refused { first: bool },
}

impl Reads {
    /// count a read at `now`, unless the cap is reached
    fn admit(&mut self, now: Instant) -> Admit {
        while self.at.front().is_some_and(|t| now.saturating_duration_since(*t) >= READ_WINDOW) {
            self.at.pop_front();
        }
        if self.at.len() >= READ_CAP {
            let first = self.refused.is_none_or(|t| now.saturating_duration_since(t) >= READ_WINDOW);
            if first {
                self.refused = Some(now);
            }
            return Admit::Refused { first };
        }
        self.at.push_back(now);
        Admit::Counted
    }
}

/// what the gate decides for a request
enum Gate {
    /// goes ahead, as the rules say
    Go,
    /// goes ahead as a reported read: counted, capped, reported
    Reported,
    Refused,
    /// refused by the hourly cap (`first`: the first in the window)
    ReadCap { first: bool },
}

/// the bytes a reported connection may still send: what is over goes no further
struct SendCap {
    left: usize,
    cut:  Arc<AtomicBool>,
}

impl SendCap {
    /// how many of `n` bytes just read may go on; going over marks the connection cut
    fn take(&mut self, n: usize) -> usize {
        let keep = n.min(self.left);
        self.left -= keep;
        if keep < n {
            self.cut.store(true, Ordering::SeqCst);
        }
        keep
    }
}

/// one structured report to the reporter: structured, not prose, so the
/// console side never has to guess
fn report(server: &Server, event: &str, host: &str, port: u16, reason: &str) {
    let mut row = Map::new();
    row.insert("event".into(), json!(event));
    row.insert("host".into(), json!(host));
    row.insert("port".into(), json!(port));
    if !reason.is_empty() {
        row.insert("reason".into(), json!(reason));
    }
    emit(server, Value::Object(row));
}

/// a `warning` report: a failure in the middle of a session that does not
/// stop the proxy (a connection it could not serve), with the endpoint when
/// it is known
fn warn(server: &Server, reason: &str, host: Option<&str>, port: Option<u16>) {
    emit(server, warning_report(reason, host, port));
}

/// marks a report with its listener (open: `unsandboxed`, core: `listener`),
/// then hands it to the reporter
fn emit(server: &Server, mut row: Value) {
    match server.kind {
        Kind::Open => row["unsandboxed"] = json!(true),
        Kind::Core => row["listener"] = json!("core"),
        Kind::Tools => {}
    }
    #[cfg(test)]
    tests::REPORTS.with(|r| r.borrow_mut().push(row.clone()));
    log_report(&row);
    (server.reporter)(&row);
}

/// a report as a log line: a denial or a warning at warning, the rest at debug.
/// hosts and ports only --- never content
fn log_report(row: &Value) {
    match report_log_line(row) {
        (tracing::Level::WARN, text) => tracing::warn!("{text}"),
        (_, text) => tracing::debug!("{text}"),
    }
}

/// a report's log level (WARN or DEBUG) and text: `event host:port on the LISTENER listener[: reason]`,
/// the endpoint left out when the report has no host
fn report_log_line(row: &Value) -> (tracing::Level, String) {
    let event = row["event"].as_str().unwrap_or("");
    let listener = match (row["listener"].as_str(), row["unsandboxed"].as_bool()) {
        (Some(l), _) => l,
        (None, Some(true)) => "open",
        _ => "tools",
    };
    let mut text = event.to_string();
    if let Some(host) = row["host"].as_str() {
        match row["port"].as_u64() {
            Some(port) => text.push_str(&format!(" {host}:{port}")),
            None => text.push_str(&format!(" {host}")),
        }
    }
    text.push_str(&format!(" on the {listener} listener"));
    let warn = matches!(event, "denied" | "warning");
    if let Some(reason) = row["reason"].as_str().filter(|r| warn && !r.is_empty()) {
        text.push_str(&format!(": {reason}"));
    }
    (if warn { tracing::Level::WARN } else { tracing::Level::DEBUG }, text)
}

/// the checked addresses to connect to, in resolver order, or the refusal when
/// this resolution must not be tunneled. the chain judges hostnames; DNS maps
/// them to addresses --- without this guard an allowed host with
/// attacker-controlled DNS pivots the tunnel at 127.0.0.1 or LAN services. every
/// address is judged and only the public ones are kept (a mixed answer cannot
/// smuggle a private one in); connecting to judged addresses (not re-resolving)
/// also closes the judge/connect TOCTOU. `keep_private` keeps every address:
/// the open (unsandboxed) listener, whose children could reach them directly
/// anyway, and a host whose deciding rule names it exactly with `private = true`.
fn resolve_upstream(host: &str, resolved: std::io::Result<Vec<SocketAddr>>, keep_private: bool)
                    -> Result<Vec<IpAddr>, String> {
    let addrs: Vec<IpAddr> = match resolved {
        Ok(a) => a.iter().map(SocketAddr::ip).collect(),
        Err(e) => return Err(format!("could not resolve {}: {e}", repr_str(host))),
    };
    let Some(first) = addrs.first().copied() else {
        return Err(format!("could not resolve {}: no addresses", repr_str(host)));
    };
    if keep_private || names_private(host) {
        return Ok(addrs); // the request itself, or its rule, named a private/loopback target
    }
    let public: Vec<IpAddr> = addrs.into_iter().filter(|ip| is_global(*ip) && !is_multicast(*ip)).collect();
    if public.is_empty() {
        return Err(format!("{} resolves to {first} (loopback/private) --- refusing a DNS-rebinding pivot \
                            the network rules did not name", repr_str(host)));
    }
    Ok(public)
}

/// the first checked address that accepts the connection (an IPv6 answer on a
/// network without IPv6 must not hide a working IPv4 one); the last error otherwise
fn connect_first(server: &Server, addresses: &[IpAddr], port: u16) -> std::io::Result<TcpStream> {
    let mut last = std::io::Error::other("no addresses");
    for address in addresses {
        match (server.connect)(&SocketAddr::new(*address, port), UPSTREAM_CONNECT_TIMEOUT) {
            Ok(stream) => return Ok(stream),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// the Host header's authority: an IPv6 literal goes back in brackets, and a
/// scheme's default port is left implicit
fn host_authority(host: &str, port: u16) -> String {
    let host = if host.contains(':') { format!("[{host}]") } else { host.to_string() };
    if port == 80 || port == 443 { host } else { format!("{host}:{port}") }
}

impl Server {
    fn new(rules: Vec<SandboxRule>, own_ports: Vec<u16>, reporter: Reporter) -> Server {
        Server { rules, kind: Kind::Tools, own_ports, resolve: system_resolve, connect: system_connect,
                 spawn: system_spawn, reporter, report_unlisted: false, reads: Mutex::new(Reads::default()) }
    }

    fn core(rules: Vec<SandboxRule>, own_ports: Vec<u16>, reporter: Reporter) -> Server {
        Server { kind: Kind::Core, ..Server::new(rules, own_ports, reporter) }
    }

    fn open(own_ports: Vec<u16>, reporter: Reporter) -> Server {
        Server { kind: Kind::Open, ..Server::new(vec![], own_ports, reporter) }
    }

    fn names_itself(&self, host: &str, port: u16) -> bool {
        names_this_machine(host) && self.own_ports.contains(&port)
    }

    #[cfg(test)]
    fn denied(&self, host: &str, port: u16) -> bool {
        matches!(self.gate(host, port), Gate::Refused)
    }

    /// the shared gate: pointing back at the proxy itself, or (enforcing only)
    /// outside the chain. With `report_unlisted`, a host no rule names, on port 443 or 80, is a
    /// reported read: counted here, before it is resolved, so the cap holds whatever the
    /// look-up, the address guard or the connect does
    fn gate(&self, host: &str, port: u16) -> Gate {
        if self.names_itself(host, port) {
            return Gate::Refused;
        }
        if self.kind == Kind::Open {
            return Gate::Go;
        }
        match verdict(&self.rules, host, Some(port)) {
            Verdict::Allow => Gate::Go,
            Verdict::Unlisted if self.report_unlisted && self.kind == Kind::Tools && REPORTED_PORTS.contains(&port)
                && !host.trim_end_matches('.').is_empty() =>
            {
                match self.reads.lock().unwrap_or_else(|e| e.into_inner()).admit(Instant::now()) {
                    Admit::Counted => Gate::Reported,
                    Admit::Refused { first } => Gate::ReadCap { first },
                }
            }
            _ => Gate::Refused,
        }
    }
}

fn deny(server: &Server, conn: &mut TcpStream, host: &str, port: u16) {
    let reason = if server.names_itself(host, port) {
        format!("refusing a request to the session proxy itself ({}:{port})", repr_str(host))
    } else if server.kind == Kind::Core {
        core_denial_reason(host, port)
    } else {
        denial_reason(host, port)
    };
    report(server, "denied", host, port, &reason);
    http::send_plain(conn, 403, &reason);
}

/// refuse a reported read over a cap: reported as denied with the cap's reason, and a 403 saying so
fn refuse_cap(server: &Server, conn: &mut TcpStream, host: &str, port: u16, reason: &str) {
    report(server, "denied", host, port, reason);
    let text = if reason == REASON_SEND_CAP {
        format!("a read of an unlisted host may send {SEND_CAP} bytes: this one was cut off ({reason}) --- \
                 use fetch-url-unsandboxed, or add an allow rule")
    } else {
        format!("reads of unlisted hosts are capped at {READ_CAP} an hour: this one was refused ({reason}) --- \
                 use fetch-url-unsandboxed, or add an allow rule")
    };
    http::send_plain(conn, 403, &text);
}

/// refuse the gate's `ReadCap`
fn refuse_read_cap(server: &Server, conn: &mut TcpStream, host: &str, port: u16, first: bool) {
    refuse_cap(server, conn, host, port, &if first { REASON_READ_CAP.to_string() } else { format!("{REASON_READ_CAP}-again") });
}

/// the checked upstream addresses, reported as allowed (or `reported`, for a read of an unlisted
/// host) only once resolution passes --- or None with the refusal already sent (and reported as denied).
fn resolved(server: &Server, conn: &mut TcpStream, host: &str, port: u16, reported: bool) -> Option<Vec<IpAddr>> {
    if reported && names_private(host) {
        // no rule names it, so nothing opens a loopback or private target
        let refusal = format!("{} is a loopback/private address the network rules did not name", repr_str(host));
        report(server, "denied", host, port, &refusal);
        http::send_error(conn, 403, Some(&refusal));
        return None;
    }
    let keep_private = server.kind == Kind::Open || private_resolution_allowed(&server.rules, host, Some(port));
    match resolve_upstream(host, (server.resolve)(host, port), keep_private) {
        Ok(addresses) => {
            report(server, if reported { REPORT_EVENT_REPORTED } else { "allowed" }, host, port, "");
            Some(addresses)
        }
        Err(refusal) => {
            report(server, "denied", host, port, &refusal);
            http::send_error(conn, 403, Some(&refusal));
            None
        }
    }
}

fn handle(server: &Server, conn: TcpStream) {
    // the clone shares the socket, so the timeout covers the reader too
    if conn.set_read_timeout(Some(CLIENT_READ_TIMEOUT)).is_err() {
        return;
    }
    let mut reader = match conn.try_clone() {
        Ok(c) => BufReader::new(c),
        Err(_) => return,
    };
    let mut conn = conn;
    let request = match http::read_request(&mut reader) {
        Ok(r) => r,
        Err(ReadError::Closed) => return,
        Err(ReadError::Bad(code, message)) => {
            http::send_error(&mut conn, code, Some(&message));
            return;
        }
    };
    match request.method.as_str() {
        "CONNECT" => {
            let (host, port_text) = connect_target(&request.target);
            let port = if port_text.is_empty() {
                Some(443)
            } else if port_text.chars().all(|c| c.is_ascii_digit()) {
                port_text.parse::<u16>().ok()
            } else {
                None
            };
            match port {
                _ if !valid_host(&host) => bad_host(&mut conn, &host),
                Some(port) => tunnel(server, conn, reader, &host, port),
                None => http::send_error(&mut conn, 400, Some(&format!("invalid CONNECT port {}", repr_str(&port_text)))),
            }
        }
        "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS" => forward(server, conn, reader, &request),
        other => http::send_error(&mut conn, 501, Some(&format!("Unsupported method ({})", repr_str(other)))),
    }
}

fn bad_host(conn: &mut TcpStream, host: &str) {
    http::send_error(conn, 400, Some(&format!("invalid host {} (printable ASCII only)", repr_str(host))));
}

fn tunnel(server: &Server, mut conn: TcpStream, reader: BufReader<TcpStream>, host: &str, port: u16) {
    let reported = match server.gate(host, port) {
        Gate::Go => false,
        Gate::Reported => true,
        Gate::Refused => return deny(server, &mut conn, host, port),
        Gate::ReadCap { first } => return refuse_read_cap(server, &mut conn, host, port, first),
    };
    let Some(addresses) = resolved(server, &mut conn, host, port, reported) else { return };
    let mut upstream = match connect_first(server, &addresses, port) {
        Ok(u) => u,
        Err(e) => {
            http::send_error(&mut conn, 502, Some(&format!("upstream unreachable: {e}")));
            return;
        }
    };
    if conn.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").is_err() {
        return;
    }
    // bytes the client pipelined behind the CONNECT head sit in the reader's buffer
    // a reported tunnel forwards the client's first SEND_CAP bytes, those pipelined behind the head included
    let early = reader.buffer().to_vec();
    let cut = Arc::new(AtomicBool::new(false));
    let mut cap = reported.then(|| SendCap { left: SEND_CAP, cut: Arc::clone(&cut) });
    let keep = cap.as_mut().map_or(early.len(), |c| c.take(early.len()));
    if keep > 0 && upstream.write_all(&early[..keep]).is_err() {
        return;
    }
    if !cut.load(Ordering::SeqCst) {
        // a relay that cannot start its second thread closes the tunnel, and says so
        if let Err(e) = relay(conn, upstream, TUNNEL_IDLE_LIMIT, server.spawn, cap) {
            warn(server, &format!("could not start a relay thread ({e}) --- the tunnel was closed"), Some(host), Some(port));
        }
    } else {
        let _ = conn.shutdown(Shutdown::Both);
        let _ = upstream.shutdown(Shutdown::Both);
    }
    if cut.load(Ordering::SeqCst) {
        report(server, "denied", host, port, REASON_SEND_CAP);
    }
}

/// shuttle bytes both ways until either side closes, or neither has sent
/// anything for `idle_limit`; errors just end the tunnel. Err: the second
/// direction's thread could not start (both sockets are shut down). `cap` limits what goes from
/// `a` to `b`: at its end the tunnel closes
fn relay(a: TcpStream, b: TcpStream, idle_limit: Duration, spawn: Spawn, cap: Option<SendCap>) -> std::io::Result<()> {
    let (a2, b2) = match (a.try_clone(), b.try_clone()) {
        (Ok(a2), Ok(b2)) => (a2, b2),
        _ => return Ok(()),
    };
    let idle = Arc::new(Idle { limit: idle_limit, last: Mutex::new(Instant::now()) });
    let shared = Arc::clone(&idle);
    let forward = match spawn(Box::new(move || copy_then_close(a2, b2, &shared, cap))) {
        Ok(forward) => forward,
        Err(e) => {
            let _ = a.shutdown(Shutdown::Both);
            let _ = b.shutdown(Shutdown::Both);
            return Err(e);
        }
    };
    copy_then_close(b, a, &idle, None);
    let _ = forward.join();
    Ok(())
}

/// a tunnel's last traffic, either way: one direction's silence is not
/// idleness while the other still flows (a download, an upload)
struct Idle {
    limit: Duration,
    last:  Mutex<Instant>,
}

impl Idle {
    fn touch(&self) {
        *self.last.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
    }

    /// how long a read may wait before idleness is judged again; None once
    /// the tunnel has been silent for the whole limit
    fn remaining(&self) -> Option<Duration> {
        let left = self.limit.saturating_sub(self.last.lock().unwrap_or_else(|e| e.into_inner()).elapsed());
        (!left.is_zero()).then_some(left)
    }
}

fn copy_then_close(mut from: TcpStream, mut to: TcpStream, idle: &Idle, mut cap: Option<SendCap>) {
    // a read wakes at the latest when the limit would be reached; a write
    // stuck for the whole limit means the receiver stopped reading
    if from.set_read_timeout(Some(idle.limit)).is_ok() && to.set_write_timeout(Some(idle.limit)).is_ok() {
        let mut buf = [0u8; 65_536];
        loop {
            match from.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    idle.touch();
                    // only what is left of the cap goes on, then the connection closes
                    let keep = cap.as_mut().map_or(n, |c| c.take(n));
                    if keep > 0 && to.write_all(&buf[..keep]).is_err() {
                        break;
                    }
                    if keep < n {
                        break;
                    }
                }
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted) => {
                    // the other direction may have flowed meanwhile: wait out what is left
                    match idle.remaining() {
                        Some(left) if from.set_read_timeout(Some(left)).is_ok() => {}
                        _ => break,
                    }
                }
                Err(_) => break,
            }
        }
    }
    let _ = from.shutdown(Shutdown::Both);
    let _ = to.shutdown(Shutdown::Both);
}

fn forward(server: &Server, mut conn: TcpStream, mut reader: BufReader<TcpStream>, request: &Request) {
    let parts = http::urlsplit(&request.target);
    let default_port = match parts.scheme.as_str() {
        "http" => Some(80),
        "https" => Some(443),
        _ => None,
    };
    let port = match parts.port {
        Ok(Some(p)) => Some(p),
        Ok(None) => default_port,
        Err(()) => None,
    };
    let (host, port) = match (parts.hostname.as_deref(), port) {
        (Some(h), Some(p)) if !h.is_empty() && default_port.is_some() => (h.to_string(), p),
        _ => {
            http::send_error(&mut conn, 502, Some("the proxy forwards http and https only"));
            return;
        }
    };
    if !valid_host(&host) {
        bad_host(&mut conn, &host);
        return;
    }
    if bound_writes(&conn).is_err() {
        return;
    }
    let reported = match server.gate(&host, port) {
        Gate::Go => false,
        Gate::Reported => true,
        Gate::Refused => return deny(server, &mut conn, &host, port),
        Gate::ReadCap { first } => return refuse_read_cap(server, &mut conn, &host, port, first),
    };
    // a courtesy: the byte cap is the bound (a CONNECT tunnel skips these checks)
    if reported && !reported_request_fits(request) {
        return refuse_cap(server, &mut conn, &host, port, REASON_SEND_CAP);
    }
    let Some(addresses) = resolved(server, &mut conn, &host, port, reported) else { return };
    let body = match http::request_body(&mut reader, request) {
        Ok(b) => b,
        Err((code, message)) => {
            http::send_error(&mut conn, code, Some(&message));
            return;
        }
    };
    let headers = http::forwardable_headers(&request.headers, request.header("Connection").unwrap_or(""));

    // a raw socket to the CHECKED address: a client library would resolve the
    // hostname a second time, reopening the judge/connect gap the resolver closed
    let query = if parts.query.is_empty() { String::new() } else { format!("?{}", parts.query) };
    let path = if parts.path.is_empty() { "/" } else { parts.path.as_str() };
    let host_header = host_authority(&host, port);
    let mut wire = format!("{} {path}{query} HTTP/1.1\r\nHost: {host_header}\r\n", request.method);
    for (k, v) in headers.iter().filter(|(k, _)| !k.eq_ignore_ascii_case("host")) {
        wire.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.bytes.is_empty() {
        wire.push_str(&format!("Content-Length: {}\r\n", body.bytes.len()));
    }
    wire.push_str("Connection: close\r\n\r\n"); // one request per upstream connection
    if reported && wire.len() > SEND_CAP {
        return refuse_cap(server, &mut conn, &host, port, REASON_SEND_CAP);
    }

    let result = (|| -> std::io::Result<()> {
        let mut upstream = connect_first(server, &addresses, port)?;
        upstream.set_read_timeout(Some(UPSTREAM_READ_TIMEOUT))?;
        bound_writes(&upstream)?;
        // head and body written apart: the body is never copied behind the head
        upstream.write_all(wire.as_bytes())?;
        upstream.write_all(&body.bytes)?;
        drop(body); // the buffer and its budget claim go back before the reply streams
        // ONE direction only: anything more the client sends on this connection
        // (a pipelined follow-up, perhaps for another host) must not reach this
        // upstream unjudged --- the client connection closes after the reply
        let mut buf = [0u8; 65_536];
        loop {
            match upstream.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if conn.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            }
        }
        Ok(())
    })();
    if let Err(e) = result {
        http::send_error(&mut conn, 502, Some(&format!("upstream failed: {e}")));
    }
    let _ = conn.shutdown(Shutdown::Both);
}

/// a plain-HTTP request to an unlisted host: `GET` or `HEAD`, no body, no `Upgrade` or
/// `Transfer-Encoding`, a URL of at most URL_CAP characters and a head that fits SEND_CAP
fn reported_request_fits(request: &Request) -> bool {
    let head: usize = request.target.len() + request.headers.iter().map(|(k, v)| k.len() + v.len() + 4).sum::<usize>();
    matches!(request.method.as_str(), "GET" | "HEAD")
        && request.target.chars().count() <= URL_CAP
        && request.header("Upgrade").is_none()
        && request.header("Transfer-Encoding").is_none()
        && request.header("Content-Length").is_none_or(|v| v.trim().chars().all(|c| c == '0'))
        && head + 64 <= SEND_CAP
}

fn bound_writes(stream: &TcpStream) -> std::io::Result<()> {
    stream.set_write_timeout(Some(STALLED_WRITE_TIMEOUT))
}

/// up to BIND_ATTEMPTS ephemeral binds; None when every one was refused
fn bind_listener(mut attempt: impl FnMut() -> std::io::Result<TcpListener>) -> Option<TcpListener> {
    (0..BIND_ATTEMPTS).find_map(|_| attempt().ok())
}

/// one thread per connection, at most `cap` at once: past the cap a client is
/// refused with 503 rather than queued, so a sandboxed flood cannot exhaust
/// the proxy's threads
fn serve(listener: &TcpListener, server: Arc<Server>, cap: usize) {
    let live = Arc::new(AtomicUsize::new(0));
    for conn in listener.incoming() {
        let Ok(mut conn) = conn else {
            thread::sleep(ACCEPT_RETRY_PAUSE);
            continue;
        };
        if live.fetch_add(1, Ordering::SeqCst) >= cap {
            live.fetch_sub(1, Ordering::SeqCst);
            http::send_error(&mut conn, 503, Some(&format!("the proxy is at its {cap}-connection cap")));
            continue;
        }
        dispatch(&server, conn, Slot(Arc::clone(&live)));
    }
}

/// handle the connection on its own thread --- or, when no thread can start,
/// refuse it with 503 (the slot goes back with the unrun closure)
fn dispatch(server: &Arc<Server>, conn: TcpStream, slot: Slot) {
    // parked so a refused spawn can hand the connection back for its 503
    let parked = Arc::new(Mutex::new(Some(conn)));
    let (theirs, handler) = (Arc::clone(&parked), Arc::clone(server));
    let spawned = (server.spawn)(Box::new(move || {
        let _slot = slot;
        if let Some(conn) = unpark(&theirs) {
            handle(&handler, conn);
        }
    }));
    if let Err(e) = spawned {
        // before the request is read, so no host is known
        warn(server, &format!("could not start a thread for a connection ({e}) --- it was refused with 503"), None, None);
        if let Some(mut conn) = unpark(&parked) {
            http::send_error(&mut conn, 503, Some(&format!("the proxy could not start a thread for this connection ({e})")));
        }
    }
}

fn unpark(parked: &Mutex<Option<TcpStream>>) -> Option<TcpStream> {
    parked.lock().unwrap_or_else(|e| e.into_inner()).take()
}

/// a held connection slot, released on drop --- even if the handler panics
struct Slot(Arc<AtomicUsize>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests;
