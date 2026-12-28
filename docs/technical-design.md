# fx-microproxy technical design

The session proxy's place in the harness and its lifecycle are designed in
the fx-microharness repo (`docs/core-design.md`, "The session proxy", with
`docs/technical-design.md`'s "Network semantics"); the wire itself --- the
core protocol and the proxy wire --- is specified in the fx-microprotocol repo
(`docs/core-protocol.md`, beside the `microprotocol` code). This doc covers
what is specific to this crate.


## The listeners

`start_session_with_core` (lib.rs; `start_session` is it without core rules) binds each listener on `127.0.0.1` on an ephemeral
port, up to 20 attempts, and serves each on its own accept thread, one
handler thread per connection under a 256-connection cap (a client past the
cap gets `503`, not a queue --- a sandboxed flood must not exhaust the
proxy's threads; a handler's slot is released on drop, even on panic).

- **Descriptors:** a tunnel holds five (client, its clone, upstream, the
  relay's two clones), so `main` raises the soft `RLIMIT_NOFILE` to the hard
  limit at startup (capped at macOS's `OPEN_MAX`, 10240, when the hard limit
  is unlimited) --- macOS's default soft limit of 256 would run out long
  before the connection cap. Best effort: a limit it cannot raise stays.
- **A failed accept** (out of descriptors, most likely) pauses 50 ms before
  the next: an immediate retry would fail the same way, spinning the CPU.
- **A thread that cannot start** refuses its connection with `503` (the
  slot goes back with the unrun handler) and reports a `warning`, with the
  reason and no host (none is known yet); a tunnel whose relay cannot start
  its second thread is closed and reports a `warning` with the reason and
  the tunnel's host and port. A `warning` is a failure mid-session that
  does not stop the proxy (`microprotocol_sandbox::proxy_wire::warning_report`,
  since fx-microprotocol 1.109.0); a harness that does not know the event
  shows it as `net: proxy: <reason>`. A refusal at the connection cap is
  not reported: under a flood it would be one report per refused client.

- **Enforcing** (bound only when `could_allow_network` says the chain could
  allow traffic): judges every request against the chain
  (`matcher::network_allowed`), then resolves and connects.
- **Core** (bound when the rules line's `core_rules` is non-empty, all-deny
  ones included: a harness that finds no `core_port` falls back to the
  tools' `port`): the harness's own traffic. Judges every request against
  `core_rules` only; the enforcing listener never sees them, nor this one
  the tools' `rules`. Same gate, same private marker (a `private = true`
  exact-host allow in `core_rules` reaches a private address; every other
  rule is refused by the rebinding guard). Its reports carry
  `"listener": "core"` (enforcing reports carry no marker, open ones
  `"unsandboxed": true`), and its denial text names the harness network
  rules (`[harness] rules`), not the sandbox's. `ready` carries `core_port`
  only when it is bound (`Ready::with_core_port`); a failed bind is a
  `fatal` report with `"listener": "core"`, listed first.
- **Open** (always bound): no rules, no private-target guard; reports
  everything with `"unsandboxed": true`. Its job is visibility.

Each listener refuses a request aimed back at any of the session's own ports (enforcing, core, open)
(`names_this_machine` + own-port check, every loopback and unspecified
spelling, IPv4-mapped ones included) before anything else: a sandboxed
child whose rules allow loopback must not chain through the open listener.


## The gate, request by request

For both `CONNECT` (tunnels) and absolute-form forwarding:

0. **Read the head** (`http::read_request`), bounded: 64 KiB a line, 100
   headers. A header holding a bare CR or a NUL is refused with `400`:
   forwarded headers are rebuilt line by line, so one would reach the
   upstream as a second header (a `Host` the proxy never judged). A target
   host outside printable ASCII (a control character, or any non-ASCII) is
   refused with `400` before judgement: a control character could reach a
   console, and a Unicode lowering can turn a host the rules refuse into one
   they allow (the Kelvin sign lowers to `k`) while the resolver is given
   the original.

1. **Judge the (host, port) pair** against the chain: network and `*` rules
   in order, first match wins, no match denies. `host` matches exactly, or as
   a `*.` subdomain wildcard (never the apex); a loopback/private target is
   allowed only by a rule naming that host exactly --- a wildcard allow
   passes over it, a wildcard deny still matches it. "Private target" here
   means a private IP literal or `localhost`: a hostname that resolves into
   private space (`nas.local`, a Tailscale MagicDNS name) is refused at
   step 2 unless its rule carries `private = true` (below), since letting
   every exact rule open private addresses would reopen DNS rebinding
   through any exact-allowed public host. A refusal gets a `403`
   whose body names the rule to add (`denial_reason`).
2. **Resolve, then judge the addresses** (`resolve_upstream`): DNS is
   getaddrinfo, so an allowed hostname with attacker-controlled answers must
   not pivot a tunnel into loopback/private space. Every address is judged;
   only `is_global`, non-multicast ones are kept (a mixed answer cannot
   smuggle a private one in); a resolution with none left is refused as a
   DNS-rebinding pivot. Connecting to the judged addresses --- not
   re-resolving --- closes the judge/connect TOCTOU. Every address is kept
   by the open listener, and for a host whose deciding rule (the first
   match) is an allow naming it exactly with `private = true`
   (`private_resolution_allowed`): `{ action = "allow", op = "network",
   host = "nas.local", private = true }` lets `nas.local` resolve to LAN,
   link-local, 100.64/10 or ULA addresses. The guard stays on for every
   other host: the marker opens only the host it names, an earlier unmarked
   rule for that host wins, and on a wildcard rule it is ignored (the
   harness refuses it there at config load; ignoring it here is the second
   line of defence). The marker trusts that name's DNS: use it only for
   names your own resolver answers (mDNS, MagicDNS, the LAN's DNS).
3. **Connect**, first checked address that accepts (an IPv6 answer on a
   network without IPv6 must not hide a working IPv4), 10 s timeout.

TLS tunnels are relayed byte-for-byte both ways (no MITM: the proxy sees
hostnames, never content). Once established, a tunnel's client read timeout
gives way to an idle limit (`TUNNEL_IDLE_LIMIT`, 600 s): the tunnel closes
when neither side has sent anything for that long, so a silent tunnel cannot
hold its slots forever. The two directions share one last-traffic clock (a
download's silent upload side is not idleness), and a write stuck for the
whole limit closes it too. 600 s is twice the plain-HTTP upstream silence
below, so a tunnel never gives up sooner than a forwarded request would;
long-polls and streaming APIs (SSE and websocket keepalives, model streams'
pings) speak well within it. Like the proxy's other limits it is a constant,
not a setting: the proxy takes nothing but the rules over its wire.

Plain HTTP is one request per upstream connection (`Connection: close`),
body buffered whole first, the reply relayed as it arrives with up to 300 s
of upstream silence; the client connection closes after the reply, so a
pipelined follow-up for another host cannot reach that upstream unjudged.
Buffering is bounded twice: 8 MiB a request (`413` past it), and 128 MiB
across every connection at once (`503` past it, until a buffered body has
been sent on) --- so a flood of connections cannot exhaust memory either.
Plain-HTTP bodies are rare; model traffic goes through `CONNECT`, never
buffered. Chunked bodies take at most 100 trailer fields (`431` past it).
Writes on both sides time out after 300 s without progress: a client that
stops reading the reply, or an upstream that stops reading the body, does
not hold its slot forever.


## Judgement is application-side

The kernel bounds the sandbox to the proxy, but the host-axis match runs in
this process --- a bug in the matcher is a network-axis policy bypass, in a
way a file-axis bug is not (there the kernel judges every syscall).
Unavoidable while seatbelt cannot see hostnames. The DNS-rebinding pivot
guard lives on the same axis and shares the same trust.

Without MITM the proxy judges the `CONNECT` host, never what travels inside
the tunnel: a client can tunnel to an allowed host on a shared CDN and name
another site in its TLS SNI and `Host` (domain fronting). Most CDNs now
refuse mismatched names, but the rules cannot.


## Web reads reported (`report_unlisted`)

- **The line:** `report_unlisted` on the rules line (`rules_line_full`; read by `read_rules`) is honored only by the enforcing listener, which also starts when it is set with no allow rules.
- **The verdict:** `matcher::verdict` returns `Allow`, `Deny` or `Unlisted` (no rule names the host). `Server::gate` turns it into `Go`, `Refused`, `Reported` or `ReadCap`.
- **Reported:** only an `Unlisted` host, on port 443 or 80, with a non-empty host, on the tools listener with the setting on.
- **Hourly cap:** `Reads` is a sliding window of look-up times, 60 an hour. `gate` counts before any resolve, guard or connect, so a failed read still counts.
- **Over the cap:** `denied` with `read-cap` for the first refusal in a window and `read-cap-again` after. The name is not resolved.
- **Private addresses:** a literal private host is refused up front. A name resolving into private space is refused by the guard. Both counted.
- **Byte cap:** `SendCap` (4096) limits the client-to-server copy in `relay`. The bytes buffered behind the `CONNECT` head count first. When it cuts, both sockets close and `denied` with `send-cap` is reported.
- **Plain HTTP:** `reported_request_fits` checks the request before resolving, and the built wire request must still fit in 4096 bytes.
- **`--features`:** `main` prints `report-unlisted` and exits 0.


## The replies and tables are the spec

The address classification (`matcher.rs`) is fixed by its tables: `is_global` and the private networks listed there (the IANA special-purpose registries), the carrier-grade NAT range 100.64.0.0/10 where Tailscale addresses live, and IPv4-mapped IPv6 folded to its v4 answer. The error replies (`http.rs`) are fixed too: HTTP/1.0 status lines, the HTML error page, hosts quoted by `microprotocol_util::pyfmt::repr_str`. The model reads these bodies, so they stay as they are; changing a reply or a table is a behaviour change, made deliberately and documented here.


## The process lifecycle

`main` (lib.rs): no arguments but the info flags; it reads `FX_LOG_LEVEL` and `FX_LOG_AGENT` (`log_options`) and starts `microprotocol_log::init` (the log: functional-design's "Its log"; `emit` writes each report as a line, `log_ports` the listeners); the rules line is the first
thing read from stdin, and a line that is not a rules line of protocol 2
gets exit 2 and a reason on stderr before any `ready`; EOF before it is a
quiet exit. The `ready` line (ports, or a listener left out when it could
not bind) goes out before any report; a listener that failed is a
`"event": "fatal"` report right after. Reports flow up stdout, one JSON
object per enforcement event, for the harness's console. EOF on stdin is the
shutdown: `std::io::copy` into the sink unblocks, and the process ends ---
taking both ports with it (fail closed).

The proxy keeps no data of its own: it reads no config, state or cache file (the rules arrive on stdin, per session), so it keeps no data: always current. The installer asks every program `--check-data`, so the proxy answers it with a no-op (prints nothing, exits 0); there is nothing to migrate or fall back from.


## Layout

```
crates/microproxy/
  src/lib.rs      the process (main), the listeners, the gate, the relay
  src/matcher.rs  the judgement: rules, address classification, denial text
  src/http.rs     the little HTTP/1.x: heads, chunked bodies, replies
  src/main.rs     the bin: argv, then lib's main
  src/tests.rs    unit tests over the lib's internals
  tests/bin.rs    the fx-microproxy process: ready line, reports, stdin lifetime
  tests/remote_netproxy.rs  end to end: real requests through a serving proxy
```

The `microprotocol` crates (`microprotocol`, `-util`, `-sandbox`) are git dependencies on fx-microprotocol's repo, a sibling repo in fx-agents
(a `file://` URL), pinned to its `v8.14.0` tag (with `microprotocol-log`, for the log); `Cargo.lock` is
committed and records the tag's commit. The
harness does not check the proxy's version against its own, so this
workspace's version moves on its own; the compatibility check is the proxy
wire's protocol number (`microprotocol_sandbox::proxy_wire::PROXY_PROTOCOL`), which this
crate must keep in step --- a wire change is an fx-microprotocol change first.


## Building and testing it

```bash
cargo clippy --workspace --all-targets   # warnings are errors (.cargo/config.toml)
cargo nextest run --workspace --profile ci
cargo llvm-cov nextest --workspace --profile ci --summary-only --fail-under-lines=95
```

Most of the tests bind 127.0.0.1: `tests/bin.rs` runs the compiled
`fx-microproxy` binary and speaks its wire; `tests/remote_netproxy.rs` serves
a proxy in-process against local origins. The sandbox refuses a TCP bind, so those are the **outside** profile (named `outside_*`, or in `remote_netproxy.rs`) and the rest are the **inside** profile; `docs/testing.md` has the split and the list of tests that run outside the sandbox. The `.config/nextest.toml` `ci` profile bounds
every test (30 s period, killed after 4), so a hang is named, not awaited; both profiles inherit it.

The release gate is the shared global `release-gate` unsafe script (misk's); this repo's facts for it (coverage floor, which changes count as none, nextest arguments) are in `.microspace/release-gate.toml`. It has two modes:

- **`quick`** (the default; every daytime release): plain `cargo nextest run` (the `inside` profile in the plain call, the `outside` profile in the `-unsandboxed` twin) on the workspace packages changed since the last `v*` tag (committed, uncommitted and untracked; a changed root file such as `Cargo.toml` counts as every package; docs, markdown and `.microspace/` changes count as none), narrowed further by an optional nextest `filter` expression; with no package changed and no filter it runs no tests and says so. It names the packages and the tests it ran, and has no coverage floor
- **`full`** (only when arch sends the end-of-day regression run): `cargo llvm-cov nextest --workspace` with the coverage floor, as above
