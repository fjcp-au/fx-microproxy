# fx-microproxy

<img src="docs/images/logo.svg" alt="microgateway logo" width="128">

The **session proxy** of fx-microharness (MICA): `fx-microproxy`, the only
network way out of a sandboxed tool's seatbelt, and the enforcement surface
for the network half of the `[toolbox]` rules --- host and port,
first-match-wins, deny on no match.

fx-microharness spawns one proxy per session, at session start, as a sibling
of the toolbox (not its child, so a toolbox crash cannot cut off a core's
model traffic). It gets the session's network rules on its stdin, then serves
listeners on `127.0.0.1` until the session ends:

- **the enforcing listener** --- for sandboxed children, which the seatbelt
  confines to it (seatbelt cannot scope rules by host, but `localhost:PORT`
  compiles and enforces). HTTP `CONNECT` for TLS tunnels, absolute-form
  forwarding for plain HTTP. No MITM: the proxy sees hostnames, never
  content. Bound only when the chain could allow network traffic.
- **the core listener** --- for the harness's own traffic (the cores' model providers). It applies only the line's `core_rules` (the harness's `[harness] rules`), never the tools' `rules`, and the tools listener never sees `core_rules`. It exists only when `core_rules` is non-empty (all-deny ones included, so a harness never falls back to the tools' port); `ready` then carries `core_port`. Its reports carry `"listener": "core"`, and its denials say they come from the harness network rules. A failed bind is a `fatal` report with `"listener": "core"`.

- **the open listener** --- for the session's unsandboxed children, which
  could reach the network directly anyway. No rules; every request is
  reported and marked `"unsandboxed": true`, so nothing crosses unreported.

An allowed hostname that resolves into private space (loopback, LAN, link-local, Tailscale's 100.64/10, ULA) is refused as a DNS-rebinding pivot, unless the rule allowing it names that host exactly and carries `private = true`: `{ action = "allow", op = "network", host = "nas.local", private = true }`. The marker is ignored on a wildcard rule. Private IP literals and `localhost` need only an exact rule. `docs/technical-design.md` (the gate, step 2) has the details.

The wire (`microprotocol_sandbox::proxy_wire`, protocol 2) and
the rule types live in `microprotocol-sandbox`, a git dependency on fx-microprotocol
(a sibling repo in fx-agents), pinned to a release tag (see `Cargo.toml`).

**Web reads reported:** with `"report_unlisted":true` on the rules line, the enforcing listener lets a read of a host no rule names go ahead on ports 443 and 80, and reports it as `reported`.

- **Allow and deny rules:** an allowed host goes ahead with no caps, and a deny rule or any other port is refused as before.
- **Hourly cap:** every look-up of an unlisted host counts towards 60 an hour, before the name is resolved. Past it the read is refused as `denied` with reason `read-cap` (the first in the window) or `read-cap-again`, and the name is never resolved.
- **Byte cap:** a reported tunnel forwards at most 4096 bytes client to server, the ClientHello and any pipelined bytes included. Then the connection is cut and `denied` is reported with reason `send-cap`.
- **Plain HTTP:** a reported request must be a GET or HEAD with no body, no `Upgrade` or `Transfer-Encoding`, a URL of at most 1024 characters and a head within 4096 bytes. Otherwise it is refused with a 403 and `send-cap`.
- **Private addresses:** the private-address guard stays on, and a refused one still counts as a read.
- **`--features`:** prints one feature per line (`report-unlisted`), so the harness can tell whether this proxy has it.

```
spawn         fx-microproxy      no arguments
mica → proxy  {"type":"rules","protocol":2,"rules":[…],"core_rules":[…]}    its stdin's first and only line (core_rules optional)
proxy → mica  {"type":"ready","protocol":2,"port":P,"open_port":O,"core_port":C}    first line (core_port only with core_rules)
proxy → mica  {"type":"report","report":{…}}    one per enforcement event
mica → proxy  (nothing more)      EOF on its stdin is the shutdown
```

The rules go on stdin, never argv (`ps` is world-readable). The harness
passes the enforcing port to every sandboxed spawn as `HTTPS_PROXY`-family
variables; a proxy that dies with the session takes its ports with it, and
later spawns get none --- fail closed.

## Layout

The shared crates (`microprotocol`, `microprotocol-util`, `microprotocol-sandbox`) live in fx-microprotocol (a sibling repo in fx-agents) and are git dependencies on a release tag of that repo (see `Cargo.toml`; the URL is `file://`, which CI rewrites to the public repo), so a local build needs that repo present in
the fx-agents tree, with the tag:

```
fx-agents/
  fx-microprotocol/         the shared crates (microprotocol, microprotocol-testkit)
  fx-microharness/          the harness
  fx-microloop/             the micro core
  fx-microclaude/           the claude core
  fx-microtoolbox/          the toolbox
  fx-nanomcp/               the MCP relay for Claude Code
  fx-microproxy/            this repo
```

The proxy builds into `tmp/target/` (set in `.cargo/config.toml`): `tmp/` is gitignored, so make it first (`mkdir -p tmp`):
a sandboxed first build then works and
`cargo clean` leaves `tmp/` in place. `xcrun`'s cache goes in `tmp/xcrun_db` (`[env]` in `.cargo/config.toml`), so sandboxed builds don't warn `couldn't create cache file`. It is tested end to end by installing
it (the shared global `install-binaries`, configured by `.microspace/install-binaries.toml`) and running the installed
`fx-microharness`.

## Install

There is no install-from-git: the `microprotocol` crates are `file://` git dependencies, so
`cargo install --git` of this repo cannot work. Install from a checkout of
this repo within an fx-agents tree that has fx-microprotocol beside it --- the
shared global `install-binaries` reported script (configured by `.microspace/install-binaries.toml`), which puts `fx-microproxy` in `~/.cargo/bin/`
beside the harness binaries.

Every release also publishes its built binary on its GitHub release, as `fx-microproxy-<version>-aarch64-apple-darwin.tar.gz` (with `SHA256SUMS`), so `fx-agents-install` can put the proxy on a machine without the source. A release is: test, commit, tag, push, publish (`publish-release`), install (`install-release`, which installs the published release with `fx-agents-install`, so what's installed is exactly what's published); the shared `ship` skill has the steps, and `.microspace/AGENTS.md` this repo's release facts. `install-binaries` is for development builds only, never for a release.

The harness's own `install-binaries` installs the proxy **from this
checkout**, so a release of fx-microharness ships whatever is checked out
here. That makes this repo's `install-binaries` the way to test a change
before the harness ships it: install from here, restart a session, try it.

## Build and test

```bash
cargo clippy --workspace --all-targets   # warnings are errors (.cargo/config.toml)
cargo nextest run --workspace --profile ci
```

The tests that bind loopback ports (a local origin, the serving proxy) cannot run inside the sandbox, so the suite is two nextest profiles: `inside` (inside the sandbox, no prompt) and `outside` (outside the sandbox, with the human's approval, `release-gate-unsandboxed`); GitHub Actions runs both, started by hand (`.github/workflows/ci.yml`). `docs/testing.md` lists the tests that run outside and why; `docs/technical-design.md`
has the rest. The release gate is the shared global `release-gate` unsafe script, configured by `.microspace/release-gate.toml`; it has a `quick` mode (the default,
for daytime releases: nextest on the packages changed since the last release
tag, with an optional filter) and a `full` mode (`cargo llvm-cov nextest`, a
line coverage floor), used only for the end-of-day regression run.

## Documentation

- [Functional design](docs/functional-design.md): what the proxy does, for the people and programs that use it
- [Technical design](docs/technical-design.md): the listeners, the gate, the limits and the process lifecycle
- [Testing](docs/testing.md): where the tests run, and why some run outside the sandbox
