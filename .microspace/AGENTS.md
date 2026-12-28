# Microspace-level instructions for AI agents

This microspace develops `fx-microproxy`: the network proxy of the 'fx-microharness' harness (MICA), in the gateway zone of fx-agents. fx-microharness spawns it once per session; it enforces the network half of the `[toolbox]` rules on host and port, for sandboxed tools, both cores and Claude Code, and reports what it denies and what unsandboxed commands reach.

fx-microharness is ALSO the agent harness used to do work in this microspace.

Keep the two uses clear: this repo builds one *part* of the harness (the proxy binary), and the work here is *done with* the harness (the installed `fx-microharness` from its last release, which spawns the installed `fx-microproxy`).

- The shared crates (`microprotocol`, `microprotocol-util`, `microprotocol-sandbox`) are git dependencies on fx-microprotocol's `file://` URL (see `Cargo.toml`), all pinned to one of its tags; this repo cannot build without that repo (fx-microprotocol's, a sibling repo in fx-agents) present with the tag
- The proxy's wire (`microprotocol_sandbox::proxy_wire`) and the rule types live in `microprotocol-sandbox`, so a change to the wire is a change in fx-microprotocol first; ask its agent (`mitp`) by macromail
- The proxy builds into `tmp/target/` (set in `.cargo/config.toml`); it is tested end to end by installing it (the shared global `install-binaries`, configured by `.microspace/install-binaries.toml`) and running the installed `fx-microharness`
- Where the tests run (`docs/testing.md`): most of the proxy's tests bind TCP listeners, which the sandbox refuses, so the suite is two nextest profiles that partition it, `inside` and `outside` (`.config/nextest.toml`; named in `.microspace/release-gate.toml`). A test that binds a TCP listener or runs the proxy is named `outside_*` or lives in `tests/remote_netproxy.rs`; that is the outside suite. Run `release-gate` (inside the sandbox, no prompt) before a release; run `release-gate-unsandboxed` (the outside suite, the human's approval) only for the tests that run outside the sandbox and the end-of-day full run
- The `release-gate` is the shared global unsafe script, configured by `.microspace/release-gate.toml`; it has two modes: daytime releases use `quick` (the default: nextest on the packages changed since the last tag, plus an optional `filter` for the targeted tests); `full` (the whole suite with the coverage floor) only when arch sends the end-of-day regression run
- `$/.cargo/` and `$/.config/` are read-only to agents: a sandboxed edit there could add a rustc wrapper or test runner that runs on the host at the next release gate. Draft a change to either in `tmp/` and ask the human to copy it in
- Release facts (the shared `ship` and `get-latest` skills in fx-microskills use these):
  - the version lives in `$/Cargo.toml` `[workspace.package] version`, inherited by every crate; run `cargo build --workspace` after a bump so `Cargo.lock` follows
  - lint: `cargo clippy --workspace --all-targets` (warnings are errors via `.cargo/config.toml`)
  - tests: `release-gate` (inside suite, `quick` by default); `release-gate-unsandboxed` runs the outside suite, which binds TCP listeners (`outside_*`, `tests/remote_netproxy.rs`)
  - the release asset is `fx-microproxy-X.Y.Z-aarch64-apple-darwin.tar.gz`, holding only `./fx-microproxy`, built with `cargo build --release --locked` (binary at `tmp/target/release/fx-microproxy`)
  - build it with `COPYFILE_DISABLE=1 tar --no-mac-metadata -czf tmp/release/X.Y.Z/<asset> -C tmp/stage/X.Y.Z .`, and check the listing shows no `._*` files
  - `publish-release` takes `assets = "tmp/release/X.Y.Z"`; `install-release` installs into `~/.cargo/bin/`, beside the fx-microharness binaries
  - `install-binaries` is for development builds only, never a release
  - a running fx-microharness session keeps its already-spawned proxy until it restarts
  - the shared crates are git dependencies on fx-microprotocol at a tag: after a pull, a `microprotocol` mismatch means that checkout needs updating (tell the human)
  - no GitHub CI: every gate runs locally
- The session-proxy design (its lifecycle in the harness) is documented in the fx-microharness repo (`docs/core-design.md`, "The session proxy"); the wire specs (the proxy wire, the core protocol, the segment format) are in fx-microprotocol's `docs/`. Read either outside this microspace only with the human's say-so
