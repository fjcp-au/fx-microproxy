# Testing fx-microproxy


## Where the tests run

The suite is split in two by nextest profile (`.config/nextest.toml`; named in `.microspace/release-gate.toml` as `inside-profile` and `outside-profile`):

- **`inside`:** runs inside the sandbox, with no prompt: `release-gate` (plain)
- **`outside`:** runs outside the sandbox, on the host, behind the human's approval: `release-gate-unsandboxed`; GitHub Actions runs both profiles on a runner, which has no sandbox

The two profiles partition the suite: every test is in exactly one. The `release-gate` itself checks this on every run (a test in neither profile fails the call; a test in both warns).

Why a test runs outside the sandbox: it binds a TCP listener, and the sandbox refuses `bind` on TCP loopback ("Operation not permitted"). A proxy's listeners, and the origins it forwards to, are TCP by nature: the proxy serves `127.0.0.1:<port>` and dials `host:port`, so there is no Unix-socket form of these tests to move across without changing what is tested.


## The convention

- **Outside the sandbox:** every test in `crates/microproxy/tests/remote_netproxy.rs`, and every test named `outside_*` (in `src/tests.rs` and `tests/bin.rs`)
- **Inside the sandbox:** everything else
- **A new test** that binds a TCP listener, or runs the proxy (the compiled binary or `start`), is named `outside_...` or goes in `tests/remote_netproxy.rs`; one that does not goes anywhere else with any other name
- **The filters** are in `.config/nextest.toml`: outside is `binary(remote_netproxy) | test(/(^|::)outside_[^:]*$/)` (the function name starts `outside_`; a module of that name does not count), inside is `not (...)` of the same


## What each side holds

| Side    | Tests                                                                                                                                                                                         |
| ------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| inside  | the matcher and rules, address classification, resolver outcomes, `http.rs` (heads, chunking, replies), the report shape, the stdin handshake parsing, bind retry, `bin.rs`'s argument checks |
| outside | the rest, below                                                                                                                                                                               |


## Tests that run outside the sandbox, and why

- **`src/tests.rs`, the `outside_*` tests:** each serves a handler or the whole proxy on a loopback TCP port, with a TCP origin or client in the test:
  - `outside_denies_with_rule_hint`, `outside_forwards_plain_http_with_rebuilt_headers`, `outside_tunnels_connect`, `outside_refuses_recursion_and_bad_methods`, `outside_caps_body_and_connections`
  - `outside_proxy_*`, `outside_start_serves_on_the_port_it_returns`, `outside_hosts_outside_printable_ascii_are_refused_with_400`, `outside_http_request_head_errors`
  - `outside_handler_connect_*`, `outside_handler_forward_*`, `outside_handler_open_tunnel_follows_a_private_resolution`, `outside_handler_into_self_denies_the_proxies_own_port`
  - `outside_relay_*`, `outside_pipe_swallows_upstream_errors`, `outside_forwarded_writes_are_bounded`
  - `outside_dispatch_*`, `outside_a_tunnel_whose_relay_cannot_start_is_reported_as_a_warning`, `outside_server_bind_succeeds_after_a_denied_attempt`
  - web reads reported: `outside_an_unlisted_connect_is_refused_when_the_setting_is_off`, `outside_a_deny_rule_and_port_8443_*`, `outside_a_name_that_does_not_resolve_*`, `outside_past_the_cap_*`, `outside_a_reported_*`, `outside_a_pipelined_head_*`, `outside_an_allowed_host_has_no_byte_cap`, `outside_a_small_get_to_an_unlisted_host_*`; the gate, the hourly window, the byte cap, the request check and `--features` are inside tests
  - `outside_a_session_says_ready_first_and_ends_with_its_lifetime`, `outside_the_core_and_tools_listeners_each_judge_only_their_own_rules`, `outside_the_private_marker_opens_a_private_address_to_its_exact_host_on_the_core_listener`
- **`tests/bin.rs`, the `outside_*` tests:** run the compiled `fx-microproxy` binary, which binds its three TCP listeners (tools, core, open) and reports their ports on its ready line; the exercise is the listeners, the reports and the stdin lifetime. The two tests that stay inside the sandbox only check argument and rules-line refusals, before any bind
- **`tests/remote_netproxy.rs`:** every test: `start` end to end, with real requests through TCP listeners to TCP origins

To list what each profile holds: `cargo nextest list --workspace -P inside` and `-P outside`. To check the partition by hand: the two lists together equal `cargo nextest list --workspace`, and share no line.
