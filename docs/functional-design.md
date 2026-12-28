# fx-microproxy functional design

The technical side (the gate step by step, the listeners, the limits and the
process lifecycle) is in `docs/technical-design.md`. The test split is in
`docs/testing.md`. This document is what the proxy does for the people and
programs that use it.


## Purpose

- **The one way out:** the only network route out of a sandboxed tool is
  through the proxy, so every connection a tool makes is judged against the
  network rules.
- **Visible:** every enforcement event is reported to the harness console,
  allowed or denied, so nothing crosses unreported.
- **Simple rules:** a rule is a host and a port. The first match wins, and no
  match denies.
- **Fail closed:** when the proxy is not there, nothing gets out.


## Who uses it

- **fx-microharness:** starts one proxy per session, passes it the network
  rules, and shows its reports in the console.
- **Sandboxed tools and their children:** reach the network through the
  proxy's enforcing port, set in the `HTTPS_PROXY` family of variables.
- **The cores:** the harness's own traffic (the model providers) goes through
  the core listener, judged by the harness's network rules and not the tools'.
- **Unsandboxed children:** reach the network directly, as before, but
  through the open listener, so the proxy reports them, marked as unsandboxed.


## The rules

- **Where they are set:** the tools' rules are the `[toolbox]` network rules
  in the config files; the cores' rules are the `[harness] rules`.
- **Matching:** a host matches exactly, or as a `*.` subdomain wildcard,
  which never matches the apex (`*.example.com` does not match
  `example.com`).
- **Private addresses:** loopback, LAN, link-local, Tailscale's range and
  IPv6 unique-local addresses are refused, even for an allowed name whose
  DNS answers into them (the DNS-rebinding guard). The exception is an exact
  rule with `private = true`, which opens that one host, for example a NAS on
  the LAN: `{ action = "allow", op = "network", host = "nas.local", private = true }`.
- **The marker's limits:** it works only on an exact rule, and only for names
  the user's own DNS answers.


## What the user sees

- **Allowed:** the request goes through, and the report says so.
- **Denied (403):** the reply body names the rule to add, with the host and
  port. The message says whether it came from the sandbox's rules or the
  harness's.
- **Refused (400):** the request's host is not printable ASCII, or a header
  holds a bare CR or a NUL.
- **Too large (413):** a plain-HTTP request body is past 8 MiB.
- **Upstream failed (502):** the upstream could not be reached or failed.
- **Busy (503):** too many connections are open, or the buffers for plain-HTTP
  bodies are full. The request can be retried.
- **Warnings:** a thread that could not start, or a tunnel that could not
  relay. The session goes on; the report says why.
- **Fatal:** a listener could not bind. The ready line leaves that port out,
  and the report says which listener it was. If the enforcing listener is the
  one that fails, sandboxed tools get no proxy, so they cannot reach the
  network.


## The session

- **Start:** the proxy starts with the session and reads its rules from stdin.
  Its ports are chosen by the operating system, and the harness learns them
  from the ready line.
- **Stop:** the proxy stops when the session ends. Its ports go with it, so
  a later sandboxed command gets no proxy variables.
- **No data:** it keeps no config, state or cache, so there is nothing to
  migrate, and `--check-data` does nothing.
- **Arguments:** `--version` prints the version, and `--features` lists the
  optional features (`report-unlisted`). Nothing else is taken on the
  command line; the rules never go on argv, where other users could read them.


## Its log

- **Where:** `~/.local/state/fx-agents/logs/fx-microproxy/`, with `current.log` linking to the newest file; every line also goes to stderr.
- **The format, rotation and levels** are the suite's: see fx-microprotocol's `docs/logging.md`.
- **Level:** the harness's `FX_LOG_LEVEL` (trace, debug, info, warning, error or critical), else info. An unknown level is refused with exit 2.
- **Agent:** the harness's `FX_LOG_AGENT` (the agent's address, or its name) goes on every line.
- **At info:** start (with the version), each listener and its port, and stop.
- **At warning:** a denied request, or a connection it could not serve, with host and port.
- **At error:** a listener that could not start.
- **At debug:** each allowed request, with host and port.
- **Never logged:** request content, headers or rules.
- **A log it cannot open** is dropped; the proxy runs on.


## Web reads reported

- **What it is:** when the harness turns it on, a read of a host no rule names goes ahead on ports 443 and 80 and is reported.
- **Hourly cap:** 60 such hosts an hour. The rest are refused with `read-cap` and not resolved.
- **Byte cap:** at most 4096 bytes are sent to a reported host. Past that the connection is cut (`send-cap`).
- **Plain HTTP:** only a small GET or HEAD is allowed.
- **Allowed hosts:** unchanged, with no caps.


## Limits the user should know

- **Host and port only:** the proxy judges the host name and port of a
  connection, never the content. Tunnels are relayed unread (no MITM), so
  domain fronting through a shared CDN is not caught by the rules.
- **Idle tunnels:** a tunnel closes after 10 minutes with no traffic in
  either direction. Long-polls and streams that send keepalives are not cut.
- **Plain HTTP:** only the bodies of plain-HTTP requests are buffered, and
  each request gets its own upstream connection. Model traffic uses tunnels,
  so it is not buffered.


## Install and versions

- **Installed with the suite:** `fx-agents-install` puts the proxy on a machine
  from its release, beside the harness. A development build from a checkout
  goes in with `install-binaries`.
- **Its own version:** the proxy's version moves on its own. The harness does
  not check it. The compatibility check is the proxy wire's protocol number,
  which is 2 in this release.
- **Dependencies:** the wire and the rule types come from fx-microprotocol, so
  a change to the wire is made there first.
