//! The proxy's judgement: host/port matching over the rules chain, the
//! loopback/private classification, and the denial text.
//!
//! The classification tables below are the spec: a target is "private" when
//! it is not `is_global`, which also covers the carrier-grade NAT range
//! 100.64.0.0/10 where Tailscale addresses live.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use microprotocol_util::pyfmt::repr_str;
use microprotocol_sandbox::policy::SandboxRule;

const LOOPBACK_HOSTS: [&str; 3] = ["127.0.0.1", "localhost", "::1"];

/// an IP literal: IPv4 dotted quad or IPv6 (a `%zone`
/// suffix allowed), nothing else.
pub fn parse_ip(text: &str) -> Option<IpAddr> {
    if let Ok(v4) = text.parse::<Ipv4Addr>() {
        return Some(IpAddr::V4(v4));
    }
    let bare = text.split_once('%').map(|(addr, _)| addr).unwrap_or(text);
    bare.parse::<Ipv6Addr>().ok().map(IpAddr::V6)
}

fn in_v4(ip: Ipv4Addr, net: [u8; 4], prefix: u32) -> bool {
    let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
    (u32::from(ip) & mask) == (u32::from(Ipv4Addr::from(net)) & mask)
}

fn in_v6(ip: Ipv6Addr, net: Ipv6Addr, prefix: u32) -> bool {
    let mask = if prefix == 0 { 0 } else { u128::MAX << (128 - prefix) };
    (u128::from(ip) & mask) == (u128::from(net) & mask)
}

fn v6(text: &str) -> Ipv6Addr {
    text.parse().expect("static IPv6 network")
}

fn v4_is_private(ip: Ipv4Addr) -> bool {
    let nets: [([u8; 4], u32); 13] = [
        ([0, 0, 0, 0], 8), ([10, 0, 0, 0], 8), ([127, 0, 0, 0], 8), ([169, 254, 0, 0], 16),
        ([172, 16, 0, 0], 12), ([192, 0, 0, 0], 24), ([192, 0, 2, 0], 24), ([192, 168, 0, 0], 16),
        ([198, 18, 0, 0], 15), ([198, 51, 100, 0], 24), ([203, 0, 113, 0], 24), ([240, 0, 0, 0], 4),
        ([255, 255, 255, 255], 32),
    ];
    let exceptions: [([u8; 4], u32); 2] = [([192, 0, 0, 9], 32), ([192, 0, 0, 10], 32)];
    nets.iter().any(|(n, p)| in_v4(ip, *n, *p)) && !exceptions.iter().any(|(n, p)| in_v4(ip, *n, *p))
}

fn v4_is_global(ip: Ipv4Addr) -> bool {
    !in_v4(ip, [100, 64, 0, 0], 10) && !v4_is_private(ip)
}

fn v6_is_private(ip: Ipv6Addr) -> bool {
    let nets = [
        ("::1", 128), ("::", 128), ("::ffff:0:0", 96), ("64:ff9b:1::", 48), ("100::", 64),
        ("2001::", 23), ("2001:db8::", 32), ("2002::", 16), ("3fff::", 20), ("fc00::", 7), ("fe80::", 10),
    ];
    let exceptions = [("2001:1::1", 128), ("2001:1::2", 128), ("2001:3::", 32), ("2001:4:112::", 48),
                      ("2001:20::", 28), ("2001:30::", 28)];
    nets.iter().any(|(n, p)| in_v6(ip, v6(n), *p)) && !exceptions.iter().any(|(n, p)| in_v6(ip, v6(n), *p))
}

fn ipv4_mapped(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let s = ip.segments();
    (s[..5] == [0, 0, 0, 0, 0] && s[5] == 0xffff).then(|| Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8))
}

/// `ipaddress.ip_address(x).is_global`
pub fn is_global(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4_is_global(v4),
        IpAddr::V6(v6) => match ipv4_mapped(v6) {
            Some(v4) => v4_is_global(v4),
            None => !v6_is_private(v6),
        },
    }
}

pub fn is_multicast(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_multicast(),
        IpAddr::V6(v6) => v6.is_multicast(),
    }
}

/// the request itself names a loopback/private/unspecified target: localhost
/// or a non-global IP literal (0.0.0.0, 127.x, 10.x, 192.168.x, 100.64/10, ...)
pub fn names_private(host: &str) -> bool {
    let host = host.to_lowercase();
    let host = host.trim_end_matches('.');
    if LOOPBACK_HOSTS.contains(&host) {
        return true;
    }
    parse_ip(host).is_some_and(|ip| !is_global(ip))
}

/// localhost, any loopback literal (127.0.0.2 too) or the unspecified address
/// (0.0.0.0, ::), IPv4-mapped spellings included (::ffff:127.0.0.1) --- all of
/// which reach a server bound on 127.0.0.1
pub fn names_this_machine(host: &str) -> bool {
    let host = host.to_lowercase();
    let host = host.trim_end_matches('.');
    match parse_ip(host).map(|ip| ip.to_canonical()) {
        Some(ip) => ip.is_loopback() || ip.is_unspecified(),
        None => host == "localhost",
    }
}

fn host_matches(host: &str, pattern: &str) -> bool {
    pattern.is_empty()
        || pattern == "*"
        || pattern == host
        || (pattern.starts_with("*.") && host.ends_with(&format!(".{}", &pattern[2..])))
}

/// first-match-wins over the chain (network and * rules only); no match = deny.
/// a loopback/private target is allowed only by a rule naming that host
/// exactly; wildcard DENIES still match it.
#[cfg(test)]
pub fn network_allowed(rules: &[SandboxRule], host: &str, dst_port: Option<u16>) -> bool {
    first_match(rules, host, dst_port).is_some_and(|(rule, _)| rule.action == "allow")
}

/// what the chain says of a request: an allow, a deny, or nothing (no rule names it)
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verdict {
    Allow,
    Deny,
    Unlisted,
}

pub fn verdict(rules: &[SandboxRule], host: &str, dst_port: Option<u16>) -> Verdict {
    match first_match(rules, host, dst_port) {
        Some((rule, _)) if rule.action == "allow" => Verdict::Allow,
        Some(_) => Verdict::Deny,
        None => Verdict::Unlisted,
    }
}

/// the hostname may resolve into private space (LAN, link-local, 100.64/10,
/// ULA): the rule that decides it is an allow naming this host exactly and
/// carrying `private = true`. `private` on a wildcard rule is ignored, so the
/// DNS-rebinding guard stays on for every host no rule names exactly
pub fn private_resolution_allowed(rules: &[SandboxRule], host: &str, dst_port: Option<u16>) -> bool {
    first_match(rules, host, dst_port).is_some_and(|(rule, exact)| rule.action == "allow" && exact && rule.private)
}

/// the first network (or *) rule matching host and port, and whether it names
/// the host exactly; None = no match (deny)
fn first_match<'a>(rules: &'a [SandboxRule], host: &str, dst_port: Option<u16>) -> Option<(&'a SandboxRule, bool)> {
    let host = host.to_lowercase();
    let host = host.trim_end_matches('.');
    if host.is_empty() {
        return None;
    }
    let private = names_private(host);
    for rule in rules {
        if rule.op != "network" && rule.op != "*" {
            continue;
        }
        let pattern = rule.host.clone().unwrap_or_default().to_lowercase();
        let pattern = pattern.trim_end_matches('.');
        if pattern != "*" && !host_matches(host, pattern) {
            continue;
        }
        if rule.port.is_some() && rule.port != dst_port {
            continue;
        }
        let exact = pattern == host;
        if private && rule.action == "allow" && !exact {
            continue;
        }
        return Some((rule, exact));
    }
    None
}

/// a host the proxy will judge at all: printable ASCII only. a control
/// character could reach a console; a non-ASCII one lowers to a different
/// host than the resolver is given (the Kelvin sign lowers to 'k').
pub fn valid_host(host: &str) -> bool {
    host.bytes().all(|b| b.is_ascii_graphic())
}

pub fn is_ip_literal(host: &str) -> bool {
    parse_ip(host.trim_matches(|c| c == '[' || c == ']')).is_some()
}

/// the add-a-rule hint the model sees in the 403 body --- the same text the
/// activity feed's relay carries.
pub fn denial_reason(host: &str, denied_port: u16) -> String {
    denial_reason_in(host, denied_port, "sandbox", "[toolbox] rules")
}

/// [`denial_reason`] for the core listener: the harness's own rules, where
/// a host for the cores' traffic is added
pub fn core_denial_reason(host: &str, denied_port: u16) -> String {
    denial_reason_in(host, denied_port, "harness", "[harness] rules")
}

fn denial_reason_in(host: &str, denied_port: u16, rules_of: &str, section: &str) -> String {
    let labels: Vec<&str> = host.split('.').collect();
    let hint = if labels.len() > 1 && !is_ip_literal(host) {
        format!(" (or the subdomain wildcard \"*.{}.{}\" if appropriate)", labels[labels.len() - 2], labels[labels.len() - 1])
    } else {
        String::new()
    };
    format!("denied by the {rules_of} network rules: no allow matches {} port {denied_port} --- \
             add {{ action = \"allow\", op = \"network\", host = \"{host}\", port = {denied_port} }}{hint} \
             to a config.toml ({section})", repr_str(host))
}

/// a CONNECT target's (host, port text): `host:port`, or `[v6]:port` with the
/// brackets dropped --- a bare split at the first colon would cut an IPv6
/// literal mid-address.
pub fn connect_target(target: &str) -> (String, String) {
    if let Some(rest) = target.strip_prefix('[') {
        let (host, after) = rest.split_once(']').unwrap_or((rest, ""));
        return (host.to_string(), after.strip_prefix(':').unwrap_or(after).to_string());
    }
    if target.matches(':').count() == 1 {
        let (host, port) = target.rsplit_once(':').expect("one colon");
        return (host.to_string(), port.to_string());
    }
    (target.to_string(), String::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(action: &str, host: &str, port: Option<u16>) -> SandboxRule {
        SandboxRule::new(action, "network").with_host(host, port)
    }

    #[test]
    fn classification() {
        for private in ["127.0.0.1", "localhost", "10.1.2.3", "192.168.1.1", "100.64.0.1", "0.0.0.0", "::1", "fe80::1",
                        "169.254.1.1", "::ffff:127.0.0.1", "fd00::1", "LOCALHOST."] {
            assert!(names_private(private), "{private}");
        }
        for public in ["8.8.8.8", "example.com", "2606:4700::1111", "1.1.1.1"] {
            assert!(!names_private(public), "{public}");
        }
        assert!(names_this_machine("127.0.0.2"));
        assert!(names_this_machine("::"));
        assert!(!names_this_machine("10.0.0.1"));
    }

    #[test]
    fn matching() {
        let rules = vec![rule("deny", "*.bad.example", Some(8080)), rule("allow", "*.example.com", Some(443)),
                         rule("allow", "*", None)];
        assert!(network_allowed(&rules, "api.example.com", Some(443)));
        assert!(network_allowed(&rules, "anything.org", Some(80)));
        assert!(!network_allowed(&rules, "x.bad.example", Some(8080)));
        assert!(!network_allowed(&rules, "localhost", Some(80)), "wildcard allows pass over loopback");
        let exact = vec![rule("allow", "localhost", Some(8000))];
        assert!(network_allowed(&exact, "localhost", Some(8000)));
        assert!(!network_allowed(&exact, "localhost", Some(8001)));
        assert!(!network_allowed(&[], "example.com", Some(443)));
        let mut star = SandboxRule::new("allow", "*");
        star.source = "global".into();
        assert!(network_allowed(&[star.clone()], "example.com", Some(1)));
        assert!(!network_allowed(&[star], "127.0.0.1", Some(1)));
        let apex = vec![rule("allow", "*.example.com", None)];
        assert!(!network_allowed(&apex, "example.com", Some(443)));
    }

    #[test]
    fn reasons_and_targets() {
        assert_eq!(denial_reason("api.example.com", 443),
            "denied by the sandbox network rules: no allow matches 'api.example.com' port 443 --- add { action = \"allow\", \
             op = \"network\", host = \"api.example.com\", port = 443 } (or the subdomain wildcard \"*.example.com\" if \
             appropriate) to a config.toml ([toolbox] rules)");
        assert_eq!(denial_reason("127.0.0.1", 80),
            "denied by the sandbox network rules: no allow matches '127.0.0.1' port 80 --- add { action = \"allow\", \
             op = \"network\", host = \"127.0.0.1\", port = 80 } to a config.toml ([toolbox] rules)");
        assert_eq!(core_denial_reason("api.example.com", 443),
            "denied by the harness network rules: no allow matches 'api.example.com' port 443 --- add { action = \"allow\", \
             op = \"network\", host = \"api.example.com\", port = 443 } (or the subdomain wildcard \"*.example.com\" if \
             appropriate) to a config.toml ([harness] rules)");
        assert_eq!(connect_target("[::1]:443"), ("::1".into(), "443".into()));
        assert_eq!(connect_target("example.com:8443"), ("example.com".into(), "8443".into()));
        assert_eq!(connect_target("example.com"), ("example.com".into(), "".into()));
    }
}
