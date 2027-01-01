//! Why an event was denied, for the run it belongs to
//! (docs/design/denial-reasons.md §4).
//!
//! The run and its agent share a uid, so a [`Denial`] holds only what the
//! agent may know: its own action, its profile, and the limit of the one rule
//! that stopped it. Everything else stays in the audit log.

use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use rk_agentd::denials::{Denial, Reason};
use rk_audit::ocsf;
use rk_ebpf_common::{rk_event_type, rk_exec_flag, rk_file_event_flag, RK_RULE_HEARTBEAT};

use crate::decoder::{Event, Payload, Strings};
use crate::policy::AuditContext;

/// The denial in an event whose verdict is deny, or `None` when the agent is
/// not told: self-protection decisions would be feedback for an attack on the
/// sensor.
pub fn from_event(
    event: &Event<'_>,
    context: &AuditContext,
    profile: &str,
    time: i64,
) -> Option<Denial> {
    let hdr = &event.hdr;
    let mut access = Vec::new();
    let (action, target) = match &event.payload {
        Payload::Net { body } => (
            if u32::from(hdr.type_) == rk_event_type::RK_EV_SENDMSG {
                "send"
            } else {
                "connect"
            },
            format!(
                "{}/{}",
                SocketAddr::new(address(body.daddr_v6), body.dport),
                protocol(body.protocol)
            ),
        ),
        Payload::Sock { body } => (
            "socket",
            format!(
                "{} {} protocol {}",
                family(body.family),
                socket_type(body.type_),
                body.protocol
            ),
        ),
        Payload::Tun { body } => ("tun", ocsf::tun_op(body.op).0.to_string()),
        Payload::Exec { strings, .. } => ("exec", first(strings)),
        Payload::FileDeny { body, strings } => {
            access = ocsf::file_access_names(body.access)
                .into_iter()
                .map(str::to_string)
                .collect();
            ("file", first(strings))
        }
        Payload::File { .. } | Payload::Tamper { .. } | Payload::Raw { .. } => return None,
    };
    let (reason, boundary) = reason(event, context);
    Some(Denial {
        time,
        pid: hdr.tgid,
        action: action.to_string(),
        target,
        access,
        profile: profile.to_string(),
        reason,
        rule_id: hdr.rule_id,
        policy_gen: hdr.policy_gen,
        boundary,
    })
}

/// Rule id 0 covers several cases; the event's kind and flags tell them apart.
fn reason(event: &Event<'_>, context: &AuditContext) -> (Reason, Option<String>) {
    let hdr = &event.hdr;
    // Generation 0: the cgroup is bound, but its profile entry was missing.
    if hdr.rule_id == RK_RULE_HEARTBEAT || hdr.policy_gen == 0 {
        return (Reason::FailClosed, None);
    }
    let plain = match &event.payload {
        Payload::Sock { .. } | Payload::Tun { .. } => Reason::RawSocket,
        Payload::Exec { body, .. } if body.flags & rk_exec_flag::RK_EXEC_UNLINKED != 0 => {
            Reason::UnlinkedExecutable
        }
        Payload::FileDeny { body, .. }
            if u32::from(body.flags) & rk_file_event_flag::RK_FILE_EV_DEPTH_EXCEEDED != 0 =>
        {
            Reason::PathTooDeep
        }
        _ if hdr.rule_id == 0 => Reason::NotAllowed,
        _ => {
            return match context.rule(hdr.policy_gen, hdr.rule_id) {
                Some(rule) if rule.denies.is_some() => (Reason::DenyRule, rule.denies.clone()),
                // An allow rule can only deny a change to what it allows.
                Some(_) => (Reason::ProtectedExecutable, None),
                // That policy is no longer known, so neither is its rule.
                None => (Reason::DenyRule, None),
            };
        }
    };
    (plain, None)
}

fn first(strings: &Strings<'_>) -> String {
    let mut strings = *strings;
    String::from_utf8_lossy(strings.next().unwrap_or_default()).into_owned()
}

/// IPv4 destinations arrive IPv4-mapped.
fn address(addr: [u8; 16]) -> IpAddr {
    IpAddr::V6(Ipv6Addr::from(addr)).to_canonical()
}

fn protocol(number: u8) -> String {
    match i32::from(number) {
        libc::IPPROTO_TCP => "tcp".into(),
        libc::IPPROTO_UDP => "udp".into(),
        other => other.to_string(),
    }
}

fn family(number: u16) -> String {
    match i32::from(number) {
        libc::AF_INET => "AF_INET".into(),
        libc::AF_INET6 => "AF_INET6".into(),
        libc::AF_PACKET => "AF_PACKET".into(),
        other => format!("AF_{other}"),
    }
}

fn socket_type(number: u32) -> String {
    match i32::try_from(number) {
        Ok(libc::SOCK_STREAM) => "SOCK_STREAM".into(),
        Ok(libc::SOCK_DGRAM) => "SOCK_DGRAM".into(),
        Ok(libc::SOCK_RAW) => "SOCK_RAW".into(),
        Ok(libc::SOCK_SEQPACKET) => "SOCK_SEQPACKET".into(),
        _ => format!("SOCK_{number}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decoder::decode;
    use crate::policy::tests::audit_context_of;
    use bytemuck::Zeroable as _;
    use rk_ebpf_common::{
        rk_hdr, rk_payload_exec, rk_payload_file_deny, rk_payload_net, rk_payload_sock,
        rk_payload_tamper, rk_payload_tun, rk_verdict, RK_ABI_VERSION,
    };
    use rk_policy::net::{self, Policy, ProfileIds};

    const POLICY: &str = r#"
[profiles.agent]
mode = "enforce"
[[profiles.agent.network.allow]]
cidr = "192.0.2.77/32"
[[profiles.agent.network.deny]]
cidr = "10.99.0.0/16"
[profiles.agent.exec]
allow = ["/usr/bin/secret-tool"]
[[profiles.agent.files.deny]]
path = "/srv/keys"
subtree = true
access = ["read"]
"#;

    fn parsed(text: &str) -> Policy {
        net::parse(text, &mut ProfileIds::default()).unwrap()
    }

    /// The id of the rule whose origin ends like this.
    fn id(policy: &Policy, origin: &str) -> u32 {
        let found = policy.origins.iter().find(|o| o.origin.ends_with(origin));
        found.unwrap_or_else(|| panic!("no rule {origin}")).id
    }

    struct Sent {
        kind: u32,
        rule_id: u32,
        generation: u64,
        payload: Vec<u8>,
    }

    fn denial(sent: &Sent, context: &AuditContext) -> Option<Denial> {
        let hdr = rk_hdr {
            policy_gen: sent.generation,
            tgid: 207,
            type_: sent.kind as u16,
            verdict: rk_verdict::RK_VERDICT_DENY as u8,
            abi: RK_ABI_VERSION as u8,
            rule_id: sent.rule_id,
            ..rk_hdr::zeroed()
        };
        let mut record = bytemuck::bytes_of(&hdr).to_vec();
        record.extend((sent.payload.len() as u32).to_ne_bytes());
        record.extend([0; 4]);
        record.extend(&sent.payload);
        from_event(&decode(&record).unwrap(), context, "agent", 5)
    }

    fn string(mut body: Vec<u8>, s: &str) -> Vec<u8> {
        body.extend((s.len() as u16).to_ne_bytes());
        body.extend(s.as_bytes());
        body
    }

    fn connect(rule_id: u32, generation: u64) -> Sent {
        let mut body = rk_payload_net::zeroed();
        body.daddr_v6 = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 99, 0, 1];
        body.dport = 443;
        body.protocol = 6;
        Sent {
            kind: rk_event_type::RK_EV_NET_CONNECT,
            rule_id,
            generation,
            payload: bytemuck::bytes_of(&body).to_vec(),
        }
    }

    fn exec(flags: u32) -> Sent {
        let body = rk_payload_exec {
            flags: flags | rk_exec_flag::RK_EXEC_DECISION,
            str_count: 1,
            ..rk_payload_exec::zeroed()
        };
        Sent {
            kind: rk_event_type::RK_EV_EXEC,
            rule_id: 0,
            generation: 1,
            payload: string(bytemuck::bytes_of(&body).to_vec(), "/usr/bin/true"),
        }
    }

    fn file(rule_id: u32, access: u32, flags: u32) -> Sent {
        let body = rk_payload_file_deny {
            access,
            flags: flags as u8,
            hook: 1,
            str_count: 1,
            ..rk_payload_file_deny::zeroed()
        };
        Sent {
            kind: rk_event_type::RK_EV_FILE_DENY,
            rule_id,
            generation: 1,
            payload: string(bytemuck::bytes_of(&body).to_vec(), "id_ed25519"),
        }
    }

    fn all_kinds(policy: &Policy) -> Vec<(Sent, &'static str, &'static str, Reason)> {
        let sock = rk_payload_sock {
            family: 2,
            type_: 3,
            protocol: 1,
            ..rk_payload_sock::zeroed()
        };
        let tun = rk_payload_tun {
            op: 1,
            ..rk_payload_tun::zeroed()
        };
        let simple = |kind, payload: &[u8]| Sent {
            kind,
            rule_id: 0,
            generation: 1,
            payload: payload.to_vec(),
        };
        let to = "10.99.0.1:443/tcp";
        vec![
            (
                connect(id(policy, "10.99.0.0/16"), 1),
                "connect",
                to,
                Reason::DenyRule,
            ),
            (connect(0, 1), "connect", to, Reason::NotAllowed),
            (
                connect(RK_RULE_HEARTBEAT, 1),
                "connect",
                to,
                Reason::FailClosed,
            ),
            (connect(0, 0), "connect", to, Reason::FailClosed),
            (exec(0), "exec", "/usr/bin/true", Reason::NotAllowed),
            (
                exec(rk_exec_flag::RK_EXEC_UNLINKED),
                "exec",
                "/usr/bin/true",
                Reason::UnlinkedExecutable,
            ),
            (
                file(id(policy, "/srv/keys"), 1, 0),
                "file",
                "id_ed25519",
                Reason::DenyRule,
            ),
            (
                file(id(policy, "/usr/bin/secret-tool"), 2, 0),
                "file",
                "id_ed25519",
                Reason::ProtectedExecutable,
            ),
            (
                file(0, 1, rk_file_event_flag::RK_FILE_EV_DEPTH_EXCEEDED),
                "file",
                "id_ed25519",
                Reason::PathTooDeep,
            ),
            (
                simple(rk_event_type::RK_EV_SOCK_CREATE, bytemuck::bytes_of(&sock)),
                "socket",
                "AF_INET SOCK_RAW protocol 1",
                Reason::RawSocket,
            ),
            (
                simple(rk_event_type::RK_EV_TUN, bytemuck::bytes_of(&tun)),
                "tun",
                "create",
                Reason::RawSocket,
            ),
        ]
    }

    #[test]
    fn denial_reason_for_every_kind() {
        let policy = parsed(POLICY);
        let context = audit_context_of(&[(1, &policy)]);
        for (sent, action, target, reason) in all_kinds(&policy) {
            let d = denial(&sent, &context).unwrap();
            assert_eq!((d.action.as_str(), d.target.as_str()), (action, target));
            assert_eq!(d.reason, reason, "{d:?}");
            let boundary = match (action, reason) {
                ("connect", Reason::DenyRule) => Some("10.99.0.0/16"),
                ("file", Reason::DenyRule) => Some("/srv/keys"),
                _ => None,
            };
            assert_eq!(d.boundary.as_deref(), boundary, "{d:?}");
            let access: &[&str] = match (action, reason) {
                ("file", Reason::ProtectedExecutable) => &["write"],
                ("file", _) => &["read"],
                _ => &[],
            };
            assert_eq!(d.access, access);
            assert_eq!((d.pid, d.time, d.rule_id), (207, 5, sent.rule_id));
        }

        // Self-protection decisions stay in the audit log.
        let tamper = Sent {
            kind: rk_event_type::RK_EV_TAMPER,
            rule_id: 0,
            generation: 1,
            payload: bytemuck::bytes_of(&rk_payload_tamper::zeroed()).to_vec(),
        };
        assert_eq!(denial(&tamper, &context), None);
    }

    /// What is allowed, and where a rule is in the policy, stays with the
    /// operator.
    #[test]
    fn denial_omits_policy_details() {
        let policy = parsed(POLICY);
        let context = audit_context_of(&[(1, &policy)]);
        for (sent, ..) in all_kinds(&policy) {
            let line = serde_json::to_string(&denial(&sent, &context).unwrap()).unwrap();
            for secret in ["192.0.2.77", "secret-tool", "deny[", "allow"] {
                let line = line.replace("not_allowed", "");
                assert!(!line.contains(secret), "{secret} in {line}");
            }
        }
    }

    /// Rule ids are numbered anew by every apply. A late event shows the
    /// boundary of its own policy's rule, and none once that is forgotten.
    #[test]
    fn denial_of_old_generation_has_no_boundary() {
        let old = parsed(POLICY);
        let new = parsed(&format!("[profiles.admin]\nmode = \"enforce\"\n{POLICY}"));
        let rule = id(&old, "10.99.0.0/16");
        let named_by = |policies: &[(u64, &Policy)]| {
            let d = denial(&connect(rule, 1), &audit_context_of(policies)).unwrap();
            assert_eq!(d.reason, Reason::DenyRule);
            d.boundary
        };
        assert_eq!(named_by(&[(1, &old), (2, &new)]).unwrap(), "10.99.0.0/16");
        assert_eq!(named_by(&[(1, &old), (2, &new), (3, &new)]), None);
    }
}
