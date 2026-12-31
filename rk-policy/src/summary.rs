//! A readable summary of what a profile allows and denies, for `rk status
//! --policy`.
//!
//! Field names and values are the ones a policy file uses (docs/policy.md), so
//! a reader needs no second vocabulary. Built-in lists appear as the rules
//! they expand to, because those are what is enforced.

use serde::{Deserialize, Serialize};

use crate::net::{
    access_names, cidr_text, proto_names, Action, ExecPathKind, ExecPolicy, FileRule, Mode,
    PortRange, Profile, Rule,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileSummary {
    pub name: String,
    pub mode: Mode,
    pub network: NetworkSummary,
    /// `None`: the profile has no `exec` section, so every exec is allowed.
    pub exec: Option<ExecSummary>,
    pub files: FilesSummary,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkSummary {
    /// Verdict when no rule matches. Deny rules win over allow rules.
    pub default: Action,
    pub deny_raw_sockets: bool,
    pub allow: Vec<NetworkRule>,
    pub deny: Vec<NetworkRule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkRule {
    pub cidr: String,
    /// `["*"]` for every port.
    pub ports: Vec<String>,
    /// `["any"]` for every protocol.
    pub proto: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecSummary {
    /// Verdict for an executable that is not listed.
    pub default: Action,
    pub allow_unlinked: bool,
    pub allow: Vec<String>,
    pub allow_dirs: Vec<String>,
}

/// File rules only ever deny: a path that is not listed is not restricted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilesSummary {
    /// Allow-listed executables cannot be changed or replaced.
    pub protect_exec_allowlist: bool,
    pub deny: Vec<FileDeny>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDeny {
    pub path: String,
    pub subtree: bool,
    pub access: Vec<String>,
    /// From a built-in list: not enforced if the path was missing when the
    /// policy was applied.
    pub optional: bool,
}

fn owned(names: Vec<&str>) -> Vec<String> {
    names.into_iter().map(str::to_string).collect()
}

impl From<&Rule> for NetworkRule {
    fn from(r: &Rule) -> Self {
        NetworkRule {
            cidr: cidr_text(r.net),
            ports: if r.ports.contains(&PortRange::ALL) {
                vec!["*".to_string()]
            } else {
                r.ports.iter().map(PortRange::to_string).collect()
            },
            proto: owned(proto_names(r.proto)),
        }
    }
}

impl From<&ExecPolicy> for ExecSummary {
    fn from(e: &ExecPolicy) -> Self {
        let paths = |kind: ExecPathKind| {
            e.allow
                .iter()
                .filter(|a| a.kind == kind)
                .map(|a| a.path.clone())
                .collect()
        };
        ExecSummary {
            default: e.default,
            allow_unlinked: e.allow_unlinked,
            allow: paths(ExecPathKind::File),
            allow_dirs: paths(ExecPathKind::Dir),
        }
    }
}

impl From<&FileRule> for FileDeny {
    fn from(f: &FileRule) -> Self {
        FileDeny {
            path: f.path.clone(),
            subtree: f.subtree,
            access: owned(access_names(f.deny_mask)),
            optional: f.optional,
        }
    }
}

impl From<&Profile> for ProfileSummary {
    fn from(p: &Profile) -> Self {
        let rules = |action: Action| {
            p.rules
                .iter()
                .filter(|r| r.action == action)
                .map(NetworkRule::from)
                .collect()
        };
        ProfileSummary {
            name: p.name.clone(),
            mode: p.mode,
            network: NetworkSummary {
                default: p.net_default,
                deny_raw_sockets: p.deny_raw_sockets,
                allow: rules(Action::Allow),
                deny: rules(Action::Deny),
            },
            exec: p.exec.as_ref().map(ExecSummary::from),
            files: FilesSummary {
                protect_exec_allowlist: p.files.protect_exec_allowlist,
                deny: p.files.rules.iter().map(FileDeny::from).collect(),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::{parse, ProfileIds};

    fn summary(text: &str) -> ProfileSummary {
        let policy = parse(text, &mut ProfileIds::default()).unwrap();
        ProfileSummary::from(&policy.profiles[0])
    }

    /// Everything a profile can say comes back in the words of the policy
    /// file, IPv4 included (it is stored as IPv4-mapped IPv6).
    #[test]
    fn summary_uses_the_policy_file_vocabulary() {
        let s = summary(
            r#"
            [profiles.agent]
            mode = "enforce"
            network.default = "deny"
            network.include = []
            network.nat64_equivalence = false
            exec.allow = ["/usr/bin/git"]
            exec.allow_dirs = ["/usr/lib/git-core"]
            files.include = []

            [[profiles.agent.network.allow]]
            cidr = "10.20.0.0/16"
            ports = ["443", "8000-8100"]
            proto = ["tcp"]

            [[profiles.agent.network.allow]]
            cidr = "2001:db8::/32"

            [[profiles.agent.network.deny]]
            cidr = "10.20.5.0/24"
            proto = ["tcp", "udp"]

            [[profiles.agent.files.deny]]
            path = "/home/agent/.ssh"
            subtree = true
            access = ["read", "write"]
            "#,
        );
        assert_eq!(
            serde_json::to_value(&s).unwrap(),
            serde_json::json!({
                "name": "agent",
                "mode": "enforce",
                "network": {
                    "default": "deny",
                    "deny_raw_sockets": true,
                    "allow": [
                        {"cidr": "10.20.0.0/16", "ports": ["443", "8000-8100"], "proto": ["tcp"]},
                        {"cidr": "2001:db8::/32", "ports": ["*"], "proto": ["any"]},
                    ],
                    "deny": [
                        {"cidr": "10.20.5.0/24", "ports": ["*"], "proto": ["tcp", "udp"]},
                    ],
                },
                "exec": {
                    "default": "deny",
                    "allow_unlinked": false,
                    "allow": ["/usr/bin/git"],
                    "allow_dirs": ["/usr/lib/git-core"],
                },
                "files": {
                    "protect_exec_allowlist": true,
                    "deny": [{
                        "path": "/home/agent/.ssh",
                        "subtree": true,
                        "access": ["read", "write"],
                        "optional": false,
                    }],
                },
            })
        );
    }

    /// A profile that only sets its mode still denies the built-in lists, and
    /// restricts no executable. Both must be visible.
    #[test]
    fn summary_shows_built_in_rules_and_a_missing_exec_section() {
        let s = summary("[profiles.agent]\nmode = \"audit\"\n");
        assert_eq!(s.mode, Mode::Audit);
        assert_eq!(s.exec, None);
        assert!(s.network.allow.is_empty());
        let denied: Vec<&str> = s.network.deny.iter().map(|r| r.cidr.as_str()).collect();
        assert!(denied.contains(&"169.254.169.254/32"), "{denied:?}");
        assert!(denied.contains(&"64:ff9b::a9fe:a9fe/128"), "{denied:?}");
        let shadow = s.files.deny.iter().find(|f| f.path == "/etc/shadow");
        assert!(shadow.unwrap().optional);
    }

    /// Reading the summary's addresses back gives the rules that are enforced.
    #[test]
    fn summary_addresses_parse_back_to_the_same_rules() {
        for cidr in [
            "0.0.0.0/0",
            "::/0",
            "192.0.2.1/32",
            "::fffe:0:0/95",
            "fd00::/8",
        ] {
            let net = crate::net::parse_cidr(cidr).unwrap();
            assert_eq!(crate::net::parse_cidr(&cidr_text(net)).unwrap(), net);
        }
    }
}
