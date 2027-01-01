//! Kernel network policy (Phase 2): TOML policy file → validated IR → compiled
//! map contents for `rk_profiles`, `rk_net_deny` and `rk_net_allow`.
//!
//! [`evaluate`] is the reference semantics, written as a plain linear scan.
//! [`Compiled::lookup`] simulates the kernel's longest-prefix lookup over the
//! compiled entries. Property tests check that the two always agree. This crate
//! has no BPF dependency; `rk-sensor` writes the compiled entries into the maps.
//!
//! See `docs/design/phase-2.md` and `docs/policy.md`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};

/// Maximum number of profiles (`RK_MAX_PROFILES` in rk_abi.h).
pub const MAX_PROFILES: u32 = 1024;
/// Maximum port/protocol ranges per compiled prefix (`RK_NET_MAX_RANGES`).
pub const MAX_RANGES: usize = 8;

/// Protocol bits (`enum rk_proto_bit`).
pub const PROTO_TCP: u8 = 1;
pub const PROTO_UDP: u8 = 2;
pub const PROTO_OTHER: u8 = 4;
pub const PROTO_ANY: u8 = PROTO_TCP | PROTO_UDP | PROTO_OTHER;

/// `rk_profile.flags` bit: deny raw and packet sockets.
pub const FLAG_DENY_RAW_SOCKETS: u16 = 1;
/// `rk_profile.flags` bit: exec allowlist mode (unlisted executables denied).
pub const FLAG_EXEC_DENY_DEFAULT: u16 = 2;
/// `rk_profile.flags` bit: allow executing files with no links (memfd, deleted).
pub const FLAG_EXEC_ALLOW_UNLINKED: u16 = 4;

/// Built-in profile that denies all exec and all network; see
/// docs/design/phase-3.md §6. Its name is reserved.
pub const QUARANTINE: &str = "quarantine";

/// Maximum files an `exec.allow_dirs` expansion may add per profile.
pub const MAX_EXEC_DIR_FILES: usize = 4096;

/// File access bits (`enum rk_file_access` in rk_abi.h).
pub const FILE_READ: u32 = 1;
pub const FILE_WRITE: u32 = 2;
pub const FILE_EXEC: u32 = 4;
pub const FILE_CREATE: u32 = 8;
pub const FILE_DELETE: u32 = 16;
pub const FILE_RENAME: u32 = 32;
pub const FILE_TRUNCATE: u32 = 64;
pub const FILE_LINK: u32 = 128;
pub const FILE_SETATTR: u32 = 256;
pub const FILE_ALL: u32 = 511;

/// Accesses denied on allow-listed executables when `protect_exec_allowlist`
/// is on: everything that could change or replace them (Phase 3 gap).
pub const PROTECT_EXEC_MASK: u32 =
    FILE_WRITE | FILE_TRUNCATE | FILE_DELETE | FILE_RENAME | FILE_LINK | FILE_SETATTR;

/// Built-in file deny lists that profiles can `files.include`.
pub const FILE_LISTS: &[(&str, &str)] = &[(
    "credentials",
    include_str!("../../deploy/policy/credentials.toml"),
)];

/// Root of every binding: hooks are attached at `/sys/fs/cgroup/rk.slice`.
pub const CGROUP_ROOT: &str = "rk.slice";

/// Pod annotation naming the profile its containers run under (Phase 5b).
pub const K8S_PROFILE_ANNOTATION: &str = "realitykernel.dev/profile";
/// Pod annotation carrying the session id for event linkage (Phase 5b).
pub const K8S_SESSION_ANNOTATION: &str = "realitykernel.dev/session";

/// Built-in rule lists that profiles can `include`.
pub const BUILTIN_LISTS: &[(&str, &str)] = &[(
    "cloud-metadata",
    include_str!("../../deploy/policy/cloud-metadata.toml"),
)];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Audit,
    Enforce,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Allow,
    Deny,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    Tcp,
    Udp,
    Other,
    Any,
}

impl Proto {
    fn mask(self) -> u8 {
        match self {
            Proto::Tcp => PROTO_TCP,
            Proto::Udp => PROTO_UDP,
            Proto::Other => PROTO_OTHER,
            Proto::Any => PROTO_ANY,
        }
    }
}

/// A policy error, with the location in the policy that caused it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyError {
    pub context: String,
    pub message: String,
}

impl PolicyError {
    fn new(context: impl Into<String>, message: impl Into<String>) -> Self {
        PolicyError {
            context: context.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.context, self.message)
    }
}

impl std::error::Error for PolicyError {}

// ---------------------------------------------------------------------------
// File format
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    #[serde(default)]
    profiles: BTreeMap<String, ProfileFile>,
    #[serde(default)]
    bindings: Vec<BindingFile>,
    #[serde(default)]
    kubernetes: KubernetesFile,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct KubernetesFile {
    #[serde(default)]
    namespaces: BTreeMap<String, NamespaceFile>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NamespaceFile {
    #[serde(default)]
    default: Option<String>,
    #[serde(default)]
    allowed: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileFile {
    mode: Mode,
    #[serde(default)]
    network: NetworkFile,
    /// Absent: exec policy inactive (every exec allowed), see design §8.1.
    #[serde(default)]
    exec: Option<ExecFile>,
    #[serde(default)]
    files: FilesFile,
    /// Who may start agents under this profile with `rk run` (Phase 5).
    #[serde(default = "root_only")]
    launchable_by: Vec<String>,
}

fn root_only() -> Vec<String> {
    vec!["root".to_string()]
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct FilesFile {
    include: Vec<String>,
    /// Default: on when the profile has an `[exec]` section.
    protect_exec_allowlist: Option<bool>,
    deny: Vec<FileRuleFile>,
}

impl Default for FilesFile {
    fn default() -> Self {
        FilesFile {
            include: vec!["credentials".to_string()],
            protect_exec_allowlist: None,
            deny: Vec::new(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileRuleFile {
    path: String,
    #[serde(default)]
    subtree: bool,
    access: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileListFile {
    name: String,
    #[allow(dead_code)]
    description: String,
    deny: Vec<FileRuleFile>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExecFile {
    /// With an `exec` section the default is allowlist mode.
    #[serde(default = "deny")]
    default: Action,
    #[serde(default)]
    allow: Vec<String>,
    #[serde(default)]
    allow_dirs: Vec<String>,
    #[serde(default)]
    allow_unlinked: bool,
    #[serde(default)]
    require_hash: bool,
}

fn deny() -> Action {
    Action::Deny
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct NetworkFile {
    default: Action,
    include: Vec<String>,
    nat64_equivalence: bool,
    deny_raw_sockets: bool,
    allow: Vec<RuleFile>,
    deny: Vec<RuleFile>,
}

impl Default for NetworkFile {
    fn default() -> Self {
        NetworkFile {
            default: Action::Deny,
            include: vec!["cloud-metadata".to_string()],
            nat64_equivalence: true,
            deny_raw_sockets: true,
            allow: Vec::new(),
            deny: Vec::new(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleFile {
    cidr: String,
    #[serde(default)]
    ports: Vec<String>,
    #[serde(default)]
    proto: Vec<Proto>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BindingFile {
    cgroup: String,
    profile: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ListFile {
    name: String,
    #[allow(dead_code)]
    description: String,
    deny: Vec<ListRule>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ListRule {
    cidr: String,
    #[serde(default)]
    ports: Vec<String>,
    #[serde(default)]
    proto: Vec<Proto>,
    #[allow(dead_code)]
    source: String,
    #[serde(default)]
    note: String,
}

// ---------------------------------------------------------------------------
// Validated IR
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortRange {
    pub lo: u16,
    pub hi: u16,
}

impl PortRange {
    pub const ALL: PortRange = PortRange {
        lo: 0,
        hi: u16::MAX,
    };

    fn contains(&self, port: u16) -> bool {
        (self.lo..=self.hi).contains(&port)
    }
}

/// As written in a policy file: `443` or `8000-8100`.
impl fmt::Display for PortRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.lo == self.hi {
            write!(f, "{}", self.lo)
        } else {
            write!(f, "{}-{}", self.lo, self.hi)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    /// Unique within the policy; reported in kernel events.
    pub id: u32,
    pub action: Action,
    /// IPv4 rules are stored IPv4-mapped (`::ffff:a.b.c.d/96+n`).
    pub net: Ipv6Net,
    pub ports: Vec<PortRange>,
    pub proto: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    pub id: u32,
    pub name: String,
    pub mode: Mode,
    pub net_default: Action,
    pub deny_raw_sockets: bool,
    /// In priority order within each action: file order.
    pub rules: Vec<Rule>,
    /// `None`: exec policy inactive for this profile (every exec allowed).
    pub exec: Option<ExecPolicy>,
    pub files: FilePolicy,
    /// Who may launch agents under this profile; empty means nobody.
    pub launchable_by: Vec<Principal>,
}

/// A local user or group allowed to launch agents under a profile.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Principal {
    User(String),
    Group(String),
    Uid(u32),
    Gid(u32),
}

impl fmt::Display for Principal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Principal::User(n) if n == "root" => f.write_str("root"),
            Principal::User(n) => write!(f, "user:{n}"),
            Principal::Group(n) => write!(f, "group:{n}"),
            Principal::Uid(u) => write!(f, "uid:{u}"),
            Principal::Gid(g) => write!(f, "gid:{g}"),
        }
    }
}

/// Parses `root`, `user:NAME`, `group:NAME`, `uid:N` or `gid:N`.
pub fn parse_principal(s: &str) -> Result<Principal, String> {
    let s = s.trim();
    if s == "root" {
        return Ok(Principal::User("root".to_string()));
    }
    let (kind, value) = s
        .split_once(':')
        .ok_or_else(|| format!("`{s}` must be root, user:NAME, group:NAME, uid:N or gid:N"))?;
    let number = |v: &str| {
        v.parse::<u32>()
            .map_err(|_| format!("`{s}`: `{v}` is not a numeric id"))
    };
    match kind {
        "user" if valid_name(value) => Ok(Principal::User(value.to_string())),
        "group" if valid_name(value) => Ok(Principal::Group(value.to_string())),
        "uid" => Ok(Principal::Uid(number(value)?)),
        "gid" => Ok(Principal::Gid(number(value)?)),
        _ => Err(format!(
            "`{s}` must be root, user:NAME, group:NAME, uid:N or gid:N"
        )),
    }
}

/// One file deny rule. Paths are resolved to (device, inode) by the sensor at
/// apply time; see docs/design/phase-4.md §4.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileRule {
    pub id: u32,
    pub path: String,
    pub subtree: bool,
    pub deny_mask: u32,
    /// From a built-in list: skipped if the path does not exist on this host.
    pub optional: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilePolicy {
    pub rules: Vec<FileRule>,
    pub protect_exec_allowlist: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecPathKind {
    /// One executable.
    File,
    /// Every regular file directly inside, resolved at apply time.
    Dir,
}

/// One exec allowlist entry. Paths are resolved to (device, inode) by the
/// sensor at apply time; see docs/design/phase-3.md §4.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecAllow {
    pub id: u32,
    pub path: String,
    pub kind: ExecPathKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecPolicy {
    pub default: Action,
    pub allow_unlinked: bool,
    pub allow: Vec<ExecAllow>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding {
    /// Relative to `/sys/fs/cgroup`, always under `rk.slice/`.
    pub cgroup: String,
    pub profile: u32,
}

/// Where a rule id came from, for audit logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleOrigin {
    pub id: u32,
    pub profile: String,
    pub origin: String,
}

/// Profile rules for one Kubernetes namespace (`[kubernetes.namespaces.NAME]`).
/// A listed namespace is always governed: pods without an annotation get
/// `default`, or are refused when there is none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamespaceRule {
    pub default: Option<String>,
    /// Profiles a pod annotation may name. Never empty.
    pub allowed: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    pub profiles: Vec<Profile>,
    pub bindings: Vec<Binding>,
    pub origins: Vec<RuleOrigin>,
    pub namespaces: BTreeMap<String, NamespaceRule>,
}

impl Policy {
    /// What each deny rule covers: rule id -> its CIDR or path, as the policy
    /// states it.
    pub fn denied(&self) -> BTreeMap<u32, String> {
        let mut denied = BTreeMap::new();
        for p in &self.profiles {
            for r in p.rules.iter().filter(|r| r.action == Action::Deny) {
                // The NAT64 form of a rule has its id and comes before it.
                denied.insert(r.id, cidr_text(r.net));
            }
            for r in &p.files.rules {
                denied.insert(r.id, r.path.clone());
            }
        }
        denied
    }

    pub fn profile(&self, id: u32) -> Option<&Profile> {
        self.profiles.iter().find(|p| p.id == id)
    }

    /// The profile a pod's containers run under (docs/design/phase-5b.md §4).
    /// `Ok(None)` means the pod is not governed; `Err` means its containers
    /// must not start.
    pub fn resolve_pod_profile(
        &self,
        namespace: &str,
        annotation: Option<&str>,
    ) -> Result<Option<String>, String> {
        let rule = self.namespaces.get(namespace);
        let Some(name) = annotation else {
            return match rule {
                None => Ok(None),
                Some(NamespaceRule {
                    default: Some(d), ..
                }) => Ok(Some(d.clone())),
                Some(r) => Err(format!(
                    "namespace `{namespace}` is governed and has no default profile: \
                     annotate the pod with {K8S_PROFILE_ANNOTATION} naming one of {:?}",
                    r.allowed
                )),
            };
        };
        if name == QUARANTINE || !self.profiles.iter().any(|p| p.name == name) {
            return Err(format!("unknown profile `{name}`"));
        }
        if let Some(r) = rule {
            if !r.allowed.iter().any(|a| a == name) {
                return Err(format!(
                    "profile `{name}` is not allowed in namespace `{namespace}` (allowed: {:?})",
                    r.allowed
                ));
            }
        }
        Ok(Some(name.to_string()))
    }

    pub fn origin(&self, rule_id: u32) -> Option<&RuleOrigin> {
        self.origins.iter().find(|o| o.id == rule_id)
    }
}

/// Profile name → id allocation that stays stable across reloads, so cgroup
/// bindings never have to change when a policy is re-applied. Ids are never
/// reused within the lifetime of one allocator.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProfileIds {
    ids: BTreeMap<String, u32>,
    next: u32,
}

impl ProfileIds {
    pub fn id(&mut self, name: &str) -> Result<u32, PolicyError> {
        if let Some(&id) = self.ids.get(name) {
            return Ok(id);
        }
        if self.next >= MAX_PROFILES {
            return Err(PolicyError::new(
                format!("profile `{name}`"),
                format!("more than {MAX_PROFILES} profiles have been defined"),
            ));
        }
        let id = self.next;
        self.next += 1;
        self.ids.insert(name.to_string(), id);
        Ok(id)
    }
}

// ---------------------------------------------------------------------------
// Parsing and validation
// ---------------------------------------------------------------------------

fn mapped_v4_space() -> Ipv6Net {
    Ipv6Net::new(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0), 96).expect("valid prefix")
}

/// Parses `a.b.c.d/n`, `x::y/n` or a bare address. Host bits must be zero.
pub fn parse_cidr(s: &str) -> Result<Ipv6Net, String> {
    let s = s.trim();
    let net: IpNet = if s.contains('/') {
        s.parse()
            .map_err(|_| format!("`{s}` is not a valid CIDR"))?
    } else {
        s.parse::<IpAddr>()
            .map(IpNet::from)
            .map_err(|_| format!("`{s}` is not a valid address or CIDR"))?
    };
    if net.trunc() != net {
        return Err(format!(
            "`{s}` has host bits set; did you mean `{}`?",
            net.trunc()
        ));
    }
    Ok(match net {
        IpNet::V4(n) => Ipv6Net::new(n.network().to_ipv6_mapped(), 96 + n.prefix_len())
            .map_err(|e| e.to_string())?,
        IpNet::V6(n) => n,
    })
}

fn parse_ports(list: &[String]) -> Result<Vec<PortRange>, String> {
    if list.is_empty() {
        return Ok(vec![PortRange::ALL]);
    }
    list.iter()
        .map(|p| {
            let p = p.trim();
            if p == "*" {
                return Ok(PortRange::ALL);
            }
            let (lo, hi) = match p.split_once('-') {
                Some((lo, hi)) => (lo.trim(), hi.trim()),
                None => (p, p),
            };
            let parse = |v: &str| {
                v.parse::<u16>()
                    .map_err(|_| format!("`{p}` is not a port or port range (0-65535)"))
            };
            let (lo, hi) = (parse(lo)?, parse(hi)?);
            if lo > hi {
                return Err(format!("port range `{p}` is reversed"));
            }
            Ok(PortRange { lo, hi })
        })
        .collect()
}

/// The reverse of [`parse_cidr`]: IPv4 ranges are written as IPv4 again.
pub(crate) fn cidr_text(net: Ipv6Net) -> String {
    let v4 = net
        .network()
        .to_ipv4_mapped()
        .zip(net.prefix_len().checked_sub(96))
        .and_then(|(addr, len)| Ipv4Net::new(addr, len).ok());
    match v4 {
        Some(v4) => v4.to_string(),
        None => net.to_string(),
    }
}

fn proto_mask(list: &[Proto]) -> u8 {
    if list.is_empty() {
        PROTO_ANY
    } else {
        list.iter().fold(0, |m, p| m | p.mask())
    }
}

/// The `64:ff9b::/96` (RFC 6052) form of an IPv4-mapped prefix.
fn nat64_equivalent(net: Ipv6Net) -> Option<Ipv6Net> {
    if !mapped_v4_space().contains(&net) {
        return None;
    }
    let s = net.network().segments();
    let addr = Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, s[6], s[7]);
    Ipv6Net::new(addr, net.prefix_len()).ok()
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// Validates a cgroup path relative to `/sys/fs/cgroup`: it must be under
/// `rk.slice/` with only plain name segments. Returns the normalised path.
pub fn validate_cgroup(path: &str) -> Result<String, String> {
    let path = path.trim().trim_end_matches('/');
    let rest = path
        .strip_prefix(CGROUP_ROOT)
        .and_then(|r| r.strip_prefix('/'))
        .ok_or_else(|| {
            format!("`{path}` must be under `{CGROUP_ROOT}/`, where the hooks are attached")
        })?;
    for segment in rest.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." || !valid_name(segment) {
            return Err(format!("`{path}` has an invalid path segment `{segment}`"));
        }
    }
    Ok(path.to_string())
}

fn builtin_list(name: &str) -> Result<ListFile, String> {
    let text = BUILTIN_LISTS
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, t)| *t)
        .ok_or_else(|| {
            let known: Vec<_> = BUILTIN_LISTS.iter().map(|(n, _)| *n).collect();
            format!("unknown list `{name}` (known: {})", known.join(", "))
        })?;
    let list: ListFile =
        toml::from_str(text).map_err(|e| format!("built-in list `{name}` is invalid: {e}"))?;
    if list.name != name {
        return Err(format!(
            "built-in list `{name}` declares name `{}`",
            list.name
        ));
    }
    Ok(list)
}

/// Parses and validates a policy file. Profile ids come from `ids`, so they
/// stay stable across reloads.
pub fn parse(text: &str, ids: &mut ProfileIds) -> Result<Policy, PolicyError> {
    let file: PolicyFile =
        toml::from_str(text).map_err(|e| PolicyError::new("policy file", e.to_string()))?;

    let mut next_rule = 1u32;
    let mut profiles = Vec::new();
    let mut origins = Vec::new();

    for (name, pf) in &file.profiles {
        let ctx = format!("profile `{name}`");
        if name == QUARANTINE {
            return Err(PolicyError::new(
                &ctx,
                "`quarantine` is a built-in profile and cannot be redefined",
            ));
        }
        if !valid_name(name) {
            return Err(PolicyError::new(
                &ctx,
                "names may use only letters, digits, `-`, `_` and `.` (max 64)",
            ));
        }
        let id = ids.id(name)?;
        let net = &pf.network;
        let mut rules = Vec::new();

        let mut push = |action: Action,
                        cidr: &str,
                        ports: &[String],
                        proto: &[Proto],
                        origin: String,
                        rules: &mut Vec<Rule>|
         -> Result<(), PolicyError> {
            let rctx = format!("{ctx}, {origin}");
            let net_v6 = parse_cidr(cidr).map_err(|m| PolicyError::new(&rctx, m))?;
            let ports = parse_ports(ports).map_err(|m| PolicyError::new(&rctx, m))?;
            let rule = Rule {
                id: next_rule,
                action,
                net: net_v6,
                ports,
                proto: proto_mask(proto),
            };
            origins.push(RuleOrigin {
                id: next_rule,
                profile: name.clone(),
                origin,
            });
            next_rule += 1;
            if action == Action::Deny && pf.network.nat64_equivalence {
                if let Some(nat64) = nat64_equivalent(rule.net) {
                    rules.push(Rule {
                        net: nat64,
                        ..rule.clone()
                    });
                }
            }
            rules.push(rule);
            Ok(())
        };

        let mut seen_lists = BTreeSet::new();
        for list_name in &net.include {
            if !seen_lists.insert(list_name.as_str()) {
                continue;
            }
            let list = builtin_list(list_name).map_err(|m| PolicyError::new(&ctx, m))?;
            for (i, r) in list.deny.iter().enumerate() {
                let label = if r.note.is_empty() {
                    r.cidr.clone()
                } else {
                    format!("{} ({})", r.cidr, r.note)
                };
                push(
                    Action::Deny,
                    &r.cidr,
                    &r.ports,
                    &r.proto,
                    format!("{list_name}[{i}] {label}"),
                    &mut rules,
                )?;
            }
        }
        for (i, r) in net.deny.iter().enumerate() {
            push(
                Action::Deny,
                &r.cidr,
                &r.ports,
                &r.proto,
                format!("network.deny[{i}] {}", r.cidr),
                &mut rules,
            )?;
        }
        for (i, r) in net.allow.iter().enumerate() {
            push(
                Action::Allow,
                &r.cidr,
                &r.ports,
                &r.proto,
                format!("network.allow[{i}] {}", r.cidr),
                &mut rules,
            )?;
        }

        let exec = match &pf.exec {
            None => None,
            Some(ef) => Some(parse_exec(ef, &ctx, name, &mut next_rule, &mut origins)?),
        };
        let files = parse_files(
            &pf.files,
            exec.is_some(),
            &ctx,
            name,
            &mut next_rule,
            &mut origins,
        )?;

        profiles.push(Profile {
            id,
            name: name.clone(),
            mode: pf.mode,
            net_default: net.default,
            deny_raw_sockets: net.deny_raw_sockets,
            rules,
            exec,
            files,
            launchable_by: pf
                .launchable_by
                .iter()
                .map(|p| parse_principal(p))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|m| PolicyError::new(format!("{ctx}, launchable_by"), m))?,
        });
    }

    profiles.push(Profile {
        id: ids.id(QUARANTINE)?,
        name: QUARANTINE.to_string(),
        mode: Mode::Enforce,
        net_default: Action::Deny,
        deny_raw_sockets: true,
        rules: Vec::new(),
        exec: Some(ExecPolicy {
            default: Action::Deny,
            allow_unlinked: false,
            allow: Vec::new(),
        }),
        files: parse_files(
            &FilesFile::default(),
            true,
            &format!("profile `{QUARANTINE}`"),
            QUARANTINE,
            &mut next_rule,
            &mut origins,
        )?,
        // Never a launch target: agents are moved into it, not started in it.
        launchable_by: Vec::new(),
    });

    let mut bindings = Vec::new();
    let mut seen = BTreeSet::new();
    for (i, b) in file.bindings.iter().enumerate() {
        let ctx = format!("bindings[{i}]");
        let cgroup = validate_cgroup(&b.cgroup).map_err(|m| PolicyError::new(&ctx, m))?;
        if !seen.insert(cgroup.clone()) {
            return Err(PolicyError::new(
                &ctx,
                format!("`{cgroup}` is bound more than once"),
            ));
        }
        let profile = profiles
            .iter()
            .find(|p| p.name == b.profile)
            .map(|p| p.id)
            .ok_or_else(|| PolicyError::new(&ctx, format!("unknown profile `{}`", b.profile)))?;
        bindings.push(Binding { cgroup, profile });
    }

    let mut namespaces = BTreeMap::new();
    for (ns, rule) in &file.kubernetes.namespaces {
        let ctx = format!("kubernetes.namespaces.{ns}");
        if !valid_namespace(ns) {
            return Err(PolicyError::new(
                &ctx,
                "not a valid Kubernetes namespace name (lowercase letters, digits and `-`, max 63)",
            ));
        }
        let allowed = match (&rule.allowed, &rule.default) {
            (Some(list), _) if list.is_empty() => {
                return Err(PolicyError::new(&ctx, "`allowed` must not be empty"));
            }
            (Some(list), _) => list.clone(),
            (None, Some(d)) => vec![d.clone()],
            (None, None) => {
                return Err(PolicyError::new(&ctx, "needs `default`, `allowed` or both"));
            }
        };
        for name in rule.default.iter().chain(&allowed) {
            if name == QUARANTINE || !profiles.iter().any(|p| &p.name == name) {
                return Err(PolicyError::new(&ctx, format!("unknown profile `{name}`")));
            }
        }
        if let Some(d) = &rule.default {
            if !allowed.contains(d) {
                return Err(PolicyError::new(
                    &ctx,
                    format!("default `{d}` must also be in `allowed`"),
                ));
            }
        }
        namespaces.insert(
            ns.clone(),
            NamespaceRule {
                default: rule.default.clone(),
                allowed,
            },
        );
    }

    Ok(Policy {
        profiles,
        bindings,
        origins,
        namespaces,
    })
}

/// RFC 1123 label, the rule Kubernetes applies to namespace names.
fn valid_namespace(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 63
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && !name.starts_with('-')
        && !name.ends_with('-')
}

fn parse_access(list: &[String]) -> Result<u32, String> {
    if list.is_empty() {
        return Err("`access` must list at least one access type".to_string());
    }
    list.iter().try_fold(0u32, |mask, a| {
        let bit = match a.as_str() {
            "read" => FILE_READ,
            "write" => FILE_WRITE,
            "exec" => FILE_EXEC,
            "create" => FILE_CREATE,
            "delete" => FILE_DELETE,
            "rename" => FILE_RENAME,
            "truncate" => FILE_TRUNCATE,
            "link" => FILE_LINK,
            "setattr" => FILE_SETATTR,
            "all" => FILE_ALL,
            other => {
                return Err(format!(
                    "unknown access `{other}` (expected read, write, exec, create, delete, \
                     rename, truncate, link, setattr or all)"
                ))
            }
        };
        Ok(mask | bit)
    })
}

fn parse_files(
    ff: &FilesFile,
    has_exec: bool,
    ctx: &str,
    profile: &str,
    next_rule: &mut u32,
    origins: &mut Vec<RuleOrigin>,
) -> Result<FilePolicy, PolicyError> {
    let mut rules = Vec::new();
    let mut push = |r: &FileRuleFile, optional: bool, origin: String, rules: &mut Vec<FileRule>| {
        let rctx = format!("{ctx}, {origin}");
        if !r.path.starts_with('/') || r.path.contains('\0') {
            return Err(PolicyError::new(
                &rctx,
                format!("`{}` must be an absolute path", r.path),
            ));
        }
        let deny_mask = parse_access(&r.access).map_err(|m| PolicyError::new(&rctx, m))?;
        rules.push(FileRule {
            id: *next_rule,
            path: r.path.clone(),
            subtree: r.subtree,
            deny_mask,
            optional,
        });
        origins.push(RuleOrigin {
            id: *next_rule,
            profile: profile.to_string(),
            origin,
        });
        *next_rule += 1;
        Ok(())
    };

    let mut seen_lists = BTreeSet::new();
    for list_name in &ff.include {
        if !seen_lists.insert(list_name.as_str()) {
            continue;
        }
        let text = FILE_LISTS
            .iter()
            .find(|(n, _)| *n == list_name.as_str())
            .map(|(_, t)| *t)
            .ok_or_else(|| {
                let known: Vec<_> = FILE_LISTS.iter().map(|(n, _)| *n).collect();
                PolicyError::new(
                    ctx,
                    format!(
                        "unknown files list `{list_name}` (known: {})",
                        known.join(", ")
                    ),
                )
            })?;
        let list: FileListFile = toml::from_str(text).map_err(|e| {
            PolicyError::new(ctx, format!("built-in list `{list_name}` is invalid: {e}"))
        })?;
        if list.name != *list_name {
            return Err(PolicyError::new(
                ctx,
                format!("built-in list `{list_name}` declares name `{}`", list.name),
            ));
        }
        for (i, r) in list.deny.iter().enumerate() {
            push(r, true, format!("{list_name}[{i}] {}", r.path), &mut rules)?;
        }
    }
    for (i, r) in ff.deny.iter().enumerate() {
        push(r, false, format!("files.deny[{i}] {}", r.path), &mut rules)?;
    }
    Ok(FilePolicy {
        rules,
        protect_exec_allowlist: ff.protect_exec_allowlist.unwrap_or(has_exec),
    })
}

fn parse_exec(
    ef: &ExecFile,
    ctx: &str,
    profile: &str,
    next_rule: &mut u32,
    origins: &mut Vec<RuleOrigin>,
) -> Result<ExecPolicy, PolicyError> {
    if ef.require_hash {
        return Err(PolicyError::new(
            ctx,
            "exec.require_hash is not supported by this release; the profile is refused \
             rather than run without the hash check (docs/design/phase-3.md §3)",
        ));
    }
    let mut allow = Vec::new();
    for (key, kind, paths) in [
        ("exec.allow", ExecPathKind::File, &ef.allow),
        ("exec.allow_dirs", ExecPathKind::Dir, &ef.allow_dirs),
    ] {
        for (i, path) in paths.iter().enumerate() {
            if !path.starts_with('/') || path.contains('\0') {
                return Err(PolicyError::new(
                    format!("{ctx}, {key}[{i}]"),
                    format!("`{path}` must be an absolute path"),
                ));
            }
            allow.push(ExecAllow {
                id: *next_rule,
                path: path.clone(),
                kind,
            });
            origins.push(RuleOrigin {
                id: *next_rule,
                profile: profile.to_string(),
                origin: format!("{key}[{i}] {path}"),
            });
            *next_rule += 1;
        }
    }
    Ok(ExecPolicy {
        default: ef.default,
        allow_unlinked: ef.allow_unlinked,
        allow,
    })
}

// ---------------------------------------------------------------------------
// Reference semantics
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decision {
    pub action: Action,
    /// 0 when the profile default decided.
    pub rule_id: u32,
}

/// IPv4 addresses are represented IPv4-mapped, as in the kernel.
pub fn normalize(addr: IpAddr) -> Ipv6Addr {
    match addr {
        IpAddr::V4(a) => a.to_ipv6_mapped(),
        IpAddr::V6(a) => a,
    }
}

/// Reference semantics: deny rules win over allow rules; within an action the
/// most specific matching prefix wins, then file order; otherwise the profile
/// default applies. `proto` is one `PROTO_*` bit.
pub fn evaluate(
    policy: &Policy,
    profile: u32,
    addr: IpAddr,
    port: u16,
    proto: u8,
) -> Option<Decision> {
    let prof = policy.profile(profile)?;
    let addr = normalize(addr);
    for action in [Action::Deny, Action::Allow] {
        let best = prof
            .rules
            .iter()
            .enumerate()
            .filter(|(_, r)| {
                r.action == action
                    && r.net.contains(&addr)
                    && r.proto & proto != 0
                    && r.ports.iter().any(|p| p.contains(port))
            })
            .max_by(|(ia, a), (ib, b)| {
                a.net.prefix_len().cmp(&b.net.prefix_len()).then(ib.cmp(ia)) // earlier rule wins a tie
            });
        if let Some((_, r)) = best {
            return Some(Decision {
                action,
                rule_id: r.id,
            });
        }
    }
    Some(Decision {
        action: prof.net_default,
        rule_id: 0,
    })
}

// ---------------------------------------------------------------------------
// Compilation
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompiledRange {
    pub rule_id: u32,
    pub lo: u16,
    pub hi: u16,
    pub proto: u8,
}

impl CompiledRange {
    fn covers(&self, other: &CompiledRange) -> bool {
        self.proto & other.proto == other.proto && self.lo <= other.lo && self.hi >= other.hi
    }
}

/// One LPM trie entry: the key is (slot, profile, prefix); the slot is chosen
/// by the sensor at apply time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub profile: u32,
    pub prefix_len: u8,
    pub addr: [u8; 16],
    /// Most specific first; at most [`MAX_RANGES`].
    pub ranges: Vec<CompiledRange>,
}

impl Entry {
    fn contains(&self, addr: &Ipv6Addr) -> bool {
        Ipv6Net::new(Ipv6Addr::from(self.addr), self.prefix_len)
            .map(|n| n.contains(addr))
            .unwrap_or(false)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompiledProfile {
    pub id: u32,
    pub mode: Mode,
    pub net_default: Action,
    pub flags: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Compiled {
    /// Never 0: the kernel treats generation 0 as "slot never written".
    pub generation: u64,
    pub profiles: Vec<CompiledProfile>,
    pub deny: Vec<Entry>,
    pub allow: Vec<Entry>,
    /// Exec allowlist entries, still as paths: the sensor resolves them.
    pub exec: Vec<CompiledExec>,
    /// File deny rules, still as paths: the sensor resolves them.
    pub files: Vec<CompiledFile>,
}

/// What a compiled file rule points at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileTarget {
    /// A path from a `files` rule (or built-in list).
    Path { subtree: bool, optional: bool },
    /// An exec allowlist entry protected by `protect_exec_allowlist`.
    Exec(ExecPathKind),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledFile {
    pub profile: u32,
    pub rule_id: u32,
    pub path: String,
    pub target: FileTarget,
    pub deny_mask: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledExec {
    pub profile: u32,
    pub rule_id: u32,
    pub path: String,
    pub kind: ExecPathKind,
}

/// Compiles a policy into map contents. Each trie entry carries its own
/// ranges followed by those of every covering shorter prefix (flattening), so a
/// single longest-prefix lookup is enough to reproduce [`evaluate`].
pub fn compile(policy: &Policy, generation: u64) -> Result<Compiled, PolicyError> {
    if generation == 0 {
        return Err(PolicyError::new("compile", "generation 0 is reserved"));
    }
    let mut out = Compiled {
        generation,
        profiles: Vec::new(),
        deny: Vec::new(),
        allow: Vec::new(),
        exec: Vec::new(),
        files: Vec::new(),
    };
    for prof in &policy.profiles {
        out.files
            .extend(prof.files.rules.iter().map(|r| CompiledFile {
                profile: prof.id,
                rule_id: r.id,
                path: r.path.clone(),
                target: FileTarget::Path {
                    subtree: r.subtree,
                    optional: r.optional,
                },
                deny_mask: r.deny_mask,
            }));
        if prof.files.protect_exec_allowlist {
            if let Some(exec) = &prof.exec {
                out.files.extend(exec.allow.iter().map(|a| CompiledFile {
                    profile: prof.id,
                    rule_id: a.id,
                    path: a.path.clone(),
                    target: FileTarget::Exec(a.kind),
                    deny_mask: PROTECT_EXEC_MASK,
                }));
            }
        }
        out.profiles.push(CompiledProfile {
            id: prof.id,
            mode: prof.mode,
            net_default: prof.net_default,
            flags: profile_flags(prof),
        });
        if let Some(exec) = &prof.exec {
            out.exec.extend(exec.allow.iter().map(|a| CompiledExec {
                profile: prof.id,
                rule_id: a.id,
                path: a.path.clone(),
                kind: a.kind,
            }));
        }
        out.deny.extend(compile_trie(prof, Action::Deny)?);
        out.allow.extend(compile_trie(prof, Action::Allow)?);
    }
    Ok(out)
}

fn profile_flags(prof: &Profile) -> u16 {
    let mut flags = 0;
    if prof.deny_raw_sockets {
        flags |= FLAG_DENY_RAW_SOCKETS;
    }
    match &prof.exec {
        // Exec policy inactive: allow everything, including unlinked files.
        None => flags |= FLAG_EXEC_ALLOW_UNLINKED,
        Some(exec) => {
            if exec.default == Action::Deny {
                flags |= FLAG_EXEC_DENY_DEFAULT;
            }
            if exec.allow_unlinked {
                flags |= FLAG_EXEC_ALLOW_UNLINKED;
            }
        }
    }
    flags
}

fn compile_trie(prof: &Profile, action: Action) -> Result<Vec<Entry>, PolicyError> {
    // Distinct prefixes in first-appearance order, each with its rules in file order.
    let mut groups: Vec<(Ipv6Net, Vec<&Rule>)> = Vec::new();
    for rule in prof.rules.iter().filter(|r| r.action == action) {
        match groups.iter_mut().find(|(n, _)| *n == rule.net) {
            Some((_, rules)) => rules.push(rule),
            None => groups.push((rule.net, vec![rule])),
        }
    }

    let mut entries = Vec::new();
    for (net, own) in &groups {
        let mut ancestors: Vec<&(Ipv6Net, Vec<&Rule>)> = groups
            .iter()
            .filter(|(other, _)| other != net && other.contains(net))
            .collect();
        ancestors.sort_by_key(|(n, _)| std::cmp::Reverse(n.prefix_len()));

        let mut ranges: Vec<CompiledRange> = Vec::new();
        let ordered = own
            .iter()
            .chain(ancestors.iter().flat_map(|(_, rules)| rules.iter()));
        for rule in ordered {
            for p in &rule.ports {
                let r = CompiledRange {
                    rule_id: rule.id,
                    lo: p.lo,
                    hi: p.hi,
                    proto: rule.proto,
                };
                // A range fully covered by an earlier (higher-priority) one can never match first.
                if !ranges.iter().any(|k| k.covers(&r)) {
                    ranges.push(r);
                }
            }
        }
        if ranges.len() > MAX_RANGES {
            return Err(PolicyError::new(
                format!("profile `{}`", prof.name),
                format!(
                    "addresses in {net} are covered by {} distinct {} port/protocol ranges \
                     (including enclosing prefixes); the kernel limit is {MAX_RANGES}. \
                     Merge port lists or split the prefix.",
                    ranges.len(),
                    if action == Action::Deny {
                        "deny"
                    } else {
                        "allow"
                    },
                ),
            ));
        }
        entries.push(Entry {
            profile: prof.id,
            prefix_len: net.prefix_len(),
            addr: net.network().octets(),
            ranges,
        });
    }
    Ok(entries)
}

impl Compiled {
    /// Simulates the kernel decision (`rk_net_verdict` in net.bpf.c).
    pub fn lookup(&self, profile: u32, addr: IpAddr, port: u16, proto: u8) -> Option<Decision> {
        let prof = self.profiles.iter().find(|p| p.id == profile)?;
        let addr = normalize(addr);
        for (action, trie) in [(Action::Deny, &self.deny), (Action::Allow, &self.allow)] {
            let longest = trie
                .iter()
                .filter(|e| e.profile == profile && e.contains(&addr))
                .max_by_key(|e| e.prefix_len);
            if let Some(entry) = longest {
                if let Some(r) = entry
                    .ranges
                    .iter()
                    .find(|r| r.proto & proto != 0 && (r.lo..=r.hi).contains(&port))
                {
                    return Some(Decision {
                        action,
                        rule_id: r.rule_id,
                    });
                }
            }
        }
        Some(Decision {
            action: prof.net_default,
            rule_id: 0,
        })
    }
}

// ---------------------------------------------------------------------------
// Policy diff (`rk policy diff`, dry runs)
// ---------------------------------------------------------------------------

fn ports_text(ports: &[PortRange]) -> String {
    if ports == [PortRange::ALL] {
        return "all ports".to_string();
    }
    let list: Vec<String> = ports.iter().map(PortRange::to_string).collect();
    format!("ports {}", list.join(","))
}

fn proto_text(mask: u8) -> String {
    if mask == PROTO_ANY {
        return "any proto".to_string();
    }
    proto_names(mask).join("+")
}

/// The `proto` list a policy file would use for `mask`.
pub(crate) fn proto_names(mask: u8) -> Vec<&'static str> {
    if mask == PROTO_ANY {
        return vec!["any"];
    }
    let names = [
        (PROTO_TCP, "tcp"),
        (PROTO_UDP, "udp"),
        (PROTO_OTHER, "other"),
    ];
    names
        .iter()
        .filter(|(bit, _)| mask & bit != 0)
        .map(|(_, n)| *n)
        .collect()
}

/// The `access` list a policy file would use for `mask`.
pub(crate) fn access_names(mask: u32) -> Vec<&'static str> {
    if mask == FILE_ALL {
        return vec!["all"];
    }
    let names = [
        (FILE_READ, "read"),
        (FILE_WRITE, "write"),
        (FILE_EXEC, "exec"),
        (FILE_CREATE, "create"),
        (FILE_DELETE, "delete"),
        (FILE_RENAME, "rename"),
        (FILE_TRUNCATE, "truncate"),
        (FILE_LINK, "link"),
        (FILE_SETATTR, "setattr"),
    ];
    names
        .iter()
        .filter(|(bit, _)| mask & bit != 0)
        .map(|(_, n)| *n)
        .collect()
}

/// Every setting and rule of a profile as one line each, independent of rule
/// ids and file order, so two policies can be compared line by line.
fn describe(p: &Profile) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    out.insert(format!("mode = {:?}", p.mode).to_lowercase());
    out.insert(format!("network.default = {:?}", p.net_default).to_lowercase());
    out.insert(format!("network.deny_raw_sockets = {}", p.deny_raw_sockets));
    for r in &p.rules {
        out.insert(format!(
            "network.{} {} {} {}",
            if r.action == Action::Deny {
                "deny"
            } else {
                "allow"
            },
            r.net,
            ports_text(&r.ports),
            proto_text(r.proto)
        ));
    }
    match &p.exec {
        None => {
            out.insert("exec: inactive".to_string());
        }
        Some(e) => {
            out.insert(format!("exec.default = {:?}", e.default).to_lowercase());
            out.insert(format!("exec.allow_unlinked = {}", e.allow_unlinked));
            for a in &e.allow {
                let key = match a.kind {
                    ExecPathKind::File => "exec.allow",
                    ExecPathKind::Dir => "exec.allow_dirs",
                };
                out.insert(format!("{key} {}", a.path));
            }
        }
    }
    out.insert(format!(
        "files.protect_exec_allowlist = {}",
        p.files.protect_exec_allowlist
    ));
    for f in &p.files.rules {
        out.insert(format!(
            "files.deny {}{} [{}]{}",
            f.path,
            if f.subtree { " (subtree)" } else { "" },
            access_names(f.deny_mask).join(","),
            if f.optional { " (built-in)" } else { "" }
        ));
    }
    for who in &p.launchable_by {
        out.insert(format!("launchable_by {who}"));
    }
    out
}

/// Human-readable changes from `old` (the active policy, if any) to `new`:
/// one line per added (`+`) or removed (`-`) profile, setting, rule or binding.
/// An empty result means the policies are equivalent.
pub fn diff(old: Option<&Policy>, new: &Policy) -> Vec<String> {
    let mut out = Vec::new();
    let empty = Vec::new();
    let old_profiles = old.map(|p| &p.profiles).unwrap_or(&empty);
    let names: BTreeSet<&str> = old_profiles
        .iter()
        .chain(&new.profiles)
        .map(|p| p.name.as_str())
        .collect();
    for name in names {
        let before = old_profiles.iter().find(|p| p.name == name);
        let after = new.profiles.iter().find(|p| p.name == name);
        match (before, after) {
            (None, Some(_)) => out.push(format!("+ profile {name}")),
            (Some(_), None) => out.push(format!("- profile {name}")),
            _ => {}
        }
        let b = before.map(describe).unwrap_or_default();
        let a = after.map(describe).unwrap_or_default();
        for line in b.difference(&a) {
            out.push(format!("- {name}: {line}"));
        }
        for line in a.difference(&b) {
            out.push(format!("+ {name}: {line}"));
        }
    }
    let binding_lines = |p: &Policy| -> BTreeSet<String> {
        p.bindings
            .iter()
            .map(|b| {
                let profile = p
                    .profile(b.profile)
                    .map(|pr| pr.name.as_str())
                    .unwrap_or("?");
                format!("binding {} -> {profile}", b.cgroup)
            })
            .collect()
    };
    let b = old.map(binding_lines).unwrap_or_default();
    let a = binding_lines(new);
    for line in b.difference(&a) {
        out.push(format!("- {line}"));
    }
    for line in a.difference(&b) {
        out.push(format!("+ {line}"));
    }
    let namespace_lines = |p: &Policy| -> BTreeSet<String> {
        p.namespaces
            .iter()
            .map(|(ns, r)| {
                format!(
                    "kubernetes namespace {ns}: default {}, allowed {:?}",
                    r.default.as_deref().unwrap_or("(none)"),
                    r.allowed
                )
            })
            .collect()
    };
    let b = old.map(namespace_lines).unwrap_or_default();
    let a = namespace_lines(new);
    for line in b.difference(&a) {
        out.push(format!("- {line}"));
    }
    for line in a.difference(&b) {
        out.push(format!("+ {line}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::net::Ipv4Addr;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn policy(text: &str) -> Policy {
        parse(text, &mut ProfileIds::default()).unwrap()
    }

    fn err(text: &str) -> String {
        parse(text, &mut ProfileIds::default())
            .unwrap_err()
            .to_string()
    }

    const BASIC: &str = r#"
        [profiles.agent]
        mode = "enforce"
        network.default = "deny"

        [[profiles.agent.network.allow]]
        cidr = "10.20.0.0/16"
        ports = ["443", "8000-8100"]
        proto = ["tcp"]

        [[profiles.agent.network.deny]]
        cidr = "10.20.5.0/24"

        [[bindings]]
        cgroup = "rk.slice/agent-1"
        profile = "agent"
    "#;

    #[test]
    fn parses_basic_policy() {
        let p = policy(BASIC);
        assert_eq!(p.profiles.len(), 2); // agent + built-in quarantine
        let prof = &p.profiles[0];
        assert_eq!(prof.mode, Mode::Enforce);
        assert_eq!(prof.net_default, Action::Deny);
        assert!(prof.deny_raw_sockets);
        assert_eq!(
            p.bindings,
            vec![Binding {
                cgroup: "rk.slice/agent-1".into(),
                profile: prof.id
            }]
        );
        // cloud-metadata is included by default.
        assert!(p
            .origins
            .iter()
            .any(|o| o.origin.starts_with("cloud-metadata[0] 169.254.169.254/32")));
    }

    #[test]
    fn deny_beats_allow_and_ports_and_protos_apply() {
        let p = policy(BASIC);
        let id = p.profiles[0].id;
        let d = |a: &str, port, proto| evaluate(&p, id, ip(a), port, proto).unwrap();
        assert_eq!(d("10.20.1.1", 443, PROTO_TCP).action, Action::Allow);
        assert_eq!(d("10.20.1.1", 8050, PROTO_TCP).action, Action::Allow);
        assert_eq!(d("10.20.1.1", 443, PROTO_UDP).action, Action::Deny); // proto
        assert_eq!(d("10.20.1.1", 22, PROTO_TCP).action, Action::Deny); // port
        assert_eq!(d("10.20.5.9", 443, PROTO_TCP).action, Action::Deny); // deny wins
        assert_eq!(
            d("10.20.5.9", 443, PROTO_TCP).rule_id,
            p.origins
                .iter()
                .find(|o| o.origin.starts_with("network.deny[0]"))
                .unwrap()
                .id
        );
        assert_eq!(
            d("8.8.8.8", 53, PROTO_UDP),
            Decision {
                action: Action::Deny,
                rule_id: 0
            }
        );
        assert_eq!(d("169.254.169.254", 80, PROTO_TCP).action, Action::Deny);
    }

    #[test]
    fn ipv4_and_mapped_ipv6_are_the_same_address() {
        let p = policy(BASIC);
        let id = p.profiles[0].id;
        assert_eq!(
            evaluate(&p, id, ip("10.20.5.1"), 1, PROTO_TCP),
            evaluate(&p, id, ip("::ffff:10.20.5.1"), 1, PROTO_TCP)
        );
    }

    #[test]
    fn nat64_equivalent_of_ipv4_deny_rules() {
        let p = policy(BASIC);
        let id = p.profiles[0].id;
        let v4 = evaluate(&p, id, ip("169.254.169.254"), 80, PROTO_TCP).unwrap();
        let nat64 = evaluate(&p, id, ip("64:ff9b::169.254.169.254"), 80, PROTO_TCP).unwrap();
        assert_eq!(v4, nat64);
        assert_eq!(nat64.action, Action::Deny);

        let off = policy(
            r#"
            [profiles.a]
            mode = "enforce"
            network.default = "allow"
            network.nat64_equivalence = false
        "#,
        );
        let d = evaluate(
            &off,
            off.profiles[0].id,
            ip("64:ff9b::169.254.169.254"),
            80,
            PROTO_TCP,
        )
        .unwrap();
        assert_eq!(d.action, Action::Allow);
    }

    #[test]
    fn include_can_only_be_removed_explicitly() {
        let p = policy(
            "[profiles.a]\nmode = \"audit\"\nnetwork.default = \"allow\"\nnetwork.include = []\n",
        );
        assert!(p.profiles[0].rules.is_empty());
    }

    #[test]
    fn rejects_bad_input() {
        assert!(err("[profiles.a]\nmode = \"block\"\n").contains("policy file"));
        assert!(err("[profiles.a]\nmode = \"audit\"\nunknown = 1\n").contains("unknown field"));
        assert!(err(
            "[profiles.a]\nmode = \"audit\"\n[[profiles.a.network.deny]]\ncidr = \"10.0.0.1/8\"\n"
        )
        .contains("did you mean `10.0.0.0/8`"));
        assert!(err(
            "[profiles.a]\nmode = \"audit\"\n[[profiles.a.network.deny]]\ncidr = \"nope\"\n"
        )
        .contains("not a valid"));
        assert!(err("[profiles.a]\nmode = \"audit\"\n[[profiles.a.network.deny]]\ncidr = \"10.0.0.0/8\"\nports = [\"9-1\"]\n")
            .contains("reversed"));
        assert!(
            err("[profiles.a]\nmode = \"audit\"\nnetwork.include = [\"nope\"]\n")
                .contains("unknown list")
        );
        assert!(
            err("[[bindings]]\ncgroup = \"rk.slice/x\"\nprofile = \"missing\"\n")
                .contains("unknown profile")
        );
        assert!(err("[profiles.a]\nmode = \"audit\"\n[[bindings]]\ncgroup = \"system.slice/x\"\nprofile = \"a\"\n")
            .contains("must be under `rk.slice/`"));
        assert!(err("[profiles.a]\nmode = \"audit\"\n[[bindings]]\ncgroup = \"rk.slice/../x\"\nprofile = \"a\"\n")
            .contains("invalid path segment"));
        assert!(err("[profiles.a]\nmode = \"audit\"\n[[bindings]]\ncgroup = \"rk.slice/x\"\nprofile = \"a\"\n[[bindings]]\ncgroup = \"rk.slice/x\"\nprofile = \"a\"\n")
            .contains("bound more than once"));
        assert!(err("[profiles.\"a b\"]\nmode = \"audit\"\n").contains("names may use only"));
    }

    #[test]
    fn profile_ids_are_stable_across_reloads() {
        let mut ids = ProfileIds::default();
        let one = parse("[profiles.b]\nmode = \"audit\"\n", &mut ids).unwrap();
        let two = parse(
            "[profiles.a]\nmode = \"audit\"\n[profiles.b]\nmode = \"audit\"\n",
            &mut ids,
        )
        .unwrap();
        let b1 = one.profiles.iter().find(|p| p.name == "b").unwrap().id;
        let b2 = two.profiles.iter().find(|p| p.name == "b").unwrap().id;
        assert_eq!(b1, b2);
        assert_ne!(two.profiles.iter().find(|p| p.name == "a").unwrap().id, b2);
    }

    #[test]
    fn flattening_keeps_enclosing_deny_rules() {
        // The /16 entry is the longest match for 10.1.2.3, but only the /8 rule
        // matches port 443. Without flattening the kernel would miss it.
        let p = policy(
            r#"
            [profiles.a]
            mode = "enforce"
            network.default = "allow"
            network.include = []
            [[profiles.a.network.deny]]
            cidr = "10.0.0.0/8"
            ports = ["443"]
            [[profiles.a.network.deny]]
            cidr = "10.1.0.0/16"
            ports = ["22"]
        "#,
        );
        let c = compile(&p, 1).unwrap();
        let id = p.profiles[0].id;
        for (addr, port) in [
            ("10.1.2.3", 443),
            ("10.1.2.3", 22),
            ("10.9.9.9", 443),
            ("10.1.2.3", 80),
        ] {
            assert_eq!(
                c.lookup(id, ip(addr), port, PROTO_TCP),
                evaluate(&p, id, ip(addr), port, PROTO_TCP),
                "{addr}:{port}"
            );
        }
        assert_eq!(
            c.lookup(id, ip("10.1.2.3"), 443, PROTO_TCP).unwrap().action,
            Action::Deny
        );
    }

    #[test]
    fn too_many_ranges_is_a_clear_error() {
        let mut text = String::from("[profiles.a]\nmode = \"enforce\"\nnetwork.include = []\n");
        for port in 1..=9 {
            text.push_str(&format!(
                "[[profiles.a.network.allow]]\ncidr = \"10.0.0.0/8\"\nports = [\"{port}\"]\n"
            ));
        }
        let p = policy(&text);
        let e = compile(&p, 1).unwrap_err().to_string();
        assert!(e.contains("kernel limit is 8"), "{e}");
    }

    #[test]
    fn generation_zero_is_rejected() {
        assert!(compile(&policy(BASIC), 0).is_err());
    }

    #[test]
    fn compiled_profiles_carry_mode_default_and_flags() {
        let c = compile(&policy(BASIC), 7).unwrap();
        assert_eq!(c.generation, 7);
        assert_eq!(
            c.profiles[0],
            CompiledProfile {
                id: 0,
                mode: Mode::Enforce,
                net_default: Action::Deny,
                // No exec section: exec policy inactive.
                flags: FLAG_DENY_RAW_SOCKETS | FLAG_EXEC_ALLOW_UNLINKED
            }
        );
        assert_eq!(
            c.profiles[1],
            CompiledProfile {
                id: 1,
                mode: Mode::Enforce,
                net_default: Action::Deny,
                flags: FLAG_DENY_RAW_SOCKETS | FLAG_EXEC_DENY_DEFAULT
            }
        );
        assert!(c.deny.iter().all(|e| e.ranges.len() <= MAX_RANGES));
    }

    const EXEC: &str = r#"
        [profiles.agent]
        mode = "enforce"
        [profiles.agent.exec]
        allow = ["/usr/bin/git", "/bin/sh"]
        allow_dirs = ["/opt/agent/bin"]

        [profiles.loose]
        mode = "audit"
        [profiles.loose.exec]
        default = "allow"
        allow_unlinked = true
    "#;

    #[test]
    fn parses_exec_sections() {
        let p = policy(EXEC);
        let agent = p.profiles.iter().find(|p| p.name == "agent").unwrap();
        let exec = agent.exec.as_ref().unwrap();
        assert_eq!(exec.default, Action::Deny);
        assert_eq!(exec.allow.len(), 3);
        assert_eq!(exec.allow[2].kind, ExecPathKind::Dir);
        assert!(p
            .origins
            .iter()
            .any(|o| o.id == exec.allow[0].id && o.origin == "exec.allow[0] /usr/bin/git"));

        let c = compile(&p, 1).unwrap();
        assert_eq!(c.exec.len(), 3);
        assert!(c.exec.iter().all(|e| e.profile == agent.id));
        let flags = |name: &str| {
            let id = p.profiles.iter().find(|p| p.name == name).unwrap().id;
            c.profiles.iter().find(|cp| cp.id == id).unwrap().flags
        };
        assert_eq!(
            flags("agent") & FLAG_EXEC_DENY_DEFAULT,
            FLAG_EXEC_DENY_DEFAULT
        );
        assert_eq!(flags("agent") & FLAG_EXEC_ALLOW_UNLINKED, 0);
        assert_eq!(flags("loose") & FLAG_EXEC_DENY_DEFAULT, 0);
        assert_eq!(
            flags("loose") & FLAG_EXEC_ALLOW_UNLINKED,
            FLAG_EXEC_ALLOW_UNLINKED
        );
    }

    #[test]
    fn exec_errors_are_clear() {
        assert!(
            err("[profiles.a]\nmode = \"enforce\"\n[profiles.a.exec]\nallow = [\"bin/sh\"]\n")
                .contains("must be an absolute path")
        );
        assert!(
            err("[profiles.a]\nmode = \"enforce\"\n[profiles.a.exec]\nrequire_hash = true\n")
                .contains("not supported by this release")
        );
        assert!(
            err("[profiles.a]\nmode = \"enforce\"\n[profiles.a.exec]\nbogus = 1\n")
                .contains("unknown field")
        );
    }

    #[test]
    fn quarantine_is_built_in_and_reserved() {
        let p = policy("[profiles.a]\nmode = \"audit\"\n");
        let q = p.profiles.iter().find(|p| p.name == QUARANTINE).unwrap();
        assert_eq!(q.mode, Mode::Enforce);
        assert_eq!(q.net_default, Action::Deny);
        assert!(q.rules.is_empty());
        assert_eq!(q.exec.as_ref().unwrap().allow.len(), 0);
        assert!(err("[profiles.quarantine]\nmode = \"audit\"\n").contains("built-in profile"));
        // Its id is stable across reloads like any other profile.
        let mut ids = ProfileIds::default();
        let one = parse("[profiles.a]\nmode = \"audit\"\n", &mut ids).unwrap();
        let two = parse(
            "[profiles.b]\nmode = \"audit\"\n[profiles.a]\nmode = \"audit\"\n",
            &mut ids,
        )
        .unwrap();
        let qid = |p: &Policy| p.profiles.iter().find(|p| p.name == QUARANTINE).unwrap().id;
        assert_eq!(qid(&one), qid(&two));
    }

    #[test]
    fn parses_files_sections() {
        let p = policy(
            r#"
            [profiles.agent]
            mode = "enforce"
            [profiles.agent.exec]
            allow = ["/usr/bin/git"]
            [[profiles.agent.files.deny]]
            path = "/home/agent/.ssh"
            subtree = true
            access = ["all"]
            [[profiles.agent.files.deny]]
            path = "/etc/hosts"
            access = ["write", "truncate"]
        "#,
        );
        let agent = p.profiles.iter().find(|p| p.name == "agent").unwrap();
        // credentials list (optional entries) + two explicit rules.
        assert!(agent
            .files
            .rules
            .iter()
            .any(|r| r.path == "/etc/shadow" && r.optional));
        let hosts = agent
            .files
            .rules
            .iter()
            .find(|r| r.path == "/etc/hosts")
            .unwrap();
        assert_eq!(hosts.deny_mask, FILE_WRITE | FILE_TRUNCATE);
        assert!(!hosts.optional);
        let ssh = agent
            .files
            .rules
            .iter()
            .find(|r| r.path == "/home/agent/.ssh")
            .unwrap();
        assert!(ssh.subtree);
        assert_eq!(ssh.deny_mask, FILE_ALL);
        // [exec] present: protect_exec_allowlist defaults on.
        assert!(agent.files.protect_exec_allowlist);

        let c = compile(&p, 1).unwrap();
        let git = c
            .files
            .iter()
            .find(|f| f.profile == agent.id && f.path == "/usr/bin/git")
            .unwrap();
        assert_eq!(git.target, FileTarget::Exec(ExecPathKind::File));
        assert_eq!(git.deny_mask, PROTECT_EXEC_MASK);
    }

    #[test]
    fn files_defaults_and_errors() {
        let p = policy("[profiles.a]\nmode = \"audit\"\n");
        let a = &p.profiles[0];
        assert!(!a.files.protect_exec_allowlist); // no [exec] section
        assert!(a.files.rules.iter().all(|r| r.optional)); // only the built-in list
        let none = policy("[profiles.a]\nmode = \"audit\"\n[profiles.a.files]\ninclude = []\n");
        assert!(none.profiles[0].files.rules.is_empty());
        assert!(err("[profiles.a]\nmode = \"audit\"\n[[profiles.a.files.deny]]\npath = \"etc/x\"\naccess = [\"read\"]\n")
            .contains("must be an absolute path"));
        assert!(err("[profiles.a]\nmode = \"audit\"\n[[profiles.a.files.deny]]\npath = \"/x\"\naccess = [\"eat\"]\n")
            .contains("unknown access"));
        assert!(err("[profiles.a]\nmode = \"audit\"\n[[profiles.a.files.deny]]\npath = \"/x\"\naccess = []\n")
            .contains("at least one access"));
        assert!(
            err("[profiles.a]\nmode = \"audit\"\n[profiles.a.files]\ninclude = [\"nope\"]\n")
                .contains("unknown files list")
        );
    }

    #[test]
    fn launchable_by_defaults_to_root_and_validates() {
        let p = policy("[profiles.a]\nmode = \"audit\"\n");
        assert_eq!(
            p.profiles[0].launchable_by,
            vec![Principal::User("root".into())]
        );
        let q = p.profiles.iter().find(|p| p.name == QUARANTINE).unwrap();
        assert!(q.launchable_by.is_empty());

        let p = policy("[profiles.a]\nmode = \"audit\"\nlaunchable_by = [\"group:agents\", \"uid:1000\", \"user:alice\"]\n");
        assert_eq!(
            p.profiles[0].launchable_by,
            vec![
                Principal::Group("agents".into()),
                Principal::Uid(1000),
                Principal::User("alice".into())
            ]
        );
        assert!(
            err("[profiles.a]\nmode = \"audit\"\nlaunchable_by = [\"alice\"]\n")
                .contains("launchable_by")
        );
        assert!(
            err("[profiles.a]\nmode = \"audit\"\nlaunchable_by = [\"uid:x\"]\n")
                .contains("not a numeric id")
        );
        assert_eq!(parse_principal("group:rk").unwrap().to_string(), "group:rk");
    }

    #[test]
    fn diff_reports_changes_and_nothing_for_identical_policies() {
        let a = policy(BASIC);
        assert!(diff(Some(&a), &a).is_empty());

        let b = policy(
            r#"
            [profiles.agent]
            mode = "audit"
            network.default = "deny"

            [[profiles.agent.network.allow]]
            cidr = "10.20.0.0/16"
            ports = ["443"]
            proto = ["tcp"]

            [profiles.extra]
            mode = "audit"
        "#,
        );
        let d = diff(Some(&a), &b);
        assert!(d.contains(&"+ profile extra".to_string()), "{d:#?}");
        assert!(d.contains(&"- agent: mode = enforce".to_string()), "{d:#?}");
        assert!(d.contains(&"+ agent: mode = audit".to_string()), "{d:#?}");
        assert!(
            d.iter()
                .any(|l| l.starts_with("- agent: network.deny ::ffff:10.20.5.0/120")),
            "{d:#?}"
        );
        assert!(
            d.iter().any(|l| l
                .starts_with("- agent: network.allow ::ffff:10.20.0.0/112 ports 443,8000-8100")),
            "{d:#?}"
        );
        assert!(
            d.contains(&"- binding rk.slice/agent-1 -> agent".to_string()),
            "{d:#?}"
        );

        // No active policy: everything is an addition.
        assert!(diff(None, &a).iter().all(|l| l.starts_with('+')));
    }

    #[test]
    fn builtin_lists_parse_and_cite_sources() {
        for (name, _) in BUILTIN_LISTS {
            let list = builtin_list(name).unwrap();
            assert!(!list.deny.is_empty());
            for r in &list.deny {
                assert!(r.source.starts_with("https://"), "{}", r.cidr);
                parse_cidr(&r.cidr).unwrap();
            }
        }
    }

    // ---- property test: compiled lookup == reference semantics ----

    fn arb_rule() -> impl Strategy<Value = String> {
        (
            prop::bool::ANY,
            0u8..4,
            prop::sample::select(vec![8u8, 12, 16, 20, 24, 28, 32]),
            prop::collection::vec(
                prop::sample::select(vec!["22", "53", "80", "443", "1000-2000", "*"]),
                0..3,
            ),
            prop::collection::vec(
                prop::sample::select(vec!["tcp", "udp", "other", "any"]),
                0..2,
            ),
        )
            .prop_map(|(deny, b, len, ports, protos)| {
                let base = Ipv4Addr::new(10, b, 0, 0);
                let net = ipnet::Ipv4Net::new(base, len).unwrap().trunc();
                let ports: Vec<String> = ports.iter().map(|p| format!("\"{p}\"")).collect();
                let protos: Vec<String> = protos.iter().map(|p| format!("\"{p}\"")).collect();
                format!(
                    "[[profiles.p.network.{}]]\ncidr = \"{net}\"\nports = [{}]\nproto = [{}]\n",
                    if deny { "deny" } else { "allow" },
                    ports.join(", "),
                    protos.join(", ")
                )
            })
    }

    proptest! {
        #[test]
        fn compiled_lookup_matches_reference(
            rules in prop::collection::vec(arb_rule(), 0..6),
            default_deny in prop::bool::ANY,
            queries in prop::collection::vec((0u8..4, 0u8..4, any::<u8>(), prop::sample::select(vec![22u16, 53, 80, 443, 1500, 3000]), prop::sample::select(vec![PROTO_TCP, PROTO_UDP, PROTO_OTHER])), 1..20),
        ) {
            let mut text = format!(
                "[profiles.p]\nmode = \"enforce\"\nnetwork.default = \"{}\"\n",
                if default_deny { "deny" } else { "allow" }
            );
            for r in &rules { text.push_str(r); }
            let p = parse(&text, &mut ProfileIds::default()).unwrap();
            // Over-limit policies are rejected at compile time; nothing to compare.
            if let Ok(c) = compile(&p, 1) {
                let id = p.profiles[0].id;
                for (b, c3, d, port, proto) in queries {
                    let addr = IpAddr::V4(Ipv4Addr::new(10, b, c3, d));
                    prop_assert_eq!(c.lookup(id, addr, port, proto), evaluate(&p, id, addr, port, proto), "{} port {} proto {}", addr, port, proto);
                }
            }
        }
    }
}

#[cfg(test)]
mod k8s_tests {
    use super::*;

    const K8S: &str = r#"
[profiles.research]
mode = "enforce"
[profiles.strict]
mode = "enforce"
[profiles.open]
mode = "audit"

[kubernetes.namespaces.agents]
default = "research"
allowed = ["research", "strict"]

[kubernetes.namespaces.locked]
allowed = ["strict"]
"#;

    fn policy(text: &str) -> Policy {
        parse(text, &mut ProfileIds::default()).unwrap()
    }

    fn err(text: &str) -> String {
        parse(text, &mut ProfileIds::default())
            .unwrap_err()
            .to_string()
    }

    /// Every row of the table in docs/design/phase-5b.md §4.
    #[test]
    fn pod_profile_resolution_table() {
        let p = policy(K8S);
        // Namespace not listed.
        assert_eq!(p.resolve_pod_profile("default", None), Ok(None));
        assert_eq!(
            p.resolve_pod_profile("default", Some("open")),
            Ok(Some("open".into()))
        );
        // Listed namespace with a default.
        assert_eq!(
            p.resolve_pod_profile("agents", None),
            Ok(Some("research".into()))
        );
        assert_eq!(
            p.resolve_pod_profile("agents", Some("strict")),
            Ok(Some("strict".into()))
        );
        let e = p.resolve_pod_profile("agents", Some("open")).unwrap_err();
        assert!(e.contains("not allowed in namespace `agents`"), "{e}");
        // Listed namespace without a default: the annotation is mandatory.
        let e = p.resolve_pod_profile("locked", None).unwrap_err();
        assert!(e.contains("has no default profile"), "{e}");
        // Unknown, empty and quarantine profiles are refused everywhere.
        for name in ["nope", "", QUARANTINE] {
            for ns in ["default", "agents"] {
                assert!(
                    p.resolve_pod_profile(ns, Some(name)).is_err(),
                    "{ns}/{name}"
                );
            }
        }
    }

    #[test]
    fn allowed_defaults_to_default() {
        let p = policy(
            "[profiles.a]\nmode = \"enforce\"\n[kubernetes.namespaces.ns]\ndefault = \"a\"\n",
        );
        assert_eq!(p.namespaces["ns"].allowed, vec!["a".to_string()]);
    }

    #[test]
    fn namespace_rules_are_validated() {
        let base = "[profiles.a]\nmode = \"enforce\"\n";
        let cases = [
            ("[kubernetes.namespaces.ns]\n", "needs `default`"),
            ("[kubernetes.namespaces.ns]\nallowed = []\n", "must not be empty"),
            ("[kubernetes.namespaces.ns]\ndefault = \"b\"\n", "unknown profile `b`"),
            (
                "[kubernetes.namespaces.ns]\ndefault = \"quarantine\"\n",
                "unknown profile `quarantine`",
            ),
            (
                "[profiles.b]\nmode = \"enforce\"\n[kubernetes.namespaces.ns]\ndefault = \"a\"\nallowed = [\"b\"]\n",
                "must also be in `allowed`",
            ),
            ("[kubernetes.namespaces.Bad_Name]\ndefault = \"a\"\n", "valid Kubernetes namespace"),
            ("[kubernetes.namespaces.ns]\ndefault = \"a\"\nextra = 1\n", "unknown field"),
        ];
        for (extra, want) in cases {
            let e = err(&format!("{base}{extra}"));
            assert!(e.contains(want), "{extra:?}: {e}");
        }
    }

    #[test]
    fn diff_reports_namespace_changes() {
        let old = policy(K8S);
        let new = policy(&K8S.replace("default = \"research\"", "default = \"strict\""));
        let d = diff(Some(&old), &new);
        assert!(
            d.iter()
                .any(|l| l.starts_with("- kubernetes namespace agents: default research")),
            "{d:?}"
        );
        assert!(
            d.iter()
                .any(|l| l.starts_with("+ kubernetes namespace agents: default strict")),
            "{d:?}"
        );
        assert!(diff(Some(&old), &old).is_empty());
    }
}

#[cfg(test)]
mod normalisation_props {
    use super::*;
    use proptest::prelude::*;
    use std::net::Ipv4Addr;

    proptest! {
        /// Phase 8 §3.3: every IPv4 CIDR normalises to its v4-mapped IPv6
        /// network (prefix + 96), the form the kernel tries match against.
        #[test]
        fn ipv4_cidr_normalises_to_v4_mapped(a in any::<u32>(), len in 0u8..=32) {
            let net = ipnet::Ipv4Net::new(Ipv4Addr::from(a), len).unwrap().trunc();
            let parsed = parse_cidr(&net.to_string()).unwrap();
            prop_assert_eq!(parsed.prefix_len(), len + 96);
            prop_assert_eq!(parsed.network(), net.network().to_ipv6_mapped());
        }

        /// Any address inside the CIDR, written as v4 or v4-mapped v6, gets
        /// the same verdict from the reference evaluator.
        #[test]
        fn v4_and_v4_mapped_get_the_same_verdict(a in any::<u32>(), len in 8u8..=32, host in any::<u32>()) {
            let net = ipnet::Ipv4Net::new(Ipv4Addr::from(a), len).unwrap().trunc();
            let mask = if len == 32 { 0 } else { u32::MAX >> len };
            let inside = Ipv4Addr::from(u32::from(net.network()) | (host & mask));
            let text = format!(
                "[profiles.p]\nmode = \"enforce\"\nnetwork.default = \"allow\"\n\
                 [[profiles.p.network.deny]]\ncidr = \"{net}\"\nproto = [\"udp\"]\n"
            );
            let policy = parse(&text, &mut ProfileIds::default()).unwrap();
            let id = policy.profiles.iter().find(|p| p.name == "p").unwrap().id;
            let v4 = evaluate(&policy, id, IpAddr::V4(inside), 53, PROTO_UDP).unwrap();
            let v6 = evaluate(&policy, id, IpAddr::V6(inside.to_ipv6_mapped()), 53, PROTO_UDP).unwrap();
            prop_assert_eq!(v4.action, Action::Deny);
            prop_assert_eq!(v4, v6);
        }
    }
}
