# Design note: hostname-aware network rules (#132)

Status: **PROPOSED**. Design-only; ACCEPTED status is required before
implementation under GOVERNANCE.md.
Baseline: `497cebd109959fd6a1a6b8835938a948efe60d53`.
References: [#132](https://github.com/Keter-Lab/reality-kernel/issues/132),
[#131](https://github.com/Keter-Lab/reality-kernel/issues/131),
[#54](https://github.com/Keter-Lab/reality-kernel/issues/54).
Dependency: accepted DNS resolver design in #131.

## 1. Problem and scope

A literal address rule can stop matching when the addresses behind a service
change. A hostname conveys requested destination intent, but an address by
itself is not sufficient evidence of that intent, especially for shared
infrastructure. A hostname rule must not weaken existing IP/CIDR enforcement.

Propose an explicitly hostname-aware broker for the first milestone. It
requires a supported broker-aware client, rather than promising transparency
for arbitrary applications or verification of every remote protocol.

## 2. Options

| Option | Assessment |
|---|---|
| DNS-derived IP allowlist alone | Reject as proof of a requested name; shared addresses are not a name identity. |
| SNI-only decision | Not a universal connection identity and does not cover every protocol. |
| Trusted broker evaluating explicit named requests with the #131 resolver | Recommended for an enforceable, documented initial scope. |

## 3. Proposed rule and connection model

Add a hostname alternative to the current network allow rule, mutually
exclusive with CIDR in an individual rule. Apply the same normalization
principles as #131 and validate port and protocol. Existing CIDR rule
syntax and evaluator behavior remain unchanged.

The broker authenticates the originating profile, checks the explicitly named
destination against the active policy, resolves with the trusted resolver and
evaluates resulting candidate addresses with existing applicable deny and
built-in constraints. Resolution lifetime is bounded by the accepted resolver
contract. Unsupported policies and stale generations fail closed; audit the
decision without storing sensitive application payloads.

The broker performs the supported named connection only after these checks.
An address is not a lasting grant for arbitrary independent connections.
A hostname rule does not itself authenticate server content or establish TLS
identity; transport-specific identity validation is a separate review topic.

## 4. Hostname/CIDR overlap and precedence

The two policy modes have separate authorization paths. Deny decisions
always retain precedence; a hostname rule cannot override an applicable
existing address or built-in deny. A named broker request needs its own
matching hostname allow (and resolver approval); a separate CIDR allow
does not replace that requirement. A direct IP connection is evaluated
under the existing CIDR policy, not under a learned hostname mapping.

| Request | Existing CIDR rule for selected address | Hostname rule | Expected result |
|---|---|---|---|
| Named, supported broker request | Explicit deny | Matching allow | Deny; existing deny wins. |
| Named, supported broker request | No explicit deny | Matching allow | Allow only if all broker/resolver constraints pass. |
| Named, supported broker request | Allow | No matching hostname allow | Deny under named-request policy. |
| Direct IP connection | No explicit allow, default deny | Any hostname allow | Deny; hostname rule gives no raw-address grant. |
| Direct IP connection | Explicit applicable CIDR allow | Any hostname allow | Existing CIDR decision applies, subject to deny precedence. |

A strict hostname-only profile requires network default deny and no other
independent address allowance that would contradict that intent. Mixed
profiles are permitted only with this distinction documented and
operator-visible. Validation should flag incompatible strict configurations;
do not silently change existing address policy to force hostname behavior.

## 5. Lifecycle and compatibility

Preserve existing address-only profiles and audit behavior. Use current
policy generations and trusted resolver lifecycle; stale broker state must
not authorize new connections. Refuse unsupported strict deployments.
Document broker-aware client requirement, shared address limitations,
existing CIDR precedence and unsupported transports in policy, agents and
threat-model documentation.

Audit decisions with profile, rule/generation and stable reason, using
existing OCSF infrastructure with data minimization.

## 6. Acceptance criteria and proposed named tests

None of these proposed tests have been implemented or run yet.

| Test | Expected evidence |
|---|---|
| `host_dns_change_allows_new_address` | A benign synthetic name remains authorized after the resolver changes its address, subject to all constraints. |
| `host_cidr_regression_deny_wins` | Existing explicit deny overrides named allow; literal CIDR behavior is unchanged. |
| `host_named_requires_hostname_allow` | CIDR allow alone does not authorize a named broker request. |
| `host_direct_ip_denied_when_no_cidr_allow` | Hostname-only profile does not create independent direct-address grants. |
| `host_explicit_cidr_allow_remains_independent` | Mixed profile retains an intentional address allow. |
| `host_shared_addr_not_authority` | Named authorization remains distinct even for synthetic services sharing an address. |
| `host_generation_revocation_and_audit` | Reload, expiry, restart and attribution remain fail-closed. |
| `host_unsupported_transport_refused` | Unsupported strict configurations are refused visibly. |

Use local synthetic resolver/service fixtures in disposable VMs. Preserve
existing reference evaluator/conformance evidence, add typed hostname
decision cases and traceability, and run the supported kernel matrix before
claiming functionality.

## 7. Decisions requested

1. Approve the broker-aware milestone versus requiring transparent client
   compatibility immediately.
2. Approve the precedence and mixed-profile rules in section 4.
3. Confirm the #131 dependency, lifecycle, audit scope and unsupported
   protocol handling before implementation.

No runtime behavior or performance result is claimed by this design note.
