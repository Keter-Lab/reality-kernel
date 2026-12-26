# Design note: opt-in DNS query policy (#131)

Status: **PROPOSED**. Design review and ACCEPTED status are required before
implementation (GOVERNANCE.md).
Baseline: `497cebd109959fd6a1a6b8835938a948efe60d53`.
References: [#131](https://github.com/Keter-Lab/reality-kernel/issues/131),
[#54](https://github.com/Keter-Lab/reality-kernel/issues/54).

## 1. Problem and scope

Current network rules evaluate address, port and protocol. They do not
evaluate the requested DNS name. An opt-in name policy should constrain
ordinary DNS queries from governed workloads before forwarding, and produce
an attributable audit decision. Existing profiles that do not opt in must
keep their current behavior.

The proposed first milestone is ordinary DNS over UDP and TCP, across
IPv4 and IPv6 in a supported isolated deployment. This is not a claim about
all encrypted/application traffic or arbitrary protocol payloads.

## 2. Options

| Option | Assessment |
|---|---|
| Keep address-only policy | Compatible, but no DNS-name decision. |
| Inspect DNS directly in every relevant kernel path | Not recommended initially: parser, transport coverage and attribution complexity need separate evidence. |
| Trusted, isolated, policy-aware resolver boundary | Recommended for an explicit supported deployment; refuse strict mode where the boundary cannot be enforced. |

The existing sock-address hooks in `rk-bpf/src/net.bpf.c` cannot infer DNS
names merely from an IP address. The resolver must be an enforceable
boundary, not just an optional client setting.

## 3. Proposed policy and enforcement

- Add an optional per-profile DNS section with `allow_names` containing
  exact normalized ASCII fully qualified names. Normalize case and a final
  root dot consistently; reject invalid or duplicate normalized entries.
  No wildcard support in the first version.
- Absent section preserves existing behavior. An enabled empty list denies
  all ordinary DNS queries. Explicit allow is required for every forwarded
  name; audit mode records would-deny decisions without changing the existing
  audit semantics.
- Route governed DNS through a trusted isolated resolver that associates
  each decision with the authenticated profile and active policy generation.
  Check before upstream forwarding. Resolver configuration is operator-owned.
  Unsupported deployments refuse strict policy rather than promising an
  unenforced guarantee.
- Apply bounded parsing and resource limits. Keep cache and lifecycle state
  scoped to the relevant policy generation, and fail closed during reload,
  rollback or service unavailability when enforcement is requested.
- Record denied decisions through the existing trusted audit pipeline,
  including profile, generation and a stable reason. Avoid storing query
  payloads or sensitive data in the default audit record.

Relevant areas: `rk-policy/src/net.rs` schema and reference evaluator,
`rk-sensor/src/policy.rs` policy apply, the kernel/loader ABI and existing
OCSF decoding pipeline. New hooks or changes to pin layout require review.

## 4. Compatibility and boundaries

Opt-in policy is additive; existing IP/CIDR decisions and deny precedence do
not change. A DNS allow does not authorize a destination connection.
Strict mode must explicitly validate whether the protected resolver
boundary is supported; other traffic and encrypted or local application
protocols are outside the DNS-only claim. Document those limits in
policy, agents and threat-model documentation.

Use the existing atomic policy generation/reload model; do not expose
unvalidated partially loaded policy. A resolver restart must not fail open.

## 5. Acceptance criteria and proposed named tests

These are design acceptance targets, not current test results.

| Test | Expected evidence |
|---|---|
| `dns_allow_exact_udp_tcp_v4_v6` | Allowed synthetic name resolves on supported DNS transports. |
| `dns_deny_unlisted_no_forward_and_audit` | Disallowed benign synthetic name is refused before forwarding and audited. |
| `dns_audit_would_deny` | Existing audit-only semantics are retained. |
| `dns_policy_normalization_and_parser_bounded` | Valid names normalize; invalid/duplicate entries reject; resource limits hold. |
| `dns_scope_reload_restart_closed` | Profile isolation and fail-closed lifecycle. |
| `dns_host_unchanged` | Existing profiles without the opt-in remain unchanged. |
| `dns_unsupported_posture_refused` | Apply refuses unsupported strict enforcement. |

Use synthetic loopback resolver fixtures and isolated disposable VM
environments, no external DNS or user data. Add reference model/conformance
cases and named traceability/evidence criteria. Required kernel, unit and
regression suites must pass before documenting support.

## 6. Decisions requested

Approve exact-name syntax and opt-in semantics, the trusted resolver scope and
supported deployment contract, audit fields/data minimization, and atomic
lifecycle behavior. Decide whether broader transports are a separate phase.
Proceed to #132 only after this design is accepted and its dependency is
established.

No implementation or runtime result is claimed.
