# Design note: btrfs-aware exec identity (#129)

Status: **PROPOSED**. This is a design-only contribution; implementation requires
the maintainer to mark the note ACCEPTED under GOVERNANCE.md.
Baseline: `497cebd109959fd6a1a6b8835938a948efe60d53`.
Reference: [#129](https://github.com/Keter-Lab/reality-kernel/issues/129).

## 1. Problem and scope

The current exec allowlist identifies file objects by superblock device and
inode within the governed scope. Btrfs inode identity also depends on the
subvolume. The current refusal of btrfs exec allowlists is a necessary
fail-closed boundary until that identity can be represented consistently.

Support btrfs without loosening existing exec checks, file mutation
protection, non-btrfs policies, profile/generation isolation, script and
interpreter checks, or atomic apply/reload. This note does not redesign
file-deny policy or change the user-facing TOML syntax.

## 2. Options

| Option | Assessment |
|---|---|
| Continue refusing btrfs | Safe baseline; excludes supported btrfs use cases. |
| Use pathname or mount-view identity | Reject: not a stable object identity across supported views. |
| Add a containing-subvolume component to the exec identity | Recommended, subject to real kernel capability and migration evidence. |

The new exec identity must distinguish a valid non-btrfs object, a valid
btrfs object and an unavailable or ambiguous identity. Unknown must never
be encoded as a valid identity. The current refusal remains whenever a
required capability or identity cannot be established.

## 3. Proposed design

- Extend the exec identity, retaining superblock device and inode and adding
  an explicit btrfs subvolume identifier. Both userspace rule resolution and
  the exec enforcement paths must agree on the exact object's identity.
- Resolve from the file object rather than relying on a path or mount name.
  Validate identities before writing the next policy slot, and deduplicate
  rules using the complete identity. All-or-nothing apply remains.
- Keep the current conservative file-deny identity and protections intact.
  A file-deny semantic change would require separate design approval.
- Include the qualified identity in exec telemetry and policy suggestions.
  Old unqualified btrfs records remain readable but must not automatically
  create an allow rule. Do not change audit integrity guarantees.

Relevant current code: `rk-sensor/src/identity.rs` and `policy.rs`;
`rk-bpf/include/rk_abi.h`, `rk-bpf/src/exec.bpf.c`,
`rk-ebpf-common`, the sensor decoder/observer, the audit record model,
and `rk-cli/src/suggest.rs`.

The vendored kernel types and supported kernel capabilities must be checked
before selecting a compatible implementation. Unsupported configurations
must continue refusing btrfs exec allowlists; loading the new code must not
break ordinary non-btrfs profiles.

## 4. Compatibility and migration

Treat key and event layout changes as explicit versioned ABI changes. Prepare
a new compatible policy and pin set using the existing make-before-break
upgrade contract; retain old bindings until the new state is verified.
Failure or interruption must preserve the prior protection. Do not interpret
old map bytes as a new key layout or silently discard rules on downgrade.
Historical audit segments remain verifiable.

## 5. Acceptance criteria and proposed named tests

The following names are proposed, not implemented or run.

| Test | Expected evidence |
|---|---|
| `exec_btrfs_distinct_subvolumes` | Disposable real btrfs fixtures have distinct qualified identities and correct separate allow/deny decisions. |
| `exec_btrfs_allow_dirs_qualified` | Directory-derived rules retain correct object scope. |
| `exec_btrfs_protect_allowlist` | Existing file mutation protection remains effective. |
| `exec_btrfs_failed_resolution_keeps_policy` | Unsupported or ambiguous identity is refused; prior policy remains active. |
| `exec_btrfs_audit_reports_identity` | Audit records carry qualified decision identity. |
| `suggest_btrfs_qualified_and_legacy_not_learned` | Old or ambiguous records do not generate rules automatically. |
| `exec_btrfs_non_btrfs_unchanged` | Existing ordinary filesystem tests remain unchanged. |
| `upgrade_btrfs_identity_no_gap` | Failed migration/rollback retains enforceable protection. |

Use synthetic benign files in disposable VMs, not host data. Unit tests cover
identity representation, layout and policy validation; the real supported
kernel matrix, conformance, performance budgets and traceability must pass.
At baseline the existing file-identity criterion does not by itself prove
this btrfs exec behavior; add and verify the real fixture before any claim.

## 6. Decisions requested

1. Approve the qualified exec-only identity and conservative file-deny scope.
2. Choose a capability-gated kernel/userspace identity mechanism after
   validating supported kernels and agree on the ABI/telemetry version.
3. Approve fail-closed migration, historical audit behavior and VM evidence.

No implementation or kernel test result is claimed by this design note.
