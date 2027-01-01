# Design note: tell a governed run why it was denied (#139)

Status: **ACCEPTED** (2027-01-01; the maintainer approved the three decisions
in section 7 in [#153](https://github.com/Keter-Lab/reality-kernel/pull/153)).
Details settled during the implementation are marked in section 7.
Baseline: `cd16af9`.
References: [#139](https://github.com/Keter-Lab/reality-kernel/issues/139),
[#140](https://github.com/Keter-Lab/reality-kernel/issues/140),
[#152](https://github.com/Keter-Lab/reality-kernel/issues/152).

## 1. Problem and scope

Every denial looks the same to the process: `EPERM`, "Operation not
permitted". A denied address, an unlisted program and a protected file cannot
be told apart, from each other or from an ordinary permission error, so an
agent retries or gives up without knowing why. The reason is recorded, but
only in the audit log, which is for the operator.

Goal: a process started with `rk run`, and whatever started it, can read a
structured reason for each denial without parsing the audit log.

Three facts from the current code shape the design:

- **The reason arrives after the error.** The hook returns `EPERM` at once;
  the event waits in the ring buffer for up to 100 ms
  (`consumer::Config::poll_timeout`). In a Linux 7.0 VM, 60 runs of a process
  that exits soon after one denied `connect` had the event handled 4 to 99 ms
  after the error, and in 10 of them only after `rk run` had already exited.
- **A governed process may not talk to agentd.** `governed_caller` refuses
  every request from one, and the `agent-authorisation` criterion proves it.
- **The launcher and the agent usually share a uid.** `handle_run` starts the
  agent as the caller unless the caller is root. Whatever `rk run` receives
  must be treated as known to the agent.

Out of scope: Kubernetes containers (they have no `rk run` connection),
listing what is allowed (`rk status --policy` does that for a policy admin),
and asking for more access.

## 2. Options

| Option | Assessment |
|---|---|
| Print reasons on the stderr of `rk run` | Not recommended. It is the same descriptor the agent writes to, so lines would mix with its output and break a full-screen interface, and an agent governed as a whole never sees it. |
| Let a governed process ask agentd | Not recommended. It opens the control socket to the workload it is closed to, and weakens `agent-authorisation`. |
| A second, read-only socket for governed processes | Possible later, for containers. It is a new surface for untrusted input that `rk run` does not need. |
| A different errno for each reason | Rejected. Too little room for a reason, and programs already handle `EPERM`. |
| Send reasons over the open `rk run` connection, written to a file the caller names | **Recommended.** No new listener, no request from a governed process, no BPF or ABI change. |

## 3. Proposed design

`rk run --denials FILE` writes one JSON line for each enforced denial of that
run. Without the flag nothing changes.

1. `rk run` creates `FILE` before it asks for the launch: a new file, mode
   0600, never through a link (the rules of `rk-cli/src/safe_write.rs`). It
   sets `RK_DENIALS` to the absolute path in the agent's environment, except
   when the caller is root: the agent then runs as another user and cannot
   read the file, which is for the supervisor only. When nothing was started,
   the unused file is removed, so the same command can be tried again. A
   launch that the policy itself denied (the program is not on the exec
   allowlist) keeps the file, with that denial in it.
2. `Request::Run` gains an optional field asking for denials, and
   `RunStarted` one confirming it. Both have serde defaults, so old and new
   versions work together; `rk run` warns when the sensor is too old to
   confirm.
3. The observer puts each denial of such a run in a bounded queue in
   `AgentRegistry`, like `timeout_events`. It never waits for a reader.
4. The waiter task of the run, which already polls about every 15 ms, sends
   queued denials to `rk run` without blocking. A stopped `rk run` must not
   delay reaping or `--max-runtime`.
5. `RunExited` is held back until the last denials are delivered (next
   section).

### When the agent exits before the reason arrives

Today this is the 10 in 60 case from section 1: `rk run` is gone before the
event is handled. The design does not accept that loss. `rk run` exits only
when the daemon sends `RunExited`, so the daemon waits:

1. The agent is reaped and its cgroup is empty, which the daemon already waits
   for today, so no new event can come from it.
2. The sensor finishes one full ring drain that began after that point. Every
   event of the run is then handled, which takes about 100 ms at most on an
   idle host.
3. The waiter sends the remaining denials, then `RunExited`. `rk run` writes
   them, adds `{"v":1,"complete":true}` as the last line, and exits.

The wait applies only with `--denials` and never exceeds 500 ms, so a busy
sensor cannot hang `rk run`. What can still be lost from the file:

| Case | Result |
|---|---|
| The 500 ms limit is reached | The denials not sent yet are counted in a `lost` line, and the last line is `{"v":1,"complete":false}`; later denials are not in the file |
| `rk run` is killed, or the sensor restarts | No `complete` line; the file ends where it was |
| The ring buffer or the channel overflowed | The event never reaches the sensor's worker, so the file cannot know; the audit log records the loss, as today |

In the first two cases the denials are still in the audit log. A reader must
treat the file as partial when it has no `"complete":true`, or has a `lost`
line (below).

Limits per run: 256 queued denials and 100 lines a second. The rest are
counted and written as `{"v":1,"lost":N}`. Enforcement and the audit log do
not depend on any of this.

## 4. What a line contains

```json
{"v":1,"time":1798785521426,"pid":207,"action":"connect","target":"10.99.0.1:443/tcp","profile":"agent","reason":"deny_rule","rule_id":10,"policy_gen":1,"boundary":"10.99.0.0/16"}
{"v":1,"time":1798785521426,"pid":209,"action":"exec","target":"/usr/bin/true","profile":"agent","reason":"not_allowed","rule_id":0,"policy_gen":1}
```

`action` is `connect`, `send`, `socket`, `tun`, `exec` or `file`. `target` is
what the event holds. For a file that is only the last part of its path, so
the rule's path in `boundary` is what makes the line useful; `access` lists
what was asked of the file, with the names the audit log uses.

Rule id 0 covers several cases today. `reason` separates them, using the
fields and flags the events already have and the active policy:

| `reason` | Meaning | `boundary` |
|---|---|---|
| `deny_rule` | A network or file deny rule matched | The rule's CIDR or path |
| `not_allowed` | No allow rule matched (network default, exec allowlist) | none |
| `protected_executable` | A write to a program on the exec allowlist (`protect_exec_allowlist`) | none |
| `unlinked_executable` | A program with no file on disk (memfd, deleted) | none |
| `raw_socket` | Raw, packet or other unobserved socket, or TUN/TAP | none |
| `path_too_deep` | The 32-level path check failed closed | none |
| `fail_closed` | Stale heartbeat or missing profile entry | none |

A rule id only has meaning within its policy generation. The sensor looks it
up in the policy of the event's generation, and knows the current one and the
one before it (#152). When the event is older than that, the line has no
`boundary`.

## 5. What is safe to expose

Section 1 makes the rule simple: send only what the agent may know. That is
its own action, the profile it was started with, and the limit of the one
rule that stopped it.

| Not sent | Why |
|---|---|
| Allow rules, or how close the action was to one | A list of what is open helps a compromised agent more than an honest one |
| The position of a rule in the policy, and other rules | Host policy detail the agent does not need |
| Command-line arguments | They can hold secrets, and the file outlives the run |
| Self-protection (`tamper`) decisions | No honest tool needs them, and they would be feedback for an attack on the sensor; they stay in the audit log |
| `audit_would_deny` decisions | Nothing was denied, and telling the agent would change the behaviour `rk policy suggest` learns from |

`boundary` does reveal something: in a default-deny profile, probing alone
cannot tell a deny rule from the default. `rk init` writes the policy file
with mode 0644, so on a default install the agent can read the rule anyway,
and it cannot act on it: the action stays denied. A hardened install with a
private policy file may want to turn `boundary` off; there is no setting for
that yet, and it can be added later.

The file is advisory. An agent with the same uid can edit it, nothing reads
it back, and the signed audit log stays the record. Paths come from the
agent, so JSON escaping applies, and a consumer must treat them as data.

## 6. Acceptance criteria and proposed named tests

These are design acceptance targets, not current test results. Proposed
criterion: `agent-denial-reasons`.

| Test | Expected evidence |
|---|---|
| `denial_reason_for_every_kind` | Each event kind and flag maps to its reason and boundary. |
| `denial_omits_policy_details` | No allow rule, rule position or argument appears in any line. |
| `denial_of_old_generation_has_no_boundary` | A reload never gives a line another rule's boundary. |
| `run_protocol_compatible_without_denials` | Old client with new sensor, and the reverse, still run agents. |
| `denials_file_never_follows_a_link` | An existing file or planted link is refused before launch. |
| `vm:run_denials_readable_by_agent` | An agent with the caller's uid is denied, and reads why in the file `RK_DENIALS` names. |
| `vm:run_denials_explain_refused_launch` | A program the policy refuses to start is named; a launch refused for another reason leaves no file. |
| `vm:run_denials_reports_each_kind` | Every reason an unprivileged agent can cause is reported. |
| `vm:run_denials_delivered_before_exit` | A process that exits right after `EPERM` always has its line and `"complete":true`, over repeated runs. |
| `vm:run_denials_partial_file_is_marked` | At the wait limit the file ends with `"complete":false`; with `rk run` killed it has no `complete` line; the audit log has the denials both times. |
| `vm:run_denials_flood_is_bounded` | With denials in a loop and `rk run` stopped, `--max-runtime` still fires on time, and losses are counted. |
| `vm:run_denials_only_own_run` | Two agents each see only their own denials. |
| `vm:run_denials_silent_in_audit_mode` | An AUDIT profile writes no line. |
| `vm:governed_agent_refused_by_control_socket` | Existing test, unchanged. |

Documentation to update with the implementation: `docs/agents.md` (what an
agent should do on `EPERM`), `docs/policy.md` and `docs/threat-model.md`.

## 7. Decisions

Agreed in [#139](https://github.com/Keter-Lab/reality-kernel/issues/139#issuecomment-8275799960):

- Reasons go over the `rk run` connection into a caller-named file, and the
  control socket stays closed to governed processes.
- Only denials are sent; allow rules, other rules and self-protection
  decisions are left out.
- A short grace period before `rk run` exits is acceptable if it is explicit.
  The 500 ms limit and the partial-file marking in section 3 are this note's
  proposal for it.

Approved in [#153](https://github.com/Keter-Lab/reality-kernel/pull/153):

1. `boundary` is sent. Turning it off for an install with a private policy
   file can come later (section 5).
2. Nothing is written for audit-mode decisions (section 5).
3. Containers are a separate later phase.

Settled during the implementation, after that approval:

- A launch the policy denied is explained in the file; when nothing was
  started for another reason, the unused file is removed (section 3).
- Denials not sent when the 500 ms limit is reached are counted in a `lost`
  line (section 3).
- `boundary` is also known for the policy before the current one (section 4).

The timings in section 1 were measured on the sensor before this change.
