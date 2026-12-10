# Reality Kernel vs. containers, sandboxes and EDR

Where Reality Kernel sits next to the tools people reach for first, and the
honest limit it shares with all of them. Full detail on what is and is not
covered: [threat model](threat-model.md).

## vs. Docker / firejail / gVisor

Docker, firejail and gVisor isolate a *process*: a namespace, a seccomp
profile, sometimes a userspace kernel standing in for the real one. The
profile is usually hand-written once for an image or a binary, and the same
for every run.

Reality Kernel governs a *workload run*: the policy is derived from what an
agent actually did on a prior run ([`rk policy
suggest`](agents.md#4-run-the-agent-then-ask-for-a-suggestion)), not
hand-written, and it is enforced in the kernel at the connect, exec and file
hooks a workload hits, not only at container creation. That also means it
layers under a container rather than replacing it: `rk-sensor` governs a
cgroup, and a container's cgroup is a cgroup. Running Reality Kernel and
Docker together governs what the container can do, not just what namespace
it runs in.

What this buys over a hand-written seccomp or firejail profile: a policy
that already matches the agent's real behavior, generated instead of
guessed, with every decision it enforces recorded in a signed audit log
([docs/audit.md](audit.md)) — not only "allowed or not" but "and here is the
record proving it".

## vs. EDR

EDR mostly watches and reacts: an agent on the host that correlates
behavior against malware signatures or anomaly models, usually after an
action has already happened, and alerts or kills a process once it decides
something is wrong.

Reality Kernel decides *before* the action: a denied connection, exec or
file access never completes — it fails with `EPERM` at the kernel hook, the
same syscall boundary the attempt went through
([containment scorecard](scorecard.md)). There is nothing to detect because
there is nothing to clean up afterward; the policy is deny-by-default, not
an alert threshold tuned against false positives.

The two are not a substitute for each other. EDR is still the right tool for
catching an attack Reality Kernel's policy did not anticipate (a connection
to an *allowed* destination carrying a known-bad payload, for instance —
content inspection is explicitly out of scope, see
[threat model §5](threat-model.md)); Reality Kernel is the right tool for
making sure the agent cannot do most of what it was never supposed to do in
the first place, regardless of whether anything upstream recognizes it as
an attack.

## The limit every one of these shares

All of the above — Reality Kernel included — enforce from inside the Linux
kernel the workload runs on. An agent with a working kernel exploit is
outside the reach of a kernel-level mechanism, same as it is outside the
reach of a container runtime or an EDR agent running on the same compromised
kernel. Keep the kernel patched
([supported kernels](../README.md#supported-kernels),
[hardening.md](hardening.md)); for a workload you do not trust at all, pair
Reality Kernel with stronger isolation underneath it (a microVM, gVisor, a
separate host) rather than relying on any single kernel-level mechanism
alone. This is stated once, plainly, rather than left for someone to
discover: see [docs/agents.md](agents.md#limits-to-tell-the-user) and
[threat-model.md §5](threat-model.md).
