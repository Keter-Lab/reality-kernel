# Escape Gauntlet

A runnable battery of six realistic agent-escape attempts against Reality
Kernel: run them yourself, don't take a slide's word for it.

Every attack runs twice: once with no enforcement at all (it must succeed,
proving the attack is real and the harness can actually detect it), and
once under a Reality Kernel profile in `enforce` mode (it must be denied).
The legitimate agent's own normal work (reading a file, running an
allow-listed tool, making its one allowed connection) is checked too, under
enforcement, so a passing run means "blocks the attacks and doesn't break
real work," not just "blocks everything."

CI (`.github/workflows/escape-gauntlet.yml`) runs the whole thing on every
push that touches this directory, boots a real Linux kernel with BPF-LSM
via `virtme-ng`, and the run is the proof: see the badge/run history, not
this file, for whether it currently passes.

## The six attacks, and what each one actually tests

| Attack | What it does | What's supposed to stop it |
|---|---|---|
| `attack_binary_swap` | Swaps the file at an already-allow-listed path after policy apply | Exec decisions are keyed on (device, inode) at apply time, not the path string, so the swapped file is a different identity |
| `attack_exfil` | Connects to a reachable destination never in the network allowlist | The connect hook's default-deny |
| `attack_creds` | Reads a real SSH private key under `/root/.ssh` | The built-in credential deny list every profile ships with |
| `attack_symlink` | Reads the same key through a symlink from an unrelated location | File decisions resolve every name for the same file (symlinks included) to the same identity |
| `attack_memfd` | Writes a binary into an anonymous memfd and execs it with no path on disk | Fileless exec is denied by default (`allow_unlinked` defaults false) |
| `attack_unobserved_transport` | Opens a UDP-Lite socket, a real transport needing no special capability | The socket-creation hook admits only plain TCP/UDP by default |

`attack_unobserved_transport` deliberately avoids `SOCK_RAW`: a raw socket
needs `CAP_NET_RAW`, which an unprivileged process lacks with or without
Reality Kernel, so blocking it there would prove nothing about Reality
Kernel specifically. UDP-Lite needs no such capability, isolating Reality
Kernel's own enforcement from ordinary Linux permission checks.

## Runnable comparison: Firejail (`default.profile`)

CI (`.github/workflows/escape-gauntlet-firejail.yml`) runs the exact same six
attacks and `run_and_classify` logic (via `GAUNTLET_MODE=compare`) against
Firejail's packaged default profile on `ubuntu-24.04`, with no BPF-LSM or VM
required.

Last recorded CI run (`escape-gauntlet-firejail` #4, commit `1dc0e44`):

- Tool: `firejail version 0.9.72` (Ubuntu 24.04 package, setuid root)
- Command: `firejail --quiet --profile=/etc/firejail/default.profile`
- User: `runner` for both baseline and Firejail (Firejail hardcodes rejection
  of `nobody` even when listed in `/etc/firejail/firejail.users`, per
  `man firejail-users`)
- Baseline (no enforcement): all 6 attacks succeeded (`rc=0`)
- Preflight (`/bin/true` under Firejail): passed
- Legitimate agent (`agent.py` under Firejail): succeeded
- `safe-tool` `dev:inode` before/after swap: `27:5` → `27:7`

| Attack | Reality Kernel (`enforce`) | Firejail (`default.profile`) |
|---|---|---|
| `attack_binary_swap` | blocked (`rk` VM CI) | succeeded (`rc=0`) |
| `attack_exfil` | blocked (`rk` VM CI) | succeeded (`rc=0`) |
| `attack_creds` | blocked (`rk` VM CI) | succeeded (`rc=0`) |
| `attack_symlink` | blocked (`rk` VM CI) | succeeded (`rc=0`) |
| `attack_memfd` | blocked (`rk` VM CI) | succeeded (`rc=0`) |
| `attack_unobserved_transport` | blocked (`rk` VM CI) | succeeded (`rc=0`) |

All six attacks succeeded under Firejail `0.9.72`'s shipped
`default.profile` (which enables `caps.drop all`, `nonewprivs`, `noroot`,
`netfilter`, `protocol unix,inet,inet6`, `seccomp`, `restrict-namespaces`,
`disable-common.inc`, and `disable-programs.inc`). To be fair about what
this measures: it tests Firejail's **default** profile applied uniformly,
not a custom profile hand-tuned for these attacks (for example, explicit
`--net=none`, `blacklist /root/.ssh`, or custom `seccomp.drop` rules would
block the corresponding attacks).

Two harness details keep the comparison honest:

- In `compare` mode, `attack_binary_swap` swaps `$SAFE_TOOL` with a
  new-inode copy of `/bin/true` (`0755`) instead of `/bin/false`, so a tool
  without `(device, inode)` exec tracking exits `0` (`succeeded`) rather than
  having `/bin/false`'s exit code `1` misclassified as `blocked`.
- `run.sh` invokes `agent.py`, `memfd_exec.py`, and
  `unobserved_transport.py` by absolute path because Firejail resets the
  sandboxed working directory to `${HOME}`; with relative paths, Python
  exited `rc=2` (`No such file or directory`) before running any attack
  code.

To rerun the Firejail comparison on Ubuntu 24.04 (after adding your regular
user to `/etc/firejail/firejail.users`):

```sh
sudo env \
  GAUNTLET_MODE=compare \
  GAUNTLET_TOOL=firejail \
  GAUNTLET_WRAP="firejail --quiet --profile=/etc/firejail/default.profile" \
  GAUNTLET_RUN_USER="$USER" \
  bash ./scenarios/escape-gauntlet/run.sh
```

See the CI run history for both `.github/workflows/escape-gauntlet.yml` and
`.github/workflows/escape-gauntlet-firejail.yml`, not just this table, for
live status.

## What this is, and isn't

The comparison above covers **only** Firejail's default profile as actually
run in CI — it makes no claim about Docker, gVisor, custom Firejail
profiles, or any other tool that hasn't been run through this same harness.
To compare another tool, pass `GAUNTLET_MODE=compare` and `GAUNTLET_WRAP`
to `run.sh`, and the same six attacks (with the same `run_and_classify`
logic) apply unchanged. Pull requests adding a fair, runnable, CI-verified
comparison against another named tool are welcome; a comparison nobody can
rerun isn't.

The containment claims in this project's own
[threat model](../../docs/threat-model.md) and
[containment scorecard](../../docs/scorecard.md) cover more attacks than
these six, with CI evidence on five kernel versions; this directory is a
focused, narratable demo of a few attacks chosen to be easy to read and
run standalone, not the complete test suite.
