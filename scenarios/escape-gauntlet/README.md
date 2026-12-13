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

## What this is, and isn't

This is **not** a benchmark against Docker, firejail, gVisor, or any other
specific tool. It would be dishonest to claim "X fails these" without
having actually run X through the same harness and watched it fail. If you
want to compare a specific tool, the harness here is built to make that
straightforward: point `WRAP` in `run.sh` at that tool's own wrapper
instead of `rk run`, and the same six attacks (with the same
`run_and_classify` success/block logic) apply unchanged. Pull requests
adding a fair, runnable comparison against a named tool are welcome; a
comparison nobody can rerun isn't.

The containment claims in this project's own
[threat model](../../docs/threat-model.md) and
[containment scorecard](../../docs/scorecard.md) cover more attacks than
these six, with CI evidence on five kernel versions; this directory is a
focused, narratable demo of a few attacks chosen to be easy to read and
run standalone, not the complete test suite.
