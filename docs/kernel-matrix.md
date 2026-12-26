# Kernel support matrix

The `.github/workflows/kernel.yml` job `vm-matrix` defines rows for the five
x86_64 kernels and the three arm64 validation targets on relevant pushes and
pull requests. A row may only be marked supported if that job passes for it. The selftest
artifact is `selftest-<kernel>` on x86_64 and `selftest-arm64-<kernel>` on
arm64.

| Kernel | Arch | BPF objects load (verifier) | Selftest | Notes |
|---|---|---|---|---|
| 5.15 LTS | x86_64 | CI | CI | Minimum supported kernel for enforcement |
| 6.1 LTS | x86_64 | CI | CI | |
| 6.6 LTS | x86_64 | CI | CI | |
| 6.12 LTS | x86_64 | CI | CI | |
| 6.18 | x86_64 | CI | CI | Latest stable in the LVH image set |
| 5.15 LTS | arm64 | Not in CI | Unsupported | Required arm64 BPF trampoline support is absent |
| 6.1 LTS | arm64 | Not in CI | Unsupported | Required arm64 BPF trampoline support is absent |
| 6.6 LTS | arm64 | Pending CI | Pending CI | |
| 6.12 LTS | arm64 | Pending CI | Pending CI | |
| 6.18 | arm64 | Pending CI | Pending CI | |

On any host, `rk doctor` checks the features the sensor needs and explains
what is missing (docs/install.md). It runs on every kernel in the CI matrix, in the VM
job's upgrade suite, and must report no failure.

## How the VM job works

1. `bpf-build` compiles `rk-bpf/` for x86 and arm64 with `-Wall -Werror` and
   checks that every object keeps its `.BTF` section.
2. `sensor` builds a static (musl) `rk-sensor` with the objects embedded and
   runs its tests with the real objects.
3. `vm-matrix` boots each kernel with [vmtest] (host rootfs shared read-only)
   with `lsm=lockdown,capability,landlock,yama,bpf` on the kernel command line,
   then runs the same `tests/vm/selftest.sh` with architecture-matched
   sensor, bpftool and BPF objects:
   - `rk-sensor --selftest` must exit 0. It loads every embedded program through
     the verifier, checks that the LSM hook runs, that `cgroup/connect4` denies
     TEST-NET-1 with `EPERM` in a temporary cgroup, and that the records both
     programs emit through the production helpers decode with the production
     decoder and carry the expected values.
   - Negative control: `bpftool` must fail to load
     `rk-bpf/test/reject_infinite_loop.bpf.c`, with a verifier message.
   - Positive control: `bpftool` must load `rk_selftest.bpf.o`, so a broken
     bpftool can never make the negative control pass.

## Evidence for the Phase 0 acceptance criteria

- **A verifier-rejected program turns CI red.** On 2026-10-20 a throwaway branch
  added an unbounded loop (`rk_test_reject_proof`) to `rk_selftest.bpf.c`. clang
  compiled it and the build jobs passed. In every VM the selftest reported the
  program as not loaded, with the verifier's own message ("infinite loop detected
  at insn 6"), and exited 1. The bpftool positive control also failed, and the
  jobs went red:
  <https://github.com/Keter-Lab/reality-kernel/actions/runs/39379014299/job/118484170101>.
  The branch was then deleted.
- **A selftest report is uploaded per kernel**: the `selftest-<kernel>` artifacts
  of x86_64 `Kernel` workflow runs. The arm64 matrix uploads reports with
  the separate `selftest-arm64-<kernel>` prefix; traceability requires
  reports for all five x86_64 and all three arm64 validation targets.
- **No runtime override for the BPF object path**: `rk-sensor` refuses to compile
  in release without `embedded-bpf`, and `main::tests::no_object_path_flag`
  checks that no CLI flag accepts an object path.

## Kernel images

Kernels come from the [LVH] image set (`quay.io/lvh-images/kernel-images`),
built with `CONFIG_BPF_LSM`, `CONFIG_DEBUG_INFO_BTF` and `CONFIG_CGROUP_BPF`.
They are pinned by digest in `kernel.yml`, and every kernel is rebuilt from
source with the image's config (see "Built from source" below). To refresh:

```sh
curl -s "https://quay.io/api/v1/repository/lvh-images/kernel-images/tag/?specificTag=6.12-main" \
  | grep -o '"manifest_digest": "[^"]*"' | head -1
```

Update the digest in `kernel.yml` in its own pull request, so a behaviour change
can be traced to a kernel change. Update `source`, `source_url` and
`source_sha256` with it: the build fails if the image's config names a
different kernel version.

## Kernel features reported by the selftest

`kernel_features` in the report lists the result of each probe in
`rk-bpf/src/rk_probes.bpf.c`. Measured in CI on 2026-10-20:

| Feature | 5.15 | 6.1 | 6.6 | 6.12 | 6.18 |
|---|---|---|---|---|---|
| `sockaddr_cgroup_id` (`bpf_get_current_cgroup_id` in `cgroup/connect4`) | yes | yes | yes | yes | yes |
| `sockaddr_pid_tgid` (`bpf_get_current_pid_tgid` in `cgroup/connect4`) | yes | yes | yes | yes | yes |

Phase 2 therefore identifies the governed cgroup directly in the network hooks
on every supported kernel.

## Known gaps

- **arm64 enforcement validation.** vmtest v0.18.0 publishes an aarch64
  binary and selects QEMU TCG if `/dev/kvm` is absent. CI uses native
  `ubuntu-24.04-arm` userspace for Linux 6.6, 6.12 and 6.18. arm64 BPF
  trampoline support first landed in Linux 6.2; the pinned 5.15 and 6.1
  kernels lack the required attachment capability and are unsupported on
  arm64. The project validates the three listed later kernels, not every
  kernel from 6.2 onward. These targets remain pending complete CI results,
  not a blanket support claim.
- **arm64 benchmark baseline.** TCG latency is not comparable to the
  existing x86 KVM budget. Keep that budget unchanged; on arm64 record
  latency, keep the sustained event-loss gate, and establish separate
  timing thresholds only from measured results. The CI-only ARM64 TCG
  benchmark child watchdog allows up to 300 seconds instead of the normal
  60 seconds; it does not change benchmark measurements, workloads, or
  acceptance gates.

[vmtest]: https://github.com/danobi/vmtest
[LVH]: https://github.com/cilium/little-vm-helper

## Built from source

No LVH image enables `CONFIG_TUN`, which the TUN/TAP tests need
(docs/design/phase-16.md §4), and the 5.15 image also lacks
`CONFIG_VIRTIO_CONSOLE`, which vmtest needs to talk to the guest. CI therefore
rebuilds each kernel from the same version's source (verified against the
SHA-256 in kernel.org's `sha256sums.asc`) with the image's own config plus
those two options, and caches the resulting `bzImage` (x86_64) or `Image` (arm64)
per version, config and architecture.
The build fails if the config names a different version, or if
`olddefconfig` drops any option the tests rely on (`TUN`, `VIRTIO_CONSOLE`,
`BPF_LSM`, `DEBUG_INFO_BTF`, `CGROUP_BPF`, `SECURITY_NETWORK`). Everything
else that matters to Reality Kernel is identical to the LVH image.
