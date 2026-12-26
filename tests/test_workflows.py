"""Supply-chain properties of the GitHub workflows (docs/design/phase-11.md §4).

The release workflow only runs on tags, so these static checks are what
keep a later edit from silently dropping a signature, attestation or
verification step.
"""

import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[1]
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))


def top_level_block(text, key):
    """The lines of a top-level YAML key, up to the next top-level key."""
    m = re.search(rf"^{key}:.*(?:\n(?:[ #].*|))*", text, re.MULTILINE)
    return m.group(0) if m else None


def test_actions_pinned_by_commit_sha():
    unpinned = []
    for wf in WORKFLOWS:
        for n, line in enumerate(wf.read_text(encoding="utf-8").splitlines(), 1):
            m = re.search(r"\buses:\s*(\S+)", line)
            if m and not m.group(1).startswith(("./", "docker://")):
                if not re.search(r"@[0-9a-f]{40}$", m.group(1)):
                    unpinned.append(f"{wf.name}:{n}: {m.group(1)}")
    assert WORKFLOWS
    assert unpinned == []


def test_default_token_permissions_are_read_only():
    for wf in WORKFLOWS:
        block = top_level_block(wf.read_text(encoding="utf-8"), "permissions")
        assert block is not None, f"{wf.name}: no top-level permissions"
        assert "write" not in block, f"{wf.name}: write scope at the top level"


def test_release_signs_attests_and_verifies_every_artifact():
    text = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    required = [
        # every file signed, one SBOM, provenance and SBOM attestations
        'for f in dist/*; do\n            cosign sign-blob --yes --bundle "$f.sigstore.json" "$f"',
        "syft scan dir:sbom-src",
        "actions/attest-build-provenance@",
        "subject-checksums: dist/SHA256SUMS",
        "actions/attest-sbom@",
        # the image signed and its SBOM attached
        'cosign sign --yes "$IMAGE@$digest"',
        "cosign attest --yes --type spdxjson",
        # everything verified against this repository's release workflow
        r"identity='^https://github\.com/Keter-Lab/reality-kernel/\.github/workflows/release\.yml@refs/tags/v.*$'",
        "for f in $(awk '{print $2}' dist/SHA256SUMS); do",
        "cosign verify-blob --bundle",
        'gh attestation verify "dist/$f" --repo "$GITHUB_REPOSITORY"\n',
        "--predicate-type https://spdx.dev/Document/v2.3",
        'cosign verify "$IMAGE:$VERSION"',
        "cosign verify-attestation",
        'gh attestation verify "oci://$IMAGE:$VERSION"',
    ]
    missing = [r for r in required if r not in text]
    assert missing == []
    # Nothing is drafted before it is verified.
    assert text.index("- name: Verify every artifact") < text.index("- name: Draft the GitHub release")


def job(text, name):
    """The text of one job in a workflow, up to the next job."""
    m = re.search(rf"^  {re.escape(name)}:\n(.*?)(?=^  [a-z][a-z0-9_-]*:\n|\Z)", text, re.MULTILINE | re.DOTALL)
    assert m, f"no job {name}"
    return m.group(1)


def test_release_builds_every_chart_binary():
    # The chart runs every container from the release image (rk.image); the
    # Kubernetes test builds its own image, so only this keeps a release whole.
    chart = (ROOT / "deploy" / "helm" / "reality-kernel" / "templates" / "daemonset.yaml").read_text(encoding="utf-8")
    commands = set(re.findall(r"/usr/local/bin/([a-z0-9-]+)", chart))
    assert commands >= {"rk-sensor", "rk", "rk-nri"}
    release = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    binaries = job(release, "binaries")
    for name in commands:
        assert re.search(rf"(release/{name}\s|out/{name}\b)", binaries), f"{name} is not built for the release"
    assert 'cp "bin-$arch"/* "ctx-$arch/bin/"' in job(release, "image")


def test_release_job_logs_in_before_verifying():
    # A new ghcr.io package is private, so the release job reads it with its token.
    release = job((ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8"), "release")
    assert "packages: read" in release
    login = release.index("docker login ghcr.io")
    assert login < release.index('cosign verify "$IMAGE:$VERSION"')
    assert login < release.index('gh attestation verify "oci://$IMAGE:$VERSION"')


def test_go_vulnerabilities_are_checked():
    gomod = (ROOT / "rk-nri" / "go.mod").read_text(encoding="utf-8")
    assert re.search(r"^toolchain go1\.\d+\.\d+$", gomod, re.MULTILINE), "pin the Go toolchain"
    assert "tool golang.org/x/vuln/cmd/govulncheck" in gomod
    assert "run: go tool govulncheck ./..." in job((ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"), "go")


def test_kernel_vm_matrix_runs_both_architectures():
    # An ARM build alone is not an ARM VM check. Keep both architecture
    # rows, native runners, matching tools/artifacts, and the five x86 kernels.
    text = (ROOT / ".github" / "workflows" / "kernel.yml").read_text(encoding="utf-8")
    vm = job(text, "vm-matrix")
    assert "arch: [x86_64, arm64]" in vm
    kernels = re.search(r'^        kernel: \[(.*)\]$', vm, re.MULTILINE)
    assert kernels
    assert re.findall(r'"([0-9.]+)"', kernels.group(1)) == ["5.15", "6.1", "6.6", "6.12", "6.18"]
    exclusion_block, include_rows = vm.split("        exclude:\n", 1)[1].split("        include:\n", 1)
    assert exclusion_block.splitlines() == [
        "          - arch: arm64", '            kernel: "5.15"',
        "          - arch: arm64", '            kernel: "6.1"',
    ]
    for arch, runner, platform, vm_arch, bpf_arch, target in [
        ("x86_64", "ubuntu-24.04", "amd64", "x86_64", "x86", "bzImage"),
        ("arm64", "ubuntu-24.04-arm", "arm64", "aarch64", "arm64", "Image"),
    ]:
        row = re.search(
            rf"^          - arch: {arch}\n(.*?)(?=^          - |^    steps:)",
            include_rows,
            re.MULTILINE | re.DOTALL,
        )
        assert row
        for field, value in [
            ("runner", runner), ("platform", f"linux/{platform}"),
            ("vm_arch", vm_arch), ("build_arch", bpf_arch),
            ("image_target", target), ("bpftool_arch", platform),
        ]:
            assert f"            {field}: {value}\n" in row.group(1)
        for field in ("vmtest_sha256", "bpftool_sha256"):
            assert re.search(rf"^            {field}: [0-9a-f]{{64}}$", row.group(1), re.MULTILINE)
    assert "name: rk-sensor-${{ matrix.arch }}" in vm
    assert "docker pull --platform ${{ matrix.platform }}" in vm
    assert "tools/vmtest -a ${{ matrix.vm_arch }}" in vm
    assert "$PWD/rk-bpf/build/${{ matrix.build_arch }}" in vm
    assert "kernel-build/${{ matrix.image_target }}" in vm
    assert "virtio-console-tun-v1${{ matrix.cache_suffix }}" in vm
    assert 'cache_suffix: "-arm64"' in vm


def test_kernel_vm_matrix_requires_arm_evidence_without_weakening_x86_gate():
    text = (ROOT / ".github" / "workflows" / "kernel.yml").read_text(encoding="utf-8")
    vm = job(text, "vm-matrix")
    report = job(text, "bench-report")
    trace = job(text, "traceability")
    for suite in (
        "selftest", "integration", "agent", "resilience", "conformance",
        "observability", "upgrade", "bench",
    ):
        filename = suite + "-${{ matrix.report_prefix }}${{ matrix.kernel }}.json"
        # One extraction and one upload; don't allow ARM to overwrite x86 output.
        assert vm.count(filename) >= 2
    assert 'report_prefix: ""' in vm
    assert 'report_prefix: "arm64-"' in vm
    assert 'name_suffix: ""' in vm  # Keep the existing required x86 job names.
    kernels = re.search(r"--kernels (\S+)", trace)
    assert kernels
    assert kernels.group(1).split(",") == [
        "5.15", "6.1", "6.6", "6.12", "6.18",
        "arm64-6.6", "arm64-6.12", "arm64-6.18",
    ]
    arm_kernels = re.search(r"for kernel in ([0-9. ]+); do", report)
    assert arm_kernels and arm_kernels.group(1).split() == ["6.6", "6.12", "6.18"]
    assert 'test -s "bench-arm64/bench-arm64-$kernel.json" || {' in report
    assert 'echo "::error::Missing ARM benchmark for Linux $kernel"; exit 1;' in report
    assert "pattern: bench-[0-9]*" in report
    assert "pattern: bench-arm64-*" in report
    assert "tests/bench/gate.py tests/bench/budget.json bench/*.json" in report
    assert '"zero_loss_at_sustained_rate":true' in report
    assert "tests/bench/gate.py arm64-budget.json bench-arm64/*.json" in report


def test_kernel_arm_tcg_benchmark_watchdog_is_scoped_and_bounded():
    text = (ROOT / ".github" / "workflows" / "kernel.yml").read_text(encoding="utf-8")
    vm = job(text, "vm-matrix")
    # The override is set only for ARM64 when hardware acceleration is absent,
    # and is forwarded to the guest rather than the host vmtest environment.
    assert 'bench_env=""' in vm
    assert 'if [[ "${{ matrix.arch }}" == arm64 && ! -e /dev/kvm ]]; then\n' in vm
    assert '            bench_env="RK_BENCH_CHILD_TIMEOUT_SECS=300 "\n          fi' in vm
    assert '&& ${bench_env}bash $PWD/tests/vm/selftest.sh' in vm
    # Only the benchmark child watchdog may consume the extra time.
    main = (ROOT / "tests/integration/src/main.rs").read_text(encoding="utf-8")
    bench = (ROOT / "tests/integration/src/bench.rs").read_text(encoding="utf-8")
    assert "const CHILD_DEADLINE: Duration = Duration::from_secs(60);" in main
    assert "const MAX_BENCH_CHILD_DEADLINE_SECS: u64 = 300;" in bench
    assert "return Ok(CHILD_DEADLINE);" in bench
    assert "wait_with_deadline(out, workload, deadline)" in bench
    assert "RK_BENCH_CHILD_TIMEOUT_SECS" not in main
