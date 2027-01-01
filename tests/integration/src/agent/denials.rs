//! `rk run --denials` (docs/design/denial-reasons.md): a governed run learns
//! why it was denied.

use std::collections::BTreeSet;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};

use super::*;

const OUT: &str = "/run/rk-agent-test/denials";
/// Owned by the service user, who runs `rk run` itself in one test.
const OWN_OUT: &str = "/run/rk-agent-test/denials-own";
const SECRET: &str = "/run/rk-agent-test/keys/secret";
/// On the exec allowlist, and the agent's own file: only the profile keeps it
/// from being changed.
const TOOL: &str = "/run/rk-agent-test/tool";
const DEEP: &str = "/run/rk-agent-test/deep";
const AUDIT: &str = "/run/rk-agent-test/denials-audit";
const AUDIT_KEY: &str = "/run/rk-agent-test/denials-key/audit.key";

/// Denied by the default of the profiles, not by a rule.
const UNLISTED_ADDR: &str = "192.0.2.1:443";

fn policy() -> String {
    let profile = |name: &str, mode: &str, launcher: &str| {
        format!(
            r#"
[profiles.{name}]
mode = "{mode}"
launchable_by = ["{launcher}"]
network.default = "deny"
[[profiles.{name}.network.deny]]
cidr = "10.99.0.0/24"
[profiles.{name}.exec]
default = "deny"
allow = ["{PROBE}", "{TOOL}"]
[[profiles.{name}.files.deny]]
path = "{DIR}/keys"
subtree = true
access = ["read"]
"#
        )
    };
    profile("agent", "enforce", "root")
        + &profile("observed", "audit", "root")
        + &profile("own", "enforce", &format!("uid:{NOBODY}"))
}

// ---------------------------------------------------------------------------
// Probe side
// ---------------------------------------------------------------------------

fn last_error(rc: i32) -> std::io::Result<i32> {
    if rc < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(rc)
}

fn raw_socket() -> std::io::Result<()> {
    // SAFETY: plain syscall; the descriptor is owned at once.
    let fd = last_error(unsafe { libc::socket(libc::AF_INET, libc::SOCK_RAW, 1) })?;
    drop(unsafe { OwnedFd::from_raw_fd(fd) });
    Ok(())
}

/// Executes a program that exists only in memory.
fn exec_memfd() -> std::io::Result<()> {
    // SAFETY: a valid C string; the descriptor is owned at once.
    let fd = last_error(unsafe { libc::memfd_create(c"rk-memfd".as_ptr(), 0) })?;
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let path = format!("/proc/self/fd/{}", fd.as_raw_fd());
    fs::write(&path, fs::read(PROBE)?)?;
    Command::new(path).status().map(|_| ())
}

fn deep_file() -> String {
    format!("{DEEP}{}/file", "/d".repeat(40))
}

/// One action for every reason an unprivileged agent can cause.
pub(super) fn probe_each() -> Result<()> {
    if let Ok(path) = std::env::var("RK_DENIALS") {
        bail!("an agent of root was told of {path}, which it cannot read");
    }
    let attempts = [
        ("deny rule", udp_connect(DENY_ADDR)),
        ("network default", udp_connect(UNLISTED_ADDR)),
        ("raw socket", raw_socket()),
        (
            "unlisted program",
            Command::new(DENIED_BIN).status().map(|_| ()),
        ),
        ("program in memory", exec_memfd()),
        ("secret", fs::read(SECRET).map(|_| ())),
        (
            "allowlisted program",
            File::options().write(true).open(TOOL).map(|_| ()),
        ),
        ("deep path", fs::read(deep_file()).map(|_| ())),
    ];
    for (what, res) in attempts {
        expect_eperm(what, res)?;
    }
    Ok(())
}

/// What an agent is meant to do: it is denied, and looks up why.
pub(super) fn probe_self() -> Result<()> {
    expect_eperm("connect", udp_connect(DENY_ADDR))?;
    let path = std::env::var("RK_DENIALS").context("RK_DENIALS is not set")?;
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(5) {
        if let Some(line) = lines(&path)?.first() {
            println!("{line}");
            return Ok(());
        }
        thread::sleep(Duration::from_millis(10));
    }
    bail!("no reason in {path} after {:?}", start.elapsed())
}

// ---------------------------------------------------------------------------
// Suite side
// ---------------------------------------------------------------------------

/// The complete lines of a denials file, each checked for its version.
fn lines(path: &str) -> Result<Vec<Value>> {
    let text = fs::read_to_string(path).with_context(|| format!("read {path}"))?;
    let whole = text.rfind('\n').map_or("", |end| &text[..=end]);
    whole
        .lines()
        .map(|line| {
            let v: Value = serde_json::from_str(line).with_context(|| format!("{path}: {line}"))?;
            if v["v"] != 1 {
                bail!("{path}: no version in {line}");
            }
            Ok(v)
        })
        .collect()
}

/// The denials of a run, after checking that the last line, and only that
/// one, says whether they are complete.
fn finished(path: &str, complete: bool) -> Result<Vec<Value>> {
    let mut all = lines(path)?;
    let last = all.pop().with_context(|| format!("{path} is empty"))?;
    if last != json!({ "v": 1, "complete": complete }) {
        bail!("{path} ends with {last}, expected complete={complete}");
    }
    if let Some(early) = all.iter().find(|l| l.get("complete").is_some()) {
        bail!("{path}: {early} is not the last line");
    }
    Ok(all)
}

fn run_args<'a>(profile: &'a str, file: &'a str, probe: &[&'a str]) -> Vec<&'a str> {
    let mut args = vec!["run", "--profile", profile, "--denials", file];
    args.extend(["--session", file, "--", PROBE, PROBE_FLAG]);
    args.extend(probe);
    args
}

fn wait_until(what: &str, limit: Duration, mut done: impl FnMut() -> bool) -> Result<Duration> {
    let start = Instant::now();
    while !done() {
        if start.elapsed() > limit {
            bail!("{what}: not after {limit:?}");
        }
        thread::sleep(Duration::from_millis(20));
    }
    Ok(start.elapsed())
}

/// Denials of the run that wrote `file` in the audit log (its session).
fn audited(file: &str) -> Result<usize> {
    // Megabytes, so read while it runs: `finish` would leave the pipe full.
    let out = rk_cmd(&["audit", "tail", "--dir", AUDIT, "--session", file])
        .args(["--verdict", "deny", "--json", "-n", "0"])
        .output()
        .context("run rk audit tail")?;
    if !out.status.success() {
        bail!("rk audit tail: {}", String::from_utf8_lossy(&out.stderr));
    }
    Ok(out.stdout.iter().filter(|b| **b == b'\n').count())
}

fn signal(child: &Child, sig: i32) -> Result<()> {
    // SAFETY: plain syscall; the child is not reaped yet, so the pid is its.
    last_error(unsafe { libc::kill(child.id() as i32, sig) })?;
    Ok(())
}

/// An agent that is denied in a loop until something ends it. Returns once
/// the first denial is in `file`.
fn start_flood(file: &str, max_runtime: &str) -> Result<Child> {
    let flood = ["paced", DENY_ADDR, "100000000", "1000"];
    let mut args = run_args("agent", file, &flood);
    args.splice(1..1, ["--max-runtime", max_runtime]);
    let child = rk_cmd(&args).spawn().context("spawn flood")?;
    wait_until("first denial", Duration::from_secs(10), || {
        lines(file).is_ok_and(|l| !l.is_empty())
    })?;
    Ok(child)
}

fn prepare_files() -> Result<()> {
    let dir = |path: &str, mode: u32| -> Result<()> {
        fs::create_dir_all(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
        Ok(())
    };
    dir(OUT, 0o755)?;
    dir(OWN_OUT, 0o700)?;
    std::os::unix::fs::chown(OWN_OUT, Some(NOBODY), Some(NOBODY))?;
    dir(&format!("{DIR}/keys"), 0o755)?;
    write_file(SECRET, "secret\n", 0o644)?;
    copy_exe(Path::new("/bin/true"), TOOL)?;
    std::os::unix::fs::chown(TOOL, Some(NOBODY), Some(NOBODY))?;
    let mut path = DEEP.to_string();
    for _ in 0..=40 {
        dir(&path, 0o755)?;
        path.push_str("/d");
    }
    write_file(&deep_file(), "deep\n", 0o644)?;
    write_file(&format!("{OUT}/policy.toml"), &policy(), 0o644)
}

pub(super) fn run(checks: &mut Vec<TestCheck>, sensor: &Path) {
    let policy_file = format!("{OUT}/policy.toml");
    let started = prepare_files().and_then(|()| {
        let audit = ["--audit-dir", AUDIT, "--audit-key", AUDIT_KEY];
        Daemon::start_with(sensor, &[&["--policy", &policy_file][..], &audit].concat())
    });
    let daemon = match started {
        Ok(d) => d,
        Err(e) => {
            checks.push(TestCheck::fail("run_denials_setup", format!("{e:#}")));
            return;
        }
    };

    run_test(checks, "run_denials_reports_each_kind", || {
        let file = format!("{OUT}/each.jsonl");
        rk_ok(&run_args("agent", &file, &["each"]))?;
        let keys = format!("{DIR}/keys");
        let expected = [
            ("connect", "10.99.0.1:80/udp", "deny_rule", "10.99.0.0/24"),
            ("connect", "192.0.2.1:443/udp", "not_allowed", ""),
            ("socket", "AF_INET SOCK_RAW protocol 1", "raw_socket", ""),
            ("exec", DENIED_BIN, "not_allowed", ""),
            ("exec", "/proc/self/fd/", "unlinked_executable", ""),
            ("file", "secret", "deny_rule", &keys),
            ("file", "tool", "protected_executable", ""),
            ("file", "file", "path_too_deep", ""),
        ];
        let found = finished(&file, true)?;
        for (line, (action, target, reason, boundary)) in found.iter().zip(expected) {
            let shown = line["target"].as_str().unwrap_or_default();
            let target_ok = shown == target || (target.ends_with('/') && shown.starts_with(target));
            if line["action"] != action
                || !target_ok
                || line["reason"] != reason
                || line["boundary"].as_str().unwrap_or("") != boundary
                || line["profile"] != "agent"
            {
                bail!("expected {action} {target} {reason} {boundary:?}, got {line}");
            }
        }
        if found.len() != expected.len() {
            bail!("{} lines, expected {}", found.len(), expected.len());
        }
        let mode = fs::metadata(&file)?.permissions().mode() & 0o777;
        if mode != 0o600 {
            bail!("{file} has mode {mode:o}");
        }
        Ok(format!("{} denials, each with its reason", found.len()))
    });

    run_test(checks, "run_denials_readable_by_agent", || {
        let file = format!("{OWN_OUT}/self.jsonl");
        let child = rk_cmd(&run_args("own", &file, &["self"]))
            .uid(NOBODY)
            .gid(NOBODY)
            .spawn()
            .context("spawn rk as nobody")?;
        let out = finish(child, "rk as nobody")?;
        let seen = String::from_utf8_lossy(&out.stdout);
        if !out.status.success() || !seen.contains("\"reason\":\"deny_rule\"") {
            bail!("the agent did not learn why: {}", text(&out));
        }
        finished(&file, true)?;
        Ok(format!("the agent read {}", seen.trim()))
    });

    run_test(checks, "run_denials_explain_refused_launch", || {
        let file = format!("{OUT}/launch.jsonl");
        let launch = |profile: &str| {
            let args = ["run", "--profile", profile, "--denials", &file, "--"];
            rk(&[&args[..], &[DENIED_BIN]].concat())
        };
        // Refused before anything ran: no file is left in the way of a retry.
        for _ in 0..2 {
            let out = launch("restricted")?;
            if out.status.success() || Path::new(&file).exists() {
                bail!("unknown profile: {}", text(&out));
            }
        }
        let out = launch("agent")?;
        let found = finished(&file, true)?;
        let [line] = found.as_slice() else {
            bail!("expected one line, got {found:?}");
        };
        if out.status.success() || line["reason"] != "not_allowed" || line["target"] != DENIED_BIN {
            bail!("{line}; {}", text(&out));
        }
        // The file exists now: refused, and not touched.
        let out = launch("agent")?;
        if out.status.success() || finished(&file, true)? != found {
            bail!("an existing file was used: {}", text(&out));
        }
        Ok("the refused program is named; no file without a launch".into())
    });

    run_test(checks, "run_denials_delivered_before_exit", || {
        const RUNS: usize = 30;
        for i in 0..RUNS {
            let file = format!("{OUT}/exit-{i}.jsonl");
            rk_ok(&run_args("agent", &file, &["connect", DENY_ADDR, "eperm"]))?;
            // Read at once: `rk run` is gone, so nothing more can come.
            let found = finished(&file, true).with_context(|| format!("run {i}"))?;
            if found.len() != 1 || found[0]["target"] != "10.99.0.1:80/udp" {
                bail!("run {i}: {found:?}");
            }
        }
        Ok(format!(
            "{RUNS} of {RUNS} runs that exited right after EPERM have their line"
        ))
    });

    run_test(checks, "run_denials_only_own_run", || {
        let run = |addr: &str| -> Result<(String, Child)> {
            let file = format!("{OUT}/own-{addr}.jsonl");
            let child =
                rk_cmd(&run_args("agent", &file, &["paced", addr, "40", "5000"])).spawn()?;
            Ok((file, child))
        };
        let (a, b) = (run("10.99.0.1:80")?, run("10.99.0.2:80")?);
        let mut pids = BTreeSet::new();
        for ((file, child), target) in [(a, "10.99.0.1:80/udp"), (b, "10.99.0.2:80/udp")] {
            let out = finish(child, "paced agent")?;
            let agent: Value = serde_json::from_slice(&out.stdout).context(text(&out))?;
            let found = finished(&file, true)?;
            if found.len() != 40 {
                bail!("{file}: {} lines, expected 40", found.len());
            }
            if let Some(other) = found
                .iter()
                .find(|l| l["target"] != target || l["pid"] != agent["pid"])
            {
                bail!("{file} has a denial of another run: {other}");
            }
            pids.insert(agent["pid"].as_u64());
        }
        Ok(format!("two runs at once, pids {pids:?}, 40 lines each"))
    });

    run_test(checks, "run_denials_silent_in_audit_mode", || {
        let file = format!("{OUT}/audit.jsonl");
        let probe = ["connect", DENY_ADDR, "notdenied"];
        let id = parse_ident(&rk_ok(&run_args("observed", &file, &probe))?)?;
        let found = finished(&file, true)?;
        if !found.is_empty() {
            bail!("nothing was denied, but: {found:?}");
        }
        wait_for_events("audit-would-deny event", |ev| {
            has_event(ev, id.cgroup_id, EV_NET_CONNECT, VERDICT_AUDIT)
        })?;
        Ok("an audit-would-deny decision, and no line".into())
    });

    let stopped = format!("{OUT}/stopped.jsonl");
    run_test(checks, "run_denials_flood_is_bounded", || {
        const LIMIT: Duration = Duration::from_secs(5);
        let start = Instant::now();
        let child = start_flood(&stopped, "5s")?;
        signal(&child, libc::SIGSTOP)?;
        wait_until("end of the flood", LIMIT * 2, || agent_cgroups().is_empty())?;
        let ended = start.elapsed();
        // Longer than the sensor waits for a reader.
        thread::sleep(Duration::from_secs(1));
        signal(&child, libc::SIGCONT)?;
        let out = finish(child, "stopped rk run")?;
        if out.status.code() != Some(124) {
            bail!("expected exit 124: {}", text(&out));
        }
        if ended > LIMIT + Duration::from_secs(2) {
            bail!("a stopped `rk run` held its agent for {ended:?}, limit {LIMIT:?}");
        }
        let all = lines(&stopped)?;
        let lost: u64 = all.iter().filter_map(|l| l["lost"].as_u64()).sum();
        let shown = all.iter().filter(|l| l.get("reason").is_some()).count();
        if lost == 0 || shown > 700 {
            bail!("{shown} denials shown, {lost} counted as lost");
        }
        Ok(format!(
            "5s limit ended the agent after {:.1}s; {shown} denials shown, {lost} counted as lost",
            ended.as_secs_f64()
        ))
    });

    run_test(checks, "run_denials_partial_file_is_marked", || {
        // Left by the test above: `rk run` did not read in time.
        let all = finished(&stopped, false)?;
        let lost: u64 = all.iter().filter_map(|l| l["lost"].as_u64()).sum();
        let shown = all.iter().filter(|l| l.get("reason").is_some()).count();
        let logged = audited(&stopped)?;
        if logged < shown + lost as usize {
            bail!("{logged} denials in the audit log; the file has {shown} and lost {lost}");
        }

        let killed = format!("{OUT}/killed.jsonl");
        let mut child = start_flood(&killed, "30s")?;
        child.kill()?;
        child.wait()?;
        wait_until("end of the killed run", Duration::from_secs(10), || {
            agent_cgroups().is_empty()
        })?;
        let text = fs::read_to_string(&killed)?;
        if text.contains("complete") {
            bail!("the file of a killed `rk run` claims an end: {text}");
        }
        let found = lines(&killed)?.len();
        // Records are written once per audit batch.
        let mut in_log = 0;
        wait_until("audit records", Duration::from_secs(10), || {
            in_log = audited(&killed).unwrap_or(0);
            in_log >= found
        })?;
        Ok(format!(
            "stopped: complete=false, {shown} shown and {lost} lost of {logged} in the audit log; \
             killed: {found} lines, no end, {in_log} in the audit log"
        ))
    });
    drop(daemon);
}
