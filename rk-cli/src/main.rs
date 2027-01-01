use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use denials::DenialsFile;
use rk_agentd::client::{ApplyOutcome, Client, DenialSink};
use rk_agentd::protocol::{AgentStatusInfo, DaemonStatus};
use rk_policy::net::{Action, Mode};
use rk_policy::summary::{NetworkRule, ProfileSummary};
use std::collections::VecDeque;
use std::fs;
use std::io::{Read as _, Seek as _, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

mod denials;
mod doctor;
mod export;
mod identity;
mod init;
mod safe_write;
mod suggest;
mod time;
mod toml_out;

#[derive(Parser, Debug)]
#[command(
    name = "rk",
    version,
    about = "Reality Kernel operations and agent CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Launch a governed agent under a profile
    Run {
        /// Profile to govern the agent under
        #[arg(long)]
        profile: String,
        /// Session id for audit and attestation linkage
        #[arg(long, env = "RK_SESSION_ID")]
        session: Option<String>,

        /// Maximum time the agent is allowed to run (e.g. 30s, 5m, 2h)
        #[arg(long, value_parser = parse_max_runtime)]
        max_runtime: Option<Duration>,

        /// Write why each denied action was denied to this new file, as JSON
        /// lines; the agent gets its path in RK_DENIALS (docs/agents.md)
        #[arg(long, value_name = "FILE")]
        denials: Option<PathBuf>,

        /// Command and arguments to execute
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    /// Policy management commands
    Policy {
        #[command(subcommand)]
        command: PolicyCommands,
    },
    /// Query daemon status, active policy, running agents, and capabilities
    Status {
        /// Also show what each active profile allows and denies
        #[arg(long)]
        policy: bool,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Check the host: kernel features, mounts, lockdown, the sensor (docs/install.md)
    #[command(alias = "preflight")]
    Doctor {
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Write and apply a starter policy in AUDIT that fits this host
    /// (docs/agents.md)
    Init {
        /// Policy file to write
        #[arg(long, default_value = "/etc/rk/policy.toml")]
        policy: PathBuf,
        /// User the agent runs as (default: $SUDO_USER, else root)
        #[arg(long)]
        user: Option<String>,
        /// Home directory to look for secret files in (default: the user's)
        #[arg(long)]
        home: Option<PathBuf>,
        /// Print the starter policy and change nothing
        #[arg(long)]
        print: bool,
        /// Replace a policy that already defines profiles (a backup is kept)
        #[arg(long)]
        force: bool,
    },
    /// Read and verify the tamper-evident audit log (docs/audit.md)
    Audit {
        #[command(subcommand)]
        command: AuditCommands,
    },
}

#[derive(Subcommand, Debug)]
enum AuditCommands {
    /// Print audit records, oldest first
    Tail {
        /// Audit log directory
        #[arg(long, default_value = rk_audit::DEFAULT_DIR)]
        dir: PathBuf,
        /// Keep printing records as they are written
        #[arg(short, long)]
        follow: bool,
        /// Print the OCSF JSON lines instead of one summary line per record
        #[arg(long)]
        json: bool,
        /// Only this verdict (`audit` means audit-would-deny)
        #[arg(long, value_parser = ["deny", "audit", "allow"])]
        verdict: Option<String>,
        /// Only decisions of this agent session
        #[arg(long)]
        session: Option<String>,
        /// Only decisions of this profile
        #[arg(long)]
        profile: Option<String>,
        /// Only records from the last 30s, 15m, 2h, 1d, ...
        #[arg(long)]
        since: Option<String>,
        /// Records to print before following; 0 prints all
        #[arg(short = 'n', long, default_value_t = 20)]
        lines: usize,
    },
    /// Verify the hash chain and the batch signatures
    Verify {
        /// Audit log directory
        #[arg(long, default_value = rk_audit::DEFAULT_DIR)]
        dir: PathBuf,
        /// Require this signing key: hex public key, or a file holding it
        /// (e.g. /var/lib/rk/audit.key.pub). Repeat it to accept a key
        /// rotation; without it a change of key fails
        #[arg(long)]
        pubkey: Vec<String>,
        /// Require this PQC signing key for hybrid-mode segments (phase 17
        /// §4.4): hex, or a file holding it (e.g.
        /// /var/lib/rk/audit.key.pqc.pub). Repeat it to accept a PQC key
        /// rotation. A log with no hybrid segments is unaffected
        #[arg(long)]
        pqc_pubkey: Vec<String>,
        /// Require the chain to pass through this head, recorded earlier
        /// from the sensor's metrics: SEQ:HASH, with SEQ from
        /// rk_audit_head_seq and HASH the head_hash label of rk_audit_info
        #[arg(long, value_name = "SEQ:HASH")]
        head: Option<String>,
        /// Accept a log whose oldest segments were removed on purpose
        #[arg(long)]
        allow_pruned: bool,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Export a signed, time-ranged compliance report as a PDF
    Export {
        /// Audit log directory
        #[arg(long, default_value = rk_audit::DEFAULT_DIR)]
        dir: PathBuf,
        /// The same audit signing key rk-sensor already uses, so the report
        /// is signed with the key that sealed the log, not a new one
        #[arg(long, default_value = rk_audit::DEFAULT_KEY)]
        key: PathBuf,
        /// Require this signing key on the log itself: hex, or a file
        /// holding it. Repeat it to accept a key rotation
        #[arg(long)]
        pubkey: Vec<String>,
        /// Report window: records from the last 30d, 90d, 120d, 365d, ...
        #[arg(long)]
        since: String,
        /// Output PDF path
        #[arg(long)]
        out: PathBuf,
        /// Report title (for example, the host or employee it covers)
        #[arg(long, default_value = "Reality Kernel Agent Activity Report")]
        title: String,
        /// Denied attempts listed individually before the rest are
        /// summarized by count only
        #[arg(long, default_value_t = 200)]
        max_denied: usize,
    },
}

#[derive(Subcommand, Debug)]
enum PolicyCommands {
    /// Apply a policy file atomically
    Apply {
        /// Path to policy TOML file
        file: PathBuf,
        /// Validate and report changes without touching the kernel
        #[arg(long)]
        dry_run: bool,
    },
    /// Show differences between a policy file and the active policy
    Diff {
        /// Path to policy TOML file
        file: PathBuf,
    },
    /// Re-apply the previous policy
    Rollback,
    /// Suggest an ENFORCE profile from what the audit log shows the profile's
    /// agents did. Prints a complete policy; applies nothing
    Suggest {
        /// Profile to suggest rules for
        #[arg(long)]
        profile: String,
        /// Policy file holding the profile
        #[arg(long, default_value = "/etc/rk/policy.toml")]
        policy: PathBuf,
        /// Audit log directory
        #[arg(long, default_value = rk_audit::DEFAULT_DIR)]
        dir: PathBuf,
        /// Require this signing key (default: /var/lib/rk/audit.key.pub if present)
        #[arg(long)]
        pubkey: Option<String>,
        /// Use a log that does not verify (the output says so)
        #[arg(long)]
        no_verify: bool,
        /// Only records from the last 30s, 15m, 2h, 1d, ...
        #[arg(long)]
        since: Option<String>,
        /// Also look for executables in this directory (and four levels below)
        #[arg(long)]
        search: Vec<PathBuf>,
        /// Write the suggestion here instead of stdout
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Commands::Run {
            profile,
            session,
            max_runtime,
            denials,
            cmd,
        } => run_agent(
            &profile,
            session.as_deref(),
            max_runtime,
            denials.as_deref(),
            &cmd,
        ),
        Commands::Policy { command } => match run_policy(command) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("rk policy error: {e:#}");
                ExitCode::FAILURE
            }
        },
        Commands::Status { policy, json } => match run_status(policy, json) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("rk status error: {e:#}");
                ExitCode::FAILURE
            }
        },
        Commands::Doctor { json } => match doctor::run(json) {
            Ok(true) => ExitCode::SUCCESS,
            Ok(false) => ExitCode::from(2),
            Err(err) => {
                eprintln!("doctor error: {err:#}");
                ExitCode::from(1)
            }
        },
        Commands::Init {
            policy,
            user,
            home,
            print,
            force,
        } => match init::run(&init::Options {
            policy,
            user,
            home,
            print,
            force,
        }) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("rk init: {e:#}");
                ExitCode::FAILURE
            }
        },
        Commands::Audit {
            command:
                AuditCommands::Tail {
                    dir,
                    follow,
                    json,
                    verdict,
                    session,
                    profile,
                    since,
                    lines,
                },
        } => match run_audit_tail(
            &dir,
            follow,
            json,
            verdict.as_deref(),
            session.as_deref(),
            profile.as_deref(),
            since.as_deref(),
            lines,
        ) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("rk audit tail: {e:#}");
                ExitCode::FAILURE
            }
        },
        Commands::Audit {
            command:
                AuditCommands::Verify {
                    dir,
                    pubkey,
                    pqc_pubkey,
                    head,
                    allow_pruned,
                    json,
                },
        } => match run_audit_verify(
            &dir,
            &pubkey,
            &pqc_pubkey,
            head.as_deref(),
            allow_pruned,
            json,
        ) {
            Ok(true) => ExitCode::SUCCESS,
            Ok(false) => ExitCode::from(2),
            Err(e) => {
                eprintln!("rk audit verify: {e:#}");
                ExitCode::FAILURE
            }
        },
        Commands::Audit {
            command:
                AuditCommands::Export {
                    dir,
                    key,
                    pubkey,
                    since,
                    out,
                    title,
                    max_denied,
                },
        } => match run_audit_export(&dir, &key, &pubkey, &since, &out, &title, max_denied) {
            Ok(true) => ExitCode::SUCCESS,
            Ok(false) => ExitCode::from(2),
            Err(e) => {
                eprintln!("rk audit export: {e:#}");
                ExitCode::FAILURE
            }
        },
    }
}

#[allow(clippy::too_many_arguments)]
fn run_audit_export(
    dir: &Path,
    key: &Path,
    pubkeys: &[String],
    since: &str,
    out: &Path,
    title: &str,
    max_denied: usize,
) -> Result<bool> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
    let since_ms = now.saturating_sub(time::parse_since(since)?);
    let pubkeys: Vec<[u8; 32]> = pubkeys
        .iter()
        .map(String::as_str)
        .map(read_public_key)
        .collect::<Result<_>>()?;
    let ok = export::run_audit_export(&export::ExportOptions {
        dir,
        key_path: key,
        pubkeys: &pubkeys,
        since_ms,
        out,
        title,
        max_denied,
    })?;
    if ok {
        println!("wrote {}: chain verified for this period", out.display());
    } else {
        println!(
            "wrote {}: chain did NOT verify -- treat this report as evidence of tampering, not compliance",
            out.display()
        );
    }
    Ok(ok)
}

/// The output line for one audit log line, if it is a record that passes
/// the filters.
fn audit_line(
    line: &str,
    json: bool,
    verdict: Option<&str>,
    session: Option<&str>,
    profile: Option<&str>,
    since_ms: Option<i64>,
) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(line).ok()?;
    if !rk_audit::tail::is_record(&v) || !rk_audit::tail::matches(&v, verdict, session, profile) {
        return None;
    }
    if let Some(cutoff) = since_ms {
        let time = v
            .get("time")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(0);
        if time < cutoff {
            return None;
        }
    }
    Some(if json {
        rk_audit::tail::escape_json_line(line).into_owned()
    } else {
        rk_audit::tail::render(&v)
    })
}

/// Complete lines appended to `path` since `offset`; a partial last line is
/// kept in `partial` until its newline arrives.
fn read_new_lines(path: &Path, offset: &mut u64, partial: &mut String) -> Result<Vec<String>> {
    let mut f = fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    f.seek(SeekFrom::Start(*offset))?;
    let mut chunk = String::new();
    *offset += f.read_to_string(&mut chunk)? as u64;
    partial.push_str(&chunk);
    let Some(end) = partial.rfind('\n') else {
        return Ok(Vec::new());
    };
    let complete: Vec<String> = partial[..end].lines().map(str::to_string).collect();
    partial.drain(..=end);
    Ok(complete)
}

#[allow(clippy::too_many_arguments)]
fn run_audit_tail(
    dir: &Path,
    follow: bool,
    json: bool,
    verdict: Option<&str>,
    session: Option<&str>,
    profile: Option<&str>,
    since: Option<&str>,
    lines: usize,
) -> Result<()> {
    let since_ms = match since {
        Some(text) => {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
            Some(now.saturating_sub(time::parse_since(text)?))
        }
        None => None,
    };
    let segments = rk_audit::chain::segments(dir)?;
    // Newest segments first, until enough records are collected.
    let mut shown: VecDeque<String> = VecDeque::new();
    for seg in segments.iter().rev() {
        let text = fs::read_to_string(seg).with_context(|| format!("read {}", seg.display()))?;
        let found: Vec<String> = text
            .lines()
            .filter_map(|l| audit_line(l, json, verdict, session, profile, since_ms))
            .collect();
        for line in found.into_iter().rev() {
            shown.push_front(line);
        }
        if lines > 0 && shown.len() >= lines {
            break;
        }
    }
    while lines > 0 && shown.len() > lines {
        shown.pop_front();
    }
    for line in &shown {
        println!("{line}");
    }
    if !follow {
        return Ok(());
    }
    let mut current = segments.last().cloned();
    let mut offset = current
        .as_deref()
        .and_then(|p| fs::metadata(p).ok())
        .map_or(0, |m| m.len());
    let mut partial = String::new();
    loop {
        std::thread::sleep(Duration::from_millis(500));
        let newest = rk_audit::chain::segments(dir)?.last().cloned();
        let emit = |path: &Path, offset: &mut u64, partial: &mut String| -> Result<()> {
            for l in read_new_lines(path, offset, partial)? {
                if let Some(out) = audit_line(&l, json, verdict, session, profile, since_ms) {
                    println!("{out}");
                }
            }
            Ok(())
        };
        if newest != current {
            // Finish the old segment, then start the new one from its top.
            if let Some(p) = &current {
                emit(p.as_path(), &mut offset, &mut partial)?;
            }
            current = newest;
            offset = 0;
            partial.clear();
        }
        if let Some(p) = &current {
            emit(p.as_path(), &mut offset, &mut partial)?;
        }
    }
}

/// An audit public key given as hex, or as a file holding it.
pub(crate) fn read_public_key(p: &str) -> Result<[u8; 32]> {
    let text = if Path::new(p).is_file() {
        fs::read_to_string(p).with_context(|| format!("read {p}"))?
    } else {
        p.to_string()
    };
    rk_audit::key::parse_public_key(&text)
}

/// A PQC audit public key given as hex, or as a file holding it (phase 17
/// §4.4): same convention as [`read_public_key`], but variable length.
pub(crate) fn read_pqc_public_key(p: &str) -> Result<Vec<u8>> {
    let text = if Path::new(p).is_file() {
        fs::read_to_string(p).with_context(|| format!("read {p}"))?
    } else {
        p.to_string()
    };
    rk_audit::key::parse_hex(&text)
}

fn run_audit_verify(
    dir: &Path,
    pubkeys: &[String],
    pqc_pubkeys: &[String],
    head: Option<&str>,
    allow_pruned: bool,
    json: bool,
) -> Result<bool> {
    let expect = rk_audit::chain::Expect {
        keys: pubkeys
            .iter()
            .map(String::as_str)
            .map(read_public_key)
            .collect::<Result<_>>()?,
        pqc_keys: pqc_pubkeys
            .iter()
            .map(String::as_str)
            .map(read_pqc_public_key)
            .collect::<Result<_>>()?,
        head: head
            .map(rk_audit::chain::Head::parse)
            .transpose()
            .context("--head")?,
        allow_pruned,
    };
    let r = rk_audit::chain::verify_dir_with(dir, &expect)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&r)?);
        return Ok(r.ok());
    }
    // Segment names and problem texts come from the files: never print them
    // raw to a terminal.
    let safe = rk_audit::tail::escape_control;
    println!(
        "audit log {}: {} segments, {} batches, {} records ({} recovered batches)",
        safe(&dir.display().to_string()),
        r.segments,
        r.batches,
        r.records,
        r.recovered_batches
    );
    if let (Some(first), Some(head), Some(hash)) = (r.first_seq, r.head_seq, &r.head_hash) {
        println!(
            "chain: batches {first}..{}, head {}, signed by {}",
            head.saturating_sub(1),
            &hash[..16.min(hash.len())],
            r.key_ids.join(", ")
        );
        // Recorded off the host, this is what a later --head checks.
        println!("head: {head}:{hash}");
    }
    if r.head_anchored && r.ok() {
        println!("passes through the expected head");
    }
    if r.unsealed_tail > 0 {
        println!("open batch: {} records not sealed yet", r.unsealed_tail);
    }
    for w in &r.warnings {
        println!("warning: {}", safe(w));
    }
    if r.ok() {
        println!("VERIFIED");
    } else {
        println!("FAILED: {} problem(s)", r.problems.len());
        for p in &r.problems {
            if p.segment.is_empty() {
                println!("  {}", safe(&p.what));
            } else {
                println!("  {} line {}: {}", safe(&p.segment), p.line, safe(&p.what));
            }
        }
    }
    Ok(r.ok())
}

fn parse_max_runtime(value: &str) -> Result<Duration, String> {
    let (number, multiplier) = if let Some(number) = value.strip_suffix('s') {
        (number, 1u64)
    } else if let Some(number) = value.strip_suffix('m') {
        (number, 60u64)
    } else if let Some(number) = value.strip_suffix('h') {
        (number, 3600u64)
    } else {
        return Err("use a duration such as 30s, 5m, or 2h".into());
    };

    let amount = number
        .parse::<u64>()
        .map_err(|_| "duration must contain a positive whole number".to_string())?;

    let seconds = amount
        .checked_mul(multiplier)
        .filter(|seconds| *seconds > 0)
        .ok_or_else(|| "duration must be positive and within the supported range".to_string())?;

    Ok(Duration::from_secs(seconds))
}

fn run_agent(
    profile: &str,
    session: Option<&str>,
    max_runtime: Option<Duration>,
    denials: Option<&Path>,
    cmd: &[String],
) -> ExitCode {
    let client = match Client::connect(None) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("rk run: failed to connect to rk-sensor daemon: {e:#}");
            return ExitCode::FAILURE;
        }
    };

    let mut env = std::env::vars().collect::<Vec<_>>();
    let mut denials = match denials.map(|path| DenialsFile::create(path, &mut env)) {
        None => None,
        Some(Ok(file)) => Some(file),
        Some(Err(e)) => {
            eprintln!("rk run: {e:#}");
            return ExitCode::FAILURE;
        }
    };
    let cwd_buf = std::env::current_dir().ok();
    let cwd_str = cwd_buf.as_deref().and_then(|p| p.to_str());
    let result = client.run(
        profile,
        session,
        max_runtime.map(|duration| duration.as_secs()),
        cwd_str,
        cmd,
        &env,
        denials.as_mut().map(|d| d as &mut dyn DenialSink),
    );
    if let Some(denials) = denials {
        denials.remove_if_unused();
    }
    match result {
        Ok(code) => ExitCode::from(u8::try_from(code).unwrap_or(1)),
        Err(e) => {
            eprintln!("rk run error: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn run_policy(command: PolicyCommands) -> Result<()> {
    // Reads the policy file and the audit log; needs no daemon.
    if let PolicyCommands::Suggest {
        profile,
        policy,
        dir,
        pubkey,
        no_verify,
        since,
        search,
        out,
    } = command
    {
        return suggest::run(&suggest::Options {
            profile,
            policy,
            dir,
            pubkey,
            no_verify,
            since,
            search,
            out,
        });
    }
    let client = Client::connect(None)
        .context("failed to connect to rk-sensor daemon (is rk-sensor running?)")?;

    match command {
        PolicyCommands::Apply { file, dry_run } => {
            let text = fs::read_to_string(&file)
                .with_context(|| format!("failed to read policy file {}", file.display()))?;
            match client.apply(&text, dry_run)? {
                ApplyOutcome::Applied(rep) => {
                    println!(
                        "Policy applied: generation {}, {} profiles, {} bindings",
                        rep.generation, rep.profiles, rep.bindings
                    );
                    if !rep.skipped_files.is_empty() {
                        eprintln!(
                            "Warning: skipped built-in file rules on this host: {:?}",
                            rep.skipped_files
                        );
                    }
                }
                ApplyOutcome::DryRun(dr) => {
                    println!(
                        "Dry run: generation {}, {} profiles, {} cgroups to create",
                        dr.generation,
                        dr.profiles,
                        dr.cgroups_to_create.len()
                    );
                    if !dr.diff.is_empty() {
                        println!("Changes:");
                        for line in &dr.diff {
                            println!("  {line}");
                        }
                    } else {
                        println!("No changes against active policy.");
                    }
                }
            }
        }
        PolicyCommands::Diff { file } => {
            let text = fs::read_to_string(&file)
                .with_context(|| format!("failed to read policy file {}", file.display()))?;
            let diff = client.diff(&text)?;
            if diff.is_empty() {
                println!("No changes against active policy.");
            } else {
                for line in &diff {
                    println!("{line}");
                }
            }
        }
        PolicyCommands::Rollback => {
            let rep = client.rollback()?;
            println!(
                "Policy rolled back: generation {}, {} profiles, {} bindings",
                rep.generation, rep.profiles, rep.bindings
            );
        }
        PolicyCommands::Suggest { .. } => unreachable!("handled before connecting"),
    }
    Ok(())
}

fn run_status(with_policy: bool, as_json: bool) -> Result<()> {
    let client = Client::connect(None)
        .context("failed to connect to rk-sensor daemon (is rk-sensor running?)")?;
    let status = if with_policy {
        client.status_with_policy()?
    } else {
        client.status()?
    };

    if as_json {
        println!("{}", serde_json::to_string_pretty(&status)?);
    } else {
        print_human_status(&status);
    }
    Ok(())
}

fn print_human_status(status: &DaemonStatus) {
    println!("Reality Kernel daemon status");
    println!(
        "  health     : {}",
        if status.health {
            "healthy"
        } else {
            "unhealthy"
        }
    );
    println!("  generation : {}", status.generation);
    println!("  containers : {} (Kubernetes)", status.containers);
    let (decisions, pipeline): (Vec<_>, Vec<_>) = status
        .counters
        .iter()
        .partition(|(k, _)| k.starts_with("decisions."));
    if !pipeline.is_empty() {
        let line: Vec<String> = pipeline.iter().map(|(k, v)| format!("{k}={v}")).collect();
        println!("  pipeline   : {}", line.join(" "));
    }
    let decided: Vec<String> = decisions
        .iter()
        .filter(|(_, v)| **v > 0)
        .map(|(k, v)| format!("{}={v}", k.trim_start_matches("decisions.")))
        .collect();
    if !decided.is_empty() {
        println!("  decisions  : {}", decided.join(" "));
    }
    println!(
        "  profiles   : {}",
        if status.active_profiles.is_empty() {
            "(none)".into()
        } else {
            status.active_profiles.join(", ")
        }
    );
    println!();
    println!("Running agents ({}):", status.agents.len());
    if status.agents.is_empty() {
        println!("  (none)");
    } else {
        for a in &status.agents {
            print_agent_status(a);
        }
    }
    println!();
    if let Some(profiles) = &status.profiles {
        println!("Policy ({} profiles):", profiles.len());
        for p in profiles {
            print!("{}", profile_text(p));
        }
        println!();
    }
    println!("Capabilities:");
    for cap in &status.capabilities {
        println!(
            "  - {:22} {:3}  {}",
            cap.name,
            if cap.ok { "yes" } else { "no" },
            cap.detail
        );
    }
}

fn print_agent_status(a: &AgentStatusInfo) {
    println!("  - Agent {} (pid {}):", a.agent_id, a.pid);
    println!("    profile      : {}", a.profile);
    if let Some(ref sess) = a.session_id {
        println!("    session      : {}", sess);
    }
    println!("    cgroup       : {} (id {})", a.cgroup_rel, a.cgroup_id);
    println!("    privilege checks:");
    println!(
        "      unprivileged user   : {} (uid={}, gid={})",
        yes_no(a.privilege_checks.unprivileged_user),
        a.privilege_checks.caller_uid,
        a.privilege_checks.caller_gid
    );
    println!(
        "      no_new_privs        : {}",
        yes_no(a.privilege_checks.no_new_privs)
    );
    println!(
        "      empty capabilities  : {}",
        yes_no(a.privilege_checks.empty_capabilities)
    );
    println!(
        "      no cgroup delegation: {}",
        yes_no(a.privilege_checks.cgroup_not_delegated)
    );
}

/// One profile of `rk status --policy`, with the keys of a policy file.
fn profile_text(p: &ProfileSummary) -> String {
    let verdict = |a: Action| match a {
        Action::Allow => "allow",
        Action::Deny => "deny",
    };
    let mut lines = vec![format!("  - {}:", p.name)];
    let mut key = |name: &str, value: String| lines.push(format!("    {name:<13}: {value}"));
    key(
        "mode",
        match p.mode {
            Mode::Enforce => "enforce".into(),
            Mode::Audit => "audit (violations are reported, not blocked)".into(),
        },
    );

    key(
        "network",
        format!(
            "default {}, raw sockets {}",
            verdict(p.network.default),
            if p.network.deny_raw_sockets {
                "denied"
            } else {
                "allowed"
            }
        ),
    );
    for r in &p.network.allow {
        key("  allow", network_rule_text(r));
    }
    for r in &p.network.deny {
        key("  deny", network_rule_text(r));
    }

    match &p.exec {
        None => key("exec", "every program allowed (no exec section)".into()),
        Some(e) => {
            key(
                "exec",
                format!(
                    "default {}, unlinked files {}",
                    verdict(e.default),
                    if e.allow_unlinked {
                        "allowed"
                    } else {
                        "denied"
                    }
                ),
            );
            for path in &e.allow {
                key("  allow", path.clone());
            }
            for path in &e.allow_dirs {
                key("  allow_dirs", path.clone());
            }
        }
    }

    key(
        "files",
        format!(
            "allowed unless denied below, exec allowlist {}",
            if p.files.protect_exec_allowlist {
                "write-protected"
            } else {
                "not write-protected"
            }
        ),
    );
    for f in &p.files.deny {
        key(
            "  deny",
            format!(
                "{}{} [{}]{}",
                f.path,
                if f.subtree { " (subtree)" } else { "" },
                f.access.join(","),
                if f.optional { " (built-in)" } else { "" }
            ),
        );
    }
    lines.push(String::new());
    lines.join("\n")
}

/// `10.20.0.0/16 ports 443,8000-8100 tcp`; ports and protocol only if limited.
fn network_rule_text(r: &NetworkRule) -> String {
    let mut out = r.cidr.clone();
    if r.ports != ["*"] {
        out.push_str(&format!(" ports {}", r.ports.join(",")));
    }
    if r.proto != ["any"] {
        out.push_str(&format!(" {}", r.proto.join("+")));
    }
    out
}

fn yes_no(v: bool) -> &'static str {
    if v {
        "yes"
    } else {
        "no"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_max_runtime_units() {
        assert_eq!(parse_max_runtime("30s").unwrap(), Duration::from_secs(30));
        assert_eq!(parse_max_runtime("5m").unwrap(), Duration::from_secs(300));
        assert_eq!(parse_max_runtime("2h").unwrap(), Duration::from_secs(7200));
    }

    #[test]
    fn rejects_invalid_max_runtime() {
        assert!(parse_max_runtime("0s").is_err());
        assert!(parse_max_runtime("abc").is_err());
        assert!(parse_max_runtime("-2h").is_err());
        assert!(parse_max_runtime("10").is_err());
        assert!(parse_max_runtime("999999999999999999999h").is_err());
    }

    fn profile_lines(text: &str) -> String {
        let policy = rk_policy::net::parse(text, &mut Default::default()).unwrap();
        profile_text(&ProfileSummary::from(&policy.profiles[0]))
    }

    #[test]
    fn status_policy_prints_what_a_profile_allows() {
        let out = profile_lines(
            r#"
            [profiles.agent]
            mode = "enforce"
            network.default = "deny"
            network.include = []
            exec.allow = ["/usr/bin/git"]
            exec.allow_dirs = ["/usr/lib/git-core"]
            files.include = []

            [[profiles.agent.network.allow]]
            cidr = "10.20.0.0/16"
            ports = ["443", "8000-8100"]
            proto = ["tcp"]

            [[profiles.agent.files.deny]]
            path = "/home/agent/.ssh"
            subtree = true
            access = ["read", "write"]
            "#,
        );
        assert_eq!(
            out,
            "  - agent:
    mode         : enforce
    network      : default deny, raw sockets denied
      allow      : 10.20.0.0/16 ports 443,8000-8100 tcp
    exec         : default deny, unlinked files denied
      allow      : /usr/bin/git
      allow_dirs : /usr/lib/git-core
    files        : allowed unless denied below, exec allowlist write-protected
      deny       : /home/agent/.ssh (subtree) [read,write]
"
        );
    }

    #[test]
    fn status_policy_does_not_hide_what_is_unrestricted() {
        let out = profile_lines("[profiles.agent]\nmode = \"audit\"\n");
        assert!(out.contains("audit (violations are reported, not blocked)"));
        assert!(out.contains("every program allowed (no exec section)"));
        assert!(
            out.contains("      deny       : 169.254.169.254/32\n"),
            "{out}"
        );
    }

    #[test]
    fn filters_by_since() {
        let line_old = serde_json::json!({
            "time": 1_000_000,
            "policy": {"name": "agent"},
            "unmapped": {"rk": {"verdict": "deny"}}
        })
        .to_string();

        let line_new = serde_json::json!({
            "time": 2_000_000,
            "policy": {"name": "agent"},
            "unmapped": {"rk": {"verdict": "deny"}}
        })
        .to_string();

        // No cutoff: both match
        assert!(audit_line(&line_old, false, None, None, None, None).is_some());
        assert!(audit_line(&line_new, false, None, None, None, None).is_some());

        // Cutoff at 1_500_000: old is filtered out, new matches
        assert!(audit_line(&line_old, false, None, None, None, Some(1_500_000)).is_none());
        assert!(audit_line(&line_new, false, None, None, None, Some(1_500_000)).is_some());

        // Cutoff at 2_500_000: both filtered out
        assert!(audit_line(&line_old, false, None, None, None, Some(2_500_000)).is_none());
        assert!(audit_line(&line_new, false, None, None, None, Some(2_500_000)).is_none());
    }
}
