//! `rk audit export`: a signed, time-ranged compliance report, rendered to
//! PDF (docs/audit.md).
//!
//! Reuses exactly what `rk audit verify` already proves (the segments in
//! `--dir` form a tamper-evident, signed chain) and what `rk audit tail`
//! already parses (one OCSF record per line), then aggregates the records
//! in the window into counts and a list of denied attempts, and signs the
//! report's own content with the same audit signing key that sealed the
//! log, so a reader is not asked to trust the PDF, only to verify it the
//! same way they would verify the log itself.

use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use printpdf::{Mm, PdfDocument};
use serde::Serialize;
use serde_json::Value;

use rk_audit::chain::Expect;
use rk_audit::key::AuditKey;
use rk_audit::ocsf::rk_fields;
use rk_audit::tail::is_record;

/// `v.pointer(pointer)`, as a string, if present: the same lookup `rk audit
/// tail`'s own renderer uses (`rk_audit::tail`'s own copy is private).
fn str_at<'a>(v: &'a Value, pointer: &str) -> Option<&'a str> {
    v.pointer(pointer).and_then(Value::as_str)
}

/// One denied attempt, kept for the report's "notable events" table.
#[derive(Debug, Clone, Serialize)]
struct DeniedEvent {
    time_ms: i64,
    activity: String,
    target: String,
    profile: String,
}

/// Everything the report needs, gathered from the log once.
#[derive(Debug, Default, Serialize)]
struct Summary {
    since_ms: i64,
    until_ms: i64,
    total_records: u64,
    allow: u64,
    deny: u64,
    audit_would_deny: u64,
    /// Count per OCSF `activity_name` seen (`"Network Connection"`, `"File
    /// System Activity"`, ...), across every verdict.
    by_activity: Vec<(String, u64)>,
    denied: Vec<DeniedEvent>,
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// A record's target, the same choice `rk audit tail`'s renderer makes:
/// a network destination, else a file path, else the actor's own
/// executable, else "-".
fn target_of(v: &Value) -> String {
    if let Some(ip) = str_at(v, "/dst_endpoint/ip") {
        let port = v
            .pointer("/dst_endpoint/port")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        return format!("{ip}:{port}");
    }
    if let Some(path) = str_at(v, "/file/path").or_else(|| str_at(v, "/file/name")) {
        return path.to_string();
    }
    str_at(v, "/actor/process/file/path")
        .unwrap_or("-")
        .to_string()
}

/// Reads every segment in `dir`, keeping only records whose `time` is at
/// least `since_ms` and strictly before `until_ms`, and builds the summary.
/// The caller verifies the chain separately
/// (`rk_audit::chain::verify_dir_with`): this only reads content, it does
/// not re-check integrity.
fn summarize(dir: &Path, since_ms: i64, until_ms: i64, max_denied: usize) -> Result<Summary> {
    let mut s = Summary {
        since_ms,
        until_ms,
        ..Summary::default()
    };
    let mut by_activity: std::collections::BTreeMap<String, u64> =
        std::collections::BTreeMap::new();
    for seg in rk_audit::chain::segments(dir)? {
        let text = fs::read_to_string(&seg).with_context(|| format!("read {}", seg.display()))?;
        for line in text.lines() {
            let Ok(v) = serde_json::from_str::<Value>(line) else {
                continue;
            };
            if !is_record(&v) {
                continue;
            }
            let time = v.get("time").and_then(Value::as_i64).unwrap_or(0);
            if time < since_ms || time >= until_ms {
                continue;
            }
            s.total_records += 1;
            let activity = str_at(&v, "/activity_name").unwrap_or("?").to_string();
            *by_activity.entry(activity.clone()).or_insert(0) += 1;
            let Some(rk) = rk_fields(&v) else {
                continue;
            };
            match rk.get("verdict").and_then(Value::as_str) {
                Some("allow") => s.allow += 1,
                Some("audit_would_deny") => s.audit_would_deny += 1,
                Some("deny") => {
                    s.deny += 1;
                    if s.denied.len() < max_denied {
                        s.denied.push(DeniedEvent {
                            time_ms: time,
                            activity,
                            target: target_of(&v),
                            profile: str_at(&v, "/policy/name").unwrap_or("-").to_string(),
                        });
                    }
                }
                _ => {}
            }
        }
    }
    s.by_activity = by_activity.into_iter().collect();
    Ok(s)
}

/// Options for `run_audit_export`.
pub struct ExportOptions<'a> {
    pub dir: &'a Path,
    pub key_path: &'a Path,
    pub pubkeys: &'a [[u8; 32]],
    pub since_ms: i64,
    pub out: &'a Path,
    pub title: &'a str,
    pub max_denied: usize,
}

/// Builds and writes the PDF. Returns `Ok(true)` when the chain verified
/// clean, `Ok(false)` when it did not (the report still exports -- a
/// compliance report that silently omits a tamper finding would be worse
/// than one that states it plainly).
pub fn run_audit_export(opts: &ExportOptions<'_>) -> Result<bool> {
    let expect = Expect {
        keys: opts.pubkeys.to_vec(),
        ..Expect::default()
    };
    let verify = rk_audit::chain::verify_dir_with(opts.dir, &expect)?;
    let until_ms = now_ms();
    let summary = summarize(opts.dir, opts.since_ms, until_ms, opts.max_denied)?;

    // Sign the report's own content with the same key that sealed the log:
    // a reader checks this signature the same way they already check the
    // log's, not a new, separate thing to trust.
    let key = AuditKey::load_or_create(opts.key_path)
        .with_context(|| format!("load audit key {}", opts.key_path.display()))?;
    let payload = serde_json::to_vec(&summary).context("serialize report for signing")?;
    let signature = key.sign(&payload);

    render_pdf(
        opts.out,
        opts.title,
        &summary,
        &verify,
        &key.key_id(),
        hex::encode(key.public_key()),
        hex::encode(signature),
    )?;
    Ok(verify.ok())
}

#[allow(clippy::too_many_arguments)]
fn render_pdf(
    out: &Path,
    title: &str,
    s: &Summary,
    verify: &rk_audit::chain::Report,
    key_id: &str,
    public_key_hex: String,
    signature_hex: String,
) -> Result<()> {
    let mut doc = PdfDocument::new(title);
    let mut ops: Vec<printpdf::Op> = vec![printpdf::Op::StartTextSection];

    let mut y: f32 = 277.0;
    let left: f32 = 20.0;
    let line = |ops: &mut Vec<printpdf::Op>, text: &str, size: f32, bold: bool, y: &mut f32| {
        let font = if bold {
            printpdf::BuiltinFont::HelveticaBold
        } else {
            printpdf::BuiltinFont::Helvetica
        };
        ops.push(printpdf::Op::SetFont {
            font: printpdf::PdfFontHandle::Builtin(font),
            size: printpdf::Pt(size),
        });
        ops.push(printpdf::Op::SetTextCursor {
            pos: printpdf::Point {
                x: Mm(left).into(),
                y: Mm(*y).into(),
            },
        });
        ops.push(printpdf::Op::ShowText {
            items: vec![printpdf::TextItem::Text(text.to_string())],
        });
        *y -= size * 0.6;
    };

    line(&mut ops, "Reality Kernel", 22.0, true, &mut y);
    line(
        &mut ops,
        "Keter Labs -- Agent Activity Compliance Report",
        12.0,
        false,
        &mut y,
    );
    y -= 4.0;
    line(
        &mut ops,
        &format!(
            "Period: {} to {} (UTC)",
            rk_audit::tail::format_time(s.since_ms),
            rk_audit::tail::format_time(s.until_ms)
        ),
        10.0,
        false,
        &mut y,
    );
    y -= 6.0;

    line(&mut ops, "Chain of custody", 13.0, true, &mut y);
    line(
        &mut ops,
        &format!(
            "{} segment(s), {} batch(es), {} record(s) over the log's full history",
            verify.segments, verify.batches, verify.records
        ),
        10.0,
        false,
        &mut y,
    );
    line(
        &mut ops,
        if verify.ok() {
            "Chain integrity: VERIFIED (no tampering, deletion or reordering detected)"
        } else {
            "Chain integrity: FAILED -- see warnings; do not treat this period as authoritative"
        },
        10.0,
        false,
        &mut y,
    );
    y -= 6.0;

    line(&mut ops, "Decisions in this period", 13.0, true, &mut y);
    line(
        &mut ops,
        &format!(
            "{} total: {} allowed, {} denied, {} audit-would-deny",
            s.total_records, s.allow, s.deny, s.audit_would_deny
        ),
        10.0,
        false,
        &mut y,
    );
    for (activity, count) in &s.by_activity {
        line(
            &mut ops,
            &format!("  {activity}: {count}"),
            10.0,
            false,
            &mut y,
        );
    }
    y -= 6.0;

    line(&mut ops, "Denied attempts", 13.0, true, &mut y);
    if s.denied.is_empty() {
        line(&mut ops, "None in this period.", 10.0, false, &mut y);
    } else {
        for d in &s.denied {
            line(
                &mut ops,
                &format!(
                    "  {} [{}] {} -> {}",
                    rk_audit::tail::format_time(d.time_ms),
                    d.profile,
                    d.activity,
                    d.target
                ),
                9.0,
                false,
                &mut y,
            );
            if y < 20.0 {
                break; // one page for v1; see docs/audit.md for the limit.
            }
        }
        if s.deny as usize > s.denied.len() {
            line(
                &mut ops,
                &format!(
                    "  ... {} more not shown (see `rk audit tail --verdict deny`)",
                    s.deny as usize - s.denied.len()
                ),
                9.0,
                false,
                &mut y,
            );
        }
    }
    y -= 6.0;

    line(&mut ops, "Cryptographic attestation", 13.0, true, &mut y);
    line(
        &mut ops,
        "This report's own content is signed with the same key that seals",
        9.0,
        false,
        &mut y,
    );
    line(
        &mut ops,
        "the audit log above; it is not asserted on trust in Keter Labs or",
        9.0,
        false,
        &mut y,
    );
    line(&mut ops, "this document alone.", 9.0, false, &mut y);
    y -= 2.0;
    line(
        &mut ops,
        &format!("Signing key id: {key_id}"),
        9.0,
        false,
        &mut y,
    );
    line(
        &mut ops,
        &format!("Public key: {public_key_hex}"),
        9.0,
        false,
        &mut y,
    );
    line(
        &mut ops,
        &format!("Signature: {signature_hex}"),
        9.0,
        false,
        &mut y,
    );
    ops.push(printpdf::Op::EndTextSection);

    let page1 = printpdf::PdfPage::new(Mm(210.0), Mm(297.0), ops);
    let mut warnings = Vec::new();
    let pdf_bytes = doc
        .with_pages(vec![page1])
        .save(&printpdf::PdfSaveOptions::default(), &mut warnings);

    fs::write(out, pdf_bytes).with_context(|| format!("write {}", out.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::io::Write as _;
    use std::path::PathBuf;

    fn write_segment(dir: &Path, name: &str, lines: &[Value]) -> PathBuf {
        let path = dir.join(name);
        let mut f = File::create(&path).unwrap();
        for v in lines {
            writeln!(f, "{v}").unwrap();
        }
        path
    }

    fn record(time_ms: i64, activity: &str, verdict: &str) -> Value {
        serde_json::json!({
            "time": time_ms,
            "activity_name": activity,
            "policy": {"name": "agent"},
            "unmapped": {"rk": {"verdict": verdict}},
        })
    }

    #[test]
    fn summarize_counts_by_verdict_and_window() {
        let dir = std::env::temp_dir().join(format!("rk-export-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        write_segment(
            &dir,
            "0000000000000000.jsonl",
            &[
                record(1000, "Network Activity", "allow"),
                record(2000, "File System Activity", "deny"),
                record(999_999_999_999, "File System Activity", "deny"), // out of window
            ],
        );
        let s = summarize(&dir, 0, 100_000, 10).unwrap();
        assert_eq!(s.total_records, 2);
        assert_eq!(s.allow, 1);
        assert_eq!(s.deny, 1);
        assert_eq!(s.denied.len(), 1);
        assert_eq!(s.denied[0].activity, "File System Activity");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn denied_list_is_capped_but_the_count_is_not() {
        let dir = std::env::temp_dir().join(format!("rk-export-test-cap-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let records: Vec<Value> = (0..5)
            .map(|i| record(i * 10, "File System Activity", "deny"))
            .collect();
        write_segment(&dir, "0000000000000000.jsonl", &records);
        let s = summarize(&dir, 0, 100_000, 2).unwrap();
        assert_eq!(s.deny, 5);
        assert_eq!(s.denied.len(), 2);
        let _ = fs::remove_dir_all(&dir);
    }

    /// End to end against a real, signed, sealed log: `run_audit_export`
    /// writes a non-empty PDF and reports the chain as verified.
    #[test]
    fn exports_a_real_signed_log_to_a_pdf() {
        use rk_audit::chain::{Writer, WriterOptions};
        use rk_audit::key::AuditKey;
        use std::os::unix::fs::PermissionsExt as _;

        let base = std::env::temp_dir().join(format!("rk-export-e2e-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let key_dir = base.join("key-home");
        fs::create_dir_all(&key_dir).unwrap();
        fs::set_permissions(&key_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let key_path = key_dir.join("audit.key");

        let log_dir = base.join("log");
        let key = AuditKey::load_or_create(&key_path).unwrap();
        let mut writer = Writer::open(&log_dir, key, WriterOptions::default()).unwrap();
        writer
            .append(&record(now_ms() - 1000, "Network Activity", "allow"))
            .unwrap();
        writer
            .append(&record(now_ms() - 500, "File System Activity", "deny"))
            .unwrap();
        writer.seal().unwrap();
        drop(writer);

        let out = base.join("report.pdf");
        let ok = run_audit_export(&ExportOptions {
            dir: &log_dir,
            key_path: &key_path,
            pubkeys: &[],
            since_ms: now_ms() - 60_000,
            out: &out,
            title: "Test Report",
            max_denied: 200,
        })
        .unwrap();
        assert!(
            ok,
            "a freshly written, unsealed-tampering-free log must verify"
        );

        let bytes = fs::read(&out).unwrap();
        assert!(
            bytes.starts_with(b"%PDF-"),
            "not a PDF: {:?}",
            &bytes[..bytes.len().min(16)]
        );
        assert!(
            bytes.len() > 500,
            "suspiciously small PDF: {} bytes",
            bytes.len()
        );

        let _ = fs::remove_dir_all(&base);
    }
}
