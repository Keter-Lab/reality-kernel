//! The file `rk run --denials` writes (docs/design/denial-reasons.md): one JSON
//! line per denied action of the run.
//!
//! It informs the agent and whoever started it, nothing more: an agent with
//! the caller's uid can edit it, so `rk` never reads it back. The signed audit
//! log is the record.

use std::fs::{self, File};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use rk_agentd::client::DenialSink;
use rk_agentd::denials::DenialLine;
use serde::Serialize;

use crate::safe_write;

/// Tells the agent where its denials are.
pub const ENV: &str = "RK_DENIALS";

/// Format version of every line.
const VERSION: u32 = 1;

#[derive(Serialize)]
struct Line<'a> {
    v: u32,
    #[serde(flatten)]
    line: &'a DenialLine,
}

pub struct DenialsFile {
    path: PathBuf,
    /// `None` after a failed write. The file then lacks its last line, which
    /// tells a reader that it is partial.
    file: Option<File>,
    /// The agent was started, or the file says why it was not.
    used: bool,
}

impl DenialsFile {
    /// Creates `path` and names it in the agent's environment. The daemon runs
    /// a root caller's agent as another user, who cannot read the file, so
    /// then it is only for the caller.
    pub fn create(path: &Path, env: &mut Vec<(String, String)>) -> Result<Self> {
        // SAFETY: geteuid has no preconditions.
        let root = unsafe { libc::geteuid() } == 0;
        Self::create_as(path, env, root)
    }

    fn create_as(path: &Path, env: &mut Vec<(String, String)>, root: bool) -> Result<Self> {
        let path = std::path::absolute(path)
            .with_context(|| format!("denials file {}", path.display()))?;
        let name = path
            .to_str()
            .with_context(|| format!("denials file {}: not UTF-8", path.display()))?;
        env.retain(|(key, _)| key != ENV);
        if !root {
            env.push((ENV.into(), name.into()));
        }
        let file = safe_write::create_open(&path, 0o600).with_context(|| {
            format!("cannot create the denials file {name} (it must not exist yet)")
        })?;
        Ok(Self {
            path,
            file: Some(file),
            used: false,
        })
    }

    /// Removes the file of an agent that was never started, or a second try
    /// would fail because it exists.
    pub fn remove_if_unused(self) {
        if !self.used {
            let _ = fs::remove_file(&self.path);
        }
    }
}

impl DenialSink for DenialsFile {
    fn started(&mut self, supported: bool) {
        self.used = true;
        if !supported {
            eprintln!(
                "rk run: this rk-sensor is too old to report denials; {} stays empty",
                self.path.display()
            );
        }
    }

    fn line(&mut self, line: &DenialLine) {
        self.used = true;
        let Some(file) = &mut self.file else {
            return;
        };
        let written = serde_json::to_vec(&Line { v: VERSION, line })
            .map_err(std::io::Error::from)
            .and_then(|mut text| {
                text.push(b'\n');
                file.write_all(&text)
            });
        if let Err(e) = written {
            eprintln!(
                "rk run: cannot write {}: {e}; later denials are only in the audit log",
                self.path.display()
            );
            self.file = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_agentd::denials::{Denial, Reason};
    use std::os::unix::fs::{symlink, PermissionsExt as _};

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("rk-denials-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    /// The caller may be root and the directory the agent's: whatever is at
    /// the path already, a link above all, is refused and left alone.
    #[test]
    fn denials_file_never_follows_a_link() {
        let dir = scratch("link");
        let victim = dir.join("victim");
        fs::write(&victim, "precious").unwrap();
        let link = dir.join("link");
        symlink(&victim, &link).unwrap();
        let dangling = dir.join("dangling");
        symlink(dir.join("made-through-link"), &dangling).unwrap();

        for path in [&victim, &link, &dangling] {
            let mut env = Vec::new();
            assert!(
                DenialsFile::create_as(path, &mut env, true).is_err(),
                "{path:?}"
            );
        }
        assert_eq!(fs::read_to_string(&victim).unwrap(), "precious");
        assert!(!dir.join("made-through-link").exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn denials_file_has_one_json_object_per_line() {
        let dir = scratch("lines");
        let path = dir.join("denials.jsonl");
        let mut file = DenialsFile::create_as(&path, &mut Vec::new(), false).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);

        file.started(true);
        let target = "a\nb\"c";
        file.line(&DenialLine::Denial(Denial {
            time: 1798785521426,
            pid: 207,
            action: "file".into(),
            target: target.into(),
            access: vec!["read".into()],
            profile: "agent".into(),
            reason: Reason::DenyRule,
            rule_id: 30,
            policy_gen: 2,
            boundary: Some("/home/a/.ssh".into()),
        }));
        file.line(&DenialLine::Lost { lost: 3 });
        file.line(&DenialLine::End { complete: true });
        file.remove_if_unused();

        let text = fs::read_to_string(&path).unwrap();
        let lines: Vec<serde_json::Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 3, "a name cannot add a line: {text}");
        assert_eq!(lines[0]["target"], target);
        assert_eq!(lines[0]["reason"], "deny_rule");
        assert_eq!(lines[1], serde_json::json!({"v": 1, "lost": 3}));
        assert_eq!(lines[2], serde_json::json!({"v": 1, "complete": true}));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn denials_path_reaches_only_an_agent_that_can_read_it() {
        let dir = scratch("env");
        let path = dir.join("denials.jsonl");
        let outer = (ENV.to_string(), "/outer".to_string());

        let mut env = vec![outer.clone()];
        let file = DenialsFile::create_as(&path, &mut env, false).unwrap();
        assert_eq!(env, [(ENV.to_string(), path.to_str().unwrap().to_string())]);
        // Nothing was started: the same command can be tried again.
        file.remove_if_unused();

        let mut env = vec![outer];
        DenialsFile::create_as(&path, &mut env, true).unwrap();
        assert_eq!(env, []);
        fs::remove_dir_all(&dir).unwrap();
    }
}
