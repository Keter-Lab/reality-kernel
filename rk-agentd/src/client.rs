//! Client library for communicating with `rk-sensor`'s agentd socket.

use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::Path;

use anyhow::{bail, Context, Result};

use crate::denials::DenialLine;
use crate::protocol::{
    recv_response, send_request, ApplyReportData, DaemonStatus, DryRunData, Request, Response,
    DEFAULT_SOCKET_PATH, MAX_MESSAGE_SIZE,
};

/// Client connection to the agent daemon socket.
pub struct Client {
    sock: OwnedFd,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplyOutcome {
    Applied(ApplyReportData),
    DryRun(DryRunData),
}

/// Receives the denials of a run ([`Client::run`]).
pub trait DenialSink {
    /// The agent runs. `supported` is false when the daemon is too old to send
    /// denials; no line follows then.
    fn started(&mut self, supported: bool);
    fn line(&mut self, line: &DenialLine);
}

/// Signals a governed run passes on to its agent. The agent has its own session,
/// so the terminal of `rk run` does not send it any.
const FORWARDED_SIGNALS: [libc::c_int; 3] = [libc::SIGINT, libc::SIGTERM, libc::SIGWINCH];

/// Blocks [`FORWARDED_SIGNALS`] in the calling thread and queues them on a
/// descriptor, until dropped. The thread that waits for the agent has to block
/// them: in any other, SIGINT and SIGTERM would still end `rk run`, which kills
/// the agent, and SIGWINCH would be lost.
struct ForwardedSignals {
    fd: OwnedFd,
    previous: libc::sigset_t,
}

impl ForwardedSignals {
    fn block() -> Result<Self> {
        // SAFETY: every pointer is to a local that outlives its call, and
        // signalfd returns a new descriptor that nothing else owns.
        unsafe {
            let mut mask: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut mask);
            for signal in FORWARDED_SIGNALS {
                // Ignored by whoever started us (a shell does that for `rk run &`
                // in a script): blocking it would turn that into a delivery.
                let mut action: libc::sigaction = std::mem::zeroed();
                libc::sigaction(signal, std::ptr::null(), &mut action);
                if action.sa_sigaction != libc::SIG_IGN {
                    libc::sigaddset(&mut mask, signal);
                }
            }
            let fd = libc::signalfd(-1, &mask, libc::SFD_NONBLOCK | libc::SFD_CLOEXEC);
            if fd < 0 {
                return Err(std::io::Error::last_os_error()).context("signalfd failed");
            }
            let fd = OwnedFd::from_raw_fd(fd);
            let mut previous: libc::sigset_t = std::mem::zeroed();
            libc::pthread_sigmask(libc::SIG_BLOCK, &mask, &mut previous);
            Ok(Self { fd, previous })
        }
    }

    /// The next queued signal, without blocking.
    fn next(&self) -> Option<i32> {
        // SAFETY: the buffer is a whole signalfd_siginfo, which any bytes fill.
        unsafe {
            let mut info: libc::signalfd_siginfo = std::mem::zeroed();
            let size = std::mem::size_of_val(&info);
            let n = libc::read(self.fd.as_raw_fd(), (&raw mut info).cast(), size);
            (n == size as isize).then_some(info.ssi_signo as i32)
        }
    }
}

impl Drop for ForwardedSignals {
    fn drop(&mut self) {
        // SAFETY: `previous` was filled in by pthread_sigmask.
        unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &self.previous, std::ptr::null_mut()) };
    }
}

/// Waits until at least one of `fds` can be read or is closed; says which.
fn wait_readable<const N: usize>(fds: [RawFd; N]) -> Result<[bool; N]> {
    let mut polled = fds.map(|fd| libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    });
    // SAFETY: `polled` holds N entries and outlives the call.
    while unsafe { libc::poll(polled.as_mut_ptr(), N as libc::nfds_t, -1) } < 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::Interrupted {
            return Err(err).context("poll failed");
        }
    }
    Ok(polled.map(|p| p.revents != 0))
}

impl Client {
    /// Connect to the agent daemon socket (or the default `/run/rk/agentd.sock`).
    pub fn connect(socket_path: Option<&Path>) -> Result<Self> {
        let path = socket_path.unwrap_or_else(|| Path::new(DEFAULT_SOCKET_PATH));

        let sock_fd =
            unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0) };
        if sock_fd < 0 {
            return Err(std::io::Error::last_os_error()).context("failed to create socket");
        }
        let sock = unsafe { OwnedFd::from_raw_fd(sock_fd) };

        let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        let path_bytes = path.as_os_str().as_bytes();
        if path_bytes.len() >= addr.sun_path.len() {
            bail!("socket path is too long: {}", path.display());
        }
        unsafe {
            std::ptr::copy_nonoverlapping(
                path_bytes.as_ptr() as *const libc::c_char,
                addr.sun_path.as_mut_ptr(),
                path_bytes.len(),
            );
        }

        let addr_len =
            (std::mem::size_of::<libc::sa_family_t>() + path_bytes.len() + 1) as libc::socklen_t;

        let conn_res = unsafe {
            libc::connect(
                sock.as_raw_fd(),
                &addr as *const _ as *const libc::sockaddr,
                addr_len,
            )
        };
        if conn_res != 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("failed to connect to daemon at {}", path.display()));
        }

        Ok(Self { sock })
    }

    /// Launch a governed agent, forward signals, and wait for its exit code.
    /// With `denials`, its enforced denials are handed over as they arrive.
    #[allow(clippy::too_many_arguments)]
    pub fn run(
        &self,
        profile: &str,
        session: Option<&str>,
        max_runtime_secs: Option<u64>,
        cwd: Option<&str>,
        cmd: &[String],
        env: &[(String, String)],
        mut denials: Option<&mut dyn DenialSink>,
    ) -> Result<i32> {
        let req = Request::Run {
            profile: profile.to_string(),
            session: session.map(str::to_string),
            max_runtime_secs,
            cwd: cwd.map(str::to_string),
            cmd: cmd.to_vec(),
            env: env.to_vec(),
            denials: denials.is_some(),
        };

        // Pass current process stdin, stdout, and stderr
        let stdio_fds = [libc::STDIN_FILENO, libc::STDOUT_FILENO, libc::STDERR_FILENO];

        send_request(self.sock.as_raw_fd(), &req, &stdio_fds)?;

        let mut buf = vec![0u8; MAX_MESSAGE_SIZE];
        // Until the agent runs, a signal ends `rk run` as usual.
        let (agent_id, signals) = loop {
            match recv_response(self.sock.as_raw_fd(), &mut buf)? {
                Some(Response::RunStarted {
                    agent_id,
                    denials: supported,
                    ..
                }) => {
                    let signals = ForwardedSignals::block()?;
                    if let Some(sink) = &mut denials {
                        sink.started(supported);
                    }
                    break (agent_id, signals);
                }
                // The policy denied the launch itself; the error follows.
                Some(Response::Denial { line }) => {
                    if let Some(sink) = &mut denials {
                        sink.line(&line);
                    }
                }
                Some(Response::Error { message }) => bail!("{message}"),
                Some(other) => bail!("unexpected daemon response: {other:?}"),
                None => bail!("daemon closed connection unexpectedly"),
            }
        };

        // Pass signals on and wait for RunExited.
        let sock = self.sock.as_raw_fd();
        loop {
            let [signalled, answered] = wait_readable([signals.fd.as_raw_fd(), sock])?;
            if signalled {
                if let Some(signal) = signals.next() {
                    let agent_id = agent_id.clone();
                    let _ = send_request(sock, &Request::Signal { agent_id, signal }, &[]);
                }
            }
            if !answered {
                continue;
            }
            match recv_response(sock, &mut buf)? {
                Some(Response::RunExited { exit_code }) => return Ok(exit_code),
                Some(Response::Denial { line }) => {
                    if let Some(sink) = &mut denials {
                        sink.line(&line);
                    }
                }
                Some(Response::Error { message }) => bail!("{message}"),
                Some(other) => {
                    tracing::debug!(?other, "ignored intermediate response");
                }
                None => bail!("connection closed by daemon before exit code received"),
            }
        }
    }

    /// Apply a policy file atomically, or perform dry-run.
    pub fn apply(&self, policy_text: &str, dry_run: bool) -> Result<ApplyOutcome> {
        let req = Request::Apply {
            policy_text: policy_text.to_string(),
            dry_run,
        };
        send_request(self.sock.as_raw_fd(), &req, &[])?;

        let mut buf = vec![0u8; MAX_MESSAGE_SIZE];
        match recv_response(self.sock.as_raw_fd(), &mut buf)? {
            Some(Response::ApplySuccess { report }) => Ok(ApplyOutcome::Applied(report)),
            Some(Response::DryRunSuccess { dry_run }) => Ok(ApplyOutcome::DryRun(dry_run)),
            Some(Response::Error { message }) => bail!("{message}"),
            other => bail!("unexpected response: {other:?}"),
        }
    }

    /// Diff a policy file against the active policy.
    pub fn diff(&self, policy_text: &str) -> Result<Vec<String>> {
        let req = Request::Diff {
            policy_text: policy_text.to_string(),
        };
        send_request(self.sock.as_raw_fd(), &req, &[])?;

        let mut buf = vec![0u8; MAX_MESSAGE_SIZE];
        match recv_response(self.sock.as_raw_fd(), &mut buf)? {
            Some(Response::DiffSuccess { diff }) => Ok(diff),
            Some(Response::Error { message }) => bail!("{message}"),
            other => bail!("unexpected response: {other:?}"),
        }
    }

    /// Roll back policy to previous generation.
    pub fn rollback(&self) -> Result<ApplyReportData> {
        let req = Request::Rollback;
        send_request(self.sock.as_raw_fd(), &req, &[])?;

        let mut buf = vec![0u8; MAX_MESSAGE_SIZE];
        match recv_response(self.sock.as_raw_fd(), &mut buf)? {
            Some(Response::RollbackSuccess { report }) => Ok(report),
            Some(Response::Error { message }) => bail!("{message}"),
            other => bail!("unexpected response: {other:?}"),
        }
    }

    /// Query daemon status.
    pub fn status(&self) -> Result<DaemonStatus> {
        self.query_status(&Request::Status)
    }

    /// Query daemon status and what every active profile allows and denies.
    pub fn status_with_policy(&self) -> Result<DaemonStatus> {
        self.query_status(&Request::StatusWithPolicy)
    }

    fn query_status(&self, req: &Request) -> Result<DaemonStatus> {
        send_request(self.sock.as_raw_fd(), req, &[])?;

        let mut buf = vec![0u8; MAX_MESSAGE_SIZE];
        match recv_response(self.sock.as_raw_fd(), &mut buf)? {
            Some(Response::StatusSuccess { status }) => Ok(status),
            Some(Response::Error { message }) => bail!("{message}"),
            // A daemon that does not know the request closes the connection.
            None if *req == Request::StatusWithPolicy => bail!(
                "rk-sensor closed the connection; it may be older than this `rk` and not \
                 support --policy"
            ),
            other => bail!("unexpected response: {other:?}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{recv_request, send_response};

    /// Raises signals once the agent runs, in the thread that waits for it.
    struct Raise(&'static [libc::c_int]);

    impl DenialSink for Raise {
        fn started(&mut self, _supported: bool) {
            for signal in self.0 {
                assert_eq!(unsafe { libc::raise(*signal) }, 0);
            }
        }
        fn line(&mut self, _line: &DenialLine) {}
    }

    /// Runs against a daemon that ends the agent with exit code 7 after
    /// `expected` signals; returns them in order.
    fn run_raising(signals: &'static [libc::c_int], expected: usize) -> Vec<i32> {
        let mut fds = [0; 2];
        let kind = libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC;
        let rc = unsafe { libc::socketpair(libc::AF_UNIX, kind, 0, fds.as_mut_ptr()) };
        assert_eq!(rc, 0);
        let [sock, daemon] = fds.map(|fd| unsafe { OwnedFd::from_raw_fd(fd) });
        // A signal that does not arrive fails the test instead of hanging it.
        let limit = libc::timeval {
            tv_sec: 10,
            tv_usec: 0,
        };
        let rc = unsafe {
            libc::setsockopt(
                daemon.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&raw const limit).cast(),
                std::mem::size_of_val(&limit) as libc::socklen_t,
            )
        };
        assert_eq!(rc, 0);
        let daemon = std::thread::spawn(move || {
            let daemon = daemon.as_raw_fd();
            let mut buf = vec![0u8; 4096];
            recv_request(daemon, &mut buf).unwrap().unwrap();
            let started = Response::RunStarted {
                agent_id: "agent-1".into(),
                pid: 1,
                cgroup_id: 1,
                denials: true,
            };
            send_response(daemon, &started).unwrap();
            let mut got = Vec::new();
            while got.len() < expected {
                match recv_request(daemon, &mut buf).unwrap() {
                    Some((Request::Signal { agent_id, signal }, _)) => {
                        assert_eq!(agent_id, "agent-1");
                        got.push(signal);
                    }
                    other => panic!("unexpected request: {other:?}"),
                }
            }
            send_response(daemon, &Response::RunExited { exit_code: 7 }).unwrap();
            got
        });
        let code = Client { sock }
            .run("p", None, None, None, &[], &[], Some(&mut Raise(signals)))
            .unwrap();
        assert_eq!(code, 7);
        let mut got = daemon.join().unwrap();
        got.sort_unstable();
        got
    }

    /// One test, because the disposition of a signal belongs to the process.
    #[test]
    fn run_forwards_signals_to_the_daemon() {
        let all = [libc::SIGINT, libc::SIGTERM, libc::SIGWINCH];
        // SIGINT is ignored if the tests run in the background of a script.
        let inherited = unsafe { libc::signal(libc::SIGINT, libc::SIG_DFL) };
        assert_eq!(
            run_raising(&[libc::SIGINT, libc::SIGTERM, libc::SIGWINCH], 3),
            all
        );
        // Not blocked any more: the next SIGINT ends the process again.
        let mut mask: libc::sigset_t = unsafe { std::mem::zeroed() };
        unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, std::ptr::null(), &mut mask) };
        assert!(all.map(|s| unsafe { libc::sigismember(&mask, s) }) == [0; 3]);

        // A signal that was ignored before stays ignored.
        unsafe { libc::signal(libc::SIGINT, libc::SIG_IGN) };
        let got = run_raising(&[libc::SIGINT, libc::SIGWINCH], 1);
        unsafe { libc::signal(libc::SIGINT, inherited) };
        assert_eq!(got, [libc::SIGWINCH]);
    }
}
