//! Denial reasons for `rk run --denials` (docs/design/denial-reasons.md).
//!
//! The kernel answers a denied action with a bare `EPERM`; the reason reaches
//! the sensor up to a ring buffer poll later. The observer puts it in the
//! bounded queue of the run it belongs to ([`DenialQueue`]), and the task that
//! waits for the agent sends it to `rk run` ([`DenialSender`]). Neither ever
//! waits for the other, and enforcement and the audit log depend on neither.

use std::collections::VecDeque;
use std::os::unix::io::RawFd;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::protocol::{send_response, try_send_response, Response};
use crate::registry::AgentRegistry;

/// Denials of one run waiting to be sent.
const MAX_QUEUED: usize = 256;

/// Denials of one run reported per [`RATE_WINDOW`]; the rest are counted.
const MAX_PER_WINDOW: u32 = 100;
const RATE_WINDOW: Duration = Duration::from_secs(1);

/// How long the end of a run is held back for its last denials.
const FINAL_WAIT: Duration = Duration::from_millis(500);

/// Why an action was denied. Every reason but [`Reason::DenyRule`] is a
/// default or a built-in check, so there is no rule to show.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    /// A network or file deny rule matched.
    DenyRule,
    /// No allow rule matched.
    NotAllowed,
    /// A change to a program on the exec allowlist.
    ProtectedExecutable,
    /// The program has no file on disk (memfd, deleted).
    UnlinkedExecutable,
    /// A socket or TUN/TAP device whose traffic no network rule would see.
    RawSocket,
    /// The path is deeper than the file check can follow.
    PathTooDeep,
    /// The sensor's heartbeat or the profile was missing.
    FailClosed,
}

/// One enforced denial, as the governed run may see it: its own action, its
/// profile, and the limit of the one rule that stopped it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Denial {
    /// Milliseconds since the epoch.
    pub time: i64,
    pub pid: u32,
    pub action: String,
    pub target: String,
    /// What was asked of a file, as in the audit log (`read`, `write`, ...).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub access: Vec<String>,
    pub profile: String,
    pub reason: Reason,
    pub rule_id: u32,
    pub policy_gen: u64,
    /// The CIDR or path of the deny rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boundary: Option<String>,
}

/// One line of a denials file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum DenialLine {
    Denial(Denial),
    /// Denials left out here because there were too many.
    Lost {
        lost: u64,
    },
    /// The last line: whether every denial before it was handled in time.
    End {
        complete: bool,
    },
}

impl DenialLine {
    /// How many denials the line stands for.
    fn denials(&self) -> u64 {
        match self {
            Self::Denial(_) => 1,
            Self::Lost { lost } => *lost,
            Self::End { .. } => 0,
        }
    }
}

#[derive(Debug)]
struct Queue {
    lines: VecDeque<DenialLine>,
    lost: u64,
    window_start: Instant,
    in_window: u32,
}

impl Queue {
    /// Starts a new rate window when the last one is over. What was lost in it
    /// becomes one line, so a flood cannot turn into a flood of `lost` lines.
    fn turn_window(&mut self, now: Instant) {
        if now.duration_since(self.window_start) >= RATE_WINDOW {
            self.window_start = now;
            self.in_window = 0;
            self.report_lost();
        }
    }

    /// Returns whether no loss is left to report.
    fn report_lost(&mut self) -> bool {
        if self.lost > 0 && self.lines.len() < MAX_QUEUED {
            self.lines.push_back(DenialLine::Lost { lost: self.lost });
            self.lost = 0;
        }
        self.lost == 0
    }
}

/// The denials of one run that `rk run` has not been sent yet.
#[derive(Debug)]
pub struct DenialQueue {
    /// The profile the run was started with.
    pub profile: String,
    queue: Mutex<Queue>,
}

impl DenialQueue {
    pub(crate) fn new(profile: String) -> Self {
        Self {
            profile,
            queue: Mutex::new(Queue {
                lines: VecDeque::new(),
                lost: 0,
                window_start: Instant::now(),
                in_window: 0,
            }),
        }
    }

    pub fn push(&self, denial: Denial) {
        self.push_at(denial, Instant::now());
    }

    fn push_at(&self, denial: Denial, now: Instant) {
        let mut q = self.queue.lock().unwrap();
        q.turn_window(now);
        if q.in_window >= MAX_PER_WINDOW || q.lines.len() >= MAX_QUEUED {
            q.lost += 1;
            return;
        }
        q.in_window += 1;
        q.lines.push_back(DenialLine::Denial(denial));
    }

    fn pop_at(&self, now: Instant) -> Option<DenialLine> {
        let mut q = self.queue.lock().unwrap();
        q.turn_window(now);
        q.lines.pop_front()
    }

    /// Queues what was lost in the unfinished rate window. `false` when the
    /// queue is too full for it: try again once some of it was sent.
    fn close_window(&self) -> bool {
        self.queue.lock().unwrap().report_lost()
    }

    /// Gives up on what is still queued, and returns how many denials that and
    /// the unreported losses are.
    fn abandon(&self) -> u64 {
        let mut q = self.queue.lock().unwrap();
        let queued: u64 = q.lines.drain(..).map(|line| line.denials()).sum();
        queued + std::mem::take(&mut q.lost)
    }
}

/// Tells when every event emitted before some moment has been handled: the
/// pipeline passes a ticket once it has read the ring buffer until it was
/// empty, starting after the ticket was requested, and handled what it read.
#[derive(Debug, Default)]
pub struct DrainBarrier {
    requested: AtomicU64,
    passed: AtomicU64,
}

impl DrainBarrier {
    pub fn request(&self) -> u64 {
        self.requested.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// The newest ticket. The pipeline reads it before it reads the ring.
    pub fn requested(&self) -> u64 {
        self.requested.load(Ordering::SeqCst)
    }

    pub fn pass(&self, ticket: u64) {
        self.passed.fetch_max(ticket, Ordering::SeqCst);
    }

    pub fn has_passed(&self, ticket: u64) -> bool {
        self.passed.load(Ordering::SeqCst) >= ticket
    }
}

/// Sends the denials of one run to its `rk run`. The run is watched from the
/// creation of this value until it is dropped.
pub struct DenialSender {
    registry: Arc<AgentRegistry>,
    cgroup_id: u64,
    queue: Arc<DenialQueue>,
    /// Taken from the queue, but the socket was full.
    unsent: Option<Response>,
    /// Something was sent, so `rk run` has a file to finish.
    started: bool,
    disconnected: bool,
}

impl DenialSender {
    pub fn watch(registry: Arc<AgentRegistry>, cgroup_id: u64, profile: &str) -> Self {
        let queue = registry.watch_denials(cgroup_id, profile);
        Self {
            registry,
            cgroup_id,
            queue,
            unsent: None,
            started: false,
            disconnected: false,
        }
    }

    /// Sends what is queued, without blocking: a stopped `rk run` must not
    /// hold up its agent's reaping or maximum runtime. Returns whether nothing
    /// is left.
    pub fn send_queued(&mut self, client: RawFd) -> bool {
        while !self.disconnected {
            let Some(resp) = self.unsent.take().or_else(|| {
                let line = self.queue.pop_at(Instant::now())?;
                Some(Response::Denial { line })
            }) else {
                return true;
            };
            match try_send_response(client, &resp) {
                Ok(true) => self.started = true,
                Ok(false) => {
                    self.unsent = Some(resp);
                    return false;
                }
                Err(_) => self.disconnected = true,
            }
        }
        true
    }

    /// Ends the denials of a run: call it when its agent is gone, and before
    /// `RunExited`. `emptied` tells whether all its processes are; one that is
    /// left could still be denied.
    pub fn finish(mut self, client: RawFd, emptied: bool) {
        let last = self.last_lines(client, emptied);
        self.send_last(client, last);
    }

    /// Ends the denials of a launch that failed. Nothing is sent when the
    /// policy did not cause it.
    pub fn finish_refused(mut self, client: RawFd) {
        let last = self.last_lines(client, true);
        if self.started || last.len() > 1 {
            self.send_last(client, last);
        }
    }

    /// The agent is gone, so waiting for a stopped `rk run` holds up nothing
    /// any more, and it gets its lines and exit code when it continues.
    fn send_last(&self, client: RawFd, lines: Vec<DenialLine>) {
        for line in lines {
            let _ = send_response(client, &Response::Denial { line });
        }
    }

    /// Waits until every denial of the run is handled and sent, for at most
    /// [`FINAL_WAIT`], and returns what is left to say.
    fn last_lines(&mut self, client: RawFd, emptied: bool) -> Vec<DenialLine> {
        let deadline = Instant::now() + FINAL_WAIT;
        let barrier = self.registry.drain_barrier();
        let ticket = barrier.request();
        loop {
            // Read before sending, so nothing is queued after the last send.
            let all_queued = barrier.has_passed(ticket) && self.queue.close_window();
            let sent = self.send_queued(client);
            if all_queued && sent {
                return vec![DenialLine::End { complete: emptied }];
            }
            if Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let unsent = match self.unsent.take() {
            Some(Response::Denial { line }) => line.denials(),
            _ => 0,
        };
        let lost = unsent + self.queue.abandon();
        let end = DenialLine::End { complete: false };
        if lost == 0 {
            return vec![end];
        }
        vec![DenialLine::Lost { lost }, end]
    }
}

impl Drop for DenialSender {
    fn drop(&mut self) {
        self.registry.unwatch_denials(self.cgroup_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::recv_response;
    use std::os::unix::io::{AsRawFd as _, FromRawFd as _, OwnedFd};

    fn denial(pid: u32) -> Denial {
        Denial {
            time: 0,
            pid,
            action: "connect".into(),
            target: "10.99.0.1:443/tcp".into(),
            access: Vec::new(),
            profile: "agent".into(),
            reason: Reason::DenyRule,
            rule_id: 10,
            policy_gen: 1,
            boundary: Some("10.99.0.0/16".into()),
        }
    }

    fn drain(q: &DenialQueue, now: Instant) -> Vec<DenialLine> {
        std::iter::from_fn(|| q.pop_at(now)).collect()
    }

    /// A flood keeps the first denials of every second and one count of the
    /// rest, in order, and never more than the queue holds.
    #[test]
    fn denial_queue_is_bounded_and_counts_what_it_drops() {
        let q = DenialQueue::new("agent".into());
        let start = Instant::now();
        for pid in 0..1000 {
            q.push_at(denial(pid), start);
        }
        let lines = drain(&q, start);
        assert_eq!(lines.len(), MAX_PER_WINDOW as usize);
        assert_eq!(lines[0], DenialLine::Denial(denial(0)));

        // The next second starts with the count of the last one.
        q.push_at(denial(7), start + RATE_WINDOW);
        let lost = 1000 - u64::from(MAX_PER_WINDOW);
        assert_eq!(
            drain(&q, start + RATE_WINDOW),
            [DenialLine::Lost { lost }, DenialLine::Denial(denial(7))]
        );

        // Nobody reads: the queue stops growing and the rest is counted.
        for second in 2..12 {
            for pid in 0..MAX_PER_WINDOW {
                q.push_at(denial(pid), start + RATE_WINDOW * second);
            }
        }
        let now = start + RATE_WINDOW * 11;
        let lines = drain(&q, now);
        assert_eq!(lines.len(), MAX_QUEUED);
        assert!(q.close_window());
        let reported = lines.iter().chain(&drain(&q, now)).fold(0, |n, l| match l {
            DenialLine::Lost { lost } => n + lost,
            _ => n + 1,
        });
        assert_eq!(reported, 10 * u64::from(MAX_PER_WINDOW));
    }

    /// A connected pair of sockets like the one between `rk run` and agentd.
    fn sockets() -> (OwnedFd, OwnedFd) {
        let mut fds = [0; 2];
        // SAFETY: `fds` has room for the two descriptors, which are then ours.
        unsafe {
            let rc = libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET, 0, fds.as_mut_ptr());
            assert_eq!(rc, 0);
            (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1]))
        }
    }

    fn received(client: &OwnedFd) -> DenialLine {
        let mut buf = vec![0; 4096];
        match recv_response(client.as_raw_fd(), &mut buf).unwrap() {
            Some(Response::Denial { line }) => line,
            other => panic!("expected a denial, got {other:?}"),
        }
    }

    /// The end of a run waits for the pipeline, so a denial handled late is
    /// still delivered, and before the last line.
    #[test]
    fn the_end_of_a_run_waits_for_its_last_denial() {
        let registry = AgentRegistry::new();
        let (daemon, client) = sockets();
        let sender = DenialSender::watch(registry.clone(), 5, "agent");
        assert!(registry.denial_queue(6).is_none());
        let pipeline = std::thread::spawn({
            let registry = registry.clone();
            move || {
                let barrier = registry.drain_barrier();
                while barrier.requested() == 0 {
                    std::thread::sleep(Duration::from_millis(1));
                }
                registry.denial_queue(5).unwrap().push(denial(1));
                barrier.pass(barrier.requested());
            }
        });
        sender.finish(daemon.as_raw_fd(), true);
        pipeline.join().unwrap();
        assert_eq!(received(&client), DenialLine::Denial(denial(1)));
        assert_eq!(received(&client), DenialLine::End { complete: true });
        assert!(registry.denial_queue(5).is_none(), "still watched");
    }

    /// A stopped `rk run` never blocks the sender, and the end of its run is
    /// held back no longer than [`FINAL_WAIT`].
    #[test]
    fn a_client_that_does_not_read_cannot_hold_up_the_run() {
        let registry = AgentRegistry::new();
        let (daemon, client) = sockets();
        let mut sender = DenialSender::watch(registry.clone(), 5, "agent");
        let queue = registry.denial_queue(5).unwrap();
        let start = Instant::now();
        let mut second = 0;
        while sender.send_queued(daemon.as_raw_fd()) {
            second += 1;
            assert!(second < 1000, "the socket never filled up");
            for pid in 0..MAX_PER_WINDOW {
                queue.push_at(denial(pid), start + RATE_WINDOW * second);
            }
        }
        let barrier = registry.drain_barrier();
        barrier.pass(barrier.requested() + 1);
        let waiting = Instant::now();
        let last = sender.last_lines(daemon.as_raw_fd(), true);
        assert!(waiting.elapsed() < FINAL_WAIT * 2);

        // The client continues: what it was sent and what it is told was lost
        // are all the denials there were.
        let [DenialLine::Lost { lost }, DenialLine::End { complete: false }] = last[..] else {
            panic!("expected a loss and an incomplete end, got {last:?}");
        };
        let reader = std::thread::spawn(move || {
            let lines = std::iter::from_fn(|| Some(received(&client)));
            let sent = lines.take_while(|l| !matches!(l, DenialLine::End { .. }));
            sent.map(|l| l.denials()).sum::<u64>()
        });
        sender.send_last(daemon.as_raw_fd(), last);
        let pushed = u64::from(second) * u64::from(MAX_PER_WINDOW);
        assert_eq!(reader.join().unwrap(), pushed, "{lost} lost");
        assert!(sender.send_queued(daemon.as_raw_fd()), "nobody to send to");
    }

    /// A launch that failed for another reason says nothing about denials.
    #[test]
    fn a_failed_launch_reports_only_a_denial() {
        let registry = AgentRegistry::new();
        let barrier = registry.drain_barrier();
        barrier.pass(2);
        for denied in [false, true] {
            let (daemon, client) = sockets();
            let sender = DenialSender::watch(registry.clone(), 5, "agent");
            if denied {
                registry.denial_queue(5).unwrap().push(denial(1));
            }
            sender.finish_refused(daemon.as_raw_fd());
            drop(daemon);
            if denied {
                assert_eq!(received(&client), DenialLine::Denial(denial(1)));
                assert_eq!(received(&client), DenialLine::End { complete: true });
            }
            let closed = recv_response(client.as_raw_fd(), &mut [0; 64]).unwrap();
            assert_eq!(closed, None);
        }
    }

    #[test]
    fn a_ticket_needs_a_read_that_started_after_it() {
        let barrier = DrainBarrier::default();
        let reading = barrier.requested();
        let ticket = barrier.request();
        barrier.pass(reading);
        assert!(!barrier.has_passed(ticket), "that read had begun before");
        barrier.pass(barrier.requested());
        assert!(barrier.has_passed(ticket));
        barrier.pass(reading);
        assert!(barrier.has_passed(ticket), "never taken back");
    }
}
