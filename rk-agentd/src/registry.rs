//! Registry tracking active agents and session linkages.

use std::collections::{HashMap, VecDeque};
use std::os::unix::io::OwnedFd;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use crate::denials::{DenialQueue, DrainBarrier};
use crate::launcher;
use crate::protocol::{AgentStatusInfo, CapabilityStatus, DaemonStatus};

/// Details of a currently governed agent running in a cgroup.
#[derive(Debug, Clone)]
pub struct ActiveAgent {
    pub agent_id: String,
    pub pid: u32,
    pub profile: String,
    pub session_id: Option<String>,
    pub cgroup_rel: String,
    pub cgroup_path: PathBuf,
    pub cgroup_id: u64,
    pub caller_uid: u32,
    pub caller_gid: u32,
    pub target_uid: u32,
    pub target_gid: u32,
    /// Names exactly this process (clone3 `CLONE_PIDFD`, or `pidfd_open`), so
    /// a `Signal` can never reach a process that later reused `pid`. `None`
    /// only on kernels without pidfds.
    pub pidfd: Option<Arc<OwnedFd>>,
}
/// An agent that was terminated because it exceeded its maximum runtime.
#[derive(Debug, Clone)]
pub struct RuntimeTimeoutEvent {
    pub agent_id: String,
    pub pid: u32,
    pub profile: String,
    pub session_id: Option<String>,
    pub cgroup_id: u64,
}

/// Session mappings kept after their agent exits, so events still queued in
/// the ring buffer keep their session id. Cgroup ids are never reused within
/// a boot, so a retained mapping cannot mislabel a later agent.
const RETAINED_SESSIONS: usize = 4096;

/// Registry of running agents and session ID mappings.
#[derive(Debug, Default)]
pub struct AgentRegistry {
    agents: RwLock<HashMap<String, ActiveAgent>>,
    cgroup_sessions: RwLock<HashMap<u64, String>>,
    retired: RwLock<VecDeque<u64>>,
    /// Bound Kubernetes containers (Phase 5b): container id -> cgroup id.
    containers: RwLock<HashMap<String, u64>>,
    timeout_events: RwLock<VecDeque<RuntimeTimeoutEvent>>,
    /// Runs that asked for their denials: cgroup id -> queue.
    denials: RwLock<HashMap<u64, Arc<DenialQueue>>>,
    drain_barrier: Arc<DrainBarrier>,
}

impl AgentRegistry {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Register a newly spawned agent.
    pub fn register(&self, agent: ActiveAgent) {
        if let Some(ref session) = agent.session_id {
            self.cgroup_sessions
                .write()
                .unwrap()
                .insert(agent.cgroup_id, session.clone());
        }
        self.agents
            .write()
            .unwrap()
            .insert(agent.agent_id.clone(), agent);
    }

    /// Unregister an exited agent. Its session mapping is retired, not
    /// dropped: the newest `RETAINED_SESSIONS` stay resolvable.
    pub fn unregister(&self, agent_id: &str) -> Option<ActiveAgent> {
        let removed = self.agents.write().unwrap().remove(agent_id);
        if let Some(ref agent) = removed {
            if agent.session_id.is_some() {
                self.retire_session(agent.cgroup_id);
            }
        }
        removed
    }

    /// Queue a runtime-timeout event for the observer to audit.
    pub fn record_timeout(&self, event: RuntimeTimeoutEvent) {
        const MAX_EVENTS: usize = 4096;

        let mut events = self.timeout_events.write().unwrap();

        if events.len() >= MAX_EVENTS {
            events.pop_front();
        }

        events.push_back(event);
    }

    /// Drain pending runtime-timeout events for audit processing.
    pub fn drain_timeout_events(&self) -> Vec<RuntimeTimeoutEvent> {
        self.timeout_events.write().unwrap().drain(..).collect()
    }

    /// Requeue timeout events that could not be written to the audit log.
    pub fn requeue_timeout_events(&self, pending: Vec<RuntimeTimeoutEvent>) {
        const MAX_EVENTS: usize = 4096;

        let mut events = self.timeout_events.write().unwrap();

        for event in pending.into_iter().rev() {
            events.push_front(event);

            if events.len() > MAX_EVENTS {
                events.pop_back();
            }
        }
    }

    pub(crate) fn watch_denials(&self, cgroup_id: u64, profile: &str) -> Arc<DenialQueue> {
        let queue = Arc::new(DenialQueue::new(profile.to_string()));
        self.denials
            .write()
            .unwrap()
            .insert(cgroup_id, queue.clone());
        queue
    }

    pub(crate) fn unwatch_denials(&self, cgroup_id: u64) {
        self.denials.write().unwrap().remove(&cgroup_id);
    }

    /// Where the denials of this cgroup go, if its run asked for them.
    pub fn denial_queue(&self, cgroup_id: u64) -> Option<Arc<DenialQueue>> {
        self.denials.read().unwrap().get(&cgroup_id).cloned()
    }

    /// Shared with the event pipeline, which passes its tickets.
    pub fn drain_barrier(&self) -> Arc<DrainBarrier> {
        self.drain_barrier.clone()
    }

    fn retire_session(&self, cgroup_id: u64) {
        let mut retired = self.retired.write().unwrap();
        retired.push_back(cgroup_id);
        if retired.len() > RETAINED_SESSIONS {
            if let Some(old) = retired.pop_front() {
                self.cgroup_sessions.write().unwrap().remove(&old);
            }
        }
    }

    /// Records a bound Kubernetes container. Binding it again (NRI resync)
    /// replaces the entry.
    pub fn register_container(&self, container_id: &str, cgroup_id: u64, session: Option<String>) {
        if let Some(session) = session {
            self.cgroup_sessions
                .write()
                .unwrap()
                .insert(cgroup_id, session);
        }
        self.containers
            .write()
            .unwrap()
            .insert(container_id.to_string(), cgroup_id);
    }

    /// Returns the cgroup id for a bound container without unregistering it.
    pub fn container_cgroup(&self, container_id: &str) -> Option<u64> {
        self.containers.read().unwrap().get(container_id).copied()
    }

    /// Forgets a container and returns its cgroup id, if it was bound. Its
    /// session mapping is retired like an agent's.
    pub fn unregister_container(&self, container_id: &str) -> Option<u64> {
        let id = self.containers.write().unwrap().remove(container_id)?;
        if self.cgroup_sessions.read().unwrap().contains_key(&id) {
            self.retire_session(id);
        }
        Some(id)
    }

    /// Unregisters a container only if it still points to the expected cgroup.
    pub fn unregister_container_if_matches(
        &self,
        container_id: &str,
        expected_cgroup_id: u64,
    ) -> bool {
        {
            let mut containers = self.containers.write().unwrap();
            if containers.get(container_id).copied() != Some(expected_cgroup_id) {
                return false;
            }
            containers.remove(container_id);
        }

        if self
            .cgroup_sessions
            .read()
            .unwrap()
            .contains_key(&expected_cgroup_id)
        {
            self.retire_session(expected_cgroup_id);
        }
        true
    }

    /// Number of bound Kubernetes containers.
    pub fn container_count(&self) -> usize {
        self.containers.read().unwrap().len()
    }

    /// Retrieve an agent by ID.
    pub fn get(&self, agent_id: &str) -> Option<ActiveAgent> {
        self.agents.read().unwrap().get(agent_id).cloned()
    }

    /// Retrieve all currently active agents.
    pub fn list(&self) -> Vec<ActiveAgent> {
        self.agents.read().unwrap().values().cloned().collect()
    }

    /// Look up session ID for a given cgroup ID. Fast O(1) read for ring buffer events.
    pub fn session_for_cgroup(&self, cgroup_id: u64) -> Option<String> {
        self.cgroup_sessions
            .read()
            .unwrap()
            .get(&cgroup_id)
            .cloned()
    }

    /// Snapshot status information for all running agents.
    pub fn snapshot_agents(&self) -> Vec<AgentStatusInfo> {
        let agents = self.list();
        let mut infos = Vec::with_capacity(agents.len());
        for a in agents {
            let privs = launcher::verify_agent_privileges(a.pid, &a.cgroup_path);
            infos.push(AgentStatusInfo {
                agent_id: a.agent_id,
                pid: a.pid,
                profile: a.profile,
                session_id: a.session_id,
                cgroup_rel: a.cgroup_rel,
                cgroup_id: a.cgroup_id,
                privilege_checks: privs,
            });
        }
        infos
    }

    /// Build a complete `DaemonStatus` report.
    pub fn build_status(
        &self,
        health: bool,
        generation: u64,
        active_profiles: Vec<String>,
        capabilities: Vec<CapabilityStatus>,
    ) -> DaemonStatus {
        DaemonStatus {
            health,
            generation,
            active_profiles,
            agents: self.snapshot_agents(),
            counters: Default::default(),
            containers: self.container_count(),
            capabilities,
            profiles: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agent(n: u64, session: Option<&str>) -> ActiveAgent {
        ActiveAgent {
            agent_id: format!("agent-{n}"),
            pid: 1,
            profile: "p".into(),
            session_id: session.map(str::to_string),
            cgroup_rel: format!("rk.slice/agent-{n}"),
            cgroup_path: PathBuf::from(format!("/sys/fs/cgroup/rk.slice/agent-{n}")),
            cgroup_id: n,
            caller_uid: 0,
            caller_gid: 0,
            target_uid: 65534,
            target_gid: 65534,
            pidfd: None,
        }
    }

    #[test]
    fn session_outlives_agent_within_bound() {
        let reg = AgentRegistry::new();
        reg.register(agent(1, Some("s1")));
        assert!(reg.unregister("agent-1").is_some());
        assert!(reg.get("agent-1").is_none());
        // Late events from the exited agent still resolve their session.
        assert_eq!(reg.session_for_cgroup(1).as_deref(), Some("s1"));

        for n in 2..=(RETAINED_SESSIONS as u64 + 1) {
            reg.register(agent(n, Some("s")));
            reg.unregister(&format!("agent-{n}"));
        }
        // The oldest retired mapping is evicted once the bound is exceeded.
        assert_eq!(reg.session_for_cgroup(1), None);
        assert_eq!(reg.session_for_cgroup(2).as_deref(), Some("s"));
        assert_eq!(reg.retired.read().unwrap().len(), RETAINED_SESSIONS);
    }

    #[test]
    fn conditional_container_unregister_preserves_changed_entry() {
        let reg = AgentRegistry::new();
        reg.register_container("c1", 10, Some("s".into()));

        assert!(!reg.unregister_container_if_matches("c1", 11));
        assert_eq!(reg.container_cgroup("c1"), Some(10));
        assert_eq!(reg.container_count(), 1);

        assert!(reg.unregister_container_if_matches("c1", 10));
        assert_eq!(reg.container_cgroup("c1"), None);
        assert_eq!(reg.container_count(), 0);
        assert_eq!(reg.session_for_cgroup(10).as_deref(), Some("s"));
    }

    #[test]
    fn containers_register_and_unregister() {
        let reg = AgentRegistry::new();
        reg.register_container("c1", 10, Some("s".into()));
        reg.register_container("c1", 10, Some("s".into())); // resync
        reg.register_container("c2", 11, None);
        assert_eq!(reg.container_count(), 2);
        assert_eq!(reg.session_for_cgroup(10).as_deref(), Some("s"));
        assert_eq!(reg.unregister_container("c1"), Some(10));
        assert_eq!(reg.unregister_container("c1"), None);
        // Retired, not dropped: late events keep the session.
        assert_eq!(reg.session_for_cgroup(10).as_deref(), Some("s"));
        assert_eq!(reg.container_count(), 1);
    }
}
