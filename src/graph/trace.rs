//! Read-only process parent-chain tracing over stored history frames.

use crate::deep::DeepAttribution;
use crate::endpoints::endpoints_of;
use crate::model::*;
use crate::query::{self, Loaded};
use crate::selector::{matches_selector, parse_selector};
use crate::store::Store;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

/// Default number of parent links followed from the subject.
pub const DEFAULT_TRACE_DEPTH: u32 = 8;
/// Maximum accepted number of parent links.
pub const MAX_TRACE_DEPTH: u32 = 16;
const MAX_TRACE_DESTINATIONS: usize = 16;

/// Clamp a caller-supplied trace depth into `1..=MAX_TRACE_DEPTH`.
pub fn effective_trace_depth(value: Option<u32>) -> u32 {
    value
        .unwrap_or(DEFAULT_TRACE_DEPTH)
        .clamp(1, MAX_TRACE_DEPTH)
}

#[derive(Clone, Debug, Serialize)]
pub struct TraceSubject {
    pub pid: u32,
    pub start_time_ticks: u64,
    pub name: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct TraceNode {
    pub pid: u32,
    pub start_time_ticks: Option<u64>,
    pub name: String,
    /// `"subject"`, `"parent"`, or `"ancestor"`.
    pub relation: String,
    pub observed_in_window: bool,
    pub samples_in_window: u32,
    pub first_seen: Option<String>,
    pub last_seen: Option<String>,
    pub peak_sockets: u32,
    pub peak_activity: u32,
    pub max_listening: u32,
    pub destinations: Vec<String>,
    pub destinations_truncated: bool,
    pub ppid: Option<u32>,
    pub uid: Option<u32>,
    pub user: Option<String>,
    pub exe: Option<String>,
    pub exe_hash: Option<String>,
    pub net_ns: Option<String>,
    pub container_id: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct TraceEdge {
    pub child_pid: u32,
    pub child_start_time_ticks: Option<u64>,
    pub parent_pid: u32,
    pub parent_start_time_ticks: Option<u64>,
    pub relation: String,
    pub evidence: Vec<EvidenceItem>,
}

#[derive(Clone, Debug, Serialize)]
pub struct TraceData {
    pub window_s: u64,
    pub samples_in_window: usize,
    pub process: String,
    pub max_depth: u32,
    pub subject: Option<TraceSubject>,
    pub recorded_identities: Vec<TraceSubject>,
    pub chain: Vec<TraceNode>,
    pub edges: Vec<TraceEdge>,
    pub truncated: bool,
    pub limitations: Vec<String>,
    pub note: String,
}

struct TAcc {
    pid: u32,
    start_time_ticks: u64,
    name: String,
    samples: u32,
    first: i64,
    last: i64,
    peak_sockets: u32,
    peak_activity: u32,
    max_listening: u32,
    destinations: BTreeSet<String>,
    destinations_truncated: bool,
    deep: DeepAttribution,
}

impl TAcc {
    fn key(&self) -> ProcKey {
        ProcKey {
            pid: self.pid,
            start_time_ticks: self.start_time_ticks,
        }
    }

    fn subject(&self) -> TraceSubject {
        TraceSubject {
            pid: self.pid,
            start_time_ticks: self.start_time_ticks,
            name: self.name.clone(),
        }
    }

    fn node(&self, relation: &str) -> TraceNode {
        let mut destinations: Vec<String> = self.destinations.iter().cloned().collect();
        let destinations_truncated =
            self.destinations_truncated || destinations.len() > MAX_TRACE_DESTINATIONS;
        destinations.truncate(MAX_TRACE_DESTINATIONS);
        TraceNode {
            pid: self.pid,
            start_time_ticks: Some(self.start_time_ticks),
            name: self.name.clone(),
            relation: relation.into(),
            observed_in_window: true,
            samples_in_window: self.samples,
            first_seen: Some(iso_utc_from_ms(self.first)),
            last_seen: Some(iso_utc_from_ms(self.last)),
            peak_sockets: self.peak_sockets,
            peak_activity: self.peak_activity,
            max_listening: self.max_listening,
            destinations,
            destinations_truncated,
            ppid: self.deep.ppid,
            uid: self.deep.uid,
            user: self.deep.user.clone(),
            exe: self.deep.exe.clone(),
            exe_hash: self.deep.exe_hash.clone(),
            net_ns: self.deep.net_ns.clone(),
            container_id: self.deep.container_id.clone(),
        }
    }
}

fn unobserved_node(pid: u32, relation: &str) -> TraceNode {
    TraceNode {
        pid,
        start_time_ticks: None,
        name: format!("pid {pid} (not observed in window)"),
        relation: relation.into(),
        observed_in_window: false,
        samples_in_window: 0,
        first_seen: None,
        last_seen: None,
        peak_sockets: 0,
        peak_activity: 0,
        max_listening: 0,
        destinations: Vec::new(),
        destinations_truncated: false,
        ppid: None,
        uid: None,
        user: None,
        exe: None,
        exe_hash: None,
        net_ns: None,
        container_id: None,
    }
}

fn resolve_parent(map: &BTreeMap<ProcKey, TAcc>, ppid: u32, child_start: u64) -> Option<&TAcc> {
    // A parent must have started no later than the child; identities that
    // started afterwards cannot be the original parent (PID reuse) and are
    // left unresolved rather than guessed.
    map.values()
        .filter(|a| a.pid == ppid && a.start_time_ticks <= child_start)
        .max_by_key(|a| a.start_time_ticks)
}

/// Follow one process identity and its parent chain across the selected window.
pub fn trace(
    store: &Store,
    since_s: u64,
    process: &str,
    depth: u32,
    now: i64,
) -> (Loaded, TraceData) {
    let loaded = query::load(store, since_s, now, true);
    let max_depth = effective_trace_depth(Some(depth));
    let selector = parse_selector(Some(process));

    let mut map: BTreeMap<ProcKey, TAcc> = BTreeMap::new();
    for frame in &loaded.frames {
        for p in &frame.procs {
            let acc = map.entry(p.key()).or_insert_with(|| TAcc {
                pid: p.pid,
                start_time_ticks: p.start_time_ticks,
                name: p.name.clone(),
                samples: 0,
                first: frame.ts_ms,
                last: frame.ts_ms,
                peak_sockets: 0,
                peak_activity: 0,
                max_listening: 0,
                destinations: BTreeSet::new(),
                destinations_truncated: false,
                deep: DeepAttribution::default(),
            });
            acc.name = p.name.clone();
            acc.samples = acc.samples.saturating_add(1);
            acc.first = acc.first.min(frame.ts_ms);
            acc.last = acc.last.max(frame.ts_ms);
            acc.peak_sockets = acc.peak_sockets.max(p.sockets);
            acc.peak_activity = acc.peak_activity.max(p.activity);
            acc.max_listening = acc.max_listening.max(p.listening);
            acc.destinations_truncated |= p.destinations_incomplete();
            for ep in endpoints_of(p) {
                acc.destinations.insert(ep.clone());
            }
            acc.deep.merge_frame(p);
        }
    }

    let recorded_identities: Vec<TraceSubject> = if process.trim().is_empty() {
        Vec::new()
    } else {
        map.values()
            .filter(|a| matches_selector(a.pid, a.start_time_ticks, &a.name, selector.as_ref()))
            .map(TAcc::subject)
            .collect()
    };
    let subject_acc = if process.trim().is_empty() {
        None
    } else {
        map.values()
            .filter(|a| matches_selector(a.pid, a.start_time_ticks, &a.name, selector.as_ref()))
            .max_by_key(|a| (a.last, a.start_time_ticks))
    };

    let mut chain: Vec<TraceNode> = Vec::new();
    let mut edges: Vec<TraceEdge> = Vec::new();
    let mut truncated = false;
    let mut extra_limitations: Vec<String> = Vec::new();

    if let Some(subject) = subject_acc {
        let subject_key = subject.key();
        let subject_pid = subject.pid;
        let mut current_key = subject_key;
        chain.push(subject.node("subject"));
        let mut visited: BTreeSet<ProcKey> = BTreeSet::new();
        visited.insert(subject_key);

        let max_nodes = max_depth as usize + 1;
        while let Some(current) = map.get(&current_key) {
            let Some(ppid) = current.deep.ppid else {
                break;
            };
            if ppid == subject_pid && current_key == subject_key {
                // A process that reports itself as its parent cannot be resolved further.
                break;
            }
            let child_node = chain.last().expect("subject node exists");
            if chain.len() >= max_nodes {
                truncated = true;
                extra_limitations.push(format!(
                    "Parent chain stopped at the depth limit of {max_depth} parent link(s)."
                ));
                break;
            }
            let relation = if chain.len() == 1 {
                "parent"
            } else {
                "ancestor"
            };
            if let Some(parent) = resolve_parent(&map, ppid, current.start_time_ticks) {
                let parent_key = parent.key();
                if visited.contains(&parent_key) {
                    extra_limitations.push(format!(
                        "Parent chain stopped at a repeated process identity (pid {}).",
                        parent.pid
                    ));
                    break;
                }
                edges.push(TraceEdge {
                    child_pid: child_node.pid,
                    child_start_time_ticks: child_node.start_time_ticks,
                    parent_pid: parent.pid,
                    parent_start_time_ticks: Some(parent.start_time_ticks),
                    relation: "has_parent".into(),
                    evidence: vec![
                        EvidenceItem {
                            label: "ppid".into(),
                            value: ppid.to_string(),
                        },
                        EvidenceItem {
                            label: "parent_identity".into(),
                            value: format!("{}@{}", parent.pid, parent.start_time_ticks),
                        },
                        EvidenceItem {
                            label: "parent_name".into(),
                            value: parent.name.clone(),
                        },
                    ],
                });
                chain.push(parent.node(relation));
                visited.insert(parent_key);
                current_key = parent_key;
            } else {
                edges.push(TraceEdge {
                    child_pid: child_node.pid,
                    child_start_time_ticks: child_node.start_time_ticks,
                    parent_pid: ppid,
                    parent_start_time_ticks: None,
                    relation: "has_parent".into(),
                    evidence: vec![
                        EvidenceItem {
                            label: "ppid".into(),
                            value: ppid.to_string(),
                        },
                        EvidenceItem {
                            label: "parent_observed_in_window".into(),
                            value: "false".into(),
                        },
                    ],
                });
                chain.push(unobserved_node(ppid, relation));
                break;
            }
        }
    }

    let mut limitations = vec![
        "Parent links use the ppid recorded in /proc and stored history frames. PID reuse can \
         confuse parent links; when several identities share the parent PID, the newest one \
         starting no later than the child is selected, and identities starting after the child \
         are treated as unobserved rather than guessed."
            .into(),
        "Deep attribution fields are optional and may be missing for other users' processes, \
         older history frames, or short-lived processes."
            .into(),
        "The chain follows parent links only. It does not show children, causal responsibility, \
         or remote-side state."
            .into(),
    ];
    if process.trim().is_empty() || subject_acc.is_none() {
        limitations.push(format!(
            "No process matched '{process}' in the selected window, or the selector is empty."
        ));
    }
    limitations.extend(extra_limitations);

    let data = TraceData {
        window_s: since_s,
        samples_in_window: loaded.frames.len(),
        process: process.to_string(),
        max_depth,
        subject: subject_acc.map(TAcc::subject),
        recorded_identities,
        chain,
        edges,
        truncated,
        limitations,
        note: "Parent chain follows recorded ppid values across stored history frames. It is an \
               observation from /proc metadata, not proof of causation or malicious activity."
            .into(),
    };
    (loaded, data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Store;

    fn frame(ts_ms: i64, procs: Vec<ProcFrame>) -> Frame {
        Frame {
            ts_ms,
            ifaces: vec![],
            procs,
            sockets_total: 0,
            sockets_unattributed: 0,
            sockets_ambiguous: 0,
            pids_permission_denied: 0,
            pids_truncated: false,
        }
    }

    #[test]
    fn trace_follows_parent_chain_and_marks_unobserved_parent() {
        let dir = std::env::temp_dir().join(format!(
            "netlens-trace-test-{}-{}",
            std::process::id(),
            now_ms()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::at(&dir);
        let now = 50_000_000i64;
        let parent = ProcFrame {
            pid: 100,
            start_time_ticks: 10,
            name: "sshd".into(),
            ppid: Some(1),
            user: Some("root".into()),
            exe: Some("/usr/sbin/sshd".into()),
            ..Default::default()
        };
        let child = ProcFrame {
            pid: 200,
            start_time_ticks: 20,
            name: "bash".into(),
            ppid: Some(100),
            remotes: vec!["10.0.0.5:443".into()],
            ..Default::default()
        };
        let grandchild = ProcFrame {
            pid: 300,
            start_time_ticks: 30,
            name: "curl".into(),
            ppid: Some(200),
            ..Default::default()
        };
        store
            .append_frame(&frame(now - 2000, vec![parent.clone(), child.clone()]))
            .unwrap();
        store
            .append_frame(&frame(now, vec![parent, child, grandchild]))
            .unwrap();

        let (_, data) = trace(&store, 60, "300@30", 8, now + 1000);
        assert_eq!(data.subject.as_ref().unwrap().pid, 300);
        assert_eq!(data.chain.len(), 4, "300 -> 200 -> 100 -> unobserved pid 1");
        assert_eq!(data.chain[0].relation, "subject");
        assert_eq!(data.chain[1].pid, 200);
        assert_eq!(data.chain[1].relation, "parent");
        assert_eq!(data.chain[2].pid, 100);
        assert_eq!(data.chain[2].relation, "ancestor");
        assert_eq!(data.chain[3].pid, 1);
        assert!(!data.chain[3].observed_in_window);
        assert_eq!(data.edges.len(), 3);
        assert_eq!(data.edges[0].relation, "has_parent");
        assert!(
            data.chain[1]
                .destinations
                .iter()
                .any(|d| d == "10.0.0.5:443")
        );

        let (_, limited) = trace(&store, 60, "300@30", 1, now + 1000);
        assert_eq!(limited.chain.len(), 2);
        assert!(limited.truncated);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn trace_stops_on_parent_cycle_and_self_parent() {
        let dir = std::env::temp_dir().join(format!(
            "netlens-trace-cycle-{}-{}",
            std::process::id(),
            now_ms()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::at(&dir);
        let now = 50_000_000i64;
        let a = ProcFrame {
            pid: 100,
            start_time_ticks: 10,
            name: "a".into(),
            ppid: Some(200),
            ..Default::default()
        };
        // Equal start ticks keep both directions temporally plausible so the
        // visited-identity guard is what stops the chain.
        let b = ProcFrame {
            pid: 200,
            start_time_ticks: 10,
            name: "b".into(),
            ppid: Some(100),
            ..Default::default()
        };
        let self_parent = ProcFrame {
            pid: 300,
            start_time_ticks: 30,
            name: "loopy".into(),
            ppid: Some(300),
            ..Default::default()
        };
        store
            .append_frame(&frame(now, vec![a, b, self_parent]))
            .unwrap();

        let (_, cyclic) = trace(&store, 60, "100@10", 8, now + 1000);
        assert_eq!(cyclic.chain.len(), 2, "100 -> 200, then cycle stops");
        assert_eq!(cyclic.edges.len(), 1);
        assert!(
            cyclic
                .limitations
                .iter()
                .any(|l| l.contains("repeated process identity")),
            "{:?}",
            cyclic.limitations
        );

        let (_, loopy) = trace(&store, 60, "300@30", 8, now + 1000);
        assert_eq!(loopy.chain.len(), 1, "self-parent cannot be resolved");
        assert!(loopy.edges.is_empty());

        let (_, none) = trace(&store, 60, "no-such", 8, now + 1000);
        assert!(none.chain.is_empty());
        assert!(none.subject.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
