//! Read-only deep attribution views built from stored history frames:
//! `network_graph` and `process_history`. Never writes state or changes system
//! configuration.

use crate::intel::{endpoints_of, matches_selector, parse_selector, remote_port};
use crate::model::*;
use crate::query::{self, Loaded};
use crate::store::Store;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

const MAX_HISTORY_DESTINATIONS: usize = 32;
const MAX_IDENTITY_CHANGES: usize = 32;
const MAX_GRAPH_ENDPOINTS_PER_PROCESS: usize = 32;
const MAX_GRAPH_NODES: usize = 2000;
const MAX_GRAPH_EDGES: usize = 4000;

#[derive(Clone, Debug, Default)]
struct DeepFields {
    ppid: Option<u32>,
    uid: Option<u32>,
    user: Option<String>,
    exe: Option<String>,
    exe_inode: Option<u64>,
    exe_device: Option<u64>,
    exe_hash: Option<String>,
    net_ns: Option<String>,
}

fn merge_deep(dst: &mut DeepFields, p: &ProcFrame) {
    if p.ppid.is_some() {
        dst.ppid = p.ppid;
    }
    if p.uid.is_some() {
        dst.uid = p.uid;
    }
    if p.user.is_some() {
        dst.user = p.user.clone();
    }
    if p.exe.is_some() {
        dst.exe = p.exe.clone();
    }
    if p.exe_inode.is_some() {
        dst.exe_inode = p.exe_inode;
    }
    if p.exe_device.is_some() {
        dst.exe_device = p.exe_device;
    }
    if p.exe_hash.is_some() {
        dst.exe_hash = p.exe_hash.clone();
    }
    if p.net_ns.is_some() {
        dst.net_ns = p.net_ns.clone();
    }
}

// ---------------------------------------------------------------------------
// network_graph
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize)]
pub struct GraphNode {
    pub id: String,
    /// `process` | `parent_process` | `user` | `executable` | `namespace` |
    /// `endpoint` | `port`
    pub kind: String,
    pub label: String,
    pub pid: Option<u32>,
    pub ppid: Option<u32>,
    pub start_time_ticks: Option<u64>,
    pub uid: Option<u32>,
    pub user: Option<String>,
    pub exe: Option<String>,
    pub exe_inode: Option<u64>,
    pub exe_device: Option<u64>,
    pub exe_hash: Option<String>,
    pub net_ns: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct GraphEdge {
    pub source: String,
    pub target: String,
    pub relation: String,
    pub evidence: Vec<EvidenceItem>,
}

#[derive(Clone, Debug, Serialize)]
pub struct GraphData {
    pub window_s: u64,
    pub samples_in_window: usize,
    pub total_processes: usize,
    pub processes_included: usize,
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
    pub truncated: bool,
    pub limitations: Vec<String>,
    pub note: String,
}

fn empty_node(id: String, kind: &str, label: String) -> GraphNode {
    GraphNode {
        id,
        kind: kind.into(),
        label,
        pid: None,
        ppid: None,
        start_time_ticks: None,
        uid: None,
        user: None,
        exe: None,
        exe_inode: None,
        exe_device: None,
        exe_hash: None,
        net_ns: None,
    }
}

fn insert_node(nodes: &mut BTreeMap<String, GraphNode>, node: GraphNode) {
    nodes.entry(node.id.clone()).or_insert(node);
}

fn insert_edge(
    edges: &mut BTreeMap<(String, String, String), GraphEdge>,
    source: &str,
    target: &str,
    relation: &str,
    evidence: Vec<EvidenceItem>,
) {
    let key = (source.to_string(), target.to_string(), relation.to_string());
    edges.entry(key).or_insert_with(|| GraphEdge {
        source: source.to_string(),
        target: target.to_string(),
        relation: relation.to_string(),
        evidence,
    });
}

struct GAcc {
    name: String,
    deep: DeepFields,
    remotes: BTreeMap<String, u32>,
    peak_activity: u32,
    samples: u32,
}

/// Build a bounded graph of process, parent, user, executable, namespace,
/// remote endpoint, and port relationships from history frames in the window.
pub fn network_graph(
    store: &Store,
    since_s: u64,
    process: Option<&str>,
    limit: u32,
    now: i64,
) -> (Loaded, GraphData) {
    let loaded = query::load(store, since_s, now, true);
    let selector = parse_selector(process);
    let mut all_names: BTreeMap<u32, String> = BTreeMap::new();
    for frame in &loaded.frames {
        for p in &frame.procs {
            all_names.insert(p.pid, p.name.clone());
        }
    }
    let mut procs: BTreeMap<ProcKey, GAcc> = BTreeMap::new();
    for frame in &loaded.frames {
        for p in &frame.procs {
            if !matches_selector(p.pid, p.start_time_ticks, &p.name, selector.as_ref()) {
                continue;
            }
            let acc = procs.entry(p.key()).or_insert_with(|| GAcc {
                name: p.name.clone(),
                deep: DeepFields::default(),
                remotes: BTreeMap::new(),
                peak_activity: 0,
                samples: 0,
            });
            acc.name = p.name.clone();
            acc.peak_activity = acc.peak_activity.max(p.activity);
            acc.samples = acc.samples.saturating_add(1);
            merge_deep(&mut acc.deep, p);
            for ep in endpoints_of(p) {
                let count = acc.remotes.entry(ep.clone()).or_insert(0);
                *count = count.saturating_add(1);
            }
        }
    }
    let mut proc_list: Vec<(ProcKey, GAcc)> = procs.into_iter().collect();
    proc_list.sort_by(|(ka, a), (kb, b)| {
        b.peak_activity
            .cmp(&a.peak_activity)
            .then(b.samples.cmp(&a.samples))
            .then(ka.pid.cmp(&kb.pid))
            .then(ka.start_time_ticks.cmp(&kb.start_time_ticks))
    });
    let total_processes = proc_list.len();
    let include_truncated = total_processes > limit as usize;
    proc_list.truncate(limit as usize);
    let processes_included = proc_list.len();

    let mut nodes: BTreeMap<String, GraphNode> = BTreeMap::new();
    let mut edges: BTreeMap<(String, String, String), GraphEdge> = BTreeMap::new();
    let mut endpoints_truncated = false;

    for (key, acc) in proc_list {
        let pid_id = format!("process:{}@{}", key.pid, key.start_time_ticks);
        insert_node(
            &mut nodes,
            GraphNode {
                id: pid_id.clone(),
                kind: "process".into(),
                label: acc.name.clone(),
                pid: Some(key.pid),
                ppid: acc.deep.ppid,
                start_time_ticks: Some(key.start_time_ticks),
                uid: acc.deep.uid,
                user: acc.deep.user.clone(),
                exe: acc.deep.exe.clone(),
                exe_inode: acc.deep.exe_inode,
                exe_device: acc.deep.exe_device,
                exe_hash: acc.deep.exe_hash.clone(),
                net_ns: acc.deep.net_ns.clone(),
            },
        );

        if let Some(ppid) = acc.deep.ppid {
            let id = format!("parent:{ppid}");
            let label = all_names
                .get(&ppid)
                .cloned()
                .unwrap_or_else(|| format!("pid {ppid}"));
            let mut node = empty_node(id.clone(), "parent_process", label);
            node.pid = Some(ppid);
            node.ppid = Some(ppid);
            insert_node(&mut nodes, node);
            let mut ev = vec![EvidenceItem {
                label: "ppid".into(),
                value: ppid.to_string(),
            }];
            if let Some(parent_name) = all_names.get(&ppid) {
                ev.push(EvidenceItem {
                    label: "parent_name_in_window".into(),
                    value: parent_name.clone(),
                });
            }
            insert_edge(&mut edges, &pid_id, &id, "has_parent", ev);
        }

        if acc.deep.uid.is_some() || acc.deep.user.is_some() {
            let uid = acc.deep.uid;
            let user = acc.deep.user.clone();
            let id = match uid {
                Some(u) => format!("user:{u}"),
                None => format!("user:name:{}", user.clone().unwrap_or_default()),
            };
            let label = user
                .clone()
                .unwrap_or_else(|| format!("uid {}", uid.unwrap_or(0)));
            let mut node = empty_node(id.clone(), "user", label);
            node.uid = uid;
            node.user = user.clone();
            insert_node(&mut nodes, node);
            let mut ev = Vec::new();
            if let Some(u) = uid {
                ev.push(EvidenceItem {
                    label: "uid".into(),
                    value: u.to_string(),
                });
            }
            if let Some(name) = &user {
                ev.push(EvidenceItem {
                    label: "user".into(),
                    value: name.clone(),
                });
            }
            insert_edge(&mut edges, &pid_id, &id, "runs_as", ev);
        }

        if acc.deep.exe.is_some() || acc.deep.exe_inode.is_some() {
            let exe = acc.deep.exe.clone();
            let id = match (acc.deep.exe_device, acc.deep.exe_inode) {
                (Some(device), Some(inode)) => format!("exe:{device}:{inode}"),
                _ => format!("exe:path:{}", exe.clone().unwrap_or_default()),
            };
            let label = exe.clone().unwrap_or_else(|| id.clone());
            let mut node = empty_node(id.clone(), "executable", label);
            node.exe = exe.clone();
            node.exe_inode = acc.deep.exe_inode;
            node.exe_device = acc.deep.exe_device;
            node.exe_hash = acc.deep.exe_hash.clone();
            insert_node(&mut nodes, node);
            let mut ev = Vec::new();
            if let Some(path) = &exe {
                ev.push(EvidenceItem {
                    label: "exe_path".into(),
                    value: path.clone(),
                });
            }
            if let Some(inode) = acc.deep.exe_inode {
                ev.push(EvidenceItem {
                    label: "exe_inode".into(),
                    value: inode.to_string(),
                });
            }
            if let Some(device) = acc.deep.exe_device {
                ev.push(EvidenceItem {
                    label: "exe_device".into(),
                    value: device.to_string(),
                });
            }
            if let Some(hash) = &acc.deep.exe_hash {
                ev.push(EvidenceItem {
                    label: "exe_hash".into(),
                    value: hash.clone(),
                });
            }
            insert_edge(&mut edges, &pid_id, &id, "executes", ev);
        }

        if let Some(ns) = &acc.deep.net_ns {
            let id = format!("netns:{ns}");
            let mut node = empty_node(id.clone(), "namespace", ns.clone());
            node.net_ns = Some(ns.clone());
            insert_node(&mut nodes, node);
            insert_edge(
                &mut edges,
                &pid_id,
                &id,
                "in_namespace",
                vec![EvidenceItem {
                    label: "net_ns".into(),
                    value: ns.clone(),
                }],
            );
        }

        let mut eps: Vec<(&String, &u32)> = acc.remotes.iter().collect();
        eps.sort_by(|(ea, ca), (eb, cb)| cb.cmp(ca).then(ea.cmp(eb)));
        if eps.len() > MAX_GRAPH_ENDPOINTS_PER_PROCESS {
            endpoints_truncated = true;
        }
        for (ep, count) in eps.into_iter().take(MAX_GRAPH_ENDPOINTS_PER_PROCESS) {
            let ep_id = format!("endpoint:{ep}");
            insert_node(
                &mut nodes,
                empty_node(ep_id.clone(), "endpoint", ep.clone()),
            );
            insert_edge(
                &mut edges,
                &pid_id,
                &ep_id,
                "connects_to",
                vec![EvidenceItem {
                    label: "samples_seen".into(),
                    value: count.to_string(),
                }],
            );
            if let Some(port) = remote_port(ep) {
                let port_id = format!("port:{port}");
                insert_node(
                    &mut nodes,
                    empty_node(port_id.clone(), "port", port.to_string()),
                );
                insert_edge(
                    &mut edges,
                    &ep_id,
                    &port_id,
                    "uses_port",
                    vec![EvidenceItem {
                        label: "port".into(),
                        value: port.to_string(),
                    }],
                );
            }
        }
    }

    let mut node_values: Vec<GraphNode> = nodes.into_values().collect();
    node_values.sort_by(|a, b| a.kind.cmp(&b.kind).then(a.id.cmp(&b.id)));
    let nodes_truncated = node_values.len() > MAX_GRAPH_NODES;
    node_values.truncate(MAX_GRAPH_NODES);
    let mut edge_values: Vec<GraphEdge> = edges.into_values().collect();
    edge_values.sort_by(|a, b| {
        a.source
            .cmp(&b.source)
            .then(a.target.cmp(&b.target))
            .then(a.relation.cmp(&b.relation))
    });
    let edges_truncated = edge_values.len() > MAX_GRAPH_EDGES;
    edge_values.truncate(MAX_GRAPH_EDGES);

    let limitations = vec![
        "Deep attribution fields come from /proc and may be missing for other users' \
         processes, older history frames, or short-lived processes."
            .into(),
        "Parent identity is recorded as PID only; PID reuse can confuse parent links. Parent \
         names are resolved from processes seen in the window."
            .into(),
        "Executable hashes are fast FNV-1a fingerprints of readable files up to 4 MiB, not \
         cryptographic signatures."
            .into(),
        "Remote endpoints are metadata from /proc socket tables. Payloads, DNS queries, and \
         remote-side state are not observable."
            .into(),
    ];
    let data = GraphData {
        window_s: since_s,
        samples_in_window: loaded.frames.len(),
        total_processes,
        processes_included,
        nodes: node_values,
        edges: edge_values,
        truncated: include_truncated || endpoints_truncated || nodes_truncated || edges_truncated,
        limitations,
        note: "Graph built from stored history frames in the selected window. Each process node \
               is keyed by pid and start_time_ticks. Edges summarize observed relationships, not \
               confirmed trust or causation."
            .into(),
    };
    (loaded, data)
}

// ---------------------------------------------------------------------------
// process_history
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize)]
pub struct IdentityChange {
    pub field: String,
    pub from: String,
    pub to: String,
    pub observed_at: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct ProcessHistoryRow {
    pub pid: u32,
    pub start_time_ticks: u64,
    pub name: String,
    pub first_seen: String,
    pub last_seen: String,
    pub samples_in_window: u32,
    pub latest_activity: u32,
    pub peak_activity: u32,
    pub latest_sockets: u32,
    pub peak_sockets: u32,
    pub latest_listening: u32,
    pub max_listening: u32,
    pub listening_seen: bool,
    pub destinations: Vec<String>,
    pub destinations_truncated: bool,
    pub active_hours_utc: Vec<u8>,
    pub ppid: Option<u32>,
    pub uid: Option<u32>,
    pub user: Option<String>,
    pub exe: Option<String>,
    pub exe_inode: Option<u64>,
    pub exe_device: Option<u64>,
    pub exe_hash: Option<String>,
    pub net_ns: Option<String>,
    pub exe_fingerprint_changed: bool,
    pub identity_changes: Vec<IdentityChange>,
    pub identity_changes_truncated: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct ProcessHistoryData {
    pub window_s: u64,
    pub samples_in_window: usize,
    pub total_processes: usize,
    pub processes: Vec<ProcessHistoryRow>,
    pub truncated: bool,
    pub limitations: Vec<String>,
    pub note: String,
}

fn push_change(
    changes: &mut Vec<IdentityChange>,
    truncated: &mut bool,
    field: &str,
    from: String,
    to: String,
    ts_ms: i64,
) {
    if changes.len() >= MAX_IDENTITY_CHANGES {
        *truncated = true;
    } else {
        changes.push(IdentityChange {
            field: field.into(),
            from,
            to,
            observed_at: iso_utc_from_ms(ts_ms),
        });
    }
}

fn track_change<T: PartialEq + std::fmt::Display>(
    changes: &mut Vec<IdentityChange>,
    truncated: &mut bool,
    field: &str,
    prev: &mut Option<T>,
    next: Option<T>,
    ts_ms: i64,
) -> bool {
    match next {
        Some(value) => {
            let mut changed = false;
            if let Some(old) = prev.as_ref()
                && old != &value
            {
                push_change(
                    changes,
                    truncated,
                    field,
                    old.to_string(),
                    value.to_string(),
                    ts_ms,
                );
                changed = true;
            }
            *prev = Some(value);
            changed
        }
        None => false,
    }
}

struct HAcc {
    pid: u32,
    start_time_ticks: u64,
    name: String,
    samples: u32,
    first: i64,
    last: i64,
    latest_activity: u32,
    peak_activity: u32,
    latest_sockets: u32,
    peak_sockets: u32,
    latest_listening: u32,
    max_listening: u32,
    listening_seen: bool,
    destinations: BTreeSet<String>,
    destinations_truncated: bool,
    hours: BTreeSet<u8>,
    deep: DeepFields,
    exe_fingerprint_changed: bool,
    changes: Vec<IdentityChange>,
    changes_truncated: bool,
}

/// Per-process history over a window: first/last seen, destinations, listener
/// counts, deep attribution, and observed identity field changes.
pub fn process_history(
    store: &Store,
    since_s: u64,
    process: Option<&str>,
    limit: u32,
    now: i64,
) -> (Loaded, ProcessHistoryData) {
    let loaded = query::load(store, since_s, now, true);
    let selector = parse_selector(process);
    let mut map: BTreeMap<ProcKey, HAcc> = BTreeMap::new();
    for frame in &loaded.frames {
        let hour = frame
            .ts_ms
            .div_euclid(3_600_000)
            .rem_euclid(24)
            .try_into()
            .unwrap_or(0u8);
        for p in &frame.procs {
            if !matches_selector(p.pid, p.start_time_ticks, &p.name, selector.as_ref()) {
                continue;
            }
            let acc = map.entry(p.key()).or_insert_with(|| HAcc {
                pid: p.pid,
                start_time_ticks: p.start_time_ticks,
                name: p.name.clone(),
                samples: 0,
                first: frame.ts_ms,
                last: frame.ts_ms,
                latest_activity: p.activity,
                peak_activity: p.activity,
                latest_sockets: p.sockets,
                peak_sockets: p.sockets,
                latest_listening: p.listening,
                max_listening: p.listening,
                listening_seen: p.listening > 0,
                destinations: BTreeSet::new(),
                destinations_truncated: false,
                hours: BTreeSet::new(),
                deep: DeepFields::default(),
                exe_fingerprint_changed: false,
                changes: Vec::new(),
                changes_truncated: false,
            });
            let new_name = p.name.clone();
            if acc.samples > 0 && new_name != acc.name {
                let old = acc.name.clone();
                push_change(
                    &mut acc.changes,
                    &mut acc.changes_truncated,
                    "name",
                    old,
                    new_name.clone(),
                    frame.ts_ms,
                );
            }
            acc.name = new_name;
            acc.samples = acc.samples.saturating_add(1);
            acc.first = acc.first.min(frame.ts_ms);
            acc.last = acc.last.max(frame.ts_ms);
            acc.latest_activity = p.activity;
            acc.peak_activity = acc.peak_activity.max(p.activity);
            acc.latest_sockets = p.sockets;
            acc.peak_sockets = acc.peak_sockets.max(p.sockets);
            acc.latest_listening = p.listening;
            acc.max_listening = acc.max_listening.max(p.listening);
            acc.listening_seen |= p.listening > 0;
            acc.hours.insert(hour);
            acc.destinations_truncated |= p.remotes_truncated != 0;
            for ep in endpoints_of(p) {
                acc.destinations.insert(ep.clone());
            }

            let changed_inode = track_change(
                &mut acc.changes,
                &mut acc.changes_truncated,
                "exe_inode",
                &mut acc.deep.exe_inode,
                p.exe_inode,
                frame.ts_ms,
            );
            let changed_device = track_change(
                &mut acc.changes,
                &mut acc.changes_truncated,
                "exe_device",
                &mut acc.deep.exe_device,
                p.exe_device,
                frame.ts_ms,
            );
            let changed_hash = track_change(
                &mut acc.changes,
                &mut acc.changes_truncated,
                "exe_hash",
                &mut acc.deep.exe_hash,
                p.exe_hash.clone(),
                frame.ts_ms,
            );
            if changed_inode || changed_device || changed_hash {
                acc.exe_fingerprint_changed = true;
            }
            let _ = track_change(
                &mut acc.changes,
                &mut acc.changes_truncated,
                "ppid",
                &mut acc.deep.ppid,
                p.ppid,
                frame.ts_ms,
            );
            let _ = track_change(
                &mut acc.changes,
                &mut acc.changes_truncated,
                "uid",
                &mut acc.deep.uid,
                p.uid,
                frame.ts_ms,
            );
            let _ = track_change(
                &mut acc.changes,
                &mut acc.changes_truncated,
                "user",
                &mut acc.deep.user,
                p.user.clone(),
                frame.ts_ms,
            );
            let _ = track_change(
                &mut acc.changes,
                &mut acc.changes_truncated,
                "exe",
                &mut acc.deep.exe,
                p.exe.clone(),
                frame.ts_ms,
            );
            let _ = track_change(
                &mut acc.changes,
                &mut acc.changes_truncated,
                "net_ns",
                &mut acc.deep.net_ns,
                p.net_ns.clone(),
                frame.ts_ms,
            );
        }
    }

    let total_processes = map.len();
    let mut rows: Vec<(i64, ProcessHistoryRow)> = map
        .into_values()
        .map(|a| {
            let mut destinations: Vec<String> = a.destinations.into_iter().collect();
            let destinations_truncated =
                a.destinations_truncated || destinations.len() > MAX_HISTORY_DESTINATIONS;
            destinations.truncate(MAX_HISTORY_DESTINATIONS);
            let last = a.last;
            (
                last,
                ProcessHistoryRow {
                    pid: a.pid,
                    start_time_ticks: a.start_time_ticks,
                    name: a.name,
                    first_seen: iso_utc_from_ms(a.first),
                    last_seen: iso_utc_from_ms(a.last),
                    samples_in_window: a.samples,
                    latest_activity: a.latest_activity,
                    peak_activity: a.peak_activity,
                    latest_sockets: a.latest_sockets,
                    peak_sockets: a.peak_sockets,
                    latest_listening: a.latest_listening,
                    max_listening: a.max_listening,
                    listening_seen: a.listening_seen,
                    destinations,
                    destinations_truncated,
                    active_hours_utc: a.hours.into_iter().collect(),
                    ppid: a.deep.ppid,
                    uid: a.deep.uid,
                    user: a.deep.user,
                    exe: a.deep.exe,
                    exe_inode: a.deep.exe_inode,
                    exe_device: a.deep.exe_device,
                    exe_hash: a.deep.exe_hash,
                    net_ns: a.deep.net_ns,
                    exe_fingerprint_changed: a.exe_fingerprint_changed,
                    identity_changes: a.changes,
                    identity_changes_truncated: a.changes_truncated,
                },
            )
        })
        .collect();
    rows.sort_by(|(la, a), (lb, b)| {
        lb.cmp(la)
            .then(a.pid.cmp(&b.pid))
            .then(a.start_time_ticks.cmp(&b.start_time_ticks))
    });
    let total = rows.len();
    let truncated = total > limit as usize;
    rows.truncate(limit as usize);
    let processes: Vec<ProcessHistoryRow> = rows.into_iter().map(|(_, row)| row).collect();

    let limitations = vec![
        "Deep attribution fields (parent PID, UID/user, executable path, fingerprint, network \
         namespace) are read from /proc when permissions allow and may be missing for other \
         users, older history frames, or short-lived processes."
            .into(),
        "Executable hashes are fast FNV-1a fingerprints of readable files up to 4 MiB, not \
         cryptographic signatures."
            .into(),
        "Listening sockets are reported as counts; local listening port numbers are not stored \
         in history frames."
            .into(),
        "Identity changes compare observed values for one pid and start_time_ticks identity \
         across samples. Missing values do not count as changes."
            .into(),
    ];
    let data = ProcessHistoryData {
        window_s: since_s,
        samples_in_window: loaded.frames.len(),
        total_processes,
        processes,
        truncated,
        limitations,
        note: "Process history summarizes stored frames in the selected window. Each row is one \
               process identity (pid, start_time_ticks). Changes are observations, not proof of \
               malicious activity."
            .into(),
    };
    (loaded, data)
}
