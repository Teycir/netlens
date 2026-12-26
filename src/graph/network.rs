use crate::deep::DeepAttribution;
use crate::endpoints::{endpoints_of, remote_port};
use crate::model::*;
use crate::query::{self, Loaded};
use crate::selector::{matches_selector, parse_selector};
use crate::store::Store;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

const MAX_GRAPH_ENDPOINTS_PER_PROCESS: usize = 32;
const MAX_GRAPH_NODES: usize = 2000;
const MAX_GRAPH_EDGES: usize = 4000;

#[derive(Clone, Debug, Serialize)]
pub struct GraphNode {
    pub id: String,
    /// `process` | `parent_process` | `user` | `executable` | `namespace` |
    /// `container` | `endpoint` | `port`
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
    pub container_id: Option<String>,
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
        container_id: None,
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
    deep: DeepAttribution,
    remotes: BTreeMap<String, u32>,
    /// Any sample had its remote-endpoint list truncated.
    remotes_truncated: bool,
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
                deep: DeepAttribution::default(),
                remotes: BTreeMap::new(),
                remotes_truncated: false,
                peak_activity: 0,
                samples: 0,
            });
            acc.name = p.name.clone();
            acc.peak_activity = acc.peak_activity.max(p.activity);
            acc.samples = acc.samples.saturating_add(1);
            acc.remotes_truncated |= p.destinations_incomplete();
            acc.deep.merge_frame(p);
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
    let mut observations_incomplete = false;

    for (key, acc) in proc_list {
        observations_incomplete |= acc.remotes_truncated;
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
                container_id: acc.deep.container_id.clone(),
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
            // The parent's own parent is unknown; ppid is not the node's pid.
            node.ppid = None;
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

        if let Some(cid) = &acc.deep.container_id {
            let id = format!("container:{cid}");
            let mut node = empty_node(id.clone(), "container", cid.clone());
            node.container_id = Some(cid.clone());
            insert_node(&mut nodes, node);
            insert_edge(
                &mut edges,
                &pid_id,
                &id,
                "runs_in_container",
                vec![EvidenceItem {
                    label: "container_id".into(),
                    value: cid.clone(),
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
    // Drop edges that reference nodes removed by truncation so every edge
    // resolves to a node present in the output.
    let node_ids: BTreeSet<&str> = node_values.iter().map(|n| n.id.as_str()).collect();
    let mut edge_values: Vec<GraphEdge> = edges
        .into_values()
        .filter(|e| node_ids.contains(e.source.as_str()) && node_ids.contains(e.target.as_str()))
        .collect();
    edge_values.sort_by(|a, b| {
        a.source
            .cmp(&b.source)
            .then(a.target.cmp(&b.target))
            .then(a.relation.cmp(&b.relation))
    });
    let edges_truncated = edge_values.len() > MAX_GRAPH_EDGES;
    edge_values.truncate(MAX_GRAPH_EDGES);

    let mut limitations = vec![
        "Deep attribution fields come from /proc and may be missing for other users' \
         processes, older history frames, or short-lived processes."
            .into(),
        "Parent identity is recorded as PID only; PID reuse can confuse parent links. Parent \
         names are resolved from processes seen in the window."
            .into(),
        "Executable hashes are fast FNV-1a fingerprints of readable files up to 4 MiB, not \
         cryptographic signatures."
            .into(),
        "Container IDs are parsed from cgroup paths and are best-effort: runtimes that hide \
         cgroup details, nested containers, or unreadable /proc entries yield no container \
         node. An absent container node does not prove a process runs on the host."
            .into(),
        "Remote endpoints are metadata from /proc socket tables. Payloads, DNS queries, and \
         remote-side state are not observable."
            .into(),
    ];
    if observations_incomplete {
        limitations.push(
            "Some processes had truncated remote-endpoint lists in this window; endpoint \
             coverage may be incomplete."
                .into(),
        );
    }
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
