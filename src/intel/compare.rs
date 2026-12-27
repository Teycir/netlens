use crate::endpoints::{endpoints_of, remote_port};
use crate::model::*;
use crate::query::{self, Loaded};
use crate::store::Store;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

const MAX_COMPARE_DESTINATIONS: usize = 8;
const MAX_COMPARE_PORTS: usize = 16;

/// Per-process difference between two adjacent history windows.
#[derive(Clone, Debug, Serialize)]
pub struct ProcessChange {
    pub pid: u32,
    pub start_time_ticks: u64,
    pub name: String,
    /// `"new"` (only in B), `"gone"` (only in A), or `"changed"`.
    pub status: String,
    pub new_destinations: Vec<String>,
    pub new_destinations_truncated: bool,
    pub new_ports: Vec<u16>,
    pub new_ports_truncated: bool,
    /// True when either window had truncated remote-endpoint observations
    /// for this identity; destination diffs may be unreliable.
    pub observations_incomplete: bool,
    pub peak_sockets_a: u32,
    pub peak_sockets_b: u32,
    pub peak_sockets_delta: i64,
    pub peak_activity_a: u32,
    pub peak_activity_b: u32,
    pub peak_activity_delta: i64,
    pub max_listening_a: u32,
    pub max_listening_b: u32,
    pub evidence: Vec<EvidenceItem>,
}

#[derive(Clone, Debug, Serialize)]
pub struct CompareData {
    pub since_a_s: u64,
    pub since_b_s: u64,
    pub window_a_start: String,
    pub window_a_end: String,
    pub window_b_start: String,
    pub window_b_end: String,
    pub samples_a: usize,
    pub samples_b: usize,
    pub processes_a: usize,
    pub processes_b: usize,
    pub total_changes: usize,
    pub changes: Vec<ProcessChange>,
    pub truncated: bool,
    /// Set when a window holds no samples, so no changes can be computed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
    pub note: String,
}

struct WinProc {
    name: String,
    peak_sockets: u32,
    peak_activity: u32,
    max_listening: u32,
    remotes: BTreeSet<String>,
    ports: BTreeSet<u16>,
    remotes_truncated: bool,
}

fn window_stats<'a>(
    frames: impl Iterator<Item = &'a Frame>,
) -> (usize, BTreeMap<ProcKey, WinProc>) {
    let mut samples = 0usize;
    let mut map: BTreeMap<ProcKey, WinProc> = BTreeMap::new();
    for frame in frames {
        samples = samples.saturating_add(1);
        for p in &frame.procs {
            let acc = map.entry(p.key()).or_insert_with(|| WinProc {
                name: p.name.clone(),
                peak_sockets: 0,
                peak_activity: 0,
                max_listening: 0,
                remotes: BTreeSet::new(),
                ports: BTreeSet::new(),
                remotes_truncated: false,
            });
            acc.name = p.name.clone();
            acc.peak_sockets = acc.peak_sockets.max(p.sockets);
            acc.peak_activity = acc.peak_activity.max(p.activity);
            acc.max_listening = acc.max_listening.max(p.service_listening());
            acc.remotes_truncated |= p.destinations_incomplete();
            for endpoint in endpoints_of(p) {
                if let Some(port) = remote_port(endpoint) {
                    acc.ports.insert(port);
                }
                acc.remotes.insert(endpoint.clone());
            }
        }
    }
    (samples, map)
}

/// Compare two adjacent history windows. Window A is the older period
/// `[since_a ago, since_b ago)`; window B is the recent period `[since_b ago, now]`.
pub fn compare(
    store: &Store,
    since_a_s: u64,
    since_b_s: u64,
    limit: u32,
    now: i64,
) -> Result<(Loaded, CompareData), String> {
    if since_a_s <= since_b_s {
        return Err(
            "since_a must be greater than since_b; for example since_a=2h and since_b=1h".into(),
        );
    }
    let loaded = query::load(store, since_a_s, now, false);
    let split_ms = now.saturating_sub((since_b_s as i64).saturating_mul(1000));
    let a_start_ms = now.saturating_sub((since_a_s as i64).saturating_mul(1000));
    let (samples_a, a) = window_stats(loaded.frames.iter().filter(|f| f.ts_ms < split_ms));
    let (samples_b, b) = window_stats(loaded.frames.iter().filter(|f| f.ts_ms >= split_ms));

    let mut keys: BTreeSet<ProcKey> = BTreeSet::new();
    keys.extend(a.keys().copied());
    keys.extend(b.keys().copied());

    let mut changes: Vec<ProcessChange> = Vec::new();
    for key in keys {
        let a_proc = a.get(&key);
        let b_proc = b.get(&key);
        let (status, name) = match (a_proc, b_proc) {
            (None, Some(bp)) => ("new", bp.name.clone()),
            (Some(ap), None) => ("gone", ap.name.clone()),
            (Some(_), Some(bp)) => ("changed", bp.name.clone()),
            (None, None) => continue,
        };
        let new_destinations_all: Vec<String> = match b_proc {
            Some(bp) => bp
                .remotes
                .iter()
                .filter(|ep| a_proc.is_none_or(|ap| !ap.remotes.contains(*ep)))
                .cloned()
                .collect(),
            None => Vec::new(),
        };
        let new_ports_all: Vec<u16> = match b_proc {
            Some(bp) => bp
                .ports
                .iter()
                .copied()
                .filter(|port| a_proc.is_none_or(|ap| !ap.ports.contains(port)))
                .collect(),
            None => Vec::new(),
        };
        let peak_sockets_a = a_proc.map_or(0, |p| p.peak_sockets);
        let peak_sockets_b = b_proc.map_or(0, |p| p.peak_sockets);
        let peak_activity_a = a_proc.map_or(0, |p| p.peak_activity);
        let peak_activity_b = b_proc.map_or(0, |p| p.peak_activity);
        let max_listening_a = a_proc.map_or(0, |p| p.max_listening);
        let max_listening_b = b_proc.map_or(0, |p| p.max_listening);
        if status == "changed"
            && new_destinations_all.is_empty()
            && new_ports_all.is_empty()
            && peak_sockets_a == peak_sockets_b
            && peak_activity_a == peak_activity_b
            && max_listening_a == max_listening_b
        {
            continue;
        }
        let new_destinations_len = new_destinations_all.len();
        let new_ports_len = new_ports_all.len();
        let new_destinations_truncated = new_destinations_len > MAX_COMPARE_DESTINATIONS;
        let new_ports_truncated = new_ports_len > MAX_COMPARE_PORTS;
        let new_destinations: Vec<String> = new_destinations_all
            .into_iter()
            .take(MAX_COMPARE_DESTINATIONS)
            .collect();
        let new_ports: Vec<u16> = new_ports_all.into_iter().take(MAX_COMPARE_PORTS).collect();
        let evidence = vec![
            EvidenceItem {
                label: "status".into(),
                value: status.into(),
            },
            EvidenceItem {
                label: "new_destinations".into(),
                value: new_destinations_len.to_string(),
            },
            EvidenceItem {
                label: "new_ports".into(),
                value: new_ports_len.to_string(),
            },
            EvidenceItem {
                label: "peak_sockets_a".into(),
                value: peak_sockets_a.to_string(),
            },
            EvidenceItem {
                label: "peak_sockets_b".into(),
                value: peak_sockets_b.to_string(),
            },
            EvidenceItem {
                label: "peak_activity_a".into(),
                value: peak_activity_a.to_string(),
            },
            EvidenceItem {
                label: "peak_activity_b".into(),
                value: peak_activity_b.to_string(),
            },
            EvidenceItem {
                label: "max_listening_a".into(),
                value: max_listening_a.to_string(),
            },
            EvidenceItem {
                label: "max_listening_b".into(),
                value: max_listening_b.to_string(),
            },
        ];
        changes.push(ProcessChange {
            pid: key.pid,
            start_time_ticks: key.start_time_ticks,
            name,
            status: status.into(),
            new_destinations,
            new_destinations_truncated,
            new_ports,
            new_ports_truncated,
            observations_incomplete: a_proc.is_some_and(|p| p.remotes_truncated)
                || b_proc.is_some_and(|p| p.remotes_truncated),
            peak_sockets_a,
            peak_sockets_b,
            peak_sockets_delta: i64::from(peak_sockets_b) - i64::from(peak_sockets_a),
            peak_activity_a,
            peak_activity_b,
            peak_activity_delta: i64::from(peak_activity_b) - i64::from(peak_activity_a),
            max_listening_a,
            max_listening_b,
            evidence,
        });
    }
    changes.sort_by(|x, y| {
        let rank = |s: &str| u8::from(s == "changed");
        rank(&x.status)
            .cmp(&rank(&y.status))
            .then_with(|| y.new_destinations.len().cmp(&x.new_destinations.len()))
            .then_with(|| y.new_ports.len().cmp(&x.new_ports.len()))
            .then(x.pid.cmp(&y.pid))
            .then(x.start_time_ticks.cmp(&y.start_time_ticks))
            .then(x.name.cmp(&y.name))
    });
    // Without samples on both sides every process would look new or gone.
    let empty = match (samples_a, samples_b) {
        (0, 0) => Some("Neither window"),
        (0, _) => Some("Window A (older)"),
        (_, 0) => Some("Window B (recent)"),
        _ => None,
    };
    let warning = empty.map(|which| {
        changes.clear();
        format!(
            "{which} has no stored samples, so the windows cannot be compared. Keep \
             `netlens monitor` running for the whole span or choose windows that it covered."
        )
    });
    let total_changes = changes.len();
    let truncated = total_changes > limit as usize;
    changes.truncate(limit as usize);

    let data = CompareData {
        since_a_s,
        since_b_s,
        window_a_start: iso_utc_from_ms(a_start_ms),
        window_a_end: iso_utc_from_ms(split_ms),
        window_b_start: iso_utc_from_ms(split_ms),
        window_b_end: iso_utc_from_ms(now),
        samples_a,
        samples_b,
        processes_a: a.len(),
        processes_b: b.len(),
        total_changes,
        changes,
        truncated,
        warning,
        note: "Window A is the older period from since_a ago to since_b ago. Window B is \
               the recent period from since_b ago to now. Changes compare per-process \
               destinations, ports, and peak counts across stored frames. They are \
               differences in local observations, not proof of a cause or malicious \
               activity."
            .into(),
    };
    Ok((loaded, data))
}
