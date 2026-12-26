use crate::deep::DeepAttribution;
use crate::endpoints::endpoints_of;
use crate::model::*;
use crate::query::{self, Loaded};
use crate::selector::{matches_selector, parse_selector};
use crate::store::Store;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

const MAX_HISTORY_DESTINATIONS: usize = 32;
const MAX_IDENTITY_CHANGES: usize = 32;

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
    pub container_id: Option<String>,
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
    deep: DeepAttribution,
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
        let hour = utc_hour(frame.ts_ms);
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
                deep: DeepAttribution::default(),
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
            acc.destinations_truncated |= p.destinations_incomplete();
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
            let _ = track_change(
                &mut acc.changes,
                &mut acc.changes_truncated,
                "container_id",
                &mut acc.deep.container_id,
                p.container_id.clone(),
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
                    container_id: a.deep.container_id,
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
         namespace, container ID) are read from /proc when permissions allow and may be missing \
         for other users, older history frames, or short-lived processes."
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
