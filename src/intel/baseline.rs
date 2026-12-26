use super::MAX_BASELINE_DESTINATIONS;
use crate::endpoints::{endpoints_of, remote_port};
use crate::model::*;
use crate::query::{self, Loaded};
use crate::selector::{matches_selector, parse_selector};
use crate::store::Store;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

/// Per-process summary derived from stored history frames.
#[derive(Clone, Debug, Serialize)]
pub struct ProcessBaseline {
    pub pid: u32,
    /// `/proc/<pid>/stat` starttime ticks; separates recycled PIDs.
    pub start_time_ticks: u64,
    pub name: String,
    pub samples_in_window: u32,
    /// Samples excluding the newest frame; anomaly checks require at least
    /// `min_baseline_samples` earlier samples, so `earlier_samples_in_window`
    /// is the count anomaly readiness is judged against.
    pub earlier_samples_in_window: u32,
    /// True when the process has at least `min_baseline_samples` earlier
    /// samples, matching the anomaly engine.
    pub baseline_ready: bool,
    pub first_seen: String,
    pub last_seen: String,
    pub latest_sockets: u32,
    pub peak_sockets: u32,
    pub latest_activity: u32,
    pub peak_activity: u32,
    /// Distinct remote endpoints seen in the window, capped and sorted.
    pub known_remote_endpoints: Vec<String>,
    pub remote_endpoints_truncated: bool,
    /// Distinct destination ports seen in the window, sorted.
    pub known_ports: Vec<u16>,
    /// Distinct local listen/bind endpoints seen in the window, capped.
    pub known_listen_endpoints: Vec<String>,
    /// True when listen endpoint observations were capped or truncated.
    pub listen_endpoints_truncated: bool,
    /// UTC hours (0-23) with at least one observed sample.
    pub active_hours_utc: Vec<u8>,
    /// UTC weekdays (0=Sunday .. 6=Saturday) with at least one observed sample.
    pub active_days_utc: Vec<u8>,
}

#[derive(Clone, Debug, Serialize)]
pub struct BaselineData {
    pub window_s: u64,
    pub min_baseline_samples: u32,
    pub samples_in_window: usize,
    pub total_processes: usize,
    pub processes: Vec<ProcessBaseline>,
    pub truncated: bool,
    pub baseline_note: String,
}

struct BaselineAcc {
    pid: u32,
    start_time_ticks: u64,
    name: String,
    samples: u32,
    first: i64,
    last: i64,
    latest_sockets: u32,
    peak_sockets: u32,
    latest_activity: u32,
    peak_activity: u32,
    remotes: BTreeSet<String>,
    ports: BTreeSet<u16>,
    listeners: BTreeSet<String>,
    hours: BTreeSet<u8>,
    days: BTreeSet<u8>,
    remotes_truncated: bool,
    listeners_truncated: bool,
}

/// Build per-process baseline summaries from stored frames in the window.
pub fn baselines(
    store: &Store,
    since_s: u64,
    process: Option<&str>,
    min_samples: u32,
    limit: u32,
    now: i64,
) -> (Loaded, BaselineData) {
    let loaded = query::load(store, since_s, now, true);
    let selector = parse_selector(process);
    // Identities present in the newest frame: anomaly checks exclude that
    // frame from the baseline, so it does not count as an earlier sample.
    let latest_keys: BTreeSet<ProcKey> = loaded
        .frames
        .last()
        .map(|f| f.procs.iter().map(|p| p.key()).collect())
        .unwrap_or_default();
    let mut map: BTreeMap<ProcKey, BaselineAcc> = BTreeMap::new();
    for frame in &loaded.frames {
        let hour = utc_hour(frame.ts_ms);
        let day = utc_weekday(frame.ts_ms);
        for p in &frame.procs {
            if !matches_selector(p.pid, p.start_time_ticks, &p.name, selector.as_ref()) {
                continue;
            }
            let acc = map.entry(p.key()).or_insert_with(|| BaselineAcc {
                pid: p.pid,
                start_time_ticks: p.start_time_ticks,
                name: p.name.clone(),
                samples: 0,
                first: frame.ts_ms,
                last: frame.ts_ms,
                latest_sockets: p.sockets,
                peak_sockets: p.sockets,
                latest_activity: p.activity,
                peak_activity: p.activity,
                remotes: BTreeSet::new(),
                ports: BTreeSet::new(),
                listeners: BTreeSet::new(),
                hours: BTreeSet::new(),
                days: BTreeSet::new(),
                remotes_truncated: false,
                listeners_truncated: false,
            });
            acc.name = p.name.clone();
            acc.samples = acc.samples.saturating_add(1);
            acc.first = acc.first.min(frame.ts_ms);
            acc.last = acc.last.max(frame.ts_ms);
            acc.latest_sockets = p.sockets;
            acc.peak_sockets = acc.peak_sockets.max(p.sockets);
            acc.latest_activity = p.activity;
            acc.peak_activity = acc.peak_activity.max(p.activity);
            acc.hours.insert(hour);
            acc.days.insert(day);
            acc.remotes_truncated |= p.destinations_incomplete();
            acc.listeners_truncated |= p.listeners_incomplete();
            for endpoint in endpoints_of(p) {
                if let Some(port) = remote_port(endpoint) {
                    acc.ports.insert(port);
                }
                acc.remotes.insert(endpoint.clone());
            }
            acc.listeners.extend(p.listeners.iter().cloned());
        }
    }
    let total = map.len();
    let mut rows: Vec<ProcessBaseline> = map
        .into_values()
        .map(|a| {
            let mut remotes: Vec<String> = a.remotes.into_iter().collect();
            let truncated = remotes.len() > MAX_BASELINE_DESTINATIONS;
            remotes.truncate(MAX_BASELINE_DESTINATIONS);
            let mut listeners: Vec<String> = a.listeners.into_iter().collect();
            let listen_truncated = listeners.len() > MAX_BASELINE_DESTINATIONS;
            listeners.truncate(MAX_BASELINE_DESTINATIONS);
            let in_latest = latest_keys.contains(&ProcKey {
                pid: a.pid,
                start_time_ticks: a.start_time_ticks,
            });
            let earlier = a.samples.saturating_sub(u32::from(in_latest));
            ProcessBaseline {
                pid: a.pid,
                start_time_ticks: a.start_time_ticks,
                name: a.name,
                samples_in_window: a.samples,
                earlier_samples_in_window: earlier,
                baseline_ready: earlier >= min_samples,
                first_seen: iso_utc_from_ms(a.first),
                last_seen: iso_utc_from_ms(a.last),
                latest_sockets: a.latest_sockets,
                peak_sockets: a.peak_sockets,
                latest_activity: a.latest_activity,
                peak_activity: a.peak_activity,
                known_remote_endpoints: remotes,
                remote_endpoints_truncated: truncated || a.remotes_truncated,
                known_ports: a.ports.into_iter().collect(),
                known_listen_endpoints: listeners,
                listen_endpoints_truncated: listen_truncated || a.listeners_truncated,
                active_hours_utc: a.hours.into_iter().collect(),
                active_days_utc: a.days.into_iter().collect(),
            }
        })
        .collect();
    let truncated = rows.len() > limit as usize;
    rows.truncate(limit as usize);
    let data = BaselineData {
        window_s: since_s,
        min_baseline_samples: min_samples,
        samples_in_window: loaded.frames.len(),
        total_processes: total,
        processes: rows,
        truncated,
        baseline_note: "Baselines summarize connection metadata in the selected history \
                         window. Per-process byte counters are not read. Processes with \
                         fewer than min_baseline_samples earlier samples have baseline_ready=false."
            .into(),
    };
    (loaded, data)
}
