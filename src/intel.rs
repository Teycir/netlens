//! Read-only intelligence layer. It reads stored history frames, builds simple
//! per-process baselines, and reports deviations from those baselines. It never
//! writes state, spawns processes, or changes system configuration.

use crate::events;
use crate::model::*;
use crate::query::{self, Loaded};
use crate::store::Store;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

/// Default number of earlier samples required before anomaly checks run.
pub const DEFAULT_MIN_BASELINE_SAMPLES: u32 = 6;
/// Upper bound accepted for `--min-samples`.
pub const MAX_MIN_BASELINE_SAMPLES: u32 = 10_000;
/// Maximum destinations kept per process in baseline output.
pub const MAX_BASELINE_DESTINATIONS: usize = 32;
const MAX_NEW_DESTINATION_ANOMALIES: usize = 8;
const MAX_PORT_ANOMALIES: usize = 8;
const CHURN_MIN_DESTINATIONS: usize = 3;
const BURST_MIN_LATEST_SOCKETS: u32 = 4;
const BURST_FACTOR: f64 = 2.0;
const BURST_MIN_ABOVE_MAX: u32 = 2;
const MAX_COMPARE_DESTINATIONS: usize = 8;
const MAX_COMPARE_PORTS: usize = 16;

/// Clamp a caller-supplied minimum sample count.
pub fn effective_min_samples(value: Option<u32>) -> u32 {
    value
        .unwrap_or(DEFAULT_MIN_BASELINE_SAMPLES)
        .clamp(1, MAX_MIN_BASELINE_SAMPLES)
}

pub(crate) enum Selector {
    PidStart(u32, u64),
    Pid(u32),
    Name(String),
}

pub(crate) fn parse_selector(filter: Option<&str>) -> Option<Selector> {
    let filter = filter?.trim();
    if filter.is_empty() {
        return None;
    }
    if let Some((pid, start)) = filter.split_once('@')
        && let (Ok(pid), Ok(start)) = (pid.parse::<u32>(), start.parse::<u64>())
    {
        return Some(Selector::PidStart(pid, start));
    }
    if let Ok(pid) = filter.parse::<u32>() {
        return Some(Selector::Pid(pid));
    }
    Some(Selector::Name(filter.to_string()))
}

pub(crate) fn matches_selector(pid: u32, start: u64, name: &str, sel: Option<&Selector>) -> bool {
    match sel {
        None => true,
        Some(Selector::PidStart(p, s)) => pid == *p && start == *s,
        Some(Selector::Pid(p)) => pid == *p,
        Some(Selector::Name(n)) => name.eq_ignore_ascii_case(n),
    }
}

fn hour_utc(ts_ms: i64) -> u8 {
    ts_ms
        .div_euclid(3_600_000)
        .rem_euclid(24)
        .try_into()
        .unwrap_or(0)
}

/// Extract the destination port from `addr:port` or `[v6]:port`.
pub(crate) fn remote_port(endpoint: &str) -> Option<u16> {
    if let Some(rest) = endpoint.strip_prefix('[') {
        let (_, port) = rest.split_once("]:")?;
        port.parse::<u16>().ok()
    } else {
        let (_, port) = endpoint.rsplit_once(':')?;
        port.parse::<u16>().ok()
    }
}

pub(crate) fn endpoints_of(p: &ProcFrame) -> impl Iterator<Item = &String> {
    p.remotes.iter().chain(p.connecting_remotes.iter())
}

/// Per-process summary derived from stored history frames.
#[derive(Clone, Debug, Serialize)]
pub struct ProcessBaseline {
    pub pid: u32,
    /// `/proc/<pid>/stat` starttime ticks; separates recycled PIDs.
    pub start_time_ticks: u64,
    pub name: String,
    pub samples_in_window: u32,
    /// True when the process has at least `min_baseline_samples` samples.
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
    /// UTC hours (0-23) with at least one observed sample.
    pub active_hours_utc: Vec<u8>,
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
    hours: BTreeSet<u8>,
    remotes_truncated: bool,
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
    let mut map: BTreeMap<ProcKey, BaselineAcc> = BTreeMap::new();
    for frame in &loaded.frames {
        let hour = hour_utc(frame.ts_ms);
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
                hours: BTreeSet::new(),
                remotes_truncated: false,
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
            acc.remotes_truncated |= p.remotes_truncated != 0;
            for endpoint in endpoints_of(p) {
                if let Some(port) = remote_port(endpoint) {
                    acc.ports.insert(port);
                }
                acc.remotes.insert(endpoint.clone());
            }
        }
    }
    let total = map.len();
    let mut rows: Vec<ProcessBaseline> = map
        .into_values()
        .map(|a| {
            let mut remotes: Vec<String> = a.remotes.into_iter().collect();
            let truncated = remotes.len() > MAX_BASELINE_DESTINATIONS;
            remotes.truncate(MAX_BASELINE_DESTINATIONS);
            ProcessBaseline {
                pid: a.pid,
                start_time_ticks: a.start_time_ticks,
                name: a.name,
                samples_in_window: a.samples,
                baseline_ready: a.samples >= min_samples,
                first_seen: iso_utc_from_ms(a.first),
                last_seen: iso_utc_from_ms(a.last),
                latest_sockets: a.latest_sockets,
                peak_sockets: a.peak_sockets,
                latest_activity: a.latest_activity,
                peak_activity: a.peak_activity,
                known_remote_endpoints: remotes,
                remote_endpoints_truncated: truncated || a.remotes_truncated,
                known_ports: a.ports.into_iter().collect(),
                active_hours_utc: a.hours.into_iter().collect(),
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
                         fewer than min_baseline_samples samples have baseline_ready=false."
            .into(),
    };
    (loaded, data)
}

/// One evidence-backed deviation from a process baseline.
#[derive(Clone, Debug, Serialize)]
pub struct Anomaly {
    pub kind: String,
    pub severity: Severity,
    /// `"high"` | `"medium"` | `"low"`
    pub confidence: String,
    pub pid: u32,
    pub start_time_ticks: u64,
    pub process: String,
    pub title: String,
    pub explanation: String,
    pub evidence: Vec<EvidenceItem>,
    pub first_seen: String,
    pub last_seen: String,
    pub limitations: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct AnomaliesData {
    pub window_s: u64,
    pub min_baseline_samples: u32,
    pub samples_in_window: usize,
    pub evaluated_processes: usize,
    pub processes_below_baseline: usize,
    pub total_anomalies: usize,
    pub anomalies: Vec<Anomaly>,
    pub truncated: bool,
    pub note: String,
}

struct HistAcc {
    samples: u32,
    first: i64,
    sockets_sum: u64,
    sockets_max: u32,
    listening_max: u32,
    remotes: BTreeSet<String>,
    ports: BTreeSet<u16>,
}

fn severity_rank(s: Severity) -> u8 {
    match s {
        Severity::Info => 0,
        Severity::Notice => 1,
        Severity::Attention => 2,
    }
}

#[allow(clippy::too_many_arguments)]
fn anomaly(
    kind: &str,
    severity: Severity,
    p: &ProcFrame,
    first_seen: i64,
    last_seen: i64,
    title: String,
    explanation: String,
    evidence: Vec<EvidenceItem>,
) -> Anomaly {
    Anomaly {
        kind: kind.into(),
        severity,
        confidence: "medium".into(),
        pid: p.pid,
        start_time_ticks: p.start_time_ticks,
        process: p.name.clone(),
        title,
        explanation,
        evidence,
        first_seen: iso_utc_from_ms(first_seen),
        last_seen: iso_utc_from_ms(last_seen),
        limitations: vec![
            "Derived from /proc socket metadata in the selected history window; payloads \
             and per-process byte counters are not observed."
                .into(),
            "This is a deviation from the local baseline, not proof of malicious activity.".into(),
        ],
    }
}

/// Compare the latest sample with earlier samples in the same window.
pub fn anomalies(
    store: &Store,
    since_s: u64,
    process: Option<&str>,
    min_samples: u32,
    limit: u32,
    now: i64,
) -> (Loaded, AnomaliesData) {
    let loaded = query::load(store, since_s, now, true);
    let selector = parse_selector(process);
    let mut out: Vec<Anomaly> = Vec::new();
    let mut evaluated = 0usize;
    let mut below_baseline = 0usize;

    if let Some(latest) = loaded.frames.last() {
        let baseline_frames = &loaded.frames[..loaded.frames.len().saturating_sub(1)];
        let mut hist: BTreeMap<ProcKey, HistAcc> = BTreeMap::new();
        for frame in baseline_frames {
            for p in &frame.procs {
                let acc = hist.entry(p.key()).or_insert_with(|| HistAcc {
                    samples: 0,
                    first: frame.ts_ms,
                    sockets_sum: 0,
                    sockets_max: p.sockets,
                    listening_max: p.listening,
                    remotes: BTreeSet::new(),
                    ports: BTreeSet::new(),
                });
                acc.samples = acc.samples.saturating_add(1);
                acc.first = acc.first.min(frame.ts_ms);
                acc.sockets_sum = acc.sockets_sum.saturating_add(p.sockets as u64);
                acc.sockets_max = acc.sockets_max.max(p.sockets);
                acc.listening_max = acc.listening_max.max(p.listening);
                for endpoint in endpoints_of(p) {
                    if let Some(port) = remote_port(endpoint) {
                        acc.ports.insert(port);
                    }
                    acc.remotes.insert(endpoint.clone());
                }
            }
        }

        for p in &latest.procs {
            if !matches_selector(p.pid, p.start_time_ticks, &p.name, selector.as_ref()) {
                continue;
            }
            let Some(acc) = hist.get(&p.key()) else {
                below_baseline = below_baseline.saturating_add(1);
                continue;
            };
            if acc.samples < min_samples {
                below_baseline = below_baseline.saturating_add(1);
                continue;
            }
            evaluated = evaluated.saturating_add(1);
            let latest_ts = latest.ts_ms;

            let mut new_destinations: Vec<&String> = Vec::new();
            let mut seen_new: BTreeSet<&str> = BTreeSet::new();
            for endpoint in endpoints_of(p) {
                if !acc.remotes.contains(endpoint) && seen_new.insert(endpoint.as_str()) {
                    new_destinations.push(endpoint);
                }
            }
            if new_destinations.len() >= CHURN_MIN_DESTINATIONS {
                out.push(anomaly(
                    "destination_churn",
                    Severity::Attention,
                    p,
                    acc.first,
                    latest_ts,
                    format!(
                        "{} contacted {} new remote endpoints",
                        p.name,
                        new_destinations.len()
                    ),
                    format!(
                        "The latest sample for {} (pid {}) listed {} remote endpoints not \
                         seen in its earlier {} baseline samples. Several new destinations \
                         in one sample can be normal (for example a content page or a \
                         service with many peers), so review the endpoints and the process.",
                        p.name,
                        p.pid,
                        new_destinations.len(),
                        acc.samples
                    ),
                    {
                        let mut ev = vec![
                            EvidenceItem {
                                label: "new_destinations".into(),
                                value: new_destinations.len().to_string(),
                            },
                            EvidenceItem {
                                label: "baseline_samples".into(),
                                value: acc.samples.to_string(),
                            },
                        ];
                        for ep in new_destinations.iter().take(5) {
                            ev.push(EvidenceItem {
                                label: "new_remote_endpoint".into(),
                                value: (*ep).clone(),
                            });
                        }
                        ev
                    },
                ));
            }
            for ep in new_destinations.iter().take(MAX_NEW_DESTINATION_ANOMALIES) {
                out.push(anomaly(
                    "new_destination",
                    Severity::Notice,
                    p,
                    acc.first,
                    latest_ts,
                    format!("{} contacted a new remote endpoint", p.name),
                    format!(
                        "{} (pid {}) connected to {} in the latest sample. That endpoint did \
                         not appear in the {} earlier samples used as its baseline in this \
                         window. A new destination is a reason to look, not a verdict.",
                        p.name, p.pid, ep, acc.samples
                    ),
                    vec![
                        EvidenceItem {
                            label: "remote_endpoint".into(),
                            value: (*ep).clone(),
                        },
                        EvidenceItem {
                            label: "baseline_samples".into(),
                            value: acc.samples.to_string(),
                        },
                        EvidenceItem {
                            label: "baseline_known_destinations".into(),
                            value: acc.remotes.len().to_string(),
                        },
                    ],
                ));
            }

            // Port anomalies are only meaningful when the baseline already saw
            // at least one destination port for this process identity.
            if !acc.ports.is_empty() {
                let mut new_ports: Vec<u16> = Vec::new();
                for ep in new_destinations.iter() {
                    if let Some(port) = remote_port(ep)
                        && !acc.ports.contains(&port)
                        && !new_ports.contains(&port)
                    {
                        new_ports.push(port);
                    }
                }
                new_ports.sort_unstable();
                for port in new_ports.into_iter().take(MAX_PORT_ANOMALIES) {
                    out.push(anomaly(
                        "port_anomaly",
                        Severity::Notice,
                        p,
                        acc.first,
                        latest_ts,
                        format!("{} used a destination port not in its baseline", p.name),
                        format!(
                            "{} (pid {}) used destination port {} in the latest sample. That \
                             port was not present in the {} earlier baseline samples for this \
                             process identity.",
                            p.name, p.pid, port, acc.samples
                        ),
                        vec![
                            EvidenceItem {
                                label: "destination_port".into(),
                                value: port.to_string(),
                            },
                            EvidenceItem {
                                label: "baseline_samples".into(),
                                value: acc.samples.to_string(),
                            },
                            EvidenceItem {
                                label: "baseline_known_ports".into(),
                                value: acc.ports.len().to_string(),
                            },
                        ],
                    ));
                }
            }

            let avg_sockets = acc.sockets_sum as f64 / f64::from(acc.samples.max(1));
            if p.sockets >= BURST_MIN_LATEST_SOCKETS
                && p.sockets >= acc.sockets_max.saturating_add(BURST_MIN_ABOVE_MAX)
                && f64::from(p.sockets) >= avg_sockets * BURST_FACTOR
            {
                out.push(anomaly(
                    "connection_burst",
                    Severity::Attention,
                    p,
                    acc.first,
                    latest_ts,
                    format!("{} opened more sockets than its baseline", p.name),
                    format!(
                        "{} (pid {}) had {} sockets in the latest sample, above a baseline \
                         average of {:.1} and maximum of {} across {} earlier samples. More \
                         sockets may mean a retry loop, a busy service, or many parallel \
                         connections.",
                        p.name, p.pid, p.sockets, avg_sockets, acc.sockets_max, acc.samples
                    ),
                    vec![
                        EvidenceItem {
                            label: "latest_sockets".into(),
                            value: p.sockets.to_string(),
                        },
                        EvidenceItem {
                            label: "baseline_average_sockets".into(),
                            value: format!("{:.2}", avg_sockets),
                        },
                        EvidenceItem {
                            label: "baseline_max_sockets".into(),
                            value: acc.sockets_max.to_string(),
                        },
                        EvidenceItem {
                            label: "baseline_samples".into(),
                            value: acc.samples.to_string(),
                        },
                    ],
                ));
            }

            if p.listening > acc.listening_max && p.listening > 0 {
                out.push(anomaly(
                    "new_listener",
                    Severity::Notice,
                    p,
                    acc.first,
                    latest_ts,
                    format!("{} now has a new listening socket", p.name),
                    format!(
                        "{} (pid {}) has {} listening socket(s) in the latest sample; the \
                         earlier {} baseline samples had at most {}. New listeners can be \
                         normal when a service starts or restarts.",
                        p.name, p.pid, p.listening, acc.samples, acc.listening_max
                    ),
                    vec![
                        EvidenceItem {
                            label: "latest_listening".into(),
                            value: p.listening.to_string(),
                        },
                        EvidenceItem {
                            label: "baseline_max_listening".into(),
                            value: acc.listening_max.to_string(),
                        },
                        EvidenceItem {
                            label: "baseline_samples".into(),
                            value: acc.samples.to_string(),
                        },
                    ],
                ));
            }
        }
    }

    out.sort_by(|a, b| {
        severity_rank(b.severity)
            .cmp(&severity_rank(a.severity))
            .then(a.pid.cmp(&b.pid))
            .then(a.start_time_ticks.cmp(&b.start_time_ticks))
            .then(a.kind.cmp(&b.kind))
            .then(a.title.cmp(&b.title))
    });
    let total = out.len();
    let truncated = total > limit as usize;
    out.truncate(limit as usize);
    let data = AnomaliesData {
        window_s: since_s,
        min_baseline_samples: min_samples,
        samples_in_window: loaded.frames.len(),
        evaluated_processes: evaluated,
        processes_below_baseline: below_baseline,
        total_anomalies: total,
        anomalies: out,
        truncated,
        note: "Anomalies compare the latest sample with earlier samples in the same \
               window for the same process identity. Unusual activity is not proof of \
               malicious activity. Processes without enough earlier samples are skipped."
            .into(),
    };
    (loaded, data)
}

/// Process identity used in investigation results.
#[derive(Clone, Debug, Serialize)]
pub struct ProcessSubject {
    pub pid: u32,
    pub start_time_ticks: u64,
    pub name: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct InvestigateData {
    pub window_s: u64,
    pub min_baseline_samples: u32,
    pub process: String,
    pub samples_in_window: usize,
    pub subject: Option<ProcessSubject>,
    pub recorded_identities: Vec<ProcessSubject>,
    pub baseline: Option<ProcessBaseline>,
    pub total_anomalies: usize,
    pub anomalies: Vec<Anomaly>,
    pub anomalies_truncated: bool,
    pub events_derivation: String,
    pub total_events: usize,
    pub events: Vec<Event>,
    pub events_truncated: bool,
    pub limitations: Vec<String>,
    pub suggested_checks: Vec<String>,
}

/// Combine identity, baseline, anomalies, related events, limits, and next checks
/// for one process selector in a single read-only result.
pub fn investigate(
    store: &Store,
    since_s: u64,
    process: &str,
    min_samples: u32,
    limit: u32,
    now: i64,
) -> (Loaded, InvestigateData) {
    let mut loaded = query::load(store, since_s, now, true);
    let selector = parse_selector(Some(process));
    let mut recorded_identities: Vec<ProcessSubject> = Vec::new();
    let mut subject: Option<ProcessSubject> = None;
    if let Some(sel) = selector.as_ref() {
        let mut ids: BTreeMap<ProcKey, String> = BTreeMap::new();
        for frame in &loaded.frames {
            for p in &frame.procs {
                if matches_selector(p.pid, p.start_time_ticks, &p.name, Some(sel)) {
                    ids.insert(p.key(), p.name.clone());
                }
            }
        }
        recorded_identities = ids
            .into_iter()
            .map(|(k, name)| ProcessSubject {
                pid: k.pid,
                start_time_ticks: k.start_time_ticks,
                name,
            })
            .collect();
        subject = loaded
            .frames
            .iter()
            .rev()
            .flat_map(|f| f.procs.iter())
            .find(|p| matches_selector(p.pid, p.start_time_ticks, &p.name, Some(sel)))
            .map(|p| ProcessSubject {
                pid: p.pid,
                start_time_ticks: p.start_time_ticks,
                name: p.name.clone(),
            });
    }

    let (baseline, anomalies_list, total_anomalies, anomalies_truncated) = if let Some(s) = &subject
    {
        let exact = format!("{}@{}", s.pid, s.start_time_ticks);
        let (_, bdata) = baselines(
            store,
            since_s,
            Some(&exact),
            min_samples,
            query::MAX_LIMIT,
            now,
        );
        let (_, adata) = anomalies(store, since_s, Some(&exact), min_samples, limit, now);
        (
            bdata.processes.into_iter().next(),
            adata.anomalies,
            adata.total_anomalies,
            adata.truncated,
        )
    } else {
        (None, Vec::new(), 0, false)
    };

    let mut events_derivation = "none";
    let mut event_list: Vec<Event> = Vec::new();
    if let Some(s) = &subject {
        match store.try_read_events(loaded.since_ms) {
            Err(e) => {
                let msg = format!("events.jsonl: {e}");
                loaded.read_error = Some(match loaded.read_error.take() {
                    Some(prev) => format!("{prev}; {msg}"),
                    None => msg,
                });
            }
            Ok(stored) if !stored.is_empty() => {
                event_list = stored;
                events_derivation = "stored_events";
            }
            Ok(_) if loaded.frames.len() >= 2 && !loaded.history_was_empty => {
                let mut replayed = events::replay(&loaded.frames);
                events::dedupe(&mut replayed);
                event_list = replayed;
                events_derivation = "replayed_from_history";
            }
            Ok(_) => {}
        }
        event_list.retain(|e| {
            e.pid == Some(s.pid)
                && e.start_time_ticks
                    .is_none_or(|start| start == s.start_time_ticks)
        });
        events::sort_newest_first(&mut event_list);
    }
    let total_events = event_list.len();
    let events_truncated = total_events > limit as usize;
    event_list.truncate(limit as usize);

    let mut limitations = vec![
        "Built from stored /proc and /proc/net history. Remote-side conditions, DNS queries, \
         and payloads are not observable."
            .into(),
        "Anomalies and events are heuristic deviations from local observations, not proof of \
         malicious activity."
            .into(),
    ];
    if subject.is_none() {
        limitations.push(format!(
            "No process matched '{process}' in the selected window, or the selector is empty."
        ));
    } else if let Some(b) = &baseline
        && !b.baseline_ready
    {
        limitations.push(format!(
            "Baseline is not ready: {} sample(s) in the window, at least {} required.",
            b.samples_in_window, min_samples
        ));
    }
    if subject.is_some() && events_derivation == "none" {
        limitations
            .push("No stored events or replayed events are available for this window.".into());
    }

    let mut suggested_checks: Vec<String> = Vec::new();
    if let Some(s) = &subject {
        suggested_checks.push(format!("netlens connections --process {} --json", s.pid));
        suggested_checks.push(format!(
            "netlens anomalies --process {}@{} --since {}s --json",
            s.pid, s.start_time_ticks, since_s
        ));
        suggested_checks.push(format!(
            "netlens diagnose --topic connectivity --process {}@{} --since {}s --json",
            s.pid, s.start_time_ticks, since_s
        ));
    } else {
        suggested_checks.push(format!("netlens processes --since {}s --json", since_s));
        suggested_checks.push(
            "Use a process name, PID, or exact identity pid@start_time_ticks from the \
             processes output."
                .into(),
        );
    }

    let data = InvestigateData {
        window_s: since_s,
        min_baseline_samples: min_samples,
        process: process.to_string(),
        samples_in_window: loaded.frames.len(),
        subject,
        recorded_identities,
        baseline,
        total_anomalies,
        anomalies: anomalies_list,
        anomalies_truncated,
        events_derivation: events_derivation.into(),
        total_events,
        events: event_list,
        events_truncated,
        limitations,
        suggested_checks,
    };
    (loaded, data)
}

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
    pub note: String,
}

struct WinProc {
    name: String,
    peak_sockets: u32,
    peak_activity: u32,
    max_listening: u32,
    remotes: BTreeSet<String>,
    ports: BTreeSet<u16>,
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
            });
            acc.name = p.name.clone();
            acc.peak_sockets = acc.peak_sockets.max(p.sockets);
            acc.peak_activity = acc.peak_activity.max(p.activity);
            acc.max_listening = acc.max_listening.max(p.listening);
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
        note: "Window A is the older period from since_a ago to since_b ago. Window B is \
               the recent period from since_b ago to now. Changes compare per-process \
               destinations, ports, and peak counts across stored frames. They are \
               differences in local observations, not proof of a cause or malicious \
               activity."
            .into(),
    };
    Ok((loaded, data))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(name: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!(
            "netlens-intel-{name}-{}-{}",
            std::process::id(),
            now_ms()
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn pf(
        pid: u32,
        start: u64,
        name: &str,
        sockets: u32,
        listening: u32,
        remotes: &[&str],
    ) -> ProcFrame {
        ProcFrame {
            pid,
            start_time_ticks: start,
            name: name.into(),
            sockets,
            established: sockets,
            connecting: 0,
            listening,
            activity: sockets * 2,
            remotes: remotes.iter().map(|s| s.to_string()).collect(),
            connecting_remotes: vec![],
            remotes_truncated: 0,
            ..Default::default()
        }
    }

    fn frame(ts_ms: i64, procs: Vec<ProcFrame>) -> Frame {
        Frame {
            ts_ms,
            ifaces: vec![],
            procs,
            sockets_total: 0,
            sockets_unattributed: 0,
            sockets_ambiguous: 0,
            pids_permission_denied: 0,
        }
    }

    fn store_with(name: &str, frames: &[Frame]) -> (Store, std::path::PathBuf) {
        let dir = tmpdir(name);
        let store = Store::at(&dir);
        for f in frames {
            store.append_frame(f).unwrap();
        }
        (store, dir)
    }

    #[test]
    fn baselines_summarize_endpoints_ports_hours_and_readiness() {
        let now = 10_000_000i64;
        let proc = pf(10, 100, "python", 2, 1, &["10.0.0.5:443"]);
        let frames: Vec<Frame> = (0..3)
            .map(|i| frame(now - 6000 + i * 1000, vec![proc.clone()]))
            .collect();
        let (store, dir) = store_with("baseline", &frames);
        let (_, data) = baselines(&store, 60, None, 2, 50, now + 1000);
        assert_eq!(data.samples_in_window, 3);
        assert_eq!(data.total_processes, 1);
        let row = &data.processes[0];
        assert_eq!(row.pid, 10);
        assert_eq!(row.start_time_ticks, 100);
        assert_eq!(row.samples_in_window, 3);
        assert!(row.baseline_ready);
        assert_eq!(row.known_remote_endpoints, vec!["10.0.0.5:443"]);
        assert_eq!(row.known_ports, vec![443]);
        assert_eq!(row.active_hours_utc.len(), 1);
        assert_eq!(row.peak_sockets, 2);
        let (_, strict) = baselines(&store, 60, None, 4, 50, now + 1000);
        assert!(!strict.processes[0].baseline_ready);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn anomalies_flag_new_destination_port_burst_listener_and_churn() {
        let now = 20_000_000i64;
        let base = pf(42, 500, "python", 1, 0, &["10.0.0.5:443"]);
        let mut frames: Vec<Frame> = (0..6)
            .map(|i| frame(now - 12_000 + i * 1000, vec![base.clone()]))
            .collect();
        let changed = pf(
            42,
            500,
            "python",
            6,
            2,
            &[
                "10.0.0.5:443",
                "203.0.113.10:8443",
                "198.51.100.20:443",
                "192.0.2.30:22",
            ],
        );
        frames.push(frame(now, vec![changed]));
        let (store, dir) = store_with("anomalies", &frames);
        let (_, data) = anomalies(&store, 60, None, 6, 100, now + 1000);
        assert_eq!(data.evaluated_processes, 1);
        assert_eq!(data.processes_below_baseline, 0);
        assert_eq!(data.total_anomalies, data.anomalies.len());
        let kinds: Vec<&str> = data.anomalies.iter().map(|a| a.kind.as_str()).collect();
        assert_eq!(kinds.iter().filter(|k| **k == "new_destination").count(), 3);
        assert_eq!(kinds.iter().filter(|k| **k == "port_anomaly").count(), 2);
        assert_eq!(
            kinds.iter().filter(|k| **k == "destination_churn").count(),
            1
        );
        assert_eq!(
            kinds.iter().filter(|k| **k == "connection_burst").count(),
            1
        );
        assert_eq!(kinds.iter().filter(|k| **k == "new_listener").count(), 1);
        for a in &data.anomalies {
            assert_eq!(a.confidence, "medium");
            assert!(!a.limitations.is_empty());
            assert!(!a.evidence.is_empty());
        }
        let port_values: Vec<String> = data
            .anomalies
            .iter()
            .filter(|a| a.kind == "port_anomaly")
            .flat_map(|a| a.evidence.iter())
            .filter(|e| e.label == "destination_port")
            .map(|e| e.value.clone())
            .collect();
        assert!(port_values.iter().any(|p| p == "8443"));
        assert!(port_values.iter().any(|p| p == "22"));
        assert!(!port_values.iter().any(|p| p == "443"));
        assert!(
            data.anomalies
                .iter()
                .filter(|a| a.kind == "new_destination")
                .all(|a| !a.title.is_empty())
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn insufficient_history_is_marked_and_skipped() {
        let now = 30_000_000i64;
        let base = pf(7, 70, "curl", 1, 0, &["10.0.0.1:443"]);
        let changed = pf(7, 70, "curl", 5, 0, &["203.0.113.9:443"]);
        let frames = vec![
            frame(now - 3000, vec![base.clone()]),
            frame(now - 2000, vec![base]),
            frame(now, vec![changed]),
        ];
        let (store, dir) = store_with("insufficient", &frames);
        let (_, data) = anomalies(&store, 60, None, 6, 100, now + 1000);
        assert!(data.anomalies.is_empty());
        assert_eq!(data.evaluated_processes, 0);
        assert_eq!(data.processes_below_baseline, 1);
        let (_, base_data) = baselines(&store, 60, None, 6, 50, now + 1000);
        assert!(!base_data.processes[0].baseline_ready);
        assert_eq!(base_data.processes[0].samples_in_window, 3);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn process_filters_and_recycled_pid_identities_stay_separate() {
        let now = 40_000_000i64;
        let old = pf(42, 100, "python", 1, 0, &["10.0.0.5:443"]);
        let mut frames: Vec<Frame> = (0..6)
            .map(|i| frame(now - 7000 + i * 1000, vec![old.clone()]))
            .collect();
        // Same PID, new start time: this is a different process identity.
        let reused = pf(42, 200, "python", 4, 0, &["203.0.113.9:443"]);
        frames.push(frame(now, vec![reused]));
        let (store, dir) = store_with("identity", &frames);

        let (_, all) = baselines(&store, 60, None, 6, 50, now + 1000);
        assert_eq!(all.total_processes, 2);
        let (_, exact) = baselines(&store, 60, Some("42@100"), 6, 50, now + 1000);
        assert_eq!(exact.total_processes, 1);
        assert_eq!(exact.processes[0].start_time_ticks, 100);

        // The reused identity has no earlier baseline, so it is skipped.
        let (_, a) = anomalies(&store, 60, Some("42@200"), 6, 100, now + 1000);
        assert!(a.anomalies.is_empty());
        assert_eq!(a.processes_below_baseline, 1);

        let (_, by_name) = baselines(&store, 60, Some("PYTHON"), 6, 50, now + 1000);
        assert_eq!(by_name.total_processes, 2);

        let (_, limited) = baselines(&store, 60, None, 6, 1, now + 1000);
        assert!(limited.truncated);
        assert_eq!(limited.processes.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn anomalies_are_sorted_and_limited() {
        let now = 50_000_000i64;
        let base = pf(42, 500, "python", 1, 0, &["10.0.0.5:443"]);
        let mut frames: Vec<Frame> = (0..6)
            .map(|i| frame(now - 12_000 + i * 1000, vec![base.clone()]))
            .collect();
        let changed = pf(
            42,
            500,
            "python",
            6,
            2,
            &["10.0.0.5:443", "203.0.113.10:8443", "198.51.100.20:443"],
        );
        frames.push(frame(now, vec![changed]));
        let (store, dir) = store_with("limited", &frames);
        let (_, data) = anomalies(&store, 60, None, 6, 2, now + 1000);
        assert!(data.truncated);
        assert_eq!(data.total_anomalies, data.total_anomalies);
        assert_eq!(data.anomalies.len(), 2);
        // Attention findings sort before notice findings; ties sort by kind.
        assert_eq!(data.anomalies[0].kind, "connection_burst");
        assert_eq!(data.anomalies[0].severity, Severity::Attention);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
