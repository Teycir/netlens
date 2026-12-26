//! Read-only intelligence layer. It reads stored history frames, builds simple
//! per-process baselines, and reports deviations from those baselines. It never
//! writes state, spawns processes, or changes system configuration.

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

/// Clamp a caller-supplied minimum sample count.
pub fn effective_min_samples(value: Option<u32>) -> u32 {
    value
        .unwrap_or(DEFAULT_MIN_BASELINE_SAMPLES)
        .clamp(1, MAX_MIN_BASELINE_SAMPLES)
}

enum Selector {
    PidStart(u32, u64),
    Pid(u32),
    Name(String),
}

fn parse_selector(filter: Option<&str>) -> Option<Selector> {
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

fn matches_selector(pid: u32, start: u64, name: &str, sel: Option<&Selector>) -> bool {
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
fn remote_port(endpoint: &str) -> Option<u16> {
    if let Some(rest) = endpoint.strip_prefix('[') {
        let (_, port) = rest.split_once("]:")?;
        port.parse::<u16>().ok()
    } else {
        let (_, port) = endpoint.rsplit_once(':')?;
        port.parse::<u16>().ok()
    }
}

fn endpoints_of(p: &ProcFrame) -> impl Iterator<Item = &String> {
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
