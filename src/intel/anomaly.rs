use crate::endpoints::{endpoints_of, remote_port};
use crate::model::*;
use crate::query::{self, Loaded};
use crate::selector::{matches_selector, parse_selector};
use crate::store::Store;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

const MAX_NEW_DESTINATION_ANOMALIES: usize = 8;
const MAX_PORT_ANOMALIES: usize = 8;
const DEFAULT_CHURN_MIN_DESTINATIONS: usize = 3;
const DEFAULT_BURST_MIN_LATEST_SOCKETS: u32 = 4;
const DEFAULT_BURST_FACTOR: f64 = 2.0;
const DEFAULT_BURST_MIN_ABOVE_MAX: u32 = 2;

/// Tunable thresholds for anomaly rules. Defaults match the historical
/// constants; callers may override per query.
#[derive(Clone, Copy, Debug, Serialize)]
pub struct AnomalyThresholds {
    /// Minimum new destinations in the latest sample for `destination_churn`.
    pub churn_min_destinations: usize,
    /// Minimum latest socket count before `connection_burst` is considered.
    pub burst_min_latest_sockets: u32,
    /// Latest sockets must be at least this multiple of the baseline average.
    pub burst_factor: f64,
    /// Latest sockets must exceed the baseline maximum by at least this many.
    pub burst_min_above_max: u32,
}

impl AnomalyThresholds {
    /// Clamp values into sane ranges; non-finite factors fall back to default.
    pub fn clamped(mut self) -> Self {
        self.churn_min_destinations = self.churn_min_destinations.clamp(1, 1024);
        self.burst_min_latest_sockets = self.burst_min_latest_sockets.clamp(1, 1_000_000);
        self.burst_factor = if self.burst_factor.is_finite() {
            self.burst_factor.clamp(1.0, 1000.0)
        } else {
            DEFAULT_BURST_FACTOR
        };
        self.burst_min_above_max = self.burst_min_above_max.min(1_000_000);
        self
    }
}

impl Default for AnomalyThresholds {
    fn default() -> Self {
        Self {
            churn_min_destinations: DEFAULT_CHURN_MIN_DESTINATIONS,
            burst_min_latest_sockets: DEFAULT_BURST_MIN_LATEST_SOCKETS,
            burst_factor: DEFAULT_BURST_FACTOR,
            burst_min_above_max: DEFAULT_BURST_MIN_ABOVE_MAX,
        }
    }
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
    pub thresholds: AnomalyThresholds,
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
    /// Local listen/bind endpoints seen in baseline samples. Empty for
    /// history recorded before listener endpoints were collected.
    listeners: BTreeSet<String>,
    /// Any baseline sample had its remote-endpoint list truncated.
    dest_truncated: bool,
    /// Any baseline sample had its listener list truncated.
    listeners_truncated: bool,
}

/// Confidence tiers for anomaly findings. `"high"` | `"medium"` | `"low"`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Confidence {
    High,
    Medium,
    Low,
}

impl Confidence {
    fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }
}

/// Derive finding confidence from baseline depth, deviation magnitude, and
/// observation completeness. These are heuristic evidence-strength tiers, not
/// calibrated probabilities. Truncation of the list a finding is derived from
/// caps confidence at `low` because its diffs may be unreliable. Otherwise the score
/// is baseline sample tier (0..=2) plus deviation-strength tier (0..=2):
/// 0..=1 low, 2..=3 medium, 4 high.
fn anomaly_confidence(baseline_samples: u32, strength: f64, incomplete: bool) -> Confidence {
    if incomplete {
        return Confidence::Low;
    }
    let sample_tier = if baseline_samples >= 12 {
        2
    } else if baseline_samples >= 6 {
        1
    } else {
        0
    };
    let s = strength.clamp(0.0, 1.0);
    let strength_tier = if s >= 0.66 {
        2
    } else if s >= 0.33 {
        1
    } else {
        0
    };
    match sample_tier + strength_tier {
        0..=1 => Confidence::Low,
        2..=3 => Confidence::Medium,
        _ => Confidence::High,
    }
}

/// Strength of a `destination_churn` deviation: count above the churn
/// threshold, saturating at twice the threshold.
fn churn_strength(count: usize, churn_min: usize) -> f64 {
    (count as f64 / (churn_min.max(1) as f64 * 2.0)).min(1.0)
}

/// Strength of a single-endpoint deviation: grows with the size of the
/// baseline endpoint/port set it deviates from, saturating at 8 known items.
fn novelty_strength(known: usize) -> f64 {
    (known as f64 / 8.0).min(1.0)
}

/// Strength of a `connection_burst`: sockets above twice the baseline maximum
/// saturate at full strength.
fn burst_strength(latest: u32, baseline_max: u32) -> f64 {
    if baseline_max == 0 {
        return 0.0;
    }
    let ratio = f64::from(latest) / f64::from(baseline_max);
    ((ratio - 1.0) / 2.0).clamp(0.0, 1.0)
}

/// Strength of a `new_listener`: one extra listener is weak, three or more
/// is strong.
fn listener_strength(delta: u32) -> f64 {
    if delta >= 3 {
        1.0
    } else if delta == 2 {
        0.66
    } else {
        0.33
    }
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
    confidence: Confidence,
    incomplete_observations: bool,
) -> Anomaly {
    let mut limitations = vec![
        "Derived from /proc socket metadata in the selected history window; payloads \
         and per-process byte counters are not observed."
            .into(),
        "This is a deviation from the local baseline, not proof of malicious activity.".into(),
    ];
    if incomplete_observations {
        limitations.push(
            "Remote-endpoint observations were truncated in this window; destination-based \
             findings may include false positives or miss real changes."
                .into(),
        );
    }
    Anomaly {
        kind: kind.into(),
        severity,
        confidence: confidence.as_str().into(),
        pid: p.pid,
        start_time_ticks: p.start_time_ticks,
        process: p.name.clone(),
        title,
        explanation,
        evidence,
        first_seen: iso_utc_from_ms(first_seen),
        last_seen: iso_utc_from_ms(last_seen),
        limitations,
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
    anomalies_with_thresholds(
        store,
        since_s,
        process,
        min_samples,
        limit,
        now,
        AnomalyThresholds::default(),
    )
}

/// `anomalies` with caller-supplied rule thresholds.
pub fn anomalies_with_thresholds(
    store: &Store,
    since_s: u64,
    process: Option<&str>,
    min_samples: u32,
    limit: u32,
    now: i64,
    thresholds: AnomalyThresholds,
) -> (Loaded, AnomaliesData) {
    let thresholds = thresholds.clamped();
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
                    listening_max: p.service_listening(),
                    remotes: BTreeSet::new(),
                    ports: BTreeSet::new(),
                    listeners: BTreeSet::new(),
                    dest_truncated: false,
                    listeners_truncated: false,
                });
                acc.samples = acc.samples.saturating_add(1);
                acc.first = acc.first.min(frame.ts_ms);
                acc.sockets_sum = acc.sockets_sum.saturating_add(p.sockets as u64);
                acc.sockets_max = acc.sockets_max.max(p.sockets);
                acc.listening_max = acc.listening_max.max(p.service_listening());
                acc.dest_truncated |= p.destinations_incomplete();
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
            // Truncated destination lists make endpoint diffs unreliable.
            let incomplete = p.destinations_incomplete() || acc.dest_truncated;

            let mut new_destinations: Vec<&String> = Vec::new();
            let mut seen_new: BTreeSet<&str> = BTreeSet::new();
            for endpoint in endpoints_of(p) {
                if !acc.remotes.contains(endpoint) && seen_new.insert(endpoint.as_str()) {
                    new_destinations.push(endpoint);
                }
            }
            if new_destinations.len() >= thresholds.churn_min_destinations {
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
                    anomaly_confidence(
                        acc.samples,
                        churn_strength(new_destinations.len(), thresholds.churn_min_destinations),
                        incomplete,
                    ),
                    incomplete,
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
                    anomaly_confidence(
                        acc.samples,
                        novelty_strength(acc.remotes.len()),
                        incomplete,
                    ),
                    incomplete,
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
                        anomaly_confidence(
                            acc.samples,
                            novelty_strength(acc.ports.len()),
                            incomplete,
                        ),
                        incomplete,
                    ));
                }
            }

            let avg_sockets = acc.sockets_sum as f64 / f64::from(acc.samples.max(1));
            if p.sockets >= thresholds.burst_min_latest_sockets
                && p.sockets
                    >= acc
                        .sockets_max
                        .saturating_add(thresholds.burst_min_above_max)
                && f64::from(p.sockets) >= avg_sockets * thresholds.burst_factor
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
                    anomaly_confidence(
                        acc.samples,
                        burst_strength(p.sockets, acc.sockets_max),
                        false,
                    ),
                    false,
                ));
            }

            // Listener endpoints: a port swap that keeps the socket count
            // flat still shows up as a new local endpoint. Endpoint diffs are
            // only trusted when the baseline recorded listener endpoints;
            // older history falls back to the count comparison.
            let baseline_has_listeners = acc.listening_max > 0;
            let endpoint_diff_available = !acc.listeners.is_empty() || !baseline_has_listeners;
            let mut new_listen_endpoints: Vec<&String> = Vec::new();
            if endpoint_diff_available {
                for ep in &p.listeners {
                    if !acc.listeners.contains(ep) {
                        new_listen_endpoints.push(ep);
                    }
                }
            }
            let listening = p.service_listening();
            let count_increased = listening > acc.listening_max && listening > 0;
            if count_increased || !new_listen_endpoints.is_empty() {
                let mut ev = vec![
                    EvidenceItem {
                        label: "latest_listening".into(),
                        value: listening.to_string(),
                    },
                    EvidenceItem {
                        label: "baseline_max_listening".into(),
                        value: acc.listening_max.to_string(),
                    },
                    EvidenceItem {
                        label: "baseline_samples".into(),
                        value: acc.samples.to_string(),
                    },
                ];
                for ep in new_listen_endpoints.iter().take(5) {
                    ev.push(EvidenceItem {
                        label: "new_listen_endpoint".into(),
                        value: (*ep).clone(),
                    });
                }
                let mut limitations = Vec::new();
                if baseline_has_listeners && acc.listeners.is_empty() {
                    limitations.push(
                        "Baseline samples predate listener-endpoint collection; the \
                         comparison used listening counts only."
                            .into(),
                    );
                }
                let listeners_incomplete = p.listeners_incomplete() || acc.listeners_truncated;
                if listeners_incomplete {
                    limitations.push(
                        "Listener-endpoint observations were truncated in this window; \
                         new-endpoint evidence may include false positives or miss real \
                         changes."
                            .into(),
                    );
                }
                let title = if !new_listen_endpoints.is_empty() {
                    format!(
                        "{} opened {} new listening endpoint(s)",
                        p.name,
                        new_listen_endpoints.len()
                    )
                } else {
                    format!("{} now has a new listening socket", p.name)
                };
                out.push(anomaly(
                    "new_listener",
                    Severity::Notice,
                    p,
                    acc.first,
                    latest_ts,
                    title,
                    format!(
                        "{} (pid {}) has {} listening socket(s) in the latest sample; the \
                         earlier {} baseline samples had at most {}.{} New listeners can \
                         be normal when a service starts or restarts.",
                        p.name,
                        p.pid,
                        listening,
                        acc.samples,
                        acc.listening_max,
                        if new_listen_endpoints.is_empty() {
                            String::new()
                        } else {
                            format!(
                                " {} local endpoint(s) were not seen in the baseline.",
                                new_listen_endpoints.len()
                            )
                        }
                    ),
                    ev,
                    anomaly_confidence(
                        acc.samples,
                        listener_strength(
                            (listening.saturating_sub(acc.listening_max))
                                .max(new_listen_endpoints.len() as u32),
                        ),
                        listeners_incomplete,
                    ),
                    false,
                ));
                // Attach listener-specific limitations to the emitted anomaly.
                if let Some(last) = out.last_mut() {
                    last.limitations.extend(limitations);
                }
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
        thresholds,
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
