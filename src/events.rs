//! Lightweight, explainable event detection over compact history frames.
//!
//! Every event carries the observations that produced it. Detection is
//! heuristic and states so; it never labels a peer or process as malicious.

use crate::model::*;
use std::collections::HashMap;

/// Safety bound on events emitted from one frame. Anything beyond it is counted
/// in an `events_suppressed` event.
pub const MAX_EVENTS_PER_FRAME: usize = 256;
/// Shortest gap a connecting streak survives; slower sampling widens it.
const FAILURE_GAP_MS: i64 = 15_000;
/// Consecutive samples with unanswered SYNs required to flag.
const FAILURE_SAMPLES: u32 = 3;
/// Rate floor for a traffic spike (bytes/sec).
const SPIKE_FLOOR_BPS: f64 = 200.0 * 1024.0;
/// Spike = multiplier over the running baseline.
const SPIKE_MULTIPLIER: f64 = 3.0;
/// Minimum samples before the baseline is trusted.
const BASELINE_MIN_SAMPLES: u32 = 4;
/// Cooldown between spike events for the same interface.
const SPIKE_COOLDOWN_MS: i64 = 30_000;
/// Established-connection delta that qualifies as a behaviour change.
const BEHAVIOR_DELTA_MIN: i32 = 3;
/// New remote endpoints in one sample that qualify as a behaviour change.
const NEW_REMOTES_MIN: usize = 3;
/// One page load shifts a browser's connections over several samples. Further
/// changes by the same process within this window are logged as info.
const BEHAVIOR_REPEAT_MS: i64 = 60_000;

#[derive(Default)]
struct FailStreak {
    samples: u32,
    first_ts: i64,
    last_ts: i64,
    emitted: bool,
}

#[derive(Default)]
struct IfaceBaseline {
    ema_bps: f64,
    samples: u32,
    last_ts: i64,
    last_rx: u64,
    last_tx: u64,
    last_spike_ts: i64,
}

/// Streaming detector: feed frames in chronological order.
#[derive(Default)]
pub struct Detector {
    prev: Option<Frame>,
    streaks: HashMap<(Option<u32>, u64, String), FailStreak>,
    ifaces: HashMap<String, IfaceBaseline>,
    interval_ms: u64,
    /// When each process last got a connection-change notice.
    behavior_notices: HashMap<ProcKey, i64>,
}

impl Detector {
    pub fn new() -> Self {
        Self::default()
    }

    /// Detector for samples taken every `interval_ms`.
    pub fn with_interval_ms(interval_ms: u64) -> Self {
        Self {
            interval_ms,
            ..Self::default()
        }
    }

    /// Two and a half intervals tolerates collection time and one late tick.
    fn failure_gap_ms(&self) -> i64 {
        i64::try_from(self.interval_ms)
            .unwrap_or(i64::MAX)
            .saturating_mul(5)
            .saturating_div(2)
            .max(FAILURE_GAP_MS)
    }

    /// Observe one frame and return any notable events for it.
    pub fn observe(&mut self, frame: &Frame) -> Vec<Event> {
        let mut out = Vec::new();

        self.detect_failures(frame, &mut out);
        self.detect_spikes(frame, &mut out);
        if let Some(prev) = self.prev.clone() {
            self.detect_new_activity(&prev, frame, &mut out);
            self.detect_behavior_change(&prev, frame, &mut out);
        }
        self.prev = Some(frame.clone());
        // Most severe first (stable), so a bound never hides the important ones.
        out.sort_by_key(|e| match e.severity {
            Severity::Attention => 0,
            Severity::Notice => 1,
            Severity::Info => 2,
        });
        if out.len() > MAX_EVENTS_PER_FRAME {
            let dropped = out.split_off(MAX_EVENTS_PER_FRAME - 1);
            out.push(suppressed_event(frame.ts_ms, &dropped));
        }
        out
    }

    fn detect_failures(&mut self, frame: &Frame, out: &mut Vec<Event>) {
        let ts = frame.ts_ms;
        let gap = self.failure_gap_ms();
        let mut seen: Vec<(Option<u32>, u64, String, String)> = Vec::new();
        for p in &frame.procs {
            if p.connecting == 0 {
                continue;
            }
            let key_remotes: Vec<String> = if p.connecting_remotes.is_empty() {
                vec!["unknown-remote".to_string()]
            } else {
                p.connecting_remotes.clone()
            };
            for r in key_remotes {
                seen.push((Some(p.pid), p.start_time_ticks, r, p.name.clone()));
            }
        }
        for (pid, start, remote, name) in &seen {
            let k = (*pid, *start, remote.clone());
            let st = self.streaks.entry(k.clone()).or_default();
            if st.last_ts != 0 && ts - st.last_ts <= gap {
                st.samples = st.samples.saturating_add(1);
            } else {
                st.samples = 1;
                st.first_ts = ts;
                st.emitted = false;
            }
            st.last_ts = ts;
            if st.samples >= FAILURE_SAMPLES && !st.emitted {
                st.emitted = true;
                let pname = name.clone();
                out.push(Event {
                    ts_ms: ts,
                    ts: iso_utc_from_ms(ts),
                    kind: "repeated_connection_failure".into(),
                    severity: Severity::Attention,
                    pid: *pid,
                    start_time_ticks: Some(*start),
                    process: Some(pname.clone()),
                    title: format!("{pname} has repeated unanswered connection attempts"),
                    explanation: format!(
                        "Sockets from {pname} toward {remote} stayed in a connecting (SYN) state \
                         across {} consecutive NetLens samples ({}..{}). The kernel had not yet \
                         completed a connection. This is an observation, not a diagnosis: the \
                         remote host may be down, unreachable, slow, or filtering the traffic.",
                        st.samples,
                        iso_utc_from_ms(st.first_ts),
                        iso_utc_from_ms(st.last_ts)
                    ),
                    evidence: vec![
                        EvidenceItem {
                            label: "consecutive_samples_with_connecting_state".into(),
                            value: st.samples.to_string(),
                        },
                        EvidenceItem {
                            label: "remote_endpoint".into(),
                            value: remote.clone(),
                        },
                        EvidenceItem {
                            label: "first_observed".into(),
                            value: iso_utc_from_ms(st.first_ts),
                        },
                        EvidenceItem {
                            label: "last_observed".into(),
                            value: iso_utc_from_ms(st.last_ts),
                        },
                    ],
                    confidence: "medium".into(),
                });
            }
        }
        // Expire streaks that disappeared from view (allows a fresh streak later).
        self.streaks.retain(|k, st| {
            ts - st.last_ts <= gap
                && seen
                    .iter()
                    .any(|(p, s, r, _)| (p, s, r) == (&k.0, &k.1, &k.2))
        });
    }

    fn detect_spikes(&mut self, frame: &Frame, out: &mut Vec<Event>) {
        let ts = frame.ts_ms;
        for iface in &frame.ifaces {
            // Loopback duplicates host-local traffic; keep spike detection on
            // real interfaces, matching the diagnostics rate summary.
            if iface.name == "lo" {
                continue;
            }
            let b = self.ifaces.entry(iface.name.clone()).or_default();
            if b.last_ts == 0 || ts <= b.last_ts {
                b.last_ts = ts;
                b.last_rx = iface.rx_bytes;
                b.last_tx = iface.tx_bytes;
                continue;
            }
            let dt = (ts - b.last_ts) as f64 / 1000.0;
            let rx_bps = iface.rx_bytes.saturating_sub(b.last_rx) as f64 / dt;
            let tx_bps = iface.tx_bytes.saturating_sub(b.last_tx) as f64 / dt;
            let now_bps = rx_bps.max(tx_bps);
            let had_baseline = b.samples >= BASELINE_MIN_SAMPLES;
            let baseline = b.ema_bps.max(1.0);
            if had_baseline
                && now_bps >= SPIKE_FLOOR_BPS
                && now_bps >= baseline * SPIKE_MULTIPLIER
                && (b.last_spike_ts == 0 || ts - b.last_spike_ts >= SPIKE_COOLDOWN_MS)
            {
                b.last_spike_ts = ts;
                out.push(Event {
                    ts_ms: ts,
                    ts: iso_utc_from_ms(ts),
                    kind: "traffic_spike".into(),
                    severity: Severity::Notice,
                    pid: None,
                    start_time_ticks: None,
                    process: None,
                    title: format!("Traffic on {} rose sharply", iface.name),
                    explanation: format!(
                        "Interface {} moved {} while its recent average was {} over {} samples. \
                         Sustained high traffic may be an update, backup, stream, or other \
                         bulk transfer. NetLens attributes this to an interface, not to a \
                         specific process, because per-process byte counters are not read.",
                        iface.name,
                        human_rate(now_bps),
                        human_rate(baseline),
                        b.samples
                    ),
                    evidence: vec![
                        EvidenceItem {
                            label: "interface".into(),
                            value: iface.name.clone(),
                        },
                        EvidenceItem {
                            label: "observed_rx_bytes_per_s".into(),
                            value: format!("{rx_bps:.0}"),
                        },
                        EvidenceItem {
                            label: "observed_tx_bytes_per_s".into(),
                            value: format!("{tx_bps:.0}"),
                        },
                        EvidenceItem {
                            label: "baseline_rx_tx_bytes_per_s".into(),
                            value: format!("{baseline:.0}"),
                        },
                        EvidenceItem {
                            label: "baseline_samples".into(),
                            value: b.samples.to_string(),
                        },
                    ],
                    confidence: "low".into(),
                });
            }
            // Update baseline after the comparison.
            b.samples = b.samples.saturating_add(1);
            let alpha = 0.2;
            b.ema_bps = if b.samples == 1 {
                now_bps
            } else {
                alpha * now_bps + (1.0 - alpha) * b.ema_bps
            };
            b.last_ts = ts;
            b.last_rx = iface.rx_bytes;
            b.last_tx = iface.tx_bytes;
        }
    }

    fn detect_new_activity(&mut self, prev: &Frame, cur: &Frame, out: &mut Vec<Event>) {
        let prev_active: HashMap<ProcKey, &ProcFrame> = prev
            .procs
            .iter()
            .filter(|p| p.sockets > 0)
            .map(|p| (p.key(), p))
            .collect();
        for p in cur.procs.iter().filter(|p| p.sockets > 0) {
            if prev_active.contains_key(&p.key()) {
                continue;
            }
            out.push(Event {
                ts_ms: cur.ts_ms,
                ts: iso_utc_from_ms(cur.ts_ms),
                kind: "process_started_network_activity".into(),
                severity: Severity::Info,
                pid: Some(p.pid),
                start_time_ticks: Some(p.start_time_ticks),
                process: Some(p.name.clone()),
                title: format!("{} began network activity", p.name),
                explanation: format!(
                    "{} (pid {}) now owns {} socket(s) with {} established and {} connecting. \
                     It did not own a socket in the previous NetLens sample.",
                    p.name, p.pid, p.sockets, p.established, p.connecting
                ),
                evidence: vec![
                    EvidenceItem {
                        label: "pid".into(),
                        value: p.pid.to_string(),
                    },
                    EvidenceItem {
                        label: "sockets".into(),
                        value: p.sockets.to_string(),
                    },
                    EvidenceItem {
                        label: "established".into(),
                        value: p.established.to_string(),
                    },
                    EvidenceItem {
                        label: "remote_endpoint_count".into(),
                        value: p.remotes.len().to_string(),
                    },
                ],
                confidence: "medium".into(),
            });
        }
    }

    fn detect_behavior_change(&mut self, prev: &Frame, cur: &Frame, out: &mut Vec<Event>) {
        let prev_map: HashMap<ProcKey, &ProcFrame> =
            prev.procs.iter().map(|p| (p.key(), p)).collect();
        // Also drops entries from before a backwards clock step.
        self.behavior_notices
            .retain(|_, at| (0..BEHAVIOR_REPEAT_MS).contains(&cur.ts_ms.saturating_sub(*at)));
        for p in &cur.procs {
            let Some(old) = prev_map.get(&p.key()) else {
                continue;
            };
            let delta = p.established as i32 - old.established as i32;
            let base = old.established.max(1) as i32;
            let relative_big = delta.abs() * 2 >= base;
            let new_remotes: Vec<&String> = p
                .remotes
                .iter()
                .filter(|r| !old.remotes.contains(r))
                .collect();
            let significant_delta = delta.abs() >= BEHAVIOR_DELTA_MIN && relative_big;
            let many_new = new_remotes.len() >= NEW_REMOTES_MIN;
            if !significant_delta && !many_new {
                continue;
            }
            let mut sample: Vec<&str> = new_remotes.iter().map(|r| r.as_str()).collect();
            sample.sort_unstable();
            sample.truncate(3);
            let repeat = self.behavior_notices.contains_key(&p.key());
            let severity = if repeat {
                Severity::Info
            } else {
                self.behavior_notices.insert(p.key(), cur.ts_ms);
                Severity::Notice
            };
            out.push(Event {
                ts_ms: cur.ts_ms,
                ts: iso_utc_from_ms(cur.ts_ms),
                kind: "connection_behavior_change".into(),
                severity,
                pid: Some(p.pid),
                start_time_ticks: Some(p.start_time_ticks),
                process: Some(p.name.clone()),
                title: format!("{} changed its connection pattern", p.name),
                explanation: format!(
                    "{} (pid {}) went from {} to {} established connection(s) and has {} new \
                     remote endpoint(s) compared with the previous sample. A change like this \
                     often follows a page load, sync, or update; NetLens reports the change \
                     without inferring intent.",
                    p.name,
                    p.pid,
                    old.established,
                    p.established,
                    new_remotes.len()
                ),
                evidence: vec![
                    EvidenceItem {
                        label: "established_before".into(),
                        value: old.established.to_string(),
                    },
                    EvidenceItem {
                        label: "established_after".into(),
                        value: p.established.to_string(),
                    },
                    EvidenceItem {
                        label: "new_remote_endpoint_count".into(),
                        value: new_remotes.len().to_string(),
                    },
                    EvidenceItem {
                        label: "new_remote_endpoints_sample".into(),
                        value: if sample.is_empty() {
                            "none".into()
                        } else {
                            sample.join(", ")
                        },
                    },
                ],
                confidence: if significant_delta && many_new {
                    "medium".into()
                } else {
                    "low".into()
                },
            });
        }
    }
}

/// Replay frames through a fresh detector; used for read-only `events` queries
/// when persisted events are unavailable.
pub fn replay(frames: &[Frame]) -> Vec<Event> {
    // History does not record the interval, so use the median spacing.
    let mut spacing: Vec<i64> = frames
        .windows(2)
        .map(|w| w[1].ts_ms.saturating_sub(w[0].ts_ms))
        .filter(|d| *d > 0)
        .collect();
    spacing.sort_unstable();
    let typical = spacing.get(spacing.len() / 2).copied().unwrap_or(0);
    let mut det = Detector::with_interval_ms(typical.unsigned_abs());
    let mut out = Vec::new();
    for f in frames {
        out.extend(det.observe(f));
    }
    out
}

fn suppressed_event(ts: i64, dropped: &[Event]) -> Event {
    let mut kinds: std::collections::BTreeMap<&str, usize> = Default::default();
    for e in dropped {
        *kinds.entry(e.kind.as_str()).or_default() += 1;
    }
    Event {
        ts_ms: ts,
        ts: iso_utc_from_ms(ts),
        kind: "events_suppressed".into(),
        severity: Severity::Notice,
        pid: None,
        start_time_ticks: None,
        process: None,
        title: format!("{} events were not recorded individually", dropped.len()),
        explanation: format!(
            "One sample produced more than {MAX_EVENTS_PER_FRAME} events. The least severe \
             ones were left out; the counts by kind are listed as evidence."
        ),
        evidence: kinds
            .into_iter()
            .map(|(kind, n)| EvidenceItem {
                label: kind.to_string(),
                value: n.to_string(),
            })
            .collect(),
        confidence: "high".into(),
    }
}

/// Deterministic sort key for event listings (newest first).
pub fn sort_newest_first(events: &mut [Event]) {
    events.sort_by(|a, b| b.ts_ms.cmp(&a.ts_ms).then(a.kind.cmp(&b.kind)));
}

/// Deduplicate events that replay/re-read produced twice (same timestamp,
/// kind, PID, start time, title and evidence). Start time keeps recycled PIDs
/// distinct; evidence keeps different endpoints of one process distinct.
pub fn dedupe(events: &mut Vec<Event>) {
    let mut seen = std::collections::HashSet::new();
    events.retain(|e| {
        seen.insert((
            e.ts_ms,
            e.kind.clone(),
            e.pid,
            e.start_time_ticks,
            e.title.clone(),
            e.evidence
                .iter()
                .map(|i| (i.label.clone(), i.value.clone()))
                .collect::<Vec<_>>(),
        ))
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collect::activity_score;

    fn proc(pid: u32, name: &str, est: u32, conn: u32) -> ProcFrame {
        ProcFrame {
            pid,
            start_time_ticks: pid as u64 * 10,
            name: name.into(),
            sockets: est + conn,
            established: est,
            connecting: conn,
            listening: 0,
            activity: activity_score(est, conn, 0),
            remotes: vec![],
            connecting_remotes: if conn > 0 {
                vec!["10.0.0.1:443".into()]
            } else {
                vec![]
            },
            remotes_truncated: 0,
            connecting_remotes_truncated: 0,
            listeners_truncated: 0,
            ..Default::default()
        }
    }

    fn frame(ts: i64, procs: Vec<ProcFrame>) -> Frame {
        Frame {
            ts_ms: ts,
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
    fn repeated_failure_requires_three_samples_and_explains() {
        let mut d = Detector::new();
        assert!(
            d.observe(&frame(1000, vec![proc(7, "curl", 0, 1)]))
                .is_empty()
        );
        assert!(
            d.observe(&frame(2000, vec![proc(7, "curl", 0, 1)]))
                .is_empty()
        );
        let evs = d.observe(&frame(3000, vec![proc(7, "curl", 0, 1)]));
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].kind, "repeated_connection_failure");
        assert_eq!(evs[0].severity, Severity::Attention);
        assert!(evs[0].evidence.iter().any(|e| e.value == "10.0.0.1:443"));
        assert!(!evs[0].explanation.contains("malicious"));
        // No duplicate emission for the same streak.
        assert!(
            d.observe(&frame(4000, vec![proc(7, "curl", 0, 1)]))
                .is_empty()
        );
    }

    #[test]
    fn new_process_activity_emitted_only_after_baseline_frame() {
        let mut d = Detector::new();
        assert!(d.observe(&frame(1000, vec![])).is_empty());
        let evs = d.observe(&frame(2000, vec![proc(9, "firefox", 2, 0)]));
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].kind, "process_started_network_activity");
    }

    #[test]
    fn behavior_change_detected_on_large_delta() {
        let mut d = Detector::new();
        d.observe(&frame(1000, vec![proc(9, "sync", 1, 0)]));
        let evs = d.observe(&frame(2000, vec![proc(9, "sync", 6, 0)]));
        assert!(evs.iter().any(|e| e.kind == "connection_behavior_change"));
    }

    #[test]
    fn traffic_spike_needs_baseline_and_floor() {
        let mut d = Detector::new();
        let mk = |ts: i64, rx: u64| Frame {
            ts_ms: ts,
            ifaces: vec![IfaceSample {
                name: "eth0".into(),
                rx_bytes: rx,
                tx_bytes: 0,
            }],
            procs: vec![],
            sockets_total: 0,
            sockets_unattributed: 0,
            sockets_ambiguous: 0,
            pids_permission_denied: 0,
            pids_truncated: false,
        };
        // 4 calm samples at 10 KiB/s each.
        for i in 0..5i64 {
            let evs = d.observe(&mk(1000 + i * 1000, (i as u64) * 1024 * 10));
            assert!(evs.is_empty());
        }
        // Jump to 2 MiB over 1 second.
        let evs = d.observe(&mk(6000, 5 * 1024 * 10 + 2 * 1024 * 1024));
        assert!(evs.iter().any(|e| e.kind == "traffic_spike"));
    }

    #[test]
    fn failure_streak_resets_after_gap() {
        let mut d = Detector::new();
        assert!(
            d.observe(&frame(1000, vec![proc(7, "curl", 0, 1)]))
                .is_empty()
        );
        // 20s > FAILURE_GAP_MS resets the streak to 1.
        assert!(
            d.observe(&frame(21_000, vec![proc(7, "curl", 0, 1)]))
                .is_empty()
        );
        assert!(
            d.observe(&frame(22_000, vec![proc(7, "curl", 0, 1)]))
                .is_empty()
        );
        let evs = d.observe(&frame(23_000, vec![proc(7, "curl", 0, 1)]));
        assert!(evs.iter().any(|e| e.kind == "repeated_connection_failure"));
    }

    #[test]
    fn spike_cooldown_suppresses_second_spike_within_window() {
        let mut d = Detector::new();
        let mk = |ts: i64, rx: u64| Frame {
            ts_ms: ts,
            ifaces: vec![IfaceSample {
                name: "eth0".into(),
                rx_bytes: rx,
                tx_bytes: 0,
            }],
            procs: vec![],
            sockets_total: 0,
            sockets_unattributed: 0,
            sockets_ambiguous: 0,
            pids_permission_denied: 0,
            pids_truncated: false,
        };
        let step = 1024 * 10;
        for i in 0..5i64 {
            assert!(
                d.observe(&mk(1000 + i * 1000, (i as u64) * step))
                    .is_empty()
            );
        }
        // First spike at t=6000.
        let mut rx = 5 * step;
        let evs = d.observe(&mk(6000, rx + 2 * 1024 * 1024));
        assert!(evs.iter().any(|e| e.kind == "traffic_spike"));
        rx += 2 * 1024 * 1024;
        // Calm frames let the EMA decay; t=30000 is inside the 30s cooldown.
        for i in 1..=16i64 {
            rx += step;
            let _ = d.observe(&mk(6000 + i * 1000, rx));
        }
        let at_cooldown = d.observe(&mk(30_000, rx + 40 * 1024 * 1024));
        assert!(!at_cooldown.iter().any(|e| e.kind == "traffic_spike"));
        rx += 40 * 1024 * 1024;
        // After the cooldown expires a new jump is reported again.
        let evs = d.observe(&mk(36_000, rx + 40 * 1024 * 1024));
        assert!(evs.iter().any(|e| e.kind == "traffic_spike"));
    }

    #[test]
    fn replay_dedupes_and_sorts_newest_first() {
        let frames: Vec<Frame> = (0..5)
            .map(|i| frame(1000 + i * 1000, vec![proc(7, "curl", 0, 1)]))
            .collect();
        let mut evs = replay(&frames);
        assert!(evs.iter().any(|e| e.kind == "repeated_connection_failure"));
        let before = evs.len();
        events_dedupe(&mut evs);
        assert_eq!(evs.len(), before);
        sort_newest_first(&mut evs);
        assert!(evs.windows(2).all(|w| w[0].ts_ms >= w[1].ts_ms));
    }

    fn events_dedupe(events: &mut Vec<Event>) {
        dedupe(events);
    }
    #[test]
    fn dedupe_keeps_recycled_pid_events_distinct() {
        let make = |start_time_ticks| Event {
            ts_ms: 1000,
            ts: "1970-01-01T00:00:01Z".into(),
            kind: "process_started_network_activity".into(),
            severity: Severity::Info,
            pid: Some(7),
            start_time_ticks: Some(start_time_ticks),
            process: Some("curl".into()),
            title: "curl started network activity".into(),
            explanation: "x".into(),
            evidence: vec![],
            confidence: "medium".into(),
        };
        let mut events = vec![make(100), make(200)];
        dedupe(&mut events);
        assert_eq!(events.len(), 2);
    }

    #[test]
    fn recycled_pid_with_new_start_time_is_new_activity() {
        let mut d = Detector::new();
        let mut old = proc(7, "curl", 1, 0);
        old.start_time_ticks = 100;
        assert!(d.observe(&frame(1000, vec![old])).is_empty());
        let mut new = proc(7, "curl", 1, 0);
        new.start_time_ticks = 200;
        let evs = d.observe(&frame(2000, vec![new]));
        let ev = evs
            .iter()
            .find(|e| e.kind == "process_started_network_activity")
            .unwrap();
        assert_eq!(ev.pid, Some(7));
        assert_eq!(ev.start_time_ticks, Some(200));
    }

    #[test]
    fn loopback_traffic_does_not_raise_interface_spike() {
        let mut d = Detector::new();
        let mut prev = frame(1000, vec![]);
        prev.ifaces = vec![IfaceSample {
            name: "lo".into(),
            rx_bytes: 0,
            tx_bytes: 0,
        }];
        d.observe(&prev);
        for i in 1..8 {
            let mut f = frame(1000 + i * 1000, vec![]);
            let bytes = if i == 6 {
                100 + (i as u64) * 50_000_000
            } else {
                100
            };
            f.ifaces = vec![IfaceSample {
                name: "lo".into(),
                rx_bytes: bytes,
                tx_bytes: 0,
            }];
            let evs = d.observe(&f);
            assert!(
                evs.iter().all(|e| e.kind != "traffic_spike"),
                "loopback produced a spike"
            );
        }
    }

    fn failing(targets: usize) -> ProcFrame {
        let mut p = proc(7, "curl", 0, targets as u32);
        p.connecting_remotes = (0..targets).map(|i| format!("10.0.0.{i}:443")).collect();
        p
    }

    #[test]
    fn every_failing_endpoint_survives_detection_and_dedupe() {
        let frames: Vec<Frame> = (1..=3)
            .map(|i| frame(i * 1000, vec![failing(20)]))
            .collect();
        let mut evs = replay(&frames);
        dedupe(&mut evs);
        assert_eq!(evs.len(), 20);
    }

    #[test]
    fn overflow_is_counted_not_silently_dropped() {
        let targets = MAX_EVENTS_PER_FRAME + 10;
        let mut d = Detector::new();
        d.observe(&frame(1000, vec![failing(targets)]));
        d.observe(&frame(2000, vec![failing(targets)]));
        let evs = d.observe(&frame(3000, vec![failing(targets)]));
        assert_eq!(evs.len(), MAX_EVENTS_PER_FRAME);
        let last = evs.last().unwrap();
        assert_eq!(last.kind, "events_suppressed");
        assert_eq!(last.evidence[0].value, "11");
    }

    #[test]
    fn slow_sampling_still_detects_repeated_failures() {
        let frames: Vec<Frame> = (1..=3)
            .map(|i| frame(i * 60_000, vec![proc(7, "curl", 0, 1)]))
            .collect();
        assert_eq!(replay(&frames).len(), 1);
        let mut live = Detector::with_interval_ms(60_000);
        let evs: Vec<Event> = frames.iter().flat_map(|f| live.observe(f)).collect();
        assert_eq!(evs.len(), 1);
    }

    #[test]
    fn new_remote_sample_lists_only_new_endpoints() {
        let mut before = proc(9, "sync", 3, 0);
        before.remotes = vec![
            "10.0.0.1:1".into(),
            "10.0.0.2:1".into(),
            "10.0.0.3:1".into(),
        ];
        let mut after = before.clone();
        after.remotes.extend([
            "10.9.0.3:1".into(),
            "10.9.0.1:1".into(),
            "10.9.0.2:1".into(),
        ]);
        let mut d = Detector::new();
        d.observe(&frame(1000, vec![before]));
        let evs = d.observe(&frame(2000, vec![after]));
        let sample = evs[0]
            .evidence
            .iter()
            .find(|e| e.label == "new_remote_endpoints_sample")
            .unwrap();
        assert_eq!(sample.value, "10.9.0.1:1, 10.9.0.2:1, 10.9.0.3:1");
    }
}
