//! Historical incident reconstruction: a bounded, evidence-bearing timeline of
//! what stored history observed for one process selector or the whole window.
//! Read-only; every entry cites the sample it came from.

use crate::endpoints::endpoints_of;
use crate::model::*;
use crate::query::{self, Loaded};
use crate::selector::{matches_selector, parse_selector};
use crate::store::Store;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

/// Maximum timeline entries returned per query.
pub const MAX_TIMELINE_ENTRIES: u32 = 500;
/// Maximum new-destination entries emitted per identity.
const MAX_DEST_ENTRIES_PER_IDENTITY: usize = 16;
/// Maximum identity-change fields tracked per identity.
const MAX_IDENTITY_CHANGES_PER_IDENTITY: usize = 32;

/// One observed moment in a process or window timeline.
#[derive(Clone, Debug, Serialize)]
pub struct TimelineEntry {
    pub ts_ms: i64,
    pub ts: String,
    /// `process_observed` | `process_last_seen` | `new_destination` |
    /// `listener_increase` | `identity_change`
    pub category: String,
    pub pid: u32,
    pub start_time_ticks: u64,
    pub process: String,
    pub title: String,
    pub detail: String,
    pub evidence: Vec<EvidenceItem>,
    /// `"high"` for direct observations, `"low"` when endpoint observations
    /// were truncated and the entry may be unreliable.
    pub confidence: String,
    pub limitations: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct TimelineData {
    pub window_s: u64,
    pub process: Option<String>,
    pub samples_in_window: usize,
    pub identities_tracked: usize,
    pub total_entries: usize,
    pub entries: Vec<TimelineEntry>,
    pub truncated: bool,
    pub note: String,
}

#[derive(Default)]
struct TAcc {
    name: String,
    samples: u32,
    first: i64,
    last: i64,
    in_latest: bool,
    seen_endpoints: BTreeSet<String>,
    dest_entries: usize,
    prev_listening: u32,
    /// (field, value) signature of the last observed deep attribution.
    deep: Vec<(String, String)>,
    changes: usize,
    dest_truncated: bool,
}

fn deep_signature(p: &ProcFrame) -> Vec<(String, String)> {
    let mut v = Vec::new();
    let mut push = |field: &str, val: Option<String>| {
        if let Some(s) = val {
            v.push((field.to_string(), s));
        }
    };
    push("ppid", p.ppid.map(|n| n.to_string()));
    push("uid", p.uid.map(|n| n.to_string()));
    push("user", p.user.clone());
    push("exe", p.exe.clone());
    push("exe_hash", p.exe_hash.clone());
    push("net_ns", p.net_ns.clone());
    push("container_id", p.container_id.clone());
    v
}

fn entry(
    category: &str,
    p: &ProcFrame,
    ts_ms: i64,
    title: String,
    detail: String,
    evidence: Vec<EvidenceItem>,
    low_confidence: bool,
) -> TimelineEntry {
    let mut limitations = vec![
        "Entries are reconstructed from stored /proc metadata samples, not packet captures.".into(),
    ];
    if low_confidence {
        limitations.push(
            "Remote-endpoint observations were truncated for this identity; destination \
             entries may be incomplete or include false positives."
                .into(),
        );
    }
    TimelineEntry {
        ts_ms,
        ts: iso_utc_from_ms(ts_ms),
        category: category.into(),
        pid: p.pid,
        start_time_ticks: p.start_time_ticks,
        process: p.name.clone(),
        title,
        detail,
        evidence,
        confidence: if low_confidence { "low" } else { "high" }.into(),
        limitations,
    }
}

/// Build a bounded timeline of observed process activity in the window.
pub fn timeline(
    store: &Store,
    since_s: u64,
    process: Option<&str>,
    limit: u32,
    now: i64,
) -> (Loaded, TimelineData) {
    let loaded = query::load(store, since_s, now, true);
    let selector = parse_selector(process);
    let limit = limit.clamp(1, MAX_TIMELINE_ENTRIES);

    let mut map: BTreeMap<ProcKey, TAcc> = BTreeMap::new();
    let mut entries: Vec<TimelineEntry> = Vec::new();
    let latest_keys: BTreeSet<ProcKey> = loaded
        .frames
        .last()
        .map(|f| f.procs.iter().map(|p| p.key()).collect())
        .unwrap_or_default();

    for frame in &loaded.frames {
        for p in &frame.procs {
            if !matches_selector(p.pid, p.start_time_ticks, &p.name, selector.as_ref()) {
                continue;
            }
            let key = p.key();
            let acc = map.entry(key).or_default();
            if acc.samples == 0 {
                acc.first = frame.ts_ms;
                acc.prev_listening = p.service_listening();
                // First sample seeds endpoint and deep-field baselines without
                // emitting entries; only later changes are timeline events.
                acc.seen_endpoints = endpoints_of(p).cloned().collect::<BTreeSet<_>>();
                acc.deep = deep_signature(p);
                acc.dest_truncated = p.destinations_incomplete();
                entries.push(entry(
                    "process_observed",
                    p,
                    frame.ts_ms,
                    format!("{} first observed in window", p.name),
                    format!(
                        "Process identity {}@{} appeared in the stored history at this sample.",
                        p.pid, p.start_time_ticks
                    ),
                    vec![
                        EvidenceItem {
                            label: "pid".into(),
                            value: p.pid.to_string(),
                        },
                        EvidenceItem {
                            label: "start_time_ticks".into(),
                            value: p.start_time_ticks.to_string(),
                        },
                        EvidenceItem {
                            label: "sockets".into(),
                            value: p.sockets.to_string(),
                        },
                    ],
                    false,
                ));
            } else {
                acc.last = frame.ts_ms;
                // New destinations since the previous samples.
                let low = p.destinations_incomplete() || acc.dest_truncated;
                for ep in endpoints_of(p) {
                    if acc.seen_endpoints.insert(ep.clone())
                        && acc.dest_entries < MAX_DEST_ENTRIES_PER_IDENTITY
                    {
                        acc.dest_entries += 1;
                        entries.push(entry(
                            "new_destination",
                            p,
                            frame.ts_ms,
                            format!("{} contacted a new remote endpoint", p.name),
                            format!(
                                "{} was not seen for this identity in earlier samples of the \
                                 window. A new destination is an observation, not a verdict.",
                                ep
                            ),
                            vec![
                                EvidenceItem {
                                    label: "remote_endpoint".into(),
                                    value: ep.clone(),
                                },
                                EvidenceItem {
                                    label: "samples_seen".into(),
                                    value: acc.samples.to_string(),
                                },
                            ],
                            low,
                        ));
                    }
                }
                // Listening-socket count increases.
                if p.service_listening() > acc.prev_listening {
                    entries.push(entry(
                        "listener_increase",
                        p,
                        frame.ts_ms,
                        format!(
                            "{} listening sockets increased to {}",
                            p.name,
                            p.service_listening()
                        ),
                        format!(
                            "Listening socket count rose from {} to {} for this identity.",
                            acc.prev_listening, p.listening
                        ),
                        vec![
                            EvidenceItem {
                                label: "listening_before".into(),
                                value: acc.prev_listening.to_string(),
                            },
                            EvidenceItem {
                                label: "listening_after".into(),
                                value: p.service_listening().to_string(),
                            },
                        ],
                        false,
                    ));
                }
                acc.prev_listening = p.service_listening();
                // Deep-attribution identity changes.
                let sig = deep_signature(p);
                let mut changes: Vec<(String, String, String)> = Vec::new();
                for (field, new) in &sig {
                    let old = acc
                        .deep
                        .iter()
                        .find(|(f, _)| f == field)
                        .map(|(_, v)| v.clone());
                    match old {
                        Some(o) if o != *new => changes.push((field.clone(), o, new.clone())),
                        None => changes.push((field.clone(), "<absent>".into(), new.clone())),
                        _ => {}
                    }
                }
                for (field, _) in &acc.deep {
                    if !sig.iter().any(|(f, _)| f == field)
                        && acc.changes + changes.len() < MAX_IDENTITY_CHANGES_PER_IDENTITY
                    {
                        changes.push((
                            field.clone(),
                            acc.deep
                                .iter()
                                .find(|(f, _)| f == field)
                                .map(|(_, v)| v.clone())
                                .unwrap_or_default(),
                            "<absent>".into(),
                        ));
                    }
                }
                for (field, from, to) in changes
                    .into_iter()
                    .take(MAX_IDENTITY_CHANGES_PER_IDENTITY.saturating_sub(acc.changes))
                {
                    acc.changes += 1;
                    entries.push(entry(
                        "identity_change",
                        p,
                        frame.ts_ms,
                        format!("{} identity field {} changed", p.name, field),
                        format!("Observed {field} change for this process identity."),
                        vec![
                            EvidenceItem {
                                label: "field".into(),
                                value: field,
                            },
                            EvidenceItem {
                                label: "from".into(),
                                value: from,
                            },
                            EvidenceItem {
                                label: "to".into(),
                                value: to,
                            },
                        ],
                        false,
                    ));
                }
                acc.deep = sig;
                acc.dest_truncated |= p.destinations_incomplete();
            }
            acc.name = p.name.clone();
            acc.samples = acc.samples.saturating_add(1);
            acc.last = acc.last.max(frame.ts_ms);
            acc.in_latest = latest_keys.contains(&key);
        }
    }

    // Identities absent from the newest sample get a closing observation.
    for (key, acc) in &map {
        if acc.samples > 1 && !acc.in_latest {
            // Reconstruct a minimal ProcFrame for the entry metadata.
            let pseudo = ProcFrame {
                pid: key.pid,
                start_time_ticks: key.start_time_ticks,
                name: acc.name.clone(),
                ..Default::default()
            };
            entries.push(entry(
                "process_last_seen",
                &pseudo,
                acc.last,
                format!("{} last seen in window", acc.name),
                "This identity was not present in the newest stored sample; it may have \
                 exited or become unobservable."
                    .into(),
                vec![
                    EvidenceItem {
                        label: "pid".into(),
                        value: key.pid.to_string(),
                    },
                    EvidenceItem {
                        label: "samples_in_window".into(),
                        value: acc.samples.to_string(),
                    },
                ],
                false,
            ));
        }
    }

    entries.sort_by(|a, b| {
        a.ts_ms
            .cmp(&b.ts_ms)
            .then(a.pid.cmp(&b.pid))
            .then(a.start_time_ticks.cmp(&b.start_time_ticks))
            .then(a.category.cmp(&b.category))
    });
    let total = entries.len();
    let truncated = total > limit as usize;
    entries.truncate(limit as usize);
    let identities = map.len();
    let data = TimelineData {
        window_s: since_s,
        process: process.map(str::to_string),
        samples_in_window: loaded.frames.len(),
        identities_tracked: identities,
        total_entries: total,
        entries,
        truncated,
        note: "Timeline entries are reconstructed from stored /proc metadata samples. \
               First samples seed baselines without emitting events; only observed \
               changes appear. Entries describe local observations, not causes or \
               intent."
            .into(),
    };
    (loaded, data)
}
