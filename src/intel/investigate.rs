use super::{Anomaly, ProcessBaseline, anomalies, baselines};
use crate::events;
use crate::model::*;
use crate::query::{self, Loaded};
use crate::selector::{matches_selector, parse_selector};
use crate::store::Store;
use serde::Serialize;
use std::collections::BTreeMap;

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

    let mut hidden = 0;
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
        hidden = adata.suppressed_expected;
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
    if hidden > 0 {
        limitations.push(format!(
            "{hidden} finding(s) hidden because they are marked as expected."
        ));
    }
    if subject.is_none() {
        limitations.push(format!(
            "No process matched '{process}' in the selected window, or the selector is empty."
        ));
    } else if let Some(b) = &baseline
        && !b.baseline_ready
    {
        limitations.push(format!(
            "Baseline is not ready: {} earlier sample(s) in the window, at least {} required.",
            b.earlier_samples_in_window, min_samples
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
