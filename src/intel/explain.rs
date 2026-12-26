use super::{ProcessSubject, investigate};
use crate::model::*;
use crate::query::Loaded;
use crate::store::Store;
use serde::Serialize;

/// One plain-language finding derived from an anomaly or an event.
#[derive(Clone, Debug, Serialize)]
pub struct ExplainFinding {
    /// `"anomaly"` or `"event"`.
    pub source: String,
    pub kind: String,
    pub severity: Severity,
    pub confidence: String,
    pub observed_at: Option<String>,
    pub summary: String,
    pub evidence: Vec<EvidenceItem>,
    pub limitations: Vec<String>,
}

/// Plain-language evidence summary for one process identity.
#[derive(Clone, Debug, Serialize)]
pub struct ExplainData {
    pub window_s: u64,
    pub min_baseline_samples: u32,
    pub process: String,
    pub samples_in_window: usize,
    pub subject: Option<ProcessSubject>,
    pub recorded_identities: Vec<ProcessSubject>,
    pub summary: String,
    pub facts: Vec<String>,
    pub findings: Vec<ExplainFinding>,
    pub findings_truncated: bool,
    pub limitations: Vec<String>,
    pub suggested_checks: Vec<String>,
}

/// Build a plain-language evidence summary for one process selector. The
/// wording restates observed facts and limits; it never claims a cause or
/// malicious intent.
pub fn explain(
    store: &Store,
    since_s: u64,
    process: &str,
    min_samples: u32,
    limit: u32,
    now: i64,
) -> (Loaded, ExplainData) {
    let (loaded, inv) = investigate(store, since_s, process, min_samples, limit, now);

    let summary = if let Some(s) = &inv.subject {
        format!(
            "{} (pid {}, start {}) was observed in {} sample(s) over the last {}s. {} anomaly \
             finding(s) and {} event(s) matched this identity. These are observations from local \
             /proc metadata, not proof of malicious activity or a confirmed cause.",
            s.name,
            s.pid,
            s.start_time_ticks,
            inv.samples_in_window,
            since_s,
            inv.total_anomalies,
            inv.total_events
        )
    } else {
        format!(
            "No process matched '{}' in the last {}s ({} sample(s)). No baseline or process \
             findings are available. Use a process name, PID, or exact identity \
             pid@start_time_ticks from `netlens processes --since {}s --json`.",
            inv.process, since_s, inv.samples_in_window, since_s
        )
    };

    let mut facts: Vec<String> = Vec::new();
    if inv.recorded_identities.len() > 1 {
        let ids = inv
            .recorded_identities
            .iter()
            .map(|s| format!("{}@{} ({})", s.pid, s.start_time_ticks, s.name))
            .collect::<Vec<_>>()
            .join(", ");
        facts.push(format!(
            "Multiple identities matched this selector in the window: {ids}."
        ));
    } else if let Some(s) = &inv.subject {
        facts.push(format!(
            "Subject identity: {} (pid {}, start_time_ticks {}).",
            s.name, s.pid, s.start_time_ticks
        ));
    }
    if let Some(b) = &inv.baseline {
        facts.push(format!(
            "Baseline: {} sample(s), ready={}, latest sockets {}, peak sockets {}, latest \
             activity {}, peak activity {}, known ports {}, known endpoints {}{}.",
            b.samples_in_window,
            b.baseline_ready,
            b.latest_sockets,
            b.peak_sockets,
            b.latest_activity,
            b.peak_activity,
            b.known_ports.len(),
            b.known_remote_endpoints.len(),
            if b.remote_endpoints_truncated {
                " (truncated)"
            } else {
                ""
            }
        ));
    } else if inv.subject.is_some() {
        facts.push("Baseline: no baseline row was available for this identity.".into());
    }
    facts.push(format!(
        "Observed findings: {} anomaly finding(s) and {} event(s) (event source: {}).",
        inv.total_anomalies, inv.total_events, inv.events_derivation
    ));
    if inv.anomalies_truncated || inv.events_truncated {
        facts.push("Some findings were truncated by the requested limit.".into());
    }

    let mut findings: Vec<ExplainFinding> = Vec::new();
    for a in &inv.anomalies {
        findings.push(ExplainFinding {
            source: "anomaly".into(),
            kind: a.kind.clone(),
            severity: a.severity,
            confidence: a.confidence.clone(),
            observed_at: Some(a.last_seen.clone()),
            summary: format!("{}: {}", a.title, a.explanation),
            evidence: a.evidence.clone(),
            limitations: a.limitations.clone(),
        });
    }
    for e in &inv.events {
        findings.push(ExplainFinding {
            source: "event".into(),
            kind: e.kind.clone(),
            severity: e.severity,
            confidence: e.confidence.clone(),
            observed_at: Some(e.ts.clone()),
            summary: format!("{}: {}", e.title, e.explanation),
            evidence: e.evidence.clone(),
            limitations: vec![
                "Heuristic event from stored history; it is an observation, not proof of \
                 malicious activity."
                    .into(),
            ],
        });
    }
    let findings_truncated = inv.anomalies_truncated || inv.events_truncated;

    let mut limitations = inv.limitations;
    limitations.push(
        "This summary restates recorded evidence in plain language. It does not infer intent, \
         attribute remote-side state, or confirm a cause."
            .into(),
    );

    let mut suggested_checks = inv.suggested_checks;
    if let Some(s) = &inv.subject {
        suggested_checks.push(format!(
            "netlens trace --process {}@{} --since {}s --json",
            s.pid, s.start_time_ticks, since_s
        ));
        suggested_checks.push(format!(
            "netlens report --process {}@{} --since {}s --redact --format markdown",
            s.pid, s.start_time_ticks, since_s
        ));
    }

    let data = ExplainData {
        window_s: since_s,
        min_baseline_samples: min_samples,
        process: inv.process,
        samples_in_window: inv.samples_in_window,
        subject: inv.subject,
        recorded_identities: inv.recorded_identities,
        summary,
        facts,
        findings,
        findings_truncated,
        limitations,
        suggested_checks,
    };
    (loaded, data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Store;

    fn frame(ts_ms: i64, procs: Vec<ProcFrame>) -> Frame {
        Frame {
            ts_ms,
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
    fn explain_restates_findings_without_claiming_a_cause() {
        let dir = std::env::temp_dir().join(format!(
            "netlens-explain-test-{}-{}",
            std::process::id(),
            now_ms()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::at(&dir);
        let now = 50_000_000i64;
        let base = ProcFrame {
            pid: 42,
            start_time_ticks: 500,
            name: "python".into(),
            sockets: 1,
            established: 1,
            activity: 2,
            remotes: vec!["10.0.0.5:443".into()],
            ..Default::default()
        };
        for i in 0..6 {
            store
                .append_frame(&frame(now - 12_000 + i * 1000, vec![base.clone()]))
                .unwrap();
        }
        let mut changed = base.clone();
        changed.sockets = 4;
        changed.activity = 8;
        changed.listening = 1;
        changed.remotes.push("203.0.113.9:8443".into());
        store.append_frame(&frame(now, vec![changed])).unwrap();

        let (_, data) = explain(&store, 60, "42@500", 6, 50, now + 1000);
        assert_eq!(data.subject.as_ref().unwrap().pid, 42);
        assert!(data.summary.contains("python"));
        assert!(data.summary.contains("not proof of malicious activity"));
        assert!(!data.findings.is_empty());
        assert!(data.findings.iter().any(|f| f.source == "anomaly"));
        assert!(data.facts.iter().any(|f| f.contains("Baseline")));
        assert!(
            data.limitations
                .iter()
                .any(|l| l.contains("does not infer"))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
