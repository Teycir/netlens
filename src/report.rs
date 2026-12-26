//! Incident report export in JSON and Markdown, with optional best-effort
//! redaction. The report combines read-only explanations, parent-chain trace,
//! findings, events, limits, and suggested checks.

use crate::graph::{self, TraceData};
use crate::intel::{self, ExplainFinding, ProcessSubject};
use crate::model::*;
use crate::query::{self, EventFilter, Loaded};
use crate::store::Store;
use serde::Serialize;
use std::fmt::Write as _;

pub const REPORT_SCHEMA_VERSION: &str = "netlens.report.v1";

#[derive(Clone, Debug, Serialize)]
pub struct ReportBundle {
    pub schema_version: &'static str,
    pub generated_at: String,
    pub window_s: u64,
    pub process: Option<String>,
    pub redact_destinations: bool,
    pub data_source: DataSource,
    pub units: Units,
    pub attribution: AttributionSummary,
    pub summary: String,
    pub subject: Option<ProcessSubject>,
    pub facts: Vec<String>,
    pub findings: Vec<ExplainFinding>,
    pub findings_truncated: bool,
    pub trace: Option<TraceData>,
    pub limitations: Vec<String>,
    pub suggested_checks: Vec<String>,
}

fn redact_text(text: &str) -> String {
    query::redact_endpoint_tokens(text)
}

fn redact_evidence(evidence: &mut [EvidenceItem]) {
    for item in evidence {
        let is_port_label = item.label.to_ascii_lowercase().contains("port");
        if is_port_label && item.value.parse::<u16>().is_ok() {
            item.value = "redacted:port".into();
        } else {
            item.value = redact_text(&item.value);
        }
    }
}

fn replace_number_token(text: &str, needle: &str, replacement: &str) -> String {
    if needle.is_empty() {
        return text.to_string();
    }
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut pos = 0usize;
    while let Some(rel) = text[pos..].find(needle) {
        let start = pos + rel;
        let end = start + needle.len();
        let before_ok = start == 0 || !bytes[start - 1].is_ascii_digit();
        let after_ok = end == bytes.len() || !bytes[end].is_ascii_digit();
        if before_ok && after_ok {
            out.push_str(&text[pos..start]);
            out.push_str(replacement);
        } else {
            out.push_str(&text[pos..end]);
        }
        pos = end;
    }
    out.push_str(&text[pos..]);
    out
}

fn redact_text_with_ports(text: &str, ports: &[String]) -> String {
    let mut out = redact_text(text);
    for port in ports {
        out = replace_number_token(&out, port, "redacted:port");
    }
    out
}

fn finding_ports(finding: &ExplainFinding) -> Vec<String> {
    let mut ports: Vec<String> = finding
        .evidence
        .iter()
        .filter(|item| item.label.to_ascii_lowercase().contains("port"))
        .map(|item| item.value.clone())
        .filter(|value| value.parse::<u16>().is_ok())
        .collect();
    ports.sort();
    ports.dedup();
    ports
}

fn redact_bundle(bundle: &mut ReportBundle) {
    bundle.summary = redact_text(&bundle.summary);
    for fact in &mut bundle.facts {
        *fact = redact_text(fact);
    }
    for limitation in &mut bundle.limitations {
        *limitation = redact_text(limitation);
    }
    for check in &mut bundle.suggested_checks {
        *check = redact_text(check);
    }
    for finding in &mut bundle.findings {
        let ports = finding_ports(finding);
        finding.summary = redact_text_with_ports(&finding.summary, &ports);
        redact_evidence(&mut finding.evidence);
        for limitation in &mut finding.limitations {
            *limitation = redact_text_with_ports(limitation, &ports);
        }
    }
    if let Some(trace) = &mut bundle.trace {
        for node in &mut trace.chain {
            let mut destinations: Vec<String> = node
                .destinations
                .iter()
                .map(|d| query::redact_endpoint(d))
                .collect();
            destinations.sort();
            destinations.dedup();
            node.destinations = destinations;
            node.name = redact_text(&node.name);
            if let Some(exe) = &node.exe {
                node.exe = Some(redact_text(exe));
            }
        }
        for edge in &mut trace.edges {
            redact_evidence(&mut edge.evidence);
        }
        for limitation in &mut trace.limitations {
            *limitation = redact_text(limitation);
        }
        trace.note = redact_text(&trace.note);
    }
}

fn severity_label(severity: Severity) -> &'static str {
    match severity {
        Severity::Info => "info",
        Severity::Notice => "notice",
        Severity::Attention => "attention",
    }
}

/// Build a bounded report from stored observations. When `redact` is true,
/// endpoint tokens in findings, evidence, events, trace destinations, and text
/// fields are replaced with `redacted:<class>`.
pub fn build_report(
    store: &Store,
    since_s: u64,
    process: Option<&str>,
    min_samples: u32,
    limit: u32,
    now: i64,
    redact: bool,
) -> (Loaded, ReportBundle) {
    let process = process.filter(|p| !p.trim().is_empty());
    let (loaded, summary, subject, facts, findings, findings_truncated, trace, limitations, checks) =
        if let Some(selector) = process {
            let (loaded, ex) = intel::explain(store, since_s, selector, min_samples, limit, now);
            let (_, trace) =
                graph::trace(store, since_s, selector, graph::DEFAULT_TRACE_DEPTH, now);
            (
                loaded,
                ex.summary,
                ex.subject,
                ex.facts,
                ex.findings,
                ex.findings_truncated,
                Some(trace),
                ex.limitations,
                ex.suggested_checks,
            )
        } else {
            let (loaded, a) = intel::anomalies(store, since_s, None, min_samples, limit, now);
            let (_, events_data) =
                query::events_query(store, since_s, EventFilter::default(), limit, now);
            let mut findings: Vec<ExplainFinding> = Vec::new();
            for anomaly in &a.anomalies {
                findings.push(ExplainFinding {
                    source: "anomaly".into(),
                    kind: anomaly.kind.clone(),
                    severity: anomaly.severity,
                    confidence: anomaly.confidence.clone(),
                    observed_at: Some(anomaly.last_seen.clone()),
                    summary: format!("{}: {}", anomaly.title, anomaly.explanation),
                    evidence: anomaly.evidence.clone(),
                    limitations: anomaly.limitations.clone(),
                });
            }
            for event in &events_data.events {
                findings.push(ExplainFinding {
                    source: "event".into(),
                    kind: event.kind.clone(),
                    severity: event.severity,
                    confidence: event.confidence.clone(),
                    observed_at: Some(event.ts.clone()),
                    summary: format!("{}: {}", event.title, event.explanation),
                    evidence: event.evidence.clone(),
                    limitations: vec![
                        "Heuristic event from stored history; it is an observation, not proof of \
                         malicious activity."
                            .into(),
                    ],
                });
            }
            let truncated = a.truncated || events_data.truncated;
            let summary = format!(
                "Report over the last {}s ({} sample(s)): {} anomaly finding(s) and {} event(s) \
                 matched across observed processes. These are local observations, not proof of \
                 malicious activity or a confirmed cause.",
                since_s,
                loaded.frames.len(),
                a.total_anomalies,
                events_data.total_matching
            );
            let facts = vec![
                format!(
                    "Evaluated {} process identities; {} were below the baseline sample threshold.",
                    a.evaluated_processes, a.processes_below_baseline
                ),
                format!("Event derivation: {}.", events_data.derivation),
                format!(
                    "Anomaly findings returned: {} of {}; events returned: {} of {}.",
                    a.anomalies.len(),
                    a.total_anomalies,
                    events_data.events.len(),
                    events_data.total_matching
                ),
            ];
            let limitations = vec![
                "Built from stored /proc and /proc/net history. Remote-side conditions, DNS \
                 queries, and payloads are not observable."
                    .into(),
                "Anomalies and events are heuristic deviations from local observations, not proof \
                 of malicious activity."
                    .into(),
                "No process selector was supplied, so this report has no single subject or parent \
                 chain. Use `--process <selector>` for a focused report."
                    .into(),
            ];
            let checks = vec![
                format!("netlens anomalies --since {}s --json", since_s),
                format!("netlens events --since {}s --json", since_s),
                format!(
                    "netlens report --process <name|pid|pid@start_time_ticks> --since {}s \
                     --redact --format markdown",
                    since_s
                ),
            ];
            (
                loaded,
                summary,
                None,
                facts,
                findings,
                truncated,
                None,
                limitations,
                checks,
            )
        };

    let data_source = query::data_source(&loaded, since_s);
    let attribution = query::attribution_summary(&loaded);
    let mut bundle = ReportBundle {
        schema_version: REPORT_SCHEMA_VERSION,
        generated_at: iso_utc_from_ms(now),
        window_s: since_s,
        process: process.map(str::to_string),
        redact_destinations: redact,
        data_source,
        units: Units::default(),
        attribution,
        summary,
        subject,
        facts,
        findings,
        findings_truncated,
        trace,
        limitations,
        suggested_checks: checks,
    };
    if redact {
        redact_bundle(&mut bundle);
    }
    (loaded, bundle)
}

/// Serialize a report bundle as pretty JSON.
pub fn report_json(bundle: &ReportBundle) -> Result<String, String> {
    serde_json::to_string_pretty(bundle).map_err(|e| e.to_string())
}

/// Render a report bundle as Markdown.
pub fn report_markdown(bundle: &ReportBundle) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# NetLens incident report\n");
    let _ = writeln!(out, "- Generated: {}", bundle.generated_at);
    let _ = writeln!(out, "- Window: {} seconds", bundle.window_s);
    let _ = writeln!(
        out,
        "- Process selector: {}",
        bundle.process.as_deref().unwrap_or("(host-wide)")
    );
    let _ = writeln!(
        out,
        "- Redacted destinations: {}",
        if bundle.redact_destinations {
            "yes"
        } else {
            "no"
        }
    );
    let _ = writeln!(out, "- Data source: {}", bundle.data_source.kind);
    let _ = writeln!(out, "- Attribution level: {}", bundle.attribution.level);
    let _ = writeln!(out, "- Schema: {}\n", bundle.schema_version);

    let _ = writeln!(out, "## Summary\n\n{}\n", bundle.summary);

    let _ = writeln!(out, "## Subject\n");
    match &bundle.subject {
        Some(s) => {
            let _ = writeln!(
                out,
                "{} (pid {}, start_time_ticks {})\n",
                s.name, s.pid, s.start_time_ticks
            );
        }
        None => {
            let _ = writeln!(out, "No single process subject was resolved.\n");
        }
    }

    let _ = writeln!(out, "## Facts\n");
    if bundle.facts.is_empty() {
        let _ = writeln!(out, "- No facts recorded.");
    } else {
        for fact in &bundle.facts {
            let _ = writeln!(out, "- {fact}");
        }
    }
    let _ = writeln!(out);

    let _ = writeln!(out, "## Findings\n");
    if bundle.findings.is_empty() {
        let _ = writeln!(out, "No matching anomalies or events were recorded.\n");
    } else {
        for finding in &bundle.findings {
            let _ = writeln!(
                out,
                "### [{} / {} confidence] {} `{}`",
                severity_label(finding.severity),
                finding.confidence,
                finding.source,
                finding.kind
            );
            if let Some(at) = &finding.observed_at {
                let _ = writeln!(out, "- Observed: {at}");
            }
            let _ = writeln!(out, "\n{}\n", finding.summary);
            if !finding.evidence.is_empty() {
                let _ = writeln!(out, "Evidence:");
                for item in &finding.evidence {
                    let _ = writeln!(out, "- {}: {}", item.label, item.value);
                }
                let _ = writeln!(out);
            }
            if !finding.limitations.is_empty() {
                let _ = writeln!(out, "Findings limits:");
                for limitation in &finding.limitations {
                    let _ = writeln!(out, "- {limitation}");
                }
                let _ = writeln!(out);
            }
        }
        if bundle.findings_truncated {
            let _ = writeln!(
                out,
                "Some findings were truncated by the requested limit.\n"
            );
        }
    }

    if let Some(trace) = &bundle.trace {
        let _ = writeln!(out, "## Parent chain\n");
        if trace.subject.is_none() {
            let _ = writeln!(out, "No process matched the selector.\n");
        } else {
            for node in &trace.chain {
                let start = node
                    .start_time_ticks
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "-".into());
                let _ = writeln!(
                    out,
                    "- {}: {} (pid {}, start {}, observed={}, samples={})",
                    node.relation,
                    node.name,
                    node.pid,
                    start,
                    node.observed_in_window,
                    node.samples_in_window
                );
                if !node.destinations.is_empty() {
                    let _ = writeln!(out, "  - destinations: {}", node.destinations.join(", "));
                }
            }
            if trace.truncated {
                let _ = writeln!(out, "- Chain truncated at depth limit.");
            }
            let _ = writeln!(out);
        }
    }

    let _ = writeln!(out, "## Limitations\n");
    for limitation in &bundle.limitations {
        let _ = writeln!(out, "- {limitation}");
    }
    let _ = writeln!(out, "\n## Suggested checks\n");
    for check in &bundle.suggested_checks {
        let _ = writeln!(out, "- `{check}`");
    }
    let _ = writeln!(
        out,
        "\n---\nNetLens reports local observations and limits. It does not capture payloads, change \
         network configuration, or provide a confirmed cause."
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn redacted_report_hides_endpoints_in_json_and_markdown() {
        let dir = std::env::temp_dir().join(format!(
            "netlens-report-test-{}-{}",
            std::process::id(),
            now_ms()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::at(&dir);
        let now = 50_000_000i64;
        let parent = ProcFrame {
            pid: 100,
            start_time_ticks: 10,
            name: "sshd".into(),
            ppid: Some(1),
            ..Default::default()
        };
        let base = ProcFrame {
            pid: 42,
            start_time_ticks: 500,
            name: "python".into(),
            sockets: 1,
            established: 1,
            activity: 2,
            ppid: Some(100),
            remotes: vec!["10.0.0.5:443".into()],
            ..Default::default()
        };
        for i in 0..6 {
            store
                .append_frame(&frame(
                    now - 12_000 + i * 1000,
                    vec![parent.clone(), base.clone()],
                ))
                .unwrap();
        }
        let mut changed = base;
        changed.sockets = 6;
        changed.activity = 12;
        changed.listening = 2;
        changed.remotes.push("203.0.113.10:8443".into());
        store
            .append_frame(&frame(now, vec![parent, changed]))
            .unwrap();
        let event = Event {
            ts_ms: now,
            ts: iso_utc_from_ms(now),
            kind: "connection_behavior_change".into(),
            severity: Severity::Notice,
            pid: Some(42),
            start_time_ticks: Some(500),
            process: Some("python".into()),
            title: "python contacted https://example.com:8443/path".into(),
            explanation: "Peer 198.51.100.4:443 was observed.".into(),
            evidence: vec![EvidenceItem {
                label: "remote".into(),
                value: "203.0.113.10:8443".into(),
            }],
            confidence: "low".into(),
        };
        store.append_event(&event).unwrap();

        let (_, bundle) = build_report(&store, 60, Some("42@500"), 6, 50, now + 1000, true);
        assert!(bundle.redact_destinations);
        assert!(bundle.trace.is_some());
        let json = report_json(&bundle).unwrap();
        let md = report_markdown(&bundle);
        for leak in [
            "10.0.0.5",
            "203.0.113.10",
            "198.51.100.4",
            "example.com",
            "8443",
        ] {
            assert!(!json.contains(leak), "JSON leaked {leak}: {json}");
            assert!(!md.contains(leak), "Markdown leaked {leak}: {md}");
        }
        assert!(json.contains("redacted:public"));
        assert!(md.contains("redacted:public"));
        assert!(md.contains("## Findings"));
        assert!(md.contains("## Parent chain"));

        let (_, host) = build_report(&store, 60, None, 6, 50, now + 1000, true);
        assert!(host.subject.is_none());
        assert!(!host.findings.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
