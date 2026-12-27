//! NetLens CLI. Read-only queries print a JSON envelope with `--json`; the
//! collector commands (`monitor`, `tui`) are the only ones that persist data.

// Clap's derive generates large command builder frames for many subcommands.
// The lint was renamed in newer clippy; allow unknown names so stable toolchains
// that only know `large_stack_frames` (which does not fire here) stay green.
#![allow(unknown_lints)]
#![allow(clippy::large_unopt_stack_frames)]

use clap::{Parser, Subcommand};
use netlens::diagnose::{Topic, diagnose};
use netlens::graph;
use netlens::intel;
use netlens::logging::{self, Level};
use netlens::model::*;
use netlens::monitor::{MonitorConfig, MonitorCore};
use netlens::query::{self, ConnectionFilter, EventFilter, SortBy};
use netlens::report;
use netlens::store::{self, Store};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

#[derive(Debug, Subcommand)]
enum ExpectAction {
    /// Add a rule; without --exe, covers the executables seen in the last hour
    Add {
        program: String,
        #[arg(long)]
        exe: Option<String>,
        /// Only this finding kind, e.g. new_listener (default: every kind)
        #[arg(long)]
        kind: Option<String>,
    },
    /// Show the rules
    List {
        #[arg(long)]
        json: bool,
    },
    /// Undo: remove the rules for a program
    Remove {
        program: String,
        /// Only rules of this kind ("all": the rule that covers every kind)
        #[arg(long)]
        kind: Option<String>,
        /// Only rules for this executable (empty: the unreadable one)
        #[arg(long)]
        exe: Option<String>,
    },
}

#[derive(Parser)]
#[command(
    name = "netlens",
    version,
    about = "Office- and agent-friendly Linux network activity monitor (read-only queries)"
)]
struct Cli {
    /// Log level: off, error, warn, info, debug (env NETLENS_LOG_LEVEL)
    #[arg(long, global = true, value_name = "LEVEL")]
    log_level: Option<String>,
    /// Log format: text or json (env NETLENS_LOG_FORMAT)
    #[arg(long, global = true, value_name = "FORMAT")]
    log_format: Option<String>,
    /// Append logs to PATH instead of stderr (env NETLENS_LOG_FILE)
    #[arg(long, global = true, value_name = "PATH")]
    log_file: Option<PathBuf>,
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// Monitoring state, interface rates, coverage, limits, permissions, privacy
    Status {
        #[arg(long, default_value = "10m")]
        since: String,
        #[arg(long)]
        json: bool,
    },
    /// Processes ranked by connection activity, connections, or traffic (interface-level)
    Processes {
        #[arg(long, default_value = "10m")]
        since: String,
        #[arg(long, default_value = "activity")]
        sort_by: String,
        #[arg(long)]
        limit: Option<u32>,
        #[arg(long)]
        json: bool,
    },
    /// Current sockets, optionally filtered by process pid/name, state, protocol
    Connections {
        #[arg(long)]
        process: Option<String>,
        #[arg(long)]
        state: Option<String>,
        #[arg(long)]
        protocol: Option<String>,
        #[arg(long)]
        limit: Option<u32>,
        #[arg(long)]
        json: bool,
    },
    /// Notable events in the window
    Events {
        #[arg(long, default_value = "10m")]
        since: String,
        #[arg(long)]
        kind: Option<String>,
        #[arg(long)]
        search: Option<String>,
        #[arg(long)]
        min_severity: Option<String>,
        #[arg(long)]
        limit: Option<u32>,
        #[arg(long)]
        json: bool,
    },
    /// Per-process connection baselines from stored history (read-only)
    Baselines {
        #[arg(long, default_value = "10m")]
        since: String,
        #[arg(long)]
        process: Option<String>,
        #[arg(long, default_value_t = intel::DEFAULT_MIN_BASELINE_SAMPLES)]
        min_samples: u32,
        #[arg(long)]
        limit: Option<u32>,
        #[arg(long)]
        json: bool,
    },
    /// Mark a program's behaviour as expected, so it stops being flagged
    Expect {
        #[command(subcommand)]
        action: ExpectAction,
    },
    /// Network-open listeners and attention events not marked as expected
    Alerts {
        #[arg(long)]
        json: bool,
    },
    /// Deviations from per-process baselines in stored history (read-only)
    Anomalies {
        #[arg(long, default_value = "10m")]
        since: String,
        #[arg(long)]
        process: Option<String>,
        #[arg(long, default_value_t = intel::DEFAULT_MIN_BASELINE_SAMPLES)]
        min_samples: u32,
        /// Minimum new destinations for destination_churn (default: 3)
        #[arg(long, default_value_t = 3usize)]
        churn_min: usize,
        /// Minimum latest sockets for connection_burst (default: 4)
        #[arg(long, default_value_t = 4u32)]
        burst_min_sockets: u32,
        /// Burst must be at least this multiple of the baseline average (default: 2.0)
        #[arg(long, default_value_t = 2.0f64)]
        burst_factor: f64,
        /// Burst must exceed the baseline maximum by at least this many sockets (default: 2)
        #[arg(long, default_value_t = 2u32)]
        burst_min_above_max: u32,
        /// Also judge samples this many seconds before the newest (0: newest only)
        #[arg(long, default_value_t = intel::DEFAULT_RECENT_S)]
        recent_s: u64,
        /// Seconds a temporary-port UDP socket must stay open to count as a listener
        #[arg(long, default_value_t = intel::DEFAULT_UDP_HOLD_S)]
        udp_hold_s: u64,
        #[arg(long)]
        limit: Option<u32>,
        #[arg(long)]
        json: bool,
    },
    /// One read-only investigation of a process: identity, baseline, anomalies, events, limits
    Investigate {
        #[arg(long)]
        process: String,
        #[arg(long, default_value = "10m")]
        since: String,
        #[arg(long, default_value_t = intel::DEFAULT_MIN_BASELINE_SAMPLES)]
        min_samples: u32,
        #[arg(long)]
        limit: Option<u32>,
        #[arg(long)]
        json: bool,
    },
    /// Compare two adjacent history windows: A is older, B is recent
    Compare {
        #[arg(long)]
        since_a: String,
        #[arg(long)]
        since_b: String,
        #[arg(long)]
        limit: Option<u32>,
        #[arg(long)]
        json: bool,
    },
    /// Reconstruct a bounded incident timeline from stored history (read-only)
    Timeline {
        #[arg(long, default_value = "1h")]
        since: String,
        #[arg(long)]
        process: Option<String>,
        #[arg(long)]
        limit: Option<u32>,
        #[arg(long)]
        json: bool,
    },
    /// Graph of process, parent, user, executable, namespace, endpoint, and port relationships
    #[command(name = "network-graph", visible_alias = "network_graph")]
    NetworkGraph {
        #[arg(long, default_value = "10m")]
        since: String,
        #[arg(long)]
        process: Option<String>,
        #[arg(long)]
        limit: Option<u32>,
        #[arg(long)]
        json: bool,
    },
    /// Per-process history: first/last seen, destinations, listeners, deep fields, changes
    #[command(name = "process-history", visible_alias = "process_history")]
    ProcessHistory {
        #[arg(long, default_value = "10m")]
        since: String,
        #[arg(long)]
        process: Option<String>,
        #[arg(long)]
        limit: Option<u32>,
        #[arg(long)]
        json: bool,
    },
    /// Plain-language evidence summary for one process identity
    Explain {
        #[arg(long)]
        process: String,
        #[arg(long, default_value = "10m")]
        since: String,
        #[arg(long, default_value_t = intel::DEFAULT_MIN_BASELINE_SAMPLES)]
        min_samples: u32,
        #[arg(long)]
        limit: Option<u32>,
        #[arg(long)]
        json: bool,
    },
    /// Follow a process identity and its parent chain across the selected window
    Trace {
        #[arg(long)]
        process: String,
        #[arg(long, default_value = "10m")]
        since: String,
        #[arg(long, default_value_t = graph::DEFAULT_TRACE_DEPTH)]
        depth: u32,
        #[arg(long)]
        json: bool,
    },
    /// Incident report in JSON or Markdown (requires --yes unless --redact)
    #[command(name = "report", visible_alias = "incident-report")]
    Report {
        #[arg(long, default_value = "10m")]
        since: String,
        #[arg(long)]
        process: Option<String>,
        #[arg(long, default_value = "json")]
        format: String,
        #[arg(long)]
        redact: bool,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        yes: bool,
        #[arg(long, default_value_t = intel::DEFAULT_MIN_BASELINE_SAMPLES)]
        min_samples: u32,
        #[arg(long)]
        limit: Option<u32>,
    },
    /// Export stored frames and events (requires --yes unless --redact)
    Export {
        #[arg(long, default_value = "10m")]
        since: String,
        #[arg(long, default_value = "json")]
        format: String,
        #[arg(long)]
        redact: bool,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        yes: bool,
    },
    /// Evidence-oriented troubleshooting summary (never a definitive diagnosis)
    /// --process accepts a name, numeric PID, or pid@start_time_ticks.
    Diagnose {
        #[arg(long)]
        topic: String,
        #[arg(long)]
        process: Option<String>,
        #[arg(long, default_value = "10m")]
        since: String,
        #[arg(long)]
        json: bool,
    },
    /// Run the MCP server over stdio for AI agents (read-only tools)
    Mcp,
    /// Run the collector loop until terminated (writes bounded history/events)
    Monitor {
        #[arg(long, default_value_t = store::DEFAULT_INTERVAL_MS)]
        interval_ms: u64,
        #[arg(long, default_value_t = store::DEFAULT_RETENTION_S)]
        retention_s: u64,
        #[arg(long, default_value_t = store::DEFAULT_MAX_BYTES)]
        max_bytes: u64,
    },
    /// Interactive terminal UI (collects locally while open)
    Tui {
        #[arg(long, default_value_t = store::DEFAULT_INTERVAL_MS)]
        interval_ms: u64,
        #[arg(long, default_value_t = store::DEFAULT_RETENTION_S)]
        retention_s: u64,
        #[arg(long, default_value_t = store::DEFAULT_MAX_BYTES)]
        max_bytes: u64,
    },
}

fn since_or_exit(s: &str) -> u64 {
    match query::parse_since(s) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("netlens: {e}");
            std::process::exit(2);
        }
    }
}

fn print_json<T: serde::Serialize>(v: &T) {
    match serde_json::to_string_pretty(v) {
        Ok(s) => println!("{s}"),
        Err(e) => {
            eprintln!("netlens: failed to serialize output: {e}");
            std::process::exit(1);
        }
    }
}

fn human_status(d: &query::StatusData) {
    println!(
        "Monitoring : {} (pid {}, interval {} ms, history {} samples / {} bytes)",
        d.monitoring_state,
        d.monitor
            .pid
            .map(|p| p.to_string())
            .unwrap_or_else(|| "-".into()),
        d.monitor.interval_ms,
        d.monitor.history_samples,
        d.monitor.history_bytes
    );
    println!(
        "Sockets    : {} total, {} established, {} connecting, {} listening/unconnected",
        d.totals.connections_total, d.totals.established, d.totals.connecting, d.totals.listening
    );
    println!(
        "Attribution: {} attributed, {} unattributed, {} ambiguous ({} denied pids)",
        d.coverage.sockets_attributed,
        d.coverage.sockets_unattributed,
        d.coverage.sockets_ambiguous,
        d.coverage.pids_permission_denied
    );
    for r in &d.rates {
        println!(
            "Rate {:<10}: rx {} tx {}",
            r.name,
            human_rate(r.rx_bytes_per_s),
            human_rate(r.tx_bytes_per_s)
        );
    }
    println!(
        "Limits     : window {}s max, limit {}..{} max, history cap {} bytes",
        d.limits.max_query_window_s,
        d.limits.default_limit,
        d.limits.max_limit,
        d.limits.max_history_bytes
    );
    println!("Privacy    : {}", d.privacy.note);
}

fn human_processes(d: &query::ProcessesData) {
    println!(
        "Processes in window {}s ({} samples, sorted by {})",
        d.window_s, d.samples_in_window, d.sort_by
    );
    println!("Ranking note: {}", d.activity_note);
    for p in &d.processes {
        println!(
            "{:<8} {:<20} act {:>6}  socks {:>4} est {:>4} conn {:>4} listen {:>4}  {}",
            p.pid,
            p.name,
            p.latest_activity,
            p.latest_sockets,
            p.latest_established,
            p.latest_connecting,
            p.latest_listening,
            p.remote_endpoints
                .iter()
                .take(3)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    if d.truncated {
        println!(
            "... truncated (showing {} of {})",
            d.processes.len(),
            d.total_processes
        );
    }
}

fn human_connections(d: &query::ConnectionsData) {
    println!(
        "Connections at {} (age {}s{}, {} matching)",
        d.snapshot_at,
        d.snapshot_age_s,
        if d.snapshot_stale {
            ", live fallback"
        } else {
            ""
        },
        d.total_matching
    );
    for c in &d.connections {
        println!(
            "{:<5} {:<12} {:<28} -> {:<28} pid={} {}",
            c.protocol,
            c.state,
            c.local,
            c.remote.clone().unwrap_or_else(|| "-".into()),
            c.pid.map(|p| p.to_string()).unwrap_or_else(|| "-".into()),
            c.process.clone().unwrap_or_else(|| format!(
                "[{}]",
                c.attribution_reason
                    .clone()
                    .unwrap_or_else(|| "unattributed".into())
            ))
        );
    }
    if d.truncated {
        println!(
            "... truncated (showing {} of {})",
            d.connections.len(),
            d.total_matching
        );
    }
}

fn human_events(d: &query::EventsData) {
    println!(
        "Events in window {}s ({} matching, source: {})",
        d.window_s, d.total_matching, d.derivation
    );
    for e in &d.events {
        println!(
            "{} [{:?}] {} — {} {}",
            e.ts,
            e.severity,
            e.kind,
            e.title,
            e.process
                .as_deref()
                .map(|p| format!("({p})"))
                .unwrap_or_default()
        );
    }
    if d.truncated {
        println!("... truncated");
    }
}

fn human_baselines(d: &intel::BaselineData) {
    println!(
        "Baselines in window {}s ({} samples, min {} samples, {} processes)",
        d.window_s, d.samples_in_window, d.min_baseline_samples, d.total_processes
    );
    for p in &d.processes {
        println!(
            "{:<8} {:<20} samples {:>4} ready={:<5} socks {:>3}/{:>3} ports {:>3} endpoints {:>3}",
            p.pid,
            p.name,
            p.samples_in_window,
            p.baseline_ready,
            p.latest_sockets,
            p.peak_sockets,
            p.known_ports.len(),
            p.known_remote_endpoints.len()
        );
    }
    if d.truncated {
        println!(
            "... truncated (showing {} of {})",
            d.processes.len(),
            d.total_processes
        );
    }
    println!("Note: {}", d.baseline_note);
}

fn human_anomalies(d: &intel::AnomaliesData) {
    println!(
        "Anomalies in window {}s ({} samples, {} evaluated, {} below baseline, {} findings)",
        d.window_s,
        d.samples_in_window,
        d.evaluated_processes,
        d.processes_below_baseline,
        d.total_anomalies
    );
    if d.suppressed_expected > 0 {
        println!(
            "{} finding(s) hidden as expected (netlens expect list)",
            d.suppressed_expected
        );
    }
    println!(
        "Thresholds: churn_min={} burst_min_sockets={} burst_factor={} burst_min_above_max={} recent_s={} udp_hold_s={}",
        d.thresholds.churn_min_destinations,
        d.thresholds.burst_min_latest_sockets,
        d.thresholds.burst_factor,
        d.thresholds.burst_min_above_max,
        d.thresholds.recent_s,
        d.thresholds.udp_hold_s
    );
    for a in &d.anomalies {
        println!(
            "[{}] {} pid={} {}: {}",
            a.confidence, a.kind, a.pid, a.process, a.title
        );
        println!("    {}", a.explanation);
        for e in &a.evidence {
            println!("    evidence: {}={}", e.label, e.value);
        }
    }
    if d.truncated {
        println!(
            "... truncated (showing {} of {})",
            d.anomalies.len(),
            d.total_anomalies
        );
    }
    println!("Note: {}", d.note);
}

fn human_investigate(d: &intel::InvestigateData) {
    println!(
        "Investigation of '{}' in window {}s ({} samples, min {} samples)",
        d.process, d.window_s, d.samples_in_window, d.min_baseline_samples
    );
    match &d.subject {
        Some(s) => println!(
            "Subject: {} (pid {}, start {})",
            s.name, s.pid, s.start_time_ticks
        ),
        None => println!("Subject: none matched"),
    }
    if d.recorded_identities.len() > 1 {
        let ids = d
            .recorded_identities
            .iter()
            .map(|s| format!("{}@{} ({})", s.pid, s.start_time_ticks, s.name))
            .collect::<Vec<_>>()
            .join(", ");
        println!("Recorded identities: {ids}");
    }
    if let Some(b) = &d.baseline {
        println!(
            "Baseline: samples {} ready={} socks {}/{} activity {}/{} ports {} endpoints {}",
            b.samples_in_window,
            b.baseline_ready,
            b.latest_sockets,
            b.peak_sockets,
            b.latest_activity,
            b.peak_activity,
            b.known_ports.len(),
            b.known_remote_endpoints.len()
        );
    } else {
        println!("Baseline: none");
    }
    println!("Anomalies: {} total", d.total_anomalies);
    for a in &d.anomalies {
        println!(
            "  [{}] {:?} {}: {}",
            a.confidence, a.severity, a.kind, a.title
        );
    }
    if d.anomalies_truncated {
        println!(
            "  ... truncated (showing {} of {})",
            d.anomalies.len(),
            d.total_anomalies
        );
    }
    println!(
        "Events: {} total (source: {})",
        d.total_events, d.events_derivation
    );
    for e in &d.events {
        println!("  {} [{:?}] {} — {}", e.ts, e.severity, e.kind, e.title);
    }
    if d.events_truncated {
        println!(
            "  ... truncated (showing {} of {})",
            d.events.len(),
            d.total_events
        );
    }
    println!("Limitations:");
    for l in &d.limitations {
        println!("  - {l}");
    }
    println!("Suggested checks:");
    for c in &d.suggested_checks {
        println!("  - {c}");
    }
}

fn human_compare(d: &intel::CompareData) {
    println!(
        "Compare A ({}..{}, {} samples, {} processes) with B ({}..{}, {} samples, {} processes)",
        d.window_a_start,
        d.window_a_end,
        d.samples_a,
        d.processes_a,
        d.window_b_start,
        d.window_b_end,
        d.samples_b,
        d.processes_b
    );
    if let Some(warning) = &d.warning {
        println!("Warning: {warning}");
    }
    for c in &d.changes {
        println!(
            "[{}] {} pid={} start={} new_dest={} new_ports={} socks {}->{} activity {}->{} listening {}->{}",
            c.status,
            c.name,
            c.pid,
            c.start_time_ticks,
            c.new_destinations.len(),
            c.new_ports.len(),
            c.peak_sockets_a,
            c.peak_sockets_b,
            c.peak_activity_a,
            c.peak_activity_b,
            c.max_listening_a,
            c.max_listening_b
        );
        for ep in &c.new_destinations {
            println!("    new destination: {ep}");
        }
        for port in &c.new_ports {
            println!("    new port: {port}");
        }
    }
    if d.truncated {
        println!(
            "... truncated (showing {} of {})",
            d.changes.len(),
            d.total_changes
        );
    }
    println!("Note: {}", d.note);
}

fn human_timeline(d: &intel::TimelineData) {
    println!(
        "Timeline in window {}s ({} samples, {} identities, {} of {} entries)",
        d.window_s,
        d.samples_in_window,
        d.identities_tracked,
        d.entries.len(),
        d.total_entries
    );
    if let Some(p) = &d.process {
        println!("Process filter: {p}");
    }
    for e in &d.entries {
        println!(
            "{} [{}] {} pid={} {}: {}",
            e.ts, e.category, e.confidence, e.pid, e.process, e.title
        );
        println!("    {}", e.detail);
        for ev in &e.evidence {
            println!("    evidence: {}={}", ev.label, ev.value);
        }
    }
    if d.truncated {
        println!(
            "... truncated (showing {} of {})",
            d.entries.len(),
            d.total_entries
        );
    }
    println!("Note: {}", d.note);
}

fn human_network_graph(d: &graph::GraphData) {
    println!(
        "Graph in window {}s ({} samples, {} of {} processes, {} nodes, {} edges)",
        d.window_s,
        d.samples_in_window,
        d.processes_included,
        d.total_processes,
        d.nodes.len(),
        d.edges.len()
    );
    for n in &d.nodes {
        println!("  node {:<14} {:<32} {}", n.kind, n.label, n.id);
    }
    for e in &d.edges {
        println!("  edge {} -> {} [{}]", e.source, e.target, e.relation);
    }
    if d.truncated {
        println!("... truncated");
    }
    println!("Limitations:");
    for l in &d.limitations {
        println!("  - {l}");
    }
    println!("Note: {}", d.note);
}

fn human_process_history(d: &graph::ProcessHistoryData) {
    println!(
        "Process history in window {}s ({} samples, {} processes)",
        d.window_s, d.samples_in_window, d.total_processes
    );
    for p in &d.processes {
        println!(
            "{:<8} {:<18} pid={} start={} samples={} socks {}/{} listen {}/{} seen={} dest={} changes={}",
            p.name,
            format!("{}@{}", p.pid, p.start_time_ticks),
            p.pid,
            p.start_time_ticks,
            p.samples_in_window,
            p.latest_sockets,
            p.peak_sockets,
            p.latest_listening,
            p.max_listening,
            p.listening_seen,
            p.destinations.len(),
            p.identity_changes.len()
        );
        if let Some(u) = &p.user {
            println!(
                "    user: {u} (uid {})",
                p.uid.map_or("-".into(), |v| v.to_string())
            );
        }
        if let Some(exe) = &p.exe {
            println!("    executable: {exe}");
        }
        if p.exe_fingerprint_changed {
            println!("    executable fingerprint changed in window");
        }
        for c in &p.identity_changes {
            println!(
                "    change {}: {} -> {} at {}",
                c.field, c.from, c.to, c.observed_at
            );
        }
        for ep in &p.destinations {
            println!("    destination: {ep}");
        }
    }
    if d.truncated {
        println!(
            "... truncated (showing {} of {})",
            d.processes.len(),
            d.total_processes
        );
    }
    println!("Limitations:");
    for l in &d.limitations {
        println!("  - {l}");
    }
    println!("Note: {}", d.note);
}

fn human_explain(d: &intel::ExplainData) {
    println!(
        "Explanation for '{}' in window {}s ({} samples)",
        d.process, d.window_s, d.samples_in_window
    );
    println!("{}", d.summary);
    if !d.facts.is_empty() {
        println!("Facts:");
        for fact in &d.facts {
            println!("  - {fact}");
        }
    }
    if !d.findings.is_empty() {
        println!("Findings:");
        for finding in &d.findings {
            println!(
                "  [{} / {} confidence] {}: {}",
                finding.source, finding.confidence, finding.kind, finding.summary
            );
            for item in &finding.evidence {
                println!("      evidence: {}={}", item.label, item.value);
            }
        }
        if d.findings_truncated {
            println!("  ... findings truncated by limit");
        }
    } else {
        println!("Findings: none matched.");
    }
    println!("Limitations:");
    for limitation in &d.limitations {
        println!("  - {limitation}");
    }
    println!("Suggested checks:");
    for check in &d.suggested_checks {
        println!("  - {check}");
    }
}

fn human_trace(d: &graph::TraceData) {
    println!(
        "Trace of '{}' in window {}s ({} samples, max depth {})",
        d.process, d.window_s, d.samples_in_window, d.max_depth
    );
    if d.subject.is_none() {
        println!("Subject: none matched");
    }
    for node in &d.chain {
        let start = node
            .start_time_ticks
            .map(|v| v.to_string())
            .unwrap_or_else(|| "-".into());
        println!(
            "{}: {} (pid {}, start {}, observed={}, samples={})",
            node.relation,
            node.name,
            node.pid,
            start,
            node.observed_in_window,
            node.samples_in_window
        );
        if !node.destinations.is_empty() {
            println!("    destinations: {}", node.destinations.join(", "));
        }
    }
    for edge in &d.edges {
        println!(
            "edge {} -> {} [{}]",
            edge.child_pid, edge.parent_pid, edge.relation
        );
    }
    if d.truncated {
        println!("... truncated at depth limit");
    }
    println!("Limitations:");
    for limitation in &d.limitations {
        println!("  - {limitation}");
    }
    println!("Note: {}", d.note);
}

fn human_diagnosis(d: &netlens::diagnose::Diagnosis) {
    println!("Diagnosis [{}] — {}", d.topic, d.summary);
    if let Some(s) = &d.subject {
        if s.start_time_ticks == 0 {
            println!("Subject: {} (pid {})", s.name, s.pid);
        } else {
            println!(
                "Subject: {} (pid {}, start {})",
                s.name, s.pid, s.start_time_ticks
            );
        }
    }
    if d.subject_identities.len() > 1 {
        let ids = d
            .subject_identities
            .iter()
            .map(|s| format!("{}@{} ({})", s.pid, s.start_time_ticks, s.name))
            .collect::<Vec<_>>()
            .join(", ");
        println!("Recorded identities: {ids}");
    }
    println!("\nObserved:");
    for o in &d.observations {
        println!("  - {o}");
    }
    println!("\nCandidate explanations (none is a confirmed cause):");
    for c in &d.candidate_explanations {
        println!("  - [{} confidence] {}", c.confidence, c.statement);
        for e in &c.supporting_evidence {
            println!("      evidence: {e}");
        }
    }
    println!("\nLimitations:");
    for l in &d.limitations {
        println!("  - {l}");
    }
    println!("\nSuggested checks:");
    for c in &d.suggested_checks {
        println!("  - {c}");
    }
}

fn command_name(cmd: &Cmd) -> &'static str {
    match cmd {
        Cmd::Status { .. } => "status",
        Cmd::Processes { .. } => "processes",
        Cmd::Connections { .. } => "connections",
        Cmd::Events { .. } => "events",
        Cmd::Baselines { .. } => "baselines",
        Cmd::Anomalies { .. } => "anomalies",
        Cmd::Expect { .. } => "expect",
        Cmd::Alerts { .. } => "alerts",
        Cmd::Investigate { .. } => "investigate",
        Cmd::Compare { .. } => "compare",
        Cmd::Timeline { .. } => "timeline",
        Cmd::NetworkGraph { .. } => "network-graph",
        Cmd::ProcessHistory { .. } => "process-history",
        Cmd::Explain { .. } => "explain",
        Cmd::Trace { .. } => "trace",
        Cmd::Report { .. } => "report",
        Cmd::Export { .. } => "export",
        Cmd::Diagnose { .. } => "diagnose",
        Cmd::Mcp => "mcp",
        Cmd::Monitor { .. } => "monitor",
        Cmd::Tui { .. } => "tui",
    }
}

fn run() -> Result<(), String> {
    let cli = Cli::parse();
    let log_config = logging::config_from(
        cli.log_level.as_deref(),
        cli.log_format.as_deref(),
        cli.log_file.as_deref(),
    )?;
    let log_destination = log_config
        .file
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "stderr".into());
    let log_level = log_config.level;
    let log_format = log_config.format;
    logging::init(log_config)?;
    let command = command_name(&cli.command);
    let started = Instant::now();
    netlens::log_event!(
        Level::Info,
        "cli",
        "command started",
        "command" => command,
    );
    netlens::log_event!(
        Level::Debug,
        "cli",
        "command options",
        "command" => command,
        "args" => format!("{:?}", cli.command),
        "level" => log_level.as_str(),
        "format" => log_format.as_str(),
        "destination" => log_destination,
    );
    let state_dir_hint = format!("state dir: {}", Store::new().dir.display());
    let result = (|| -> Result<(), String> {
        match cli.command {
            Cmd::Status { since, json } => {
                let store = Store::new();
                let since_s = since_or_exit(&since);
                let (loaded, data) = query::status(&store, since_s);
                if json {
                    let q = serde_json::json!({"since_s": since_s});
                    print_json(&query::envelope("status", q, &loaded, &data));
                } else {
                    human_status(&data);
                    eprintln!("({state_dir_hint})");
                }
            }
            Cmd::Processes {
                since,
                sort_by,
                limit,
                json,
            } => {
                let store = Store::new();
                let since_s = since_or_exit(&since);
                let sort = SortBy::parse(&sort_by)?;
                let limit = query::effective_limit(limit);
                let now = now_ms();
                let (loaded, data) = query::processes(&store, since_s, sort, limit, now);
                if json {
                    let q = serde_json::json!({"since_s": since_s, "sort_by": sort.as_str(), "limit": limit});
                    print_json(&query::envelope("processes", q, &loaded, &data));
                } else {
                    human_processes(&data);
                }
            }
            Cmd::Connections {
                process,
                state,
                protocol,
                limit,
                json,
            } => {
                let store = Store::new();
                let limit = query::effective_limit(limit);
                let now = now_ms();
                let filter = ConnectionFilter {
                    process: process.clone(),
                    state: state.clone(),
                    protocol: protocol.clone(),
                };
                let (loaded, data) = query::connections(&store, filter, limit, now);
                if json {
                    let q = serde_json::json!({"process": process, "state": state, "protocol": protocol, "limit": limit});
                    print_json(&query::envelope("connections", q, &loaded, &data));
                } else {
                    human_connections(&data);
                }
            }
            Cmd::Events {
                since,
                kind,
                search,
                min_severity,
                limit,
                json,
            } => {
                let store = Store::new();
                let since_s = since_or_exit(&since);
                let limit = query::effective_limit(limit);
                let now = now_ms();
                let sev = match &min_severity {
                    Some(s) => Some(Severity::parse(s).ok_or_else(|| {
                        format!("invalid --min-severity '{s}': use info|notice|attention")
                    })?),
                    None => None,
                };
                let filter = EventFilter {
                    kind: kind.clone(),
                    search: search.clone(),
                    min_severity: sev,
                };
                let (loaded, data) = query::events_query(&store, since_s, filter, limit, now);
                if json {
                    let q = serde_json::json!({"since_s": since_s, "kind": kind, "search": search, "min_severity": min_severity, "limit": limit});
                    print_json(&query::envelope("events", q, &loaded, &data));
                } else {
                    human_events(&data);
                }
            }
            Cmd::Baselines {
                since,
                process,
                min_samples,
                limit,
                json,
            } => {
                let store = Store::new();
                let since_s = since_or_exit(&since);
                let min_samples = intel::effective_min_samples(Some(min_samples));
                let limit = query::effective_limit(limit);
                let now = now_ms();
                let (loaded, data) =
                    intel::baselines(&store, since_s, process.as_deref(), min_samples, limit, now);
                if json {
                    let q = serde_json::json!({"since_s": since_s, "process": process, "min_baseline_samples": min_samples, "limit": limit});
                    print_json(&query::envelope("baselines", q, &loaded, &data));
                } else {
                    human_baselines(&data);
                }
            }
            Cmd::Anomalies {
                since,
                process,
                min_samples,
                churn_min,
                burst_min_sockets,
                burst_factor,
                burst_min_above_max,
                recent_s,
                udp_hold_s,
                limit,
                json,
            } => {
                let store = Store::new();
                let since_s = since_or_exit(&since);
                let min_samples = intel::effective_min_samples(Some(min_samples));
                let limit = query::effective_limit(limit);
                let thresholds = intel::AnomalyThresholds {
                    churn_min_destinations: churn_min,
                    burst_min_latest_sockets: burst_min_sockets,
                    burst_factor,
                    burst_min_above_max,
                    recent_s,
                    udp_hold_s,
                }
                .clamped();
                let now = now_ms();
                let (loaded, data) = intel::anomalies_with_thresholds(
                    &store,
                    since_s,
                    process.as_deref(),
                    min_samples,
                    limit,
                    now,
                    thresholds,
                );
                if json {
                    let q = serde_json::json!({"since_s": since_s, "process": process, "min_baseline_samples": min_samples, "limit": limit});
                    print_json(&query::envelope("anomalies", q, &loaded, &data));
                } else {
                    human_anomalies(&data);
                }
            }
            Cmd::Investigate {
                process,
                since,
                min_samples,
                limit,
                json,
            } => {
                let store = Store::new();
                let since_s = since_or_exit(&since);
                let min_samples = intel::effective_min_samples(Some(min_samples));
                let limit = query::effective_limit(limit);
                let now = now_ms();
                let (loaded, data) =
                    intel::investigate(&store, since_s, &process, min_samples, limit, now);
                if json {
                    let q = serde_json::json!({"since_s": since_s, "process": process, "min_baseline_samples": min_samples, "limit": limit});
                    print_json(&query::envelope("investigate", q, &loaded, &data));
                } else {
                    human_investigate(&data);
                }
            }
            Cmd::Compare {
                since_a,
                since_b,
                limit,
                json,
            } => {
                let store = Store::new();
                let since_a_s = since_or_exit(&since_a);
                let since_b_s = since_or_exit(&since_b);
                let limit = query::effective_limit(limit);
                let now = now_ms();
                let (loaded, data) = intel::compare(&store, since_a_s, since_b_s, limit, now)?;
                if json {
                    let q = serde_json::json!({"since_a_s": since_a_s, "since_b_s": since_b_s, "limit": limit});
                    print_json(&query::envelope("compare", q, &loaded, &data));
                } else {
                    human_compare(&data);
                }
            }
            Cmd::Timeline {
                since,
                process,
                limit,
                json,
            } => {
                let store = Store::new();
                let since_s = since_or_exit(&since);
                let limit = query::effective_limit(limit);
                let now = now_ms();
                let (loaded, data) =
                    intel::timeline(&store, since_s, process.as_deref(), limit, now);
                if json {
                    let q =
                        serde_json::json!({"since_s": since_s, "process": process, "limit": limit});
                    print_json(&query::envelope("timeline", q, &loaded, &data));
                } else {
                    human_timeline(&data);
                }
            }
            Cmd::NetworkGraph {
                since,
                process,
                limit,
                json,
            } => {
                let store = Store::new();
                let since_s = since_or_exit(&since);
                let limit = query::effective_limit(limit);
                let now = now_ms();
                let (loaded, data) =
                    graph::network_graph(&store, since_s, process.as_deref(), limit, now);
                if json {
                    let q =
                        serde_json::json!({"since_s": since_s, "process": process, "limit": limit});
                    print_json(&query::envelope("network_graph", q, &loaded, &data));
                } else {
                    human_network_graph(&data);
                }
            }
            Cmd::ProcessHistory {
                since,
                process,
                limit,
                json,
            } => {
                let store = Store::new();
                let since_s = since_or_exit(&since);
                let limit = query::effective_limit(limit);
                let now = now_ms();
                let (loaded, data) =
                    graph::process_history(&store, since_s, process.as_deref(), limit, now);
                if json {
                    let q =
                        serde_json::json!({"since_s": since_s, "process": process, "limit": limit});
                    print_json(&query::envelope("process_history", q, &loaded, &data));
                } else {
                    human_process_history(&data);
                }
            }
            Cmd::Explain {
                process,
                since,
                min_samples,
                limit,
                json,
            } => {
                let store = Store::new();
                let since_s = since_or_exit(&since);
                let min_samples = intel::effective_min_samples(Some(min_samples));
                let limit = query::effective_limit(limit);
                let now = now_ms();
                let (loaded, data) =
                    intel::explain(&store, since_s, &process, min_samples, limit, now);
                if json {
                    let q = serde_json::json!({"since_s": since_s, "process": process, "min_baseline_samples": min_samples, "limit": limit});
                    print_json(&query::envelope("explain", q, &loaded, &data));
                } else {
                    human_explain(&data);
                }
            }
            Cmd::Trace {
                process,
                since,
                depth,
                json,
            } => {
                let store = Store::new();
                let since_s = since_or_exit(&since);
                let depth = graph::effective_trace_depth(Some(depth));
                let now = now_ms();
                let (loaded, data) = graph::trace(&store, since_s, &process, depth, now);
                if json {
                    let q =
                        serde_json::json!({"since_s": since_s, "process": process, "depth": depth});
                    print_json(&query::envelope("trace", q, &loaded, &data));
                } else {
                    human_trace(&data);
                }
            }
            Cmd::Report {
                since,
                process,
                format,
                redact,
                out,
                yes,
                min_samples,
                limit,
            } => {
                if !redact && !yes {
                    return Err(
                        "report includes destination addresses; re-run with --redact to redact \
                         endpoints, or with --yes to confirm an unredacted report"
                            .into(),
                    );
                }
                let format = format.trim().to_ascii_lowercase();
                if !matches!(format.as_str(), "json" | "markdown" | "md") {
                    return Err(format!(
                        "invalid --format '{format}': use json, markdown, or md"
                    ));
                }
                let store = Store::new();
                let since_s = since_or_exit(&since);
                let min_samples = intel::effective_min_samples(Some(min_samples));
                let limit = query::effective_limit(limit);
                let now = now_ms();
                let (_, bundle) = report::build_report(
                    &store,
                    since_s,
                    process.as_deref(),
                    min_samples,
                    limit,
                    now,
                    redact,
                );
                let body = if matches!(format.as_str(), "markdown" | "md") {
                    report::report_markdown(&bundle)
                } else {
                    report::report_json(&bundle)? + "\n"
                };
                match out {
                    Some(path) => {
                        store::write_private_file(&path, body.as_bytes())
                            .map_err(|e| format!("failed to write {}: {e}", path.display()))?;
                        eprintln!(
                            "wrote {} ({} findings, redacted={})",
                            path.display(),
                            bundle.findings.len(),
                            bundle.redact_destinations
                        );
                    }
                    None => print!("{body}"),
                }
            }
            Cmd::Export {
                since,
                format,
                redact,
                out,
                yes,
            } => {
                if !redact && !yes {
                    return Err(
                        "export writes destination addresses to the output; re-run with \
                            --redact to redact endpoints, or with --yes to confirm an unredacted \
                            export"
                            .into(),
                    );
                }
                if format != "json" && format != "jsonl" {
                    return Err(format!("invalid --format '{format}': use json or jsonl"));
                }
                let store = Store::new();
                let since_s = since_or_exit(&since);
                let now = now_ms();
                let (_, bundle) = query::build_export(&store, since_s, redact, now);
                let body = if format == "jsonl" {
                    query::export_jsonl(&bundle)
                } else {
                    serde_json::to_string_pretty(&bundle).map_err(|e| e.to_string())? + "\n"
                };
                match out {
                    Some(path) => {
                        store::write_private_file(&path, body.as_bytes())
                            .map_err(|e| format!("failed to write {}: {e}", path.display()))?;
                        eprintln!(
                            "wrote {} ({} frames, {} events, redacted={})",
                            path.display(),
                            bundle.frames.len(),
                            bundle.events.len(),
                            bundle.redact_destinations
                        );
                    }
                    None => print!("{body}"),
                }
            }
            Cmd::Diagnose {
                topic,
                process,
                since,
                json,
            } => {
                let store = Store::new();
                let since_s = since_or_exit(&since);
                let topic = Topic::parse(&topic)?;
                let now = now_ms();
                let (loaded, d) = diagnose(&store, topic, process.as_deref(), since_s, now);
                if json {
                    let q = serde_json::json!({"since_s": since_s, "topic": topic.as_str(), "process": process});
                    print_json(&query::envelope("diagnose", q, &loaded, &d));
                } else {
                    human_diagnosis(&d);
                }
            }
            Cmd::Expect { action } => {
                use netlens::expected;
                let store = Store::new();
                let failed = |e: std::io::Error| e.to_string();
                match action {
                    ExpectAction::Add { program, exe, kind } => {
                        let added = expected::add(
                            &store,
                            &program,
                            exe.as_deref(),
                            kind.as_deref(),
                            now_ms(),
                        )
                        .map_err(failed)?;
                        println!("Added {} rule(s) for {program}", added.len());
                    }
                    ExpectAction::List { json } => {
                        let rules = expected::Rules::try_load(&store).map_err(failed)?.0;
                        if json {
                            print_json(&rules);
                        } else if rules.is_empty() {
                            println!("Nothing is marked as expected");
                        } else {
                            for r in rules {
                                println!(
                                    "{}  kind={}  exe={}  added {}",
                                    r.program,
                                    r.kind.as_deref().unwrap_or("all"),
                                    r.exe.as_deref().unwrap_or("unreadable"),
                                    r.added_at
                                );
                            }
                        }
                    }
                    ExpectAction::Remove { program, kind, exe } => {
                        let n = expected::remove(&store, &program, kind.as_deref(), exe.as_deref())
                            .map_err(failed)?;
                        println!("Removed {n} rule(s) for {program}");
                    }
                }
            }
            Cmd::Alerts { json } => {
                let data = netlens::expected::alerts(&Store::new(), now_ms());
                if json {
                    print_json(&data);
                } else {
                    for a in &data.alerts {
                        println!("{}: {}", a.title, a.body);
                    }
                    println!(
                        "{} alert(s), {} marked as expected",
                        data.alerts.len(),
                        data.suppressed_expected
                    );
                }
            }
            Cmd::Mcp => {
                let store = Store::new();
                netlens::mcp::run(&store).map_err(|e| format!("mcp error: {e}"))?;
            }
            Cmd::Monitor {
                interval_ms,
                retention_s,
                max_bytes,
            } => {
                let cfg = MonitorConfig {
                    interval_ms,
                    retention_s,
                    max_bytes,
                };
                cfg.validate()?;
                let store = Store::new();
                let _lock = store.lock_collector().map_err(|e| e.to_string())?;
                eprintln!(
                    "netlens monitor started ({state_dir_hint}, interval {interval_ms} ms, retention {retention_s}s, cap {max_bytes} bytes)"
                );
                netlens::log_event!(
                    Level::Info,
                    "monitor",
                    "collector started",
                    "state_dir" => store.dir.display().to_string(),
                    "interval_ms" => interval_ms,
                    "retention_s" => retention_s,
                    "max_bytes" => max_bytes,
                );
                let mut core = MonitorCore::new(cfg, store);
                loop {
                    core.tick(true);
                    std::thread::sleep(Duration::from_millis(core.cfg.interval_ms));
                }
            }
            Cmd::Tui {
                interval_ms,
                retention_s,
                max_bytes,
            } => {
                let cfg = MonitorConfig {
                    interval_ms,
                    retention_s,
                    max_bytes,
                };
                cfg.validate()?;
                netlens::tui::run(cfg, Store::new()).map_err(|e| format!("tui error: {e}"))?;
            }
        }
        Ok(())
    })();
    match &result {
        Ok(()) => netlens::log_event!(
            Level::Info,
            "cli",
            "command finished",
            "command" => command,
            "duration_ms" => started.elapsed().as_millis() as u64,
        ),
        Err(e) => netlens::log_event!(
            Level::Error,
            "cli",
            "command failed",
            "command" => command,
            "error" => e.clone(),
            "duration_ms" => started.elapsed().as_millis() as u64,
        ),
    }
    result
}

fn main() -> ExitCode {
    // Rust ignores SIGPIPE, which turns `netlens ... | head` into a panic.
    // Restore the usual Unix behaviour and exit quietly.
    // SAFETY: called before any thread starts; SIG_DFL installs no handler.
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("netlens: {e}");
            ExitCode::from(2)
        }
    }
}
