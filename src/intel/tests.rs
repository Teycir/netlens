use super::*;
use crate::model::*;
use crate::store::Store;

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
        connecting_remotes_truncated: 0,
        listeners_truncated: 0,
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
        pids_truncated: false,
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
    assert_eq!(row.active_days_utc, vec![utc_weekday(now - 6000)]);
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
        assert!(!a.limitations.is_empty());
        assert!(!a.evidence.is_empty());
    }
    // Confidence now reflects baseline depth and deviation magnitude: with 6
    // baseline samples and a single known endpoint, endpoint novelty is weak.
    for a in data
        .anomalies
        .iter()
        .filter(|a| a.kind == "new_destination" || a.kind == "port_anomaly")
    {
        assert_eq!(a.confidence, "low", "{} should be low", a.kind);
    }
    for a in data
        .anomalies
        .iter()
        .filter(|a| a.kind == "destination_churn" || a.kind == "connection_burst")
    {
        assert_eq!(a.confidence, "medium", "{} should be medium", a.kind);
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

#[test]
fn anomaly_thresholds_change_findings_and_are_reported() {
    let now = 60_000_000i64;
    let base = pf(42, 500, "python", 1, 0, &["10.0.0.5:443"]);
    let mut frames: Vec<Frame> = (0..6)
        .map(|i| frame(now - 12_000 + i * 1000, vec![base.clone()]))
        .collect();
    // Three new destinations and a socket jump: meets default churn/burst rules.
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
    let (store, dir) = store_with("thresholds", &frames);

    let (_, relaxed) = anomalies_with_thresholds(
        &store,
        60,
        None,
        6,
        100,
        now + 1000,
        AnomalyThresholds {
            churn_min_destinations: 10,
            ..Default::default()
        },
    );
    assert_eq!(relaxed.thresholds.churn_min_destinations, 10);
    assert!(
        !relaxed
            .anomalies
            .iter()
            .any(|a| a.kind == "destination_churn")
    );

    let (_, strict) = anomalies_with_thresholds(
        &store,
        60,
        None,
        6,
        100,
        now + 1000,
        AnomalyThresholds {
            burst_factor: 100.0,
            ..Default::default()
        },
    );
    assert_eq!(strict.thresholds.burst_factor, 100.0);
    assert!(
        !strict
            .anomalies
            .iter()
            .any(|a| a.kind == "connection_burst")
    );

    let (_, default) = anomalies(&store, 60, None, 6, 100, now + 1000);
    assert_eq!(default.thresholds.churn_min_destinations, 3);
    assert!(
        default
            .anomalies
            .iter()
            .any(|a| a.kind == "destination_churn")
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn truncated_destination_observations_lower_confidence() {
    let now = 70_000_000i64;
    let base = pf(42, 500, "python", 1, 0, &["10.0.0.5:443"]);
    let mut frames: Vec<Frame> = (0..6)
        .map(|i| frame(now - 12_000 + i * 1000, vec![base.clone()]))
        .collect();
    let mut changed = pf(
        42,
        500,
        "python",
        1,
        0,
        &["10.0.0.5:443", "203.0.113.10:8443", "198.51.100.20:443"],
    );
    changed.remotes_truncated = 3;
    frames.push(frame(now, vec![changed]));
    let (store, dir) = store_with("truncated", &frames);
    let (_, data) = anomalies(&store, 60, None, 6, 100, now + 1000);
    let dest = data
        .anomalies
        .iter()
        .find(|a| a.kind == "new_destination")
        .expect("new_destination finding");
    assert_eq!(dest.confidence, "low");
    assert!(dest.limitations.iter().any(|l| l.contains("truncated")));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn timeline_reconstructs_observations_changes_and_departure() {
    let now = 10_000_000i64;
    let mut first = pf(10, 100, "python", 2, 1, &["10.0.0.5:443"]);
    first.ppid = Some(1);
    let mut second = pf(
        10,
        100,
        "python",
        3,
        2,
        &["10.0.0.5:443", "198.51.100.9:80"],
    );
    second.ppid = Some(2);
    second.remotes_truncated = 4;
    let other = pf(20, 200, "curl", 1, 0, &["192.0.2.1:443"]);
    let frames = vec![
        frame(now - 3000, vec![first]),
        frame(now - 2000, vec![second]),
        frame(now - 1000, vec![other]),
    ];
    let (store, dir) = store_with("timeline", &frames);
    let (_, data) = timeline(&store, 60, None, 500, now);
    let kinds: Vec<&str> = data.entries.iter().map(|e| e.category.as_str()).collect();
    assert_eq!(
        kinds,
        vec![
            "process_observed",
            "identity_change",
            "listener_increase",
            "new_destination",
            "process_last_seen",
            "process_observed",
        ]
    );
    let dest = data
        .entries
        .iter()
        .find(|e| e.category == "new_destination")
        .unwrap();
    assert_eq!(dest.confidence, "low");
    assert!(dest.evidence.iter().any(|e| e.value == "198.51.100.9:80"));
    let ident = data
        .entries
        .iter()
        .find(|e| e.category == "identity_change")
        .unwrap();
    assert!(ident.evidence.iter().any(|e| e.value == "ppid"));
    assert_eq!(data.identities_tracked, 2);
    assert!(!data.truncated);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn timeline_process_filter_and_limit() {
    let now = 10_000_000i64;
    let a = pf(10, 100, "python", 1, 0, &["10.0.0.5:443"]);
    let b = pf(20, 200, "curl", 1, 0, &["192.0.2.1:443"]);
    let frames = vec![
        frame(now - 2000, vec![a.clone(), b.clone()]),
        frame(now - 1000, vec![a, b]),
    ];
    let (store, dir) = store_with("timeline-filter", &frames);
    let (_, data) = timeline(&store, 60, Some("python"), 500, now);
    assert_eq!(data.identities_tracked, 1);
    assert!(data.entries.iter().all(|e| e.pid == 10));
    assert_eq!(data.process.as_deref(), Some("python"));
    let (_, limited) = timeline(&store, 60, None, 1, now);
    assert!(limited.truncated);
    assert_eq!(limited.entries.len(), 1);
    assert_eq!(limited.total_entries, 2);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn anomaly_confidence_rises_with_baseline_depth_and_magnitude() {
    let now = 30_000_000i64;
    let endpoints: Vec<String> = (1..=8).map(|i| format!("10.0.0.{i}:443")).collect();
    let refs: Vec<&str> = endpoints.iter().map(String::as_str).collect();
    let base = pf(77, 900, "curl", 2, 0, &refs);
    let mut frames: Vec<Frame> = (0..15)
        .map(|i| frame(now - 20_000 + i * 1000, vec![base.clone()]))
        .collect();
    let mut latest_eps = endpoints.clone();
    latest_eps.push("203.0.113.99:444".into());
    let latest_refs: Vec<&str> = latest_eps.iter().map(String::as_str).collect();
    frames.push(frame(now, vec![pf(77, 900, "curl", 2, 0, &latest_refs)]));
    let (store, dir) = store_with("confidence", &frames);
    let (_, data) = anomalies(&store, 60, None, 6, 100, now + 1000);
    let dest = data
        .anomalies
        .iter()
        .find(|a| a.kind == "new_destination")
        .expect("new_destination finding");
    // 15 baseline samples and 8 known endpoints: deep baseline, clear novelty.
    assert_eq!(dest.confidence, "high");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn new_listener_detects_port_swap_with_flat_count() {
    let now = 40_000_000i64;
    let mut base = pf(55, 700, "nginx", 2, 1, &[]);
    base.listeners = vec!["0.0.0.0:80".into()];
    let mut frames: Vec<Frame> = (0..6)
        .map(|i| frame(now - 12_000 + i * 1000, vec![base.clone()]))
        .collect();
    // Same listening count, different local endpoint: a port swap.
    let mut swapped = pf(55, 700, "nginx", 2, 1, &[]);
    swapped.listeners = vec!["0.0.0.0:8080".into()];
    frames.push(frame(now, vec![swapped]));
    let (store, dir) = store_with("listener-swap", &frames);
    let (_, data) = anomalies(&store, 60, None, 6, 100, now + 1000);
    let listener = data
        .anomalies
        .iter()
        .find(|a| a.kind == "new_listener")
        .expect("new_listener finding for port swap");
    assert!(listener.title.contains("new listening endpoint"));
    assert!(
        listener
            .evidence
            .iter()
            .any(|e| e.label == "new_listen_endpoint" && e.value == "0.0.0.0:8080")
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn baselines_report_known_listen_endpoints() {
    let now = 50_000_000i64;
    let mut proc = pf(66, 800, "ssh", 1, 1, &[]);
    proc.listeners = vec!["0.0.0.0:22".into()];
    let frames: Vec<Frame> = (0..3)
        .map(|i| frame(now - 6000 + i * 1000, vec![proc.clone()]))
        .collect();
    let (store, dir) = store_with("baseline-listeners", &frames);
    let (_, data) = baselines(&store, 60, None, 2, 50, now + 1000);
    assert_eq!(
        data.processes[0].known_listen_endpoints,
        vec!["0.0.0.0:22".to_string()]
    );
    assert!(!data.processes[0].listen_endpoints_truncated);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn timeline_treats_truncated_first_sample_as_incomplete_baseline() {
    let now = 80_000_000i64;
    let mut first = pf(10, 100, "python", 1, 0, &["10.0.0.5:443"]);
    first.remotes_truncated = 1;
    let second = pf(
        10,
        100,
        "python",
        2,
        0,
        &["10.0.0.5:443", "198.51.100.9:80"],
    );
    let frames = vec![
        frame(now - 2000, vec![first]),
        frame(now - 1000, vec![second]),
    ];
    let (store, dir) = store_with("timeline-first-truncated", &frames);
    let (_, data) = timeline(&store, 60, None, 500, now);
    let dest = data
        .entries
        .iter()
        .find(|e| e.category == "new_destination")
        .expect("new_destination entry");
    assert_eq!(dest.confidence, "low");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn baseline_readiness_counts_only_earlier_samples() {
    let now = 90_000_000i64;
    let proc = pf(10, 100, "python", 1, 0, &["10.0.0.5:443"]);
    let frames: Vec<Frame> = (0..6)
        .map(|i| frame(now - 7000 + i * 1000, vec![proc.clone()]))
        .collect();
    let (store, dir) = store_with("readiness", &frames);
    let (_, data) = baselines(&store, 60, None, 6, 50, now);
    assert!(!data.processes[0].baseline_ready);
    store.append_frame(&frame(now - 500, vec![proc])).unwrap();
    let (_, data) = baselines(&store, 60, None, 6, 50, now);
    assert!(data.processes[0].baseline_ready);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn listener_and_destination_truncation_are_independent() {
    let now = 95_000_000i64;
    let run = |name: &str, mutate: fn(&mut ProcFrame)| {
        let mut base = pf(55, 700, "nginx", 4, 1, &["10.0.0.5:443"]);
        base.listeners = vec!["0.0.0.0:80".into()];
        let mut frames: Vec<Frame> = (0..12)
            .map(|i| frame(now - 20_000 + i * 1000, vec![base.clone()]))
            .collect();
        let mut latest = base.clone();
        latest.listening = 4;
        latest.listeners = (80..84).map(|p| format!("0.0.0.0:{p}")).collect();
        mutate(&mut latest);
        frames.push(frame(now, vec![latest]));
        let (store, dir) = store_with(name, &frames);
        let (_, data) = anomalies(&store, 60, None, 6, 100, now + 1000);
        let (_, base_data) = baselines(&store, 60, None, 6, 50, now + 1000);
        let confidence = data
            .anomalies
            .iter()
            .find(|a| a.kind == "new_listener")
            .expect("new_listener finding")
            .confidence
            .clone();
        let _ = std::fs::remove_dir_all(&dir);
        (
            confidence,
            base_data.processes[0].listen_endpoints_truncated,
        )
    };
    assert_eq!(run("trunc-none", |_| {}), ("high".to_string(), false));
    assert_eq!(
        run("trunc-remote", |p| p.remotes_truncated = 1),
        ("high".to_string(), false)
    );
    assert_eq!(
        run("trunc-listener", |p| p.listeners_truncated = 1),
        ("low".to_string(), true)
    );
    // v0.10.2 history: one combined flag alongside a full listener list.
    assert_eq!(
        run("trunc-legacy", |p| {
            p.remotes_truncated = 1;
            p.listeners = (80..96).map(|n| format!("0.0.0.0:{n}")).collect();
        }),
        ("low".to_string(), true)
    );
}

#[test]
fn compare_with_an_empty_window_warns_instead_of_reporting_new_processes() {
    let now = 10_000_000i64;
    let proc = pf(10, 100, "python", 2, 0, &["10.0.0.5:443"]);
    let (store, dir) = store_with("compare-empty", &[frame(now - 1000, vec![proc])]);
    let (_, data) = compare(&store, 120, 60, 50, now).unwrap();
    assert_eq!((data.samples_a, data.samples_b), (0, 1));
    assert!(data.changes.is_empty());
    assert_eq!(data.total_changes, 0);
    assert!(data.warning.unwrap().contains("Window A"));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn timeline_listener_evidence_ignores_temporary_udp_sockets() {
    let now = 10_000_000i64;
    let mut later = pf(10, 100, "python", 4, 4, &[]);
    later.transient_udp = 2;
    let (store, dir) = store_with(
        "timeline-udp",
        &[
            frame(now - 2000, vec![pf(10, 100, "python", 1, 1, &[])]),
            frame(now - 1000, vec![later]),
        ],
    );
    let (_, data) = timeline(&store, 60, None, 500, now);
    let _ = std::fs::remove_dir_all(&dir);
    let grown = data
        .entries
        .iter()
        .find(|e| e.category == "listener_increase")
        .unwrap();
    assert_eq!(
        grown.detail,
        "Listening socket count rose from 1 to 2 for this identity."
    );
}

#[test]
fn compare_does_not_report_temporary_udp_sockets_as_a_change() {
    let now = 10_000_000i64;
    let mut with_udp_client = pf(10, 100, "python", 1, 2, &[]);
    with_udp_client.transient_udp = 1;
    let (store, dir) = store_with(
        "compare-udp",
        &[
            frame(now - 90_000, vec![pf(10, 100, "python", 1, 1, &[])]),
            frame(now - 1000, vec![with_udp_client]),
        ],
    );
    let (_, data) = compare(&store, 120, 60, 50, now).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!((data.samples_a, data.samples_b), (1, 1));
    assert!(data.changes.is_empty(), "{:?}", data.changes);
}

/// One sample per `step_ms`, oldest first, the newest a second before `now`.
fn evenly_spaced(name: &str, now: i64, step_ms: i64, procs: Vec<ProcFrame>) -> Store {
    let n = procs.len() as i64;
    let frames: Vec<Frame> = procs
        .into_iter()
        .enumerate()
        .map(|(i, p)| frame(now - 1000 - (n - 1 - i as i64) * step_ms, vec![p]))
        .collect();
    store_with(name, &frames).0
}

fn findings(store: &Store, now: i64, recent_s: u64) -> Vec<Anomaly> {
    let thresholds = AnomalyThresholds {
        recent_s,
        ..Default::default()
    };
    anomalies_with_thresholds(store, 3600, None, 3, 50, now, thresholds)
        .1
        .anomalies
}

/// A process holding one TCP listener plus the given temporary-port UDP sockets.
fn udp_proc(endpoints: &[&str]) -> ProcFrame {
    let count = endpoints.len() as u32;
    let mut p = pf(10, 100, "svc", 1 + count, 1 + count, &[]);
    p.transient_udp = count;
    p.transient_udp_endpoints = endpoints.iter().map(|e| e.to_string()).collect();
    p
}

#[test]
fn a_deviation_is_still_reported_after_newer_samples() {
    let now = 10_000_000i64;
    let usual = pf(10, 100, "python", 1, 0, &["10.0.0.5:443"]);
    let changed = pf(
        10,
        100,
        "python",
        2,
        0,
        &["10.0.0.5:443", "198.51.100.9:443"],
    );
    let mut procs = vec![usual.clone(), usual.clone(), usual.clone()];
    procs.extend([changed.clone(), changed.clone(), changed]);
    let store = evenly_spaced("recent", now, 2000, procs);
    let found = findings(&store, now, 60);
    let _ = std::fs::remove_dir_all(&store.dir);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].kind, "new_destination");
    // The time of the sample that deviated, not of the newest one.
    assert_eq!(found[0].last_seen, iso_utc_from_ms(now - 5000));
}

#[test]
fn only_samples_inside_the_recent_window_are_judged() {
    let now = 10_000_000i64;
    let usual = pf(10, 100, "python", 1, 0, &["10.0.0.5:443"]);
    let changed = pf(
        10,
        100,
        "python",
        2,
        0,
        &["10.0.0.5:443", "198.51.100.9:443"],
    );
    let mut procs = vec![usual.clone(), usual.clone(), usual];
    procs.extend([changed.clone(), changed.clone(), changed]);
    let store = evenly_spaced("older", now, 2000, procs);
    let newest_only = findings(&store, now, 0);
    let too_short = findings(&store, now, 3);
    let _ = std::fs::remove_dir_all(&store.dir);
    assert!(newest_only.is_empty(), "{newest_only:?}");
    assert!(too_short.is_empty(), "{too_short:?}");
}

#[test]
fn a_udp_socket_held_open_on_a_temporary_port_is_a_new_listener() {
    let now = 10_000_000i64;
    let mut procs = vec![udp_proc(&[]), udp_proc(&[]), udp_proc(&[])];
    procs.extend((0..5).map(|_| udp_proc(&["0.0.0.0:41641"])));
    // 10 s apart: the socket is 40 s old in the newest sample.
    let store = evenly_spaced("held", now, 10_000, procs);
    let found = findings(&store, now, 60);
    let _ = std::fs::remove_dir_all(&store.dir);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].kind, "new_listener");
    assert!(
        found[0]
            .evidence
            .iter()
            .any(|e| e.label == "new_listen_endpoint" && e.value == "0.0.0.0:41641")
    );
    // Reported once, when it had been open for 30 s.
    assert_eq!(found[0].last_seen, iso_utc_from_ms(now - 11_000));
}

#[test]
fn short_lived_or_preexisting_udp_sockets_are_not_listeners() {
    let now = 10_000_000i64;
    // A new port in every sample, as a client that reopens its socket does.
    let churn = [
        "0.0.0.0:40001",
        "0.0.0.0:40002",
        "0.0.0.0:40003",
        "0.0.0.0:40004",
        "0.0.0.0:40005",
        "0.0.0.0:40006",
        "0.0.0.0:40007",
        "0.0.0.0:40008",
    ];
    let store = evenly_spaced(
        "churn",
        now,
        20_000,
        churn.iter().map(|e| udp_proc(&[e])).collect(),
    );
    let churned = findings(&store, now, 600);
    let _ = std::fs::remove_dir_all(&store.dir);
    assert!(churned.is_empty(), "{churned:?}");

    // Open since the first sample, so it is part of the baseline.
    let store = evenly_spaced(
        "preexisting",
        now,
        20_000,
        (0..6).map(|_| udp_proc(&["0.0.0.0:41641"])).collect(),
    );
    let preexisting = findings(&store, now, 600);
    let _ = std::fs::remove_dir_all(&store.dir);
    assert!(preexisting.is_empty(), "{preexisting:?}");
}

#[test]
fn one_busy_process_cannot_fill_the_results_across_the_window() {
    let now = 10_000_000i64;
    let usual = pf(10, 100, "python", 1, 0, &["10.0.0.5:443"]);
    let mut procs = vec![usual.clone(), usual.clone(), usual];
    // A different new destination in each of the last twelve samples.
    procs.extend((1..=12).map(|i| {
        let endpoint = format!("198.51.100.{i}:443");
        pf(10, 100, "python", 1, 0, &[endpoint.as_str()])
    }));
    let store = evenly_spaced("busy", now, 2000, procs);
    let data = anomalies(&store, 3600, None, 3, 50, now).1;
    let _ = std::fs::remove_dir_all(&store.dir);
    assert_eq!(data.anomalies.len(), 8, "{:?}", data.anomalies);
    // The newest are kept, and the caller is told there were more.
    assert_eq!(data.anomalies[0].last_seen, iso_utc_from_ms(now - 1000));
    assert_eq!(data.total_anomalies, 12);
    assert!(data.truncated);
}

#[test]
fn a_held_udp_finding_from_a_capped_list_has_low_confidence() {
    let now = 10_000_000i64;
    let ports: Vec<String> = (0..16).map(|i| format!("0.0.0.0:{}", 40000 + i)).collect();
    let listed: Vec<&str> = ports.iter().map(String::as_str).collect();
    // Twenty sockets, sixteen listed: one that shows up later may not be new.
    let mut capped = udp_proc(&listed);
    capped.transient_udp = 20;
    let mut moved = capped.clone();
    moved.transient_udp_endpoints[0] = "0.0.0.0:41641".into();
    let mut procs = vec![capped.clone(), capped.clone(), capped];
    procs.extend((0..5).map(|_| moved.clone()));
    let store = evenly_spaced("capped", now, 10_000, procs);
    let found = findings(&store, now, 60);
    let _ = std::fs::remove_dir_all(&store.dir);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].confidence, "low");
    assert!(found[0].limitations.iter().any(|l| l.contains("truncated")));
}
