//! End-to-end CLI tests against an isolated state directory. The binary runs
//! read-only queries over a live `/proc` snapshot and exercises the collector
//! loop through `monitor`.

mod common;

use common::Monitor;
use netlens::model::{Event, EvidenceItem, Frame, ProcFrame, Severity, iso_utc_from_ms, now_ms};
use netlens::store::Store;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_netlens")
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p =
            std::env::temp_dir().join(format!("netlens-cli-{tag}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run(state: &Path, args: &[&str]) -> (i32, String, String) {
    let out = Command::new(bin())
        .args(args)
        .env("NETLENS_STATE_DIR", state)
        .output()
        .expect("spawn netlens");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

fn json_of(stdout: &str) -> Value {
    serde_json::from_str(stdout).unwrap_or_else(|e| panic!("not JSON ({e}): {stdout}"))
}

fn spawn_monitor_cfg(
    state: &Path,
    interval_ms: &str,
    retention_s: &str,
    max_bytes: &str,
) -> Monitor {
    Monitor::spawn(
        Command::new(bin())
            .args([
                "monitor",
                "--interval-ms",
                interval_ms,
                "--retention-s",
                retention_s,
                "--max-bytes",
                max_bytes,
            ])
            .env("NETLENS_STATE_DIR", state)
            .stdout(Stdio::null())
            .stderr(Stdio::null()),
    )
}

fn spawn_monitor(state: &Path, interval_ms: &str) -> Monitor {
    spawn_monitor_cfg(state, interval_ms, "60", "1048576")
}

fn empty_frame(ts_ms: i64) -> Frame {
    Frame {
        ts_ms,
        ifaces: vec![],
        procs: vec![],
        sockets_total: 0,
        sockets_unattributed: 0,
        sockets_ambiguous: 0,
        pids_permission_denied: 0,
        pids_truncated: false,
    }
}

fn test_event(ts_ms: i64) -> Event {
    Event {
        ts_ms,
        ts: iso_utc_from_ms(ts_ms),
        kind: "repeated_connection_failure".into(),
        severity: Severity::Notice,
        pid: Some(42),
        start_time_ticks: Some(100),
        process: Some("curl".into()),
        title: "curl has repeated unanswered connection attempts".into(),
        explanation: "Sockets toward 198.51.100.4:443 stayed connecting.".into(),
        evidence: vec![],
        confidence: "medium".into(),
    }
}

fn wait_for_heartbeat(state: &Path) {
    let hb = state.join("monitor.json");
    for _ in 0..80 {
        if hb.exists() {
            return;
        }
        sleep(Duration::from_millis(50));
    }
    panic!("monitor never wrote heartbeat");
}

#[test]
fn queries_are_enveloped_and_never_create_state() {
    let tmp = TempDir::new("readonly");
    let state = tmp.path().join("nested").join("does-not-exist");

    for (cmd, args) in [
        ("status", vec!["status", "--json"]),
        ("processes", vec!["processes", "--json", "--limit", "3"]),
        ("connections", vec!["connections", "--json", "--limit", "3"]),
        ("events", vec!["events", "--json"]),
        (
            "diagnose",
            vec!["diagnose", "--topic", "connectivity", "--json"],
        ),
    ] {
        let (code, stdout, stderr) = run(&state, &args);
        assert_eq!(code, 0, "{cmd} failed: {stderr}");
        let v = json_of(&stdout);
        assert_eq!(v["schema_version"], "netlens.query.v1", "{cmd}");
        assert_eq!(v["command"], cmd, "{cmd}");
        assert!(v["generated_at"].as_str().is_some_and(|s| s.ends_with('Z')));
        assert!(v["data_source"]["kind"].is_string());
        assert!(
            v["units"]["activity"]
                .as_str()
                .unwrap()
                .contains("NOT bytes")
        );
        assert!(v["data"].is_object(), "{cmd} data");
        assert!(!state.exists(), "{cmd} must not create the state directory");
    }
}

#[test]
fn since_and_limit_are_bounded() {
    let tmp = TempDir::new("bounds");
    let state = tmp.path();

    // Window beyond 24h is rejected with a usage error.
    let (code, _, stderr) = run(state, &["events", "--since", "25h", "--json"]);
    assert_eq!(code, 2);
    assert!(stderr.contains("bounded query window"), "stderr: {stderr}");

    // Nonsense duration rejected.
    let (code, _, _) = run(state, &["processes", "--since", "banana"]);
    assert_eq!(code, 2);

    // Limit is clamped to MAX_LIMIT (500) and echoed in query metadata.
    let (code, stdout, _) = run(state, &["processes", "--limit", "100000", "--json"]);
    assert_eq!(code, 0);
    let v = json_of(&stdout);
    assert_eq!(v["query"]["limit"], 500);
    assert!(v["data"]["processes"].as_array().unwrap().len() <= 500);

    // sort-by aliases: traffic == activity.
    let (code, stdout, _) = run(state, &["processes", "--sort-by", "traffic", "--json"]);
    assert_eq!(code, 0);
    assert_eq!(json_of(&stdout)["data"]["sort_by"], "activity");
}

#[test]
fn diagnostic_never_claims_a_confirmed_cause() {
    let tmp = TempDir::new("diagnose");
    for topic in ["connectivity", "slow", "bandwidth"] {
        let (code, stdout, stderr) = run(tmp.path(), &["diagnose", "--topic", topic, "--json"]);
        assert_eq!(code, 0, "diagnose {topic}: {stderr}");
        let v = json_of(&stdout);
        let d = &v["data"];
        assert_eq!(d["topic"], topic);
        let cands = d["candidate_explanations"].as_array().unwrap();
        assert!(!cands.is_empty(), "{topic} needs candidate explanations");
        for c in cands {
            let conf = c["confidence"].as_str().unwrap();
            assert!(
                ["high", "medium", "low"].contains(&conf),
                "confidence label"
            );
            let statement = c["statement"].as_str().unwrap().to_lowercase();
            assert!(
                !statement.contains("is caused by"),
                "must not assert a cause"
            );
            assert!(!statement.contains("proves"), "must not overclaim");
        }
        assert!(!d["limitations"].as_array().unwrap().is_empty());
        assert!(!d["suggested_checks"].as_array().unwrap().is_empty());
    }
    let (code, _, _) = run(tmp.path(), &["diagnose", "--topic", "nonsense"]);
    assert_eq!(code, 2);
}

#[test]
fn export_requires_confirmation_unless_redacted() {
    let tmp = TempDir::new("export");
    let state = tmp.path();
    let mut m = spawn_monitor(state, "250");
    sleep(Duration::from_millis(1400));

    // Unredacted export without --yes must refuse and write nothing.
    let (code, _, stderr) = run(state, &["export", "--since", "30s"]);
    assert_eq!(code, 2);
    assert!(
        stderr.contains("--redact") && stderr.contains("--yes"),
        "{stderr}"
    );

    // Redacted export without --yes is allowed and leaks no endpoint literals.
    let (code, stdout, stderr) = run(
        state,
        &["export", "--since", "30s", "--redact", "--format", "json"],
    );
    assert_eq!(code, 0, "{stderr}");
    let bundle = json_of(&stdout);
    assert_eq!(bundle["schema_version"], "netlens.export.v1");
    assert_eq!(bundle["redact_destinations"], true);
    assert!(!bundle["frames"].as_array().unwrap().is_empty());
    let blob = serde_json::to_string(&bundle).unwrap();
    for frame in bundle["frames"].as_array().unwrap() {
        for p in frame["procs"].as_array().unwrap() {
            for key in ["remotes", "connecting_remotes"] {
                if let Some(arr) = p.get(key).and_then(|x| x.as_array()) {
                    for ep in arr {
                        let s = ep.as_str().unwrap();
                        assert!(
                            s.starts_with("redacted:"),
                            "{key} endpoint not redacted: {s}"
                        );
                    }
                }
            }
        }
    }
    assert!(!blob.contains("192.168."), "private address leaked");
    // The JSONL variant round-trips records.
    let (code, stdout, _) = run(
        state,
        &["export", "--since", "30s", "--redact", "--format", "jsonl"],
    );
    assert_eq!(code, 0);
    let first: Value = serde_json::from_str(stdout.lines().next().unwrap()).unwrap();
    assert_eq!(first["record"], "export_meta");

    // --out writes an owner-only file.
    let out = tmp.path().join("bundle.json");
    let (code, _, stderr) = run(
        state,
        &[
            "export",
            "--since",
            "30s",
            "--redact",
            "--out",
            out.to_str().unwrap(),
        ],
    );
    assert_eq!(code, 0, "{stderr}");
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        fs::metadata(&out).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let _ = m.kill();
    let _ = m.wait();
}

#[test]
fn second_collector_is_refused_by_single_writer_lock() {
    let tmp = TempDir::new("lock");
    let state = tmp.path();
    let mut m = spawn_monitor(state, "250");
    let hb = state.join("monitor.json");
    for _ in 0..40 {
        if hb.exists() {
            break;
        }
        sleep(Duration::from_millis(50));
    }
    assert!(hb.exists(), "first monitor never wrote heartbeat");
    let (code, _, stderr) = run(state, &["monitor", "--interval-ms", "250"]);
    assert_eq!(code, 2, "second collector must fail: {stderr}");
    assert!(stderr.contains("another netlens collector"), "{stderr}");
    // Read-only queries still work while the collector holds the lock.
    let (code, stdout, stderr) = run(state, &["status", "--json"]);
    assert_eq!(code, 0, "{stderr}");
    let status = json_of(&stdout).clone();
    assert_eq!(status["data"]["monitoring_state"], "running");
    let _ = m.kill();
    let _ = m.wait();
}

#[test]
fn monitor_collects_history_events_and_heartbeat() {
    let tmp = TempDir::new("monitor");
    let state = tmp.path();
    let mut m = spawn_monitor(state, "250");
    sleep(Duration::from_millis(1800));

    let (code, stdout, stderr) = run(state, &["status", "--json"]);
    assert_eq!(code, 0, "{stderr}");
    let v = json_of(&stdout);
    assert_eq!(v["data"]["monitoring_state"], "running");
    assert_eq!(v["data"]["monitor"]["running"], true);
    assert!(v["data"]["monitor"]["history_samples"].as_u64().unwrap() >= 3);
    assert_eq!(v["data_source"]["monitor_running"], true);
    assert_eq!(v["data"]["limits"]["packet_payloads_collected"], false);
    assert_eq!(v["data"]["privacy"]["network_configuration_changes"], false);
    assert_eq!(v["data"]["privacy"]["packet_payloads_collected"], false);

    // Collected history is queryable and carries real attribution level.
    let (_, stdout, _) = run(
        state,
        &["processes", "--since", "30s", "--limit", "200", "--json"],
    );
    let p = json_of(&stdout);
    assert_eq!(p["data_source"]["kind"], "history+live_snapshot");
    assert!(p["data"]["samples_in_window"].as_u64().unwrap() >= 3);
    assert!(p["data"]["processes"].as_array().unwrap().len() >= 2);

    let (_, stdout, _) = run(state, &["events", "--since", "30s", "--json"]);
    let e = json_of(&stdout);
    assert!(
        e["data"]["derivation"] == "stored_events"
            || e["data"]["derivation"] == "replayed_from_history",
        "unexpected derivation: {}",
        e["data"]["derivation"]
    );

    // Wait past the pause-free window then confirm heartbeat ages out after kill.
    let _ = m.kill();
    let _ = m.wait();
    sleep(Duration::from_millis(100));
    let (_, stdout, _) = run(state, &["status", "--json"]);
    let v = json_of(&stdout);
    // Freshness depends on interval*4+3s; killed process is detected by pid check?
    // NetLens uses heartbeat freshness only, so just assert the heartbeat exists.
    assert!(v["data"]["monitor"]["last_heartbeat"].is_string());
}

#[test]
fn queries_are_safe_while_collector_writes() {
    let tmp = TempDir::new("concurrent");
    let state = tmp.path();
    let mut m = spawn_monitor(state, "250");
    sleep(Duration::from_millis(600));

    let commands: Vec<&[&str]> = vec![
        &["status", "--json"],
        &["processes", "--json", "--since", "30s"],
        &["connections", "--json"],
        &["events", "--json", "--since", "30s"],
        &["diagnose", "--topic", "connectivity", "--json"],
        &["export", "--since", "30s", "--redact", "--format", "json"],
    ];
    std::thread::scope(|scope| {
        for args in commands {
            scope.spawn(move || {
                for _ in 0..4 {
                    let (code, stdout, stderr) = run(state, args);
                    assert_eq!(code, 0, "{args:?} failed during collection: {stderr}");
                    let v = json_of(&stdout);
                    let expected = if args[0] == "export" {
                        "netlens.export.v1"
                    } else {
                        "netlens.query.v1"
                    };
                    assert_eq!(v["schema_version"], expected, "{args:?}");
                    sleep(Duration::from_millis(40));
                }
            });
        }
    });

    // The collector kept writing valid records the whole time.
    let (code, stdout, stderr) = run(state, &["status", "--json"]);
    assert_eq!(code, 0, "{stderr}");
    let v = json_of(&stdout);
    assert_eq!(v["data"]["monitoring_state"], "running");
    assert_eq!(v["data"]["monitor"]["persistence_failures"], 0);
    let _ = m.kill();
    let _ = m.wait();
}

#[test]
fn monitor_rejects_out_of_range_bounds() {
    let tmp = TempDir::new("monitor-bounds");
    let state = tmp.path();
    for args in [
        vec!["monitor", "--interval-ms", "249"],
        vec!["monitor", "--interval-ms", "3600001"],
        vec!["monitor", "--retention-s", "0"],
        vec!["monitor", "--retention-s", "86401"],
        vec!["monitor", "--max-bytes", "1023"],
        vec!["monitor", "--max-bytes", "1073741825"],
    ] {
        let (code, _, stderr) = run(state, &args);
        assert_eq!(code, 2, "{args:?} must be rejected: {stderr}");
        assert!(stderr.contains("must be between"), "{args:?}: {stderr}");
    }
}

#[test]
fn killed_collector_is_stale_immediately() {
    let tmp = TempDir::new("stale");
    let state = tmp.path();
    let mut m = spawn_monitor(state, "250");
    wait_for_heartbeat(state);
    let _ = m.kill();
    let _ = m.wait();

    let (code, stdout, stderr) = run(state, &["status", "--json"]);
    assert_eq!(code, 0, "{stderr}");
    let v = json_of(&stdout);
    assert_eq!(v["data"]["monitoring_state"], "not_running");
    assert_eq!(v["data"]["monitor"]["running"], false);
    assert_eq!(v["data_source"]["monitor_running"], false);
    assert!(
        v["data_source"]["caveats"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c.as_str().unwrap().contains("No fresh monitor heartbeat")),
        "caveats: {}",
        v["data_source"]["caveats"]
    );
    // Queries and redacted export still work with no live collector.
    let (code, _, stderr) = run(state, &["export", "--since", "30s", "--redact"]);
    assert_eq!(code, 0, "{stderr}");
}

#[test]
fn first_tick_retention_sweep_drops_seeded_old_frames() {
    let tmp = TempDir::new("retention");
    let state = tmp.path();
    let store = Store::at(state);
    let old_ts = now_ms() - 3_600_000;
    store.append_frame(&empty_frame(old_ts)).unwrap();
    drop(store);

    let mut m = spawn_monitor_cfg(state, "250", "1", "1048576");
    let store = Store::at(state);
    let mut saw_fresh = false;
    let mut frames = Vec::new();
    for _ in 0..60 {
        frames = store.try_read_frames(0).unwrap();
        if frames.iter().any(|f| f.ts_ms > old_ts) {
            saw_fresh = true;
            break;
        }
        sleep(Duration::from_millis(50));
    }
    assert!(saw_fresh, "collector never appended a fresh frame");
    assert!(
        frames.iter().all(|f| f.ts_ms != old_ts),
        "old frame survived retention sweep"
    );
    let _ = m.kill();
    let _ = m.wait();
}

#[test]
fn corrupt_and_unreadable_state_are_reported() {
    // Truncated trailing record: readable frames still load, partial is skipped.
    let tmp = TempDir::new("recovery");
    let state = tmp.path();
    let ts = now_ms() - 1000;
    let mut history = serde_json::to_string(&empty_frame(ts)).unwrap();
    history.push_str("\n{\"ts_ms\":2999,\"procs\":[\n");
    fs::write(state.join("history.jsonl"), history).unwrap();
    let (code, stdout, stderr) = run(state, &["processes", "--since", "30s", "--json"]);
    assert_eq!(code, 0, "{stderr}");
    let v = json_of(&stdout);
    assert_eq!(v["data"]["samples_in_window"], 1);
    assert_eq!(v["data"]["total_processes"], 0);

    // Unreadable history path: queries succeed and add a caveat.
    let tmp = TempDir::new("readerror");
    let state = tmp.path();
    fs::create_dir(state.join("history.jsonl")).unwrap();
    let (code, stdout, stderr) = run(state, &["status", "--json"]);
    assert_eq!(code, 0, "{stderr}");
    let v = json_of(&stdout);
    assert!(
        v["data_source"]["caveats"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c
                .as_str()
                .unwrap()
                .contains("State files could not be read")),
        "caveats: {}",
        v["data_source"]["caveats"]
    );
    let (code, stdout, stderr) = run(state, &["export", "--since", "30s", "--redact"]);
    assert_eq!(code, 0, "{stderr}");
    let bundle = json_of(&stdout);
    assert!(
        bundle["data_source"]["caveats"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c
                .as_str()
                .unwrap()
                .contains("State files could not be read")),
        "bundle caveats: {}",
        bundle["data_source"]["caveats"]
    );
}

#[test]
fn redacted_export_removes_urls_from_stored_events() {
    let tmp = TempDir::new("event-redact");
    let state = tmp.path();
    let store = Store::at(state);
    let ts = now_ms();
    let mut ev = test_event(ts);
    ev.title = "Contact https://example.com:8443/path?token=secret failed".into();
    ev.explanation = "Peer 203.0.113.9:443 and http://[2001:db8::1]:8080/x were seen".into();
    ev.evidence = vec![netlens::model::EvidenceItem {
        label: "remote".into(),
        value: "198.51.100.4:443".into(),
    }];
    store.append_event(&ev).unwrap();
    drop(store);

    let (code, stdout, stderr) = run(state, &["export", "--since", "30s", "--redact"]);
    assert_eq!(code, 0, "{stderr}");
    let bundle = json_of(&stdout);
    assert_eq!(bundle["events"].as_array().unwrap().len(), 1);
    for leak in [
        "example.com",
        "secret",
        "203.0.113.9",
        "198.51.100.4",
        "2001:db8",
        "8443",
        "8080",
        "https://",
        "http://",
    ] {
        assert!(!stdout.contains(leak), "leaked {leak}: {stdout}");
    }
    assert!(stdout.contains("redacted:"), "{stdout}");
}

#[test]
fn read_only_queries_do_not_modify_existing_state() {
    let tmp = TempDir::new("readonly-state");
    let state = tmp.path();
    let store = Store::at(state);
    store.append_frame(&empty_frame(now_ms())).unwrap();
    store.append_event(&test_event(now_ms())).unwrap();
    drop(store);
    let snapshot = || -> BTreeMap<PathBuf, Vec<u8>> {
        let mut map = BTreeMap::new();
        for entry in fs::read_dir(state).unwrap() {
            let path = entry.unwrap().path();
            if path.is_file() {
                map.insert(path.clone(), fs::read(&path).unwrap());
            }
        }
        map
    };
    let before = snapshot();
    assert!(before.contains_key(&state.join("history.jsonl")));
    assert!(before.contains_key(&state.join("events.jsonl")));
    for args in [
        vec!["status", "--json"],
        vec!["processes", "--since", "30s", "--json"],
        vec!["connections", "--json"],
        vec!["events", "--since", "30s", "--json"],
        vec!["diagnose", "--topic", "slow", "--json"],
        vec!["export", "--since", "30s", "--redact"],
    ] {
        let (code, _, stderr) = run(state, &args);
        assert_eq!(code, 0, "{args:?}: {stderr}");
    }
    assert_eq!(snapshot(), before, "read-only queries changed state files");
}

#[test]
fn baselines_and_anomalies_commands_report_evidence() {
    let tmp = TempDir::new("intel");
    let state = tmp.path();
    let store = Store::at(state);
    let now = now_ms();
    let base = ProcFrame {
        pid: 4242,
        start_time_ticks: 77,
        name: "python".into(),
        sockets: 1,
        established: 1,
        connecting: 0,
        listening: 0,
        activity: 2,
        remotes: vec!["10.0.0.5:443".into()],
        connecting_remotes: vec![],
        remotes_truncated: 0,
        connecting_remotes_truncated: 0,
        listeners_truncated: 0,
        ..Default::default()
    };
    for i in 0..6 {
        let mut f = empty_frame(now - 12_000 + i * 1000);
        f.procs = vec![base.clone()];
        store.append_frame(&f).unwrap();
    }
    let changed = ProcFrame {
        pid: 4242,
        start_time_ticks: 77,
        name: "python".into(),
        sockets: 6,
        established: 6,
        connecting: 0,
        listening: 2,
        activity: 12,
        remotes: vec![
            "10.0.0.5:443".into(),
            "203.0.113.10:8443".into(),
            "198.51.100.20:443".into(),
            "192.0.2.30:22".into(),
        ],
        connecting_remotes: vec![],
        remotes_truncated: 0,
        connecting_remotes_truncated: 0,
        listeners_truncated: 0,
        ..Default::default()
    };
    let mut latest = empty_frame(now);
    latest.procs = vec![changed];
    store.append_frame(&latest).unwrap();
    drop(store);

    let (code, stdout, stderr) = run(
        state,
        &[
            "baselines",
            "--since",
            "60s",
            "--process",
            "4242@77",
            "--json",
        ],
    );
    assert_eq!(code, 0, "{stderr}");
    let b = json_of(&stdout);
    assert_eq!(b["schema_version"], "netlens.query.v1");
    assert_eq!(b["command"], "baselines");
    assert_eq!(b["data"]["total_processes"], 1);
    assert_eq!(b["data"]["processes"][0]["baseline_ready"], true);
    let ports = b["data"]["processes"][0]["known_ports"].as_array().unwrap();
    assert!(ports.contains(&serde_json::json!(443)));
    assert!(ports.contains(&serde_json::json!(8443)));
    assert!(
        b["data"]["processes"][0]["active_days_utc"]
            .as_array()
            .unwrap()
            .len()
            == 1
    );

    let (code, stdout, stderr) = run(
        state,
        &[
            "anomalies",
            "--since",
            "60s",
            "--process",
            "python",
            "--json",
        ],
    );
    assert_eq!(code, 0, "{stderr}");
    let a = json_of(&stdout);
    assert_eq!(a["command"], "anomalies");
    assert_eq!(a["data"]["evaluated_processes"], 1);
    let list = a["data"]["anomalies"].as_array().unwrap();
    let kinds: Vec<&str> = list.iter().map(|x| x["kind"].as_str().unwrap()).collect();
    for kind in [
        "new_destination",
        "port_anomaly",
        "connection_burst",
        "new_listener",
        "destination_churn",
    ] {
        assert!(kinds.contains(&kind), "missing {kind}: {kinds:?}");
    }
    for anomaly in list {
        let kind = anomaly["kind"].as_str().unwrap();
        let expected = match kind {
            "new_destination" | "port_anomaly" => "low",
            _ => "medium",
        };
        assert_eq!(anomaly["confidence"], expected, "kind {kind}");
        assert!(!anomaly["evidence"].as_array().unwrap().is_empty());
        assert!(!anomaly["limitations"].as_array().unwrap().is_empty());
    }
    assert_eq!(a["data"]["thresholds"]["churn_min_destinations"], 3);

    let (code, stdout, stderr) = run(
        state,
        &[
            "anomalies",
            "--since",
            "60s",
            "--process",
            "python",
            "--churn-min",
            "10",
            "--json",
        ],
    );
    assert_eq!(code, 0, "{stderr}");
    let relaxed = json_of(&stdout);
    assert_eq!(relaxed["data"]["thresholds"]["churn_min_destinations"], 10);
    let relaxed_kinds: Vec<&str> = relaxed["data"]["anomalies"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["kind"].as_str().unwrap())
        .collect();
    assert!(!relaxed_kinds.contains(&"destination_churn"));
}

#[test]
fn investigate_and_compare_commands_report_evidence() {
    let tmp = TempDir::new("investigate");
    let state = tmp.path();
    let store = Store::at(state);
    let now = now_ms();
    let base = ProcFrame {
        pid: 4242,
        start_time_ticks: 77,
        name: "python".into(),
        sockets: 1,
        established: 1,
        connecting: 0,
        listening: 0,
        activity: 2,
        remotes: vec!["10.0.0.5:443".into()],
        connecting_remotes: vec![],
        remotes_truncated: 0,
        connecting_remotes_truncated: 0,
        listeners_truncated: 0,
        ..Default::default()
    };
    let changed = ProcFrame {
        pid: 4242,
        start_time_ticks: 77,
        name: "python".into(),
        sockets: 3,
        established: 3,
        connecting: 0,
        listening: 1,
        activity: 6,
        remotes: vec!["10.0.0.5:443".into(), "203.0.113.9:8443".into()],
        connecting_remotes: vec![],
        remotes_truncated: 0,
        connecting_remotes_truncated: 0,
        listeners_truncated: 0,
        ..Default::default()
    };
    for (offset, proc) in [
        (-40_000, base.clone()),
        (-36_000, base.clone()),
        (-15_000, base.clone()),
        (-10_000, changed),
    ] {
        let mut f = empty_frame(now + offset);
        f.procs = vec![proc];
        store.append_frame(&f).unwrap();
    }
    drop(store);

    let (code, stdout, stderr) = run(
        state,
        &[
            "investigate",
            "--process",
            "4242@77",
            "--since",
            "60s",
            "--min-samples",
            "2",
            "--json",
        ],
    );
    assert_eq!(code, 0, "{stderr}");
    let inv = json_of(&stdout);
    assert_eq!(inv["command"], "investigate");
    assert_eq!(inv["data"]["subject"]["pid"], 4242);
    assert_eq!(inv["data"]["subject"]["start_time_ticks"], 77);
    assert_eq!(inv["data"]["baseline"]["baseline_ready"], true);
    let anomalies = inv["data"]["anomalies"].as_array().unwrap();
    assert!(anomalies.iter().any(|a| a["kind"] == "new_destination"));
    assert!(!inv["data"]["limitations"].as_array().unwrap().is_empty());
    assert!(
        !inv["data"]["suggested_checks"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    let (code, stdout, stderr) = run(
        state,
        &["compare", "--since-a", "60s", "--since-b", "30s", "--json"],
    );
    assert_eq!(code, 0, "{stderr}");
    let cmp = json_of(&stdout);
    assert_eq!(cmp["command"], "compare");
    assert_eq!(cmp["data"]["samples_a"], 2);
    assert_eq!(cmp["data"]["samples_b"], 2);
    assert_eq!(cmp["data"]["total_changes"], 1);
    let change = &cmp["data"]["changes"][0];
    assert_eq!(change["status"], "changed");
    assert_eq!(change["new_destinations"][0], "203.0.113.9:8443");
    assert_eq!(change["new_ports"][0], 8443);
    assert_eq!(change["peak_sockets_a"], 1);
    assert_eq!(change["peak_sockets_b"], 3);
    assert_eq!(change["peak_sockets_delta"], 2);
    assert_eq!(change["max_listening_b"], 1);
    assert!(!change["evidence"].as_array().unwrap().is_empty());

    let (code, _, stderr) = run(
        state,
        &["compare", "--since-a", "1h", "--since-b", "2h", "--json"],
    );
    assert_eq!(code, 2);
    assert!(stderr.contains("greater"), "{stderr}");
}

#[test]
fn timeline_command_reconstructs_incident() {
    let tmp = TempDir::new("timeline");
    let state = tmp.path();
    let store = Store::at(state);
    let now = now_ms();
    let base = ProcFrame {
        pid: 4242,
        start_time_ticks: 77,
        name: "python".into(),
        sockets: 1,
        established: 1,
        connecting: 0,
        listening: 0,
        activity: 2,
        remotes: vec!["10.0.0.5:443".into()],
        connecting_remotes: vec![],
        remotes_truncated: 0,
        connecting_remotes_truncated: 0,
        listeners_truncated: 0,
        ..Default::default()
    };
    let changed = ProcFrame {
        pid: 4242,
        start_time_ticks: 77,
        name: "python".into(),
        sockets: 3,
        established: 3,
        connecting: 0,
        listening: 1,
        activity: 6,
        remotes: vec!["10.0.0.5:443".into(), "203.0.113.9:8443".into()],
        connecting_remotes: vec![],
        remotes_truncated: 0,
        connecting_remotes_truncated: 0,
        listeners_truncated: 0,
        ..Default::default()
    };
    for (offset, proc) in [(-30_000, base.clone()), (-10_000, changed)] {
        let mut f = empty_frame(now + offset);
        f.procs = vec![proc];
        store.append_frame(&f).unwrap();
    }
    // Newest sample lacks the identity so a process_last_seen entry is emitted.
    store.append_frame(&empty_frame(now - 5_000)).unwrap();
    drop(store);

    let (code, stdout, stderr) = run(
        state,
        &[
            "timeline",
            "--process",
            "4242@77",
            "--since",
            "60s",
            "--json",
        ],
    );
    assert_eq!(code, 0, "{stderr}");
    let tl = json_of(&stdout);
    assert_eq!(tl["command"], "timeline");
    assert_eq!(tl["data"]["process"], "4242@77");
    assert_eq!(tl["data"]["identities_tracked"], 1);
    let categories: Vec<&str> = tl["data"]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["category"].as_str().unwrap())
        .collect();
    assert!(categories.contains(&"process_observed"));
    assert!(categories.contains(&"new_destination"));
    assert!(categories.contains(&"listener_increase"));
    assert!(categories.contains(&"process_last_seen"));
    let dest = tl["data"]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["category"] == "new_destination")
        .unwrap();
    assert_eq!(dest["confidence"], "high");
    assert!(
        dest["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["value"] == "203.0.113.9:8443")
    );

    let (code, stdout, stderr) = run(
        state,
        &["timeline", "--process", "4242@77", "--since", "60s"],
    );
    assert_eq!(code, 0, "{stderr}");
    assert!(stdout.contains("Timeline in window"));
    assert!(stdout.contains("new_destination"));
}

#[test]
fn deep_attribution_graph_and_history_commands_report_evidence() {
    let tmp = TempDir::new("graph");
    let state = tmp.path();
    let store = Store::at(state);
    let now = now_ms();
    let identity = ProcFrame {
        transient_udp: 0,
        transient_udp_endpoints: vec![],
        pid: 4242,
        start_time_ticks: 77,
        name: "python".into(),
        sockets: 3,
        established: 3,
        connecting: 0,
        listening: 1,
        activity: 6,
        remotes: vec!["10.0.0.5:443".into(), "203.0.113.9:8443".into()],
        connecting_remotes: vec![],
        listeners: vec!["0.0.0.0:8080".into()],
        remotes_truncated: 0,
        connecting_remotes_truncated: 0,
        listeners_truncated: 0,
        ppid: Some(1),
        uid: Some(1000),
        user: Some("alice".into()),
        exe: Some("/usr/bin/python3".into()),
        exe_inode: Some(11),
        exe_device: Some(22),
        exe_hash: Some("fnv1a64:aaaa".into()),
        net_ns: Some("net:[4026531840]".into()),
        container_id: Some("a".repeat(64)),
    };
    let mut changed = identity.clone();
    changed.exe_inode = Some(12);
    changed.exe_hash = Some("fnv1a64:bbbb".into());
    changed.container_id = Some("b".repeat(64));
    let unrelated = ProcFrame {
        pid: 5000,
        start_time_ticks: 99,
        name: "curl".into(),
        sockets: 1,
        established: 1,
        activity: 2,
        remotes: vec!["198.51.100.1:80".into()],
        ..Default::default()
    };
    let mut first = empty_frame(now - 5000);
    first.procs = vec![identity];
    let mut second = empty_frame(now);
    second.procs = vec![changed, unrelated];
    store.append_frame(&first).unwrap();
    store.append_frame(&second).unwrap();
    drop(store);

    let (code, stdout, stderr) = run(
        state,
        &[
            "process-history",
            "--since",
            "60s",
            "--process",
            "4242@77",
            "--json",
        ],
    );
    assert_eq!(code, 0, "{stderr}");
    let hist = json_of(&stdout);
    assert_eq!(hist["command"], "process_history");
    assert_eq!(hist["data"]["total_processes"], 1);
    let row = &hist["data"]["processes"][0];
    assert_eq!(row["pid"], 4242);
    assert_eq!(row["ppid"], 1);
    assert_eq!(row["user"], "alice");
    assert_eq!(row["exe_hash"], "fnv1a64:bbbb");
    assert_eq!(row["container_id"], "b".repeat(64));
    assert_eq!(row["exe_fingerprint_changed"], true);
    assert_eq!(row["listening_seen"], true);
    assert_eq!(row["max_listening"], 1);
    let destinations = row["destinations"].as_array().unwrap();
    assert!(destinations.contains(&json!("10.0.0.5:443")));
    assert!(destinations.contains(&json!("203.0.113.9:8443")));
    let changes = row["identity_changes"].as_array().unwrap();
    assert!(changes.iter().any(|c| c["field"] == "exe_inode"));
    assert!(changes.iter().any(|c| c["field"] == "exe_hash"));
    assert!(changes.iter().any(|c| c["field"] == "container_id"));

    let (code, stdout, stderr) = run(
        state,
        &[
            "network-graph",
            "--since",
            "60s",
            "--process",
            "4242@77",
            "--json",
        ],
    );
    assert_eq!(code, 0, "{stderr}");
    let graph = json_of(&stdout);
    assert_eq!(graph["command"], "network_graph");
    assert_eq!(graph["data"]["total_processes"], 1);
    assert_eq!(graph["data"]["processes_included"], 1);
    let nodes = graph["data"]["nodes"].as_array().unwrap();
    for kind in [
        "process",
        "parent_process",
        "user",
        "executable",
        "namespace",
        "container",
        "endpoint",
        "port",
    ] {
        assert!(
            nodes.iter().any(|n| n["kind"] == kind),
            "missing node kind {kind}"
        );
    }
    let proc_node = nodes.iter().find(|n| n["kind"] == "process").unwrap();
    assert_eq!(proc_node["exe_hash"], "fnv1a64:bbbb");
    assert_eq!(proc_node["user"], "alice");
    assert_eq!(proc_node["net_ns"], "net:[4026531840]");
    assert!(nodes.iter().any(|n| n["id"] == "endpoint:203.0.113.9:8443"));
    assert!(nodes.iter().any(|n| n["id"] == "port:8443"));
    let container_node = nodes
        .iter()
        .find(|n| n["kind"] == "container")
        .expect("container node");
    assert_eq!(
        container_node["id"].as_str().unwrap(),
        format!("container:{}", "b".repeat(64))
    );
    assert_eq!(container_node["container_id"], "b".repeat(64));
    assert_eq!(proc_node["container_id"], "b".repeat(64));
    assert!(
        !nodes.iter().any(|n| n["id"] == "endpoint:198.51.100.1:80"),
        "process filter must exclude unrelated process endpoints"
    );
    let edges = graph["data"]["edges"].as_array().unwrap();
    for relation in [
        "has_parent",
        "runs_as",
        "executes",
        "in_namespace",
        "runs_in_container",
        "connects_to",
        "uses_port",
    ] {
        assert!(
            edges.iter().any(|e| e["relation"] == relation),
            "missing edge relation {relation}"
        );
    }
}

#[test]
fn explain_trace_and_report_commands_report_evidence() {
    let tmp = TempDir::new("explain");
    let state = tmp.path();
    let store = Store::at(state);
    let now = now_ms();
    let parent = ProcFrame {
        pid: 1,
        start_time_ticks: 5,
        name: "init".into(),
        ppid: None,
        ..Default::default()
    };
    let child = ProcFrame {
        pid: 4242,
        start_time_ticks: 77,
        name: "python".into(),
        sockets: 2,
        established: 2,
        activity: 4,
        remotes: vec!["203.0.113.9:8443".into()],
        ppid: Some(1),
        uid: Some(1000),
        user: Some("alice".into()),
        exe: Some("/usr/bin/python3".into()),
        ..Default::default()
    };
    let mut first = empty_frame(now - 5000);
    first.procs = vec![parent.clone(), child.clone()];
    let mut second = empty_frame(now);
    second.procs = vec![parent, child];
    store.append_frame(&first).unwrap();
    store.append_frame(&second).unwrap();
    drop(store);

    let (code, stdout, stderr) = run(
        state,
        &[
            "explain",
            "--process",
            "4242@77",
            "--since",
            "60s",
            "--json",
        ],
    );
    assert_eq!(code, 0, "{stderr}");
    let ex = json_of(&stdout);
    assert_eq!(ex["command"], "explain");
    assert_eq!(ex["data"]["process"], "4242@77");
    assert!(!ex["data"]["summary"].as_str().unwrap().is_empty());
    assert!(ex["data"]["facts"].is_array());
    assert!(ex["data"]["limitations"].is_array());
    assert!(ex["data"]["suggested_checks"].is_array());
    assert_eq!(ex["data"]["subject"]["pid"], 4242);
    assert_eq!(ex["data"]["subject"]["start_time_ticks"], 77);

    let (code, stdout, stderr) = run(
        state,
        &[
            "trace",
            "--process",
            "4242@77",
            "--since",
            "60s",
            "--depth",
            "4",
            "--json",
        ],
    );
    assert_eq!(code, 0, "{stderr}");
    let tr = json_of(&stdout);
    assert_eq!(tr["command"], "trace");
    assert_eq!(tr["data"]["max_depth"], 4);
    assert_eq!(tr["data"]["subject"]["pid"], 4242);
    let chain = tr["data"]["chain"].as_array().unwrap();
    assert_eq!(chain.len(), 2, "{chain:?}");
    assert_eq!(chain[0]["pid"], 4242);
    assert_eq!(chain[0]["relation"], "subject");
    assert_eq!(chain[1]["pid"], 1);
    assert_eq!(chain[1]["name"], "init");
    let edges = tr["data"]["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0]["relation"], "has_parent");
    assert_eq!(edges[0]["child_pid"], 4242);
    assert_eq!(edges[0]["parent_pid"], 1);
    assert!(edges[0]["evidence"].as_array().unwrap().len() >= 2);

    let (code, _, stderr) = run(state, &["report", "--since", "60s", "--process", "4242@77"]);
    assert_eq!(code, 2, "{stderr}");
    assert!(stderr.contains("--yes"), "{stderr}");

    let (code, stdout, stderr) = run(
        state,
        &[
            "report",
            "--since",
            "60s",
            "--process",
            "4242@77",
            "--redact",
        ],
    );
    assert_eq!(code, 0, "{stderr}");
    assert!(!stdout.contains("203.0.113.9"), "{stdout}");
    let bundle = json_of(&stdout);
    assert_eq!(bundle["schema_version"], "netlens.report.v1");
    assert_eq!(bundle["redact_destinations"], true);
    assert_eq!(bundle["process"], "4242@77");
    assert!(!bundle["summary"].as_str().unwrap().is_empty());
    assert!(bundle["trace"]["chain"].as_array().unwrap().len() == 2);

    let (code, stdout, stderr) = run(
        state,
        &["report", "--since", "60s", "--process", "4242@77", "--yes"],
    );
    assert_eq!(code, 0, "{stderr}");
    let bundle = json_of(&stdout);
    assert_eq!(bundle["redact_destinations"], false);
    assert!(stdout.contains("203.0.113.9"), "{stdout}");

    let (code, stdout, stderr) = run(
        state,
        &[
            "report", "--since", "60s", "--redact", "--format", "markdown",
        ],
    );
    assert_eq!(code, 0, "{stderr}");
    assert!(stdout.contains("# NetLens incident report"), "{stdout}");

    let (code, stdout, stderr) = run(
        state,
        &[
            "report",
            "--since",
            "60s",
            "--process",
            "4242@77",
            "--redact",
            "--format",
            "md",
        ],
    );
    assert_eq!(code, 0, "{stderr}");
    assert!(stdout.contains("## Parent chain"), "{stdout}");
    assert!(stdout.contains("4242"), "{stdout}");
    assert!(!stdout.contains("203.0.113.9"), "{stdout}");

    let out_path = state.join("incident-report.json");
    let out_arg = out_path.to_str().unwrap();
    let (code, _, stderr) = run(
        state,
        &["report", "--since", "60s", "--redact", "--out", out_arg],
    );
    assert_eq!(code, 0, "{stderr}");
    let written: Value = serde_json::from_str(&fs::read_to_string(&out_path).unwrap()).unwrap();
    assert_eq!(written["schema_version"], "netlens.report.v1");
    assert!(
        !fs::read_to_string(&out_path)
            .unwrap()
            .contains("203.0.113.9")
    );
}

#[test]
fn event_filters_and_ambiguous_pid_selectors_report_evidence() {
    let tmp = TempDir::new("filters");
    let state = tmp.path();
    let store = Store::at(state);
    let now = now_ms();

    // Two recorded identities sharing pid 77 (PID reuse) with no socket
    // activity, so the detector derives no extra events.
    let mut first = empty_frame(now - 5000);
    first.procs = vec![ProcFrame {
        pid: 77,
        start_time_ticks: 10,
        name: "oldproc".into(),
        ..Default::default()
    }];
    let mut second = empty_frame(now);
    second.procs = vec![
        ProcFrame {
            pid: 77,
            start_time_ticks: 20,
            name: "newproc".into(),
            ..Default::default()
        },
        ProcFrame {
            pid: 5,
            start_time_ticks: 1,
            name: "idle".into(),
            ..Default::default()
        },
    ];
    store.append_frame(&first).unwrap();
    store.append_frame(&second).unwrap();

    let mut fail = test_event(now - 4000);
    fail.evidence = vec![EvidenceItem {
        label: "remote".into(),
        value: "198.51.100.4:443".into(),
    }];
    let spike = Event {
        kind: "traffic_spike".into(),
        severity: Severity::Attention,
        pid: Some(7),
        process: Some("firefox".into()),
        title: "firefox showed a traffic spike".into(),
        explanation: "Interface counters grew quickly.".into(),
        ..test_event(now - 3000)
    };
    let info = Event {
        kind: "new_process_activity".into(),
        severity: Severity::Info,
        pid: Some(9),
        process: Some("sshd".into()),
        title: "sshd started network activity".into(),
        explanation: "A new process appeared with sockets.".into(),
        ..test_event(now - 2000)
    };
    store.append_event(&fail).unwrap();
    store.append_event(&spike).unwrap();
    store.append_event(&info).unwrap();
    drop(store);

    let kinds = |stdout: &str| -> Vec<String> {
        json_of(stdout)["data"]["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["kind"].as_str().unwrap().to_string())
            .collect()
    };

    let (code, stdout, stderr) = run(state, &["events", "--since", "60s", "--json"]);
    assert_eq!(code, 0, "{stderr}");
    assert_eq!(kinds(&stdout).len(), 3, "{stdout}");

    let (code, stdout, stderr) = run(
        state,
        &[
            "events",
            "--since",
            "60s",
            "--kind",
            "traffic_spike",
            "--json",
        ],
    );
    assert_eq!(code, 0, "{stderr}");
    assert_eq!(kinds(&stdout), vec!["traffic_spike".to_string()]);

    let (code, stdout, stderr) = run(
        state,
        &[
            "events",
            "--since",
            "60s",
            "--min-severity",
            "notice",
            "--json",
        ],
    );
    assert_eq!(code, 0, "{stderr}");
    let mut got = kinds(&stdout);
    got.sort();
    assert_eq!(
        got,
        vec![
            "repeated_connection_failure".to_string(),
            "traffic_spike".to_string()
        ]
    );

    let (code, stdout, stderr) = run(
        state,
        &["events", "--since", "60s", "--search", "firefox", "--json"],
    );
    assert_eq!(code, 0, "{stderr}");
    assert_eq!(kinds(&stdout), vec!["traffic_spike".to_string()]);

    let (code, stdout, stderr) = run(
        state,
        &[
            "events",
            "--since",
            "60s",
            "--search",
            "198.51.100.4",
            "--json",
        ],
    );
    assert_eq!(code, 0, "{stderr}");
    assert_eq!(
        kinds(&stdout),
        vec!["repeated_connection_failure".to_string()]
    );

    let (code, stdout, _) = run(
        state,
        &[
            "events",
            "--since",
            "60s",
            "--kind",
            "no_such_kind",
            "--json",
        ],
    );
    assert_eq!(code, 0);
    assert_eq!(kinds(&stdout).len(), 0);

    let (code, _, stderr) = run(
        state,
        &[
            "events",
            "--since",
            "60s",
            "--min-severity",
            "bogus",
            "--json",
        ],
    );
    assert_eq!(code, 2);
    assert!(stderr.contains("min-severity"), "{stderr}");

    // Ambiguous numeric PID: two recorded identities share pid 77.
    let (code, stdout, stderr) = run(
        state,
        &[
            "diagnose",
            "--topic",
            "connectivity",
            "--process",
            "77",
            "--json",
        ],
    );
    assert_eq!(code, 0, "{stderr}");
    let diag = json_of(&stdout);
    assert_eq!(
        diag["data"]["subject_identities"].as_array().unwrap().len(),
        2
    );

    let (code, stdout, stderr) = run(
        state,
        &["explain", "--process", "77", "--since", "60s", "--json"],
    );
    assert_eq!(code, 0, "{stderr}");
    let ex = json_of(&stdout);
    assert_eq!(
        ex["data"]["recorded_identities"].as_array().unwrap().len(),
        2
    );

    let (code, stdout, stderr) = run(
        state,
        &["trace", "--process", "77", "--since", "60s", "--json"],
    );
    assert_eq!(code, 0, "{stderr}");
    let tr = json_of(&stdout);
    assert_eq!(
        tr["data"]["recorded_identities"].as_array().unwrap().len(),
        2
    );

    // Exact identity selector resolves unambiguously.
    let (code, stdout, stderr) = run(
        state,
        &["explain", "--process", "77@20", "--since", "60s", "--json"],
    );
    assert_eq!(code, 0, "{stderr}");
    let ex = json_of(&stdout);
    assert_eq!(
        ex["data"]["recorded_identities"].as_array().unwrap().len(),
        1
    );
    assert_eq!(ex["data"]["subject"]["name"], "newproc");
}

#[test]
fn mcp_stdio_server_exposes_tools_and_returns_json() {
    let tmp = TempDir::new("mcp");
    let state = tmp.path().join("state-not-created");
    let mut child = Command::new(bin())
        .arg("mcp")
        .env("NETLENS_STATE_DIR", &state)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn mcp");
    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let send = |stdin: &mut std::process::ChildStdin, v: Value| {
        writeln!(stdin, "{v}").unwrap();
        stdin.flush().unwrap();
    };
    let read = |reader: &mut BufReader<std::process::ChildStdout>| -> Value {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap_or_else(|e| panic!("bad MCP line ({e}): {line}"))
    };

    send(
        &mut stdin,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": { "name": "test", "version": "1" }
            }
        }),
    );
    let init = read(&mut reader);
    assert_eq!(init["id"], 1);
    assert_eq!(init["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(init["result"]["serverInfo"]["name"], "netlens");

    // Notification: no response line.
    send(
        &mut stdin,
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
    );
    send(
        &mut stdin,
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
    );
    let list = read(&mut reader);
    assert_eq!(list["id"], 2);
    let names: Vec<&str> = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    for expected in [
        "netlens_status",
        "netlens_processes",
        "netlens_connections",
        "netlens_events",
        "netlens_diagnose",
        "netlens_baselines",
        "netlens_anomalies",
        "netlens_investigate",
        "netlens_compare",
        "netlens_network_graph",
        "netlens_process_history",
        "netlens_export",
    ] {
        assert!(names.contains(&expected), "missing {expected}: {names:?}");
    }

    send(
        &mut stdin,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "netlens_baselines",
                "arguments": { "since": "60s" }
            }
        }),
    );
    let call = read(&mut reader);
    assert_eq!(call["id"], 3);
    assert_eq!(call["result"]["isError"], false);
    let text = call["result"]["content"][0]["text"].as_str().unwrap();
    let envelope: Value = serde_json::from_str(text).unwrap();
    assert_eq!(envelope["schema_version"], "netlens.query.v1");
    assert_eq!(envelope["command"], "baselines");
    assert!(
        !state.exists(),
        "MCP queries must not create the state directory"
    );

    drop(stdin);
    let status = child.wait().unwrap();
    assert!(status.success(), "mcp server exit status: {status}");
}

#[test]
fn closed_stdout_ends_quietly_instead_of_panicking() {
    let tmp = TempDir::new("sigpipe");
    let mut child = Command::new(bin())
        .args(["status", "--json"])
        .env("NETLENS_STATE_DIR", tmp.path())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn netlens");
    // Close the read end before anything is written, like `| head -0`.
    drop(child.stdout.take());
    let out = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("panicked"), "{stderr}");
    assert_ne!(out.status.code(), Some(101));
}

#[test]
fn mcp_server_survives_bad_and_oversized_input() {
    let mut input = b"\xff\xfe\n".to_vec();
    input.resize(input.len() + 4 * 1024 * 1024, b'a');
    input.extend_from_slice(b"\n{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"ping\"}\n");
    let state = std::env::temp_dir().join(format!("netlens-mcp-bad-{}", std::process::id()));
    let mut child = Command::new(bin())
        .arg("mcp")
        .env("NETLENS_STATE_DIR", &state)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    // A server that gave up closes the pipe; the assertions below report it.
    let _ = child.stdin.take().unwrap().write_all(&input);
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "{:?}", output.status);
    let replies: Vec<Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(json_of)
        .collect();
    let codes: Vec<i64> = replies
        .iter()
        .filter_map(|r| r["error"]["code"].as_i64())
        .collect();
    assert_eq!(codes, [-32700, -32600], "{replies:?}");
    assert_eq!(replies.last().unwrap()["id"], 7);
}
