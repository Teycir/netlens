//! Validate real CLI output against the published JSON Schemas in docs/schema.
//! The validator implements only the keywords those schemas use.

mod common;

use common::Monitor;
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const QUERY_SCHEMA: &str = include_str!("../docs/schema/netlens.query.v1.schema.json");
const EXPORT_SCHEMA: &str = include_str!("../docs/schema/netlens.export.v1.schema.json");
const REPORT_SCHEMA: &str = include_str!("../docs/schema/netlens.report.v1.schema.json");

fn type_ok(t: &str, v: &Value) -> bool {
    match t {
        "object" => v.is_object(),
        "array" => v.is_array(),
        "string" => v.is_string(),
        "boolean" => v.is_boolean(),
        "number" => v.is_number(),
        "integer" => v.is_i64() || v.is_u64(),
        "null" => v.is_null(),
        _ => false,
    }
}

fn resolve<'a>(root: &'a Value, r: &str) -> &'a Value {
    let p = r
        .strip_prefix("#/")
        .unwrap_or_else(|| panic!("unsupported $ref {r}"));
    let mut cur = root;
    for seg in p.split('/') {
        cur = &cur[seg];
    }
    cur
}

fn validate_at(root: &Value, schema: &Value, inst: &Value, path: &str) -> Result<(), String> {
    if let Some(r) = schema.get("$ref").and_then(Value::as_str) {
        return validate_at(root, resolve(root, r), inst, path);
    }
    if let Some(list) = schema.get("allOf").and_then(Value::as_array) {
        for s in list {
            validate_at(root, s, inst, path)?;
        }
    }
    if let Some(list) = schema.get("oneOf").and_then(Value::as_array) {
        let n = list
            .iter()
            .filter(|s| validate_at(root, s, inst, path).is_ok())
            .count();
        if n != 1 {
            return Err(format!("{path}: matched {n} oneOf branches, expected 1"));
        }
    }
    if let Some(c) = schema.get("const")
        && inst != c
    {
        return Err(format!("{path}: expected const {c}, got {inst}"));
    }
    if let Some(e) = schema.get("enum").and_then(Value::as_array)
        && !e.contains(inst)
    {
        return Err(format!("{path}: {inst} is not one of {e:?}"));
    }
    if let Some(t) = schema.get("type") {
        let ok = match t {
            Value::String(s) => type_ok(s, inst),
            Value::Array(a) => a.iter().filter_map(Value::as_str).any(|s| type_ok(s, inst)),
            _ => false,
        };
        if !ok {
            return Err(format!("{path}: type mismatch: schema {t}, value {inst}"));
        }
    }
    if let Some(req) = schema.get("required").and_then(Value::as_array)
        && let Some(obj) = inst.as_object()
    {
        for k in req {
            let k = k.as_str().unwrap();
            if !obj.contains_key(k) {
                return Err(format!("{path}: missing required field {k}"));
            }
        }
    }
    if let (Some(props), Some(obj)) = (
        schema.get("properties").and_then(Value::as_object),
        inst.as_object(),
    ) {
        for (k, s) in props {
            if let Some(v) = obj.get(k) {
                validate_at(root, s, v, &format!("{path}.{k}"))?;
            }
        }
    }
    if let (Some(items), Some(arr)) = (schema.get("items"), inst.as_array()) {
        for (i, v) in arr.iter().enumerate() {
            validate_at(root, items, v, &format!("{path}[{i}]"))?;
        }
    }
    Ok(())
}

fn validate(root: &Value, inst: &Value) -> Result<(), String> {
    validate_at(root, root, inst, "$")
}

fn validate_def(root: &Value, def: &str, inst: &Value, path: &str) -> Result<(), String> {
    let schema = serde_json::json!({ "$ref": format!("#/$defs/{def}") });
    validate_at(root, &schema, inst, path)
}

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
        let p = std::env::temp_dir().join(format!(
            "netlens-schema-{tag}-{}-{nanos}",
            std::process::id()
        ));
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

fn run(state: &Path, args: &[&str]) -> String {
    let out = Command::new(bin())
        .args(args)
        .env("NETLENS_STATE_DIR", state)
        .output()
        .expect("spawn netlens");
    assert!(
        out.status.success(),
        "{args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).to_string()
}

fn spawn_monitor(state: &Path) -> Monitor {
    Monitor::spawn(
        Command::new(bin())
            .args([
                "monitor",
                "--interval-ms",
                "250",
                "--retention-s",
                "60",
                "--max-bytes",
                "1048576",
            ])
            .env("NETLENS_STATE_DIR", state)
            .stdout(Stdio::null())
            .stderr(Stdio::null()),
    )
}

#[test]
fn schemas_parse_and_validate_live_query_output() {
    let query = serde_json::from_str::<Value>(QUERY_SCHEMA).expect("query schema JSON");
    let export = serde_json::from_str::<Value>(EXPORT_SCHEMA).expect("export schema JSON");
    assert_eq!(
        query["$schema"],
        "https://json-schema.org/draft/2020-12/schema"
    );
    assert_eq!(
        export["$schema"],
        "https://json-schema.org/draft/2020-12/schema"
    );

    let tmp = TempDir::new("live");
    let state = tmp.path().join("state");
    for args in [
        vec!["status", "--json"],
        vec!["processes", "--json", "--limit", "5"],
        vec!["connections", "--json", "--limit", "5"],
        vec!["events", "--json"],
        vec!["diagnose", "--topic", "connectivity", "--json"],
        vec!["diagnose", "--topic", "bandwidth", "--json"],
        vec!["baselines", "--json"],
        vec!["anomalies", "--json"],
        vec!["investigate", "--process", "__no_such_process__", "--json"],
        vec!["compare", "--since-a", "2h", "--since-b", "1h", "--json"],
        vec!["timeline", "--json"],
        vec!["network-graph", "--json"],
        vec!["process-history", "--json"],
        vec!["explain", "--process", "__no_such_process__", "--json"],
        vec!["trace", "--process", "__no_such_process__", "--json"],
    ] {
        let stdout = run(&state, &args);
        let v: Value = serde_json::from_str(&stdout).expect("query stdout JSON");
        validate(&query, &v).unwrap_or_else(|e| panic!("{args:?}: {e}"));
    }
}

#[test]
fn export_output_and_jsonl_records_match_schema() {
    let export = serde_json::from_str::<Value>(EXPORT_SCHEMA).expect("export schema JSON");
    let tmp = TempDir::new("export");
    let state = tmp.path();
    let mut m = spawn_monitor(state);
    sleep(Duration::from_millis(1600));

    let stdout = run(
        state,
        &["export", "--since", "30s", "--redact", "--format", "json"],
    );
    let bundle: Value = serde_json::from_str(&stdout).expect("export JSON");
    validate(&export, &bundle).unwrap_or_else(|e| panic!("export bundle: {e}"));
    assert!(!bundle["frames"].as_array().unwrap().is_empty());

    let stdout = run(
        state,
        &["export", "--since", "30s", "--redact", "--format", "jsonl"],
    );
    let mut lines = stdout.lines().enumerate();
    let (_, first_line) = lines.next().expect("jsonl has an export_meta line");
    let first: Value = serde_json::from_str(first_line).expect("jsonl meta record");
    assert_eq!(
        first["record"], "export_meta",
        "first line must be export_meta"
    );
    validate_def(&export, "exportMeta", &first, "jsonl[0]").unwrap_or_else(|e| panic!("{e}"));
    for (i, line) in lines {
        let rec: Value = serde_json::from_str(line).expect("jsonl record");
        let kind = rec["record"]
            .as_str()
            .unwrap_or_else(|| panic!("jsonl[{i}] missing string record discriminator"));
        match kind {
            "export_meta" => panic!("jsonl[{i}] duplicate export_meta"),
            "frame" => validate_def(&export, "jsonlFrame", &rec, &format!("jsonl[{i}]"))
                .unwrap_or_else(|e| panic!("{e}")),
            "event" => validate_def(&export, "jsonlEvent", &rec, &format!("jsonl[{i}]"))
                .unwrap_or_else(|e| panic!("{e}")),
            other => panic!("jsonl[{i}] unexpected record discriminator {other:?}"),
        }
    }
    let _ = m.kill();
    let _ = m.wait();
}

#[test]
fn report_output_matches_schema() {
    let report = serde_json::from_str::<Value>(REPORT_SCHEMA).expect("report schema JSON");
    assert_eq!(
        report["$schema"],
        "https://json-schema.org/draft/2020-12/schema"
    );
    assert_eq!(
        report["properties"]["schema_version"]["const"],
        "netlens.report.v1"
    );

    let tmp = TempDir::new("report");
    let state = tmp.path();
    let mut m = spawn_monitor(state);
    sleep(Duration::from_millis(1600));

    for args in [
        vec!["report", "--since", "30s", "--redact"],
        vec![
            "report",
            "--since",
            "30s",
            "--redact",
            "--process",
            "__no_such_process__",
        ],
    ] {
        let stdout = run(state, &args);
        let bundle: Value = serde_json::from_str(&stdout).expect("report JSON");
        validate(&report, &bundle).unwrap_or_else(|e| panic!("{args:?}: {e}"));
    }
    let _ = m.kill();
    let _ = m.wait();
}

#[test]
fn connection_and_event_defs_cover_ambiguous_and_system_cases() {
    let query = serde_json::from_str::<Value>(QUERY_SCHEMA).expect("query schema JSON");

    let ambiguous = serde_json::json!({
        "protocol": "tcp",
        "local": "10.0.0.2:1234",
        "remote": "203.0.113.9:443",
        "state": "established",
        "inode": 42,
        "pid": null,
        "process": null,
        "attribution": "ambiguous",
        "attribution_reason": "shared socket inode",
        "owner_candidates": [
            { "pid": 7, "start_time_ticks": 99, "process": "app" }
        ],
        "owner_candidates_truncated": false
    });
    validate_def(&query, "connection", &ambiguous, "ambiguous").unwrap();

    let system_event = serde_json::json!({
        "ts_ms": 1700000000000i64,
        "ts": "2023-11-14T22:13:20Z",
        "kind": "traffic_spike",
        "severity": "notice",
        "pid": null,
        "process": null,
        "title": "Traffic on eth0 rose sharply",
        "explanation": "Interface eth0 moved more data than its recent average.",
        "evidence": [{ "label": "interface", "value": "eth0" }],
        "confidence": "low"
    });
    validate_def(&query, "event", &system_event, "system_event").unwrap();

    let baseline_row = serde_json::json!({
        "pid": 42,
        "start_time_ticks": 500,
        "name": "python",
        "samples_in_window": 6,
        "earlier_samples_in_window": 5,
        "baseline_ready": true,
        "first_seen": "2026-12-26T18:20:00Z",
        "last_seen": "2026-12-26T18:25:00Z",
        "latest_sockets": 2,
        "peak_sockets": 3,
        "latest_activity": 4,
        "peak_activity": 6,
        "known_remote_endpoints": ["10.0.0.5:443"],
        "remote_endpoints_truncated": false,
        "known_ports": [443],
        "known_listen_endpoints": ["0.0.0.0:8080"],
        "listen_endpoints_truncated": false,
        "active_hours_utc": [18],
        "active_days_utc": [6]
    });
    validate_def(&query, "baselineRow", &baseline_row, "baseline_row").unwrap();

    let anomaly = serde_json::json!({
        "kind": "new_destination",
        "severity": "notice",
        "confidence": "medium",
        "pid": 42,
        "start_time_ticks": 500,
        "process": "python",
        "title": "python contacted a new remote endpoint",
        "explanation": "python connected to 203.0.113.9:443 in the latest sample.",
        "evidence": [{ "label": "remote_endpoint", "value": "203.0.113.9:443" }],
        "first_seen": "2026-12-26T18:20:00Z",
        "last_seen": "2026-12-26T18:25:00Z",
        "limitations": ["Not proof of malicious activity."]
    });
    validate_def(&query, "anomaly", &anomaly, "anomaly").unwrap();

    let change = serde_json::json!({
        "pid": 42,
        "start_time_ticks": 500,
        "name": "python",
        "status": "changed",
        "new_destinations": ["203.0.113.9:8443"],
        "new_destinations_truncated": false,
        "new_ports": [8443],
        "new_ports_truncated": false,
        "observations_incomplete": false,
        "peak_sockets_a": 1,
        "peak_sockets_b": 3,
        "peak_sockets_delta": 2,
        "peak_activity_a": 2,
        "peak_activity_b": 6,
        "peak_activity_delta": 4,
        "max_listening_a": 0,
        "max_listening_b": 1,
        "evidence": [{ "label": "status", "value": "changed" }]
    });
    validate_def(&query, "compareChange", &change, "compare_change").unwrap();

    let graph_node = serde_json::json!({
        "id": "process:42@500",
        "kind": "process",
        "label": "python",
        "pid": 42,
        "ppid": 1,
        "start_time_ticks": 500,
        "uid": 1000,
        "user": "alice",
        "exe": "/usr/bin/python3",
        "exe_inode": 11,
        "exe_device": 22,
        "exe_hash": "fnv1a64:0123456789abcdef",
        "net_ns": "net:[4026531840]",
        "container_id": "a".repeat(64)
    });
    validate_def(&query, "graphNode", &graph_node, "graph_node").unwrap();

    let graph_edge = serde_json::json!({
        "source": "process:42@500",
        "target": "endpoint:203.0.113.9:8443",
        "relation": "connects_to",
        "evidence": [{ "label": "samples_seen", "value": "2" }]
    });
    validate_def(&query, "graphEdge", &graph_edge, "graph_edge").unwrap();

    let change = serde_json::json!({
        "field": "exe_hash",
        "from": "fnv1a64:aaaa",
        "to": "fnv1a64:bbbb",
        "observed_at": "2026-12-26T20:00:00Z"
    });
    validate_def(&query, "identityChange", &change, "identity_change").unwrap();

    let history_row = serde_json::json!({
        "pid": 42,
        "start_time_ticks": 500,
        "name": "python",
        "first_seen": "2026-12-26T20:00:00Z",
        "last_seen": "2026-12-26T20:01:00Z",
        "samples_in_window": 2,
        "latest_activity": 4,
        "peak_activity": 4,
        "latest_sockets": 2,
        "peak_sockets": 2,
        "latest_listening": 1,
        "max_listening": 1,
        "listening_seen": true,
        "destinations": ["203.0.113.9:8443"],
        "destinations_truncated": false,
        "active_hours_utc": [20],
        "ppid": 1,
        "uid": 1000,
        "user": "alice",
        "exe": "/usr/bin/python3",
        "exe_inode": 11,
        "exe_device": 22,
        "exe_hash": "fnv1a64:0123456789abcdef",
        "net_ns": "net:[4026531840]",
        "container_id": "a".repeat(64),
        "exe_fingerprint_changed": false,
        "identity_changes": [],
        "identity_changes_truncated": false
    });
    validate_def(
        &query,
        "processHistoryRow",
        &history_row,
        "process_history_row",
    )
    .unwrap();
}
