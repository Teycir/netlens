//! Model Context Protocol (MCP) server over stdio. It exposes every read-only
//! NetLens query as an MCP tool with JSON input schemas. It never writes state
//! (export returns text, and redaction is on by default).
//!
//! * `schema` — tool definitions and JSON input schemas
//! * `call` — argument validation and tool dispatch into the read-only layers

mod call;
mod schema;

pub use call::call_tool;
pub use schema::tools;

use crate::logging::Level;
use crate::store::Store;
use serde_json::{Value, json};
use std::io::{self, BufRead, Read, Write};

const DEFAULT_PROTOCOL_VERSION: &str = "2025-06-18";
/// Protocol revisions this server is compatible with, newest first.
const SUPPORTED_PROTOCOL_VERSIONS: [&str; 3] = ["2025-06-18", "2025-03-26", "2024-11-05"];

/// Longest request line the server buffers. Real requests are far smaller.
const MAX_REQUEST_BYTES: usize = 1024 * 1024;

/// Largest tool result. Agent clients truncate or set aside bigger ones.
const MAX_RESULT_BYTES: usize = 50_000;

/// Run the MCP stdio loop: one JSON-RPC message per input line, one response
/// line per request. Notifications and blank lines produce no output.
pub fn run(store: &Store) -> io::Result<()> {
    crate::log_event!(Level::Info, "mcp", "stdio server started");
    let mut input = io::stdin().lock();
    let mut out = io::BufWriter::new(io::stdout().lock());
    let mut line = Vec::new();
    loop {
        line.clear();
        let mut limited = (&mut input).take(MAX_REQUEST_BYTES as u64 + 1);
        if limited.read_until(b'\n', &mut line)? == 0 {
            break;
        }
        let response = if line.len() > MAX_REQUEST_BYTES && !line.ends_with(b"\n") {
            input.skip_until(b'\n')?;
            Some(rejected(-32600, "request too large"))
        } else {
            match std::str::from_utf8(&line) {
                Ok(text) if text.trim().is_empty() => None,
                Ok(text) => handle_line(store, text.trim_end()),
                Err(_) => Some(rejected(-32700, "parse error: not valid UTF-8")),
            }
        };
        if let Some(response) = response {
            writeln!(out, "{response}")?;
            out.flush()?;
        }
    }
    crate::log_event!(Level::Info, "mcp", "stdio server stopped");
    Ok(())
}

/// Answer a line that could not be read as a request.
fn rejected(code: i64, message: &str) -> String {
    crate::log_event!(Level::Warn, "mcp", "unreadable request", "error" => message);
    error_response(Value::Null, code, message).to_string()
}

/// Handle one JSON-RPC line. Returns `None` for notifications.
pub fn handle_line(store: &Store, line: &str) -> Option<String> {
    let msg: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(e) => {
            crate::log_event!(Level::Warn, "mcp", "invalid JSON-RPC line", "error" => e.to_string());
            return Some(
                error_response(Value::Null, -32700, format!("parse error: {e}")).to_string(),
            );
        }
    };
    handle_message(store, &msg).map(|v| v.to_string())
}

/// Handle one parsed JSON-RPC message.
pub fn handle_message(store: &Store, msg: &Value) -> Option<Value> {
    let Some(obj) = msg.as_object() else {
        crate::log_event!(Level::Warn, "mcp", "invalid JSON-RPC request");
        return Some(error_response(Value::Null, -32600, "invalid request"));
    };
    let id = obj.get("id").cloned();
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        crate::log_event!(Level::Warn, "mcp", "missing JSON-RPC method");
        return id.map(|id| error_response(id, -32600, "invalid request"));
    };
    if method.starts_with("notifications/") || id.is_none() {
        return None;
    }
    let id = id?;
    let params = obj.get("params").cloned().unwrap_or(Value::Null);
    match method {
        "initialize" => Some(result_response(id, initialize_result(&params))),
        "ping" => Some(result_response(id, json!({}))),
        "tools/list" => Some(result_response(id, json!({ "tools": tools() }))),
        "tools/call" => Some(handle_tools_call(store, id, &params)),
        _ => {
            crate::log_event!(Level::Warn, "mcp", "unknown method", "method" => method);
            Some(error_response(
                id,
                -32601,
                format!("method not found: {method}"),
            ))
        }
    }
}

fn result_response(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn error_response(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into()
        }
    })
}

fn initialize_result(params: &Value) -> Value {
    // Negotiate: echo the client's version when supported, otherwise answer
    // with the newest revision we support.
    let requested = params
        .get("protocolVersion")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let version = requested
        .filter(|v| SUPPORTED_PROTOCOL_VERSIONS.contains(v))
        .unwrap_or(DEFAULT_PROTOCOL_VERSION);
    json!({
        "protocolVersion": version,
        "capabilities": {
            "tools": {
                "listChanged": false
            }
        },
        "serverInfo": {
            "name": "netlens",
            "version": env!("CARGO_PKG_VERSION")
        },
        "instructions": "Read-only Linux network activity tools. Start with netlens_status or \
                         netlens_anomalies. Every result includes data_source caveats, \
                         attribution confidence, evidence, and limits. NetLens supplies \
                         evidence; the agent interprets it. No packet payloads are collected."
    })
}

fn handle_tools_call(store: &Store, id: Value, params: &Value) -> Value {
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        crate::log_event!(Level::Warn, "mcp", "tools/call missing name");
        return error_response(id, -32602, "tools/call requires a string name");
    };
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    if !args.is_object() {
        crate::log_event!(
            Level::Warn,
            "mcp",
            "tools/call arguments are not an object",
            "tool" => name,
        );
        return error_response(id, -32602, "tools/call arguments must be an object");
    }
    let started = std::time::Instant::now();
    match call_bounded(store, name, &args) {
        Ok((text, note)) => {
            crate::log_event!(
                Level::Debug,
                "mcp",
                "tool call ok",
                "tool" => name,
                "duration_ms" => started.elapsed().as_millis() as u64,
                "bytes" => text.len(),
            );
            let mut content = vec![json!({ "type": "text", "text": text })];
            // A second block, so the first one still matches its JSON schema.
            content.extend(note.map(|note| json!({ "type": "text", "text": note })));
            result_response(id, json!({ "content": content, "isError": false }))
        }
        Err(e) => {
            crate::log_event!(
                Level::Warn,
                "mcp",
                "tool call failed",
                "tool" => name,
                "duration_ms" => started.elapsed().as_millis() as u64,
                "error" => e.clone(),
            );
            result_response(
                id,
                json!({
                    "content": [{ "type": "text", "text": e }],
                    "isError": true
                }),
            )
        }
    }
}

/// How to ask `tool` for less, naming only arguments it takes.
fn narrow_hint(tool: &str) -> String {
    let filters: Vec<&str> = [
        "process",
        "state",
        "kind",
        "min_severity",
        "search",
        "since",
        "since_a",
        "since_b",
    ]
    .into_iter()
    .filter(|arg| schema::accepts(tool, arg))
    .collect();
    format!(
        "Narrow with {}, or use the netlens CLI for the full result.",
        filters.join(", ")
    )
}

/// Run a tool, halving `limit` until the result fits [`MAX_RESULT_BYTES`].
/// Returns the result and, when the limit was lowered, a note saying so.
fn call_bounded(
    store: &Store,
    name: &str,
    args: &Value,
) -> Result<(String, Option<String>), String> {
    let mut text = call_tool(store, name, args)?;
    if text.len() <= MAX_RESULT_BYTES {
        return Ok((text, None));
    }
    let asked = args
        .get("limit")
        .and_then(Value::as_u64)
        .unwrap_or_else(|| u64::from(crate::query::DEFAULT_LIMIT))
        .clamp(1, u64::from(crate::query::MAX_LIMIT));
    let mut limit = asked;
    let mut args = args.clone();
    while schema::accepts(name, "limit") && limit > 1 {
        limit /= 2;
        args["limit"] = limit.into();
        text = call_tool(store, name, &args)?;
        if text.len() <= MAX_RESULT_BYTES {
            let note = format!(
                "limit lowered from {asked} to {limit} to keep this result under \
                 {MAX_RESULT_BYTES} bytes. {}",
                narrow_hint(name)
            );
            return Ok((text, Some(note)));
        }
    }
    Err(format!(
        "result is {} bytes, over the {MAX_RESULT_BYTES} byte limit. {}",
        text.len(),
        narrow_hint(name)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::now_ms;

    fn tmpdir(name: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!(
            "netlens-mcp-{name}-{}-{}",
            std::process::id(),
            now_ms()
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn initialize_ping_and_tools_list_shape() {
        let dir = tmpdir("initialize");
        let store = Store::at(&dir);
        let init = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": { "name": "test", "version": "1" }
            }
        });
        let resp = handle_message(&store, &init).expect("initialize response");
        assert_eq!(resp["result"]["protocolVersion"], "2025-06-18");
        assert_eq!(resp["result"]["serverInfo"]["name"], "netlens");
        assert!(resp["result"]["capabilities"]["tools"].is_object());

        // Unsupported requested versions negotiate down to a supported one.
        let mut old_init = init.clone();
        old_init["params"]["protocolVersion"] = json!("1999-01-01");
        let resp = handle_message(&store, &old_init).expect("initialize response");
        assert_eq!(resp["result"]["protocolVersion"], "2025-06-18");
        let mut older_init = init.clone();
        older_init["params"]["protocolVersion"] = json!("2024-11-05");
        let resp = handle_message(&store, &older_init).expect("initialize response");
        assert_eq!(resp["result"]["protocolVersion"], "2024-11-05");

        let ping = json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" });
        let pong = handle_message(&store, &ping).expect("ping response");
        assert_eq!(pong["result"], json!({}));

        let list = json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" });
        let tools_resp = handle_message(&store, &list).expect("tools response");
        let tools = tools_resp["result"]["tools"].as_array().unwrap();
        let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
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
            "netlens_timeline",
            "netlens_network_graph",
            "netlens_process_history",
            "netlens_explain",
            "netlens_trace",
            "netlens_report",
            "netlens_export",
        ] {
            assert!(names.contains(&expected), "missing tool {expected}");
        }
        for t in tools {
            assert_eq!(t["inputSchema"]["type"], "object");
            assert!(t["description"].as_str().is_some_and(|d| !d.is_empty()));
            assert_eq!(t["annotations"]["readOnlyHint"], true);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tool_calls_return_envelopes_and_safe_errors() {
        let dir = tmpdir("calls");
        let store = Store::at(&dir);
        let call = |id: i64, name: &str, args: Value| {
            let msg = json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": { "name": name, "arguments": args }
            });
            handle_message(&store, &msg).expect("tool response")
        };

        let resp = call(1, "netlens_baselines", json!({ "since": "60s" }));
        assert_eq!(resp["result"]["isError"], false);
        let text = resp["result"]["content"][0]["text"].as_str().unwrap();
        let envelope: Value = serde_json::from_str(text).unwrap();
        assert_eq!(envelope["schema_version"], "netlens.query.v1");
        assert_eq!(envelope["command"], "baselines");
        assert!(envelope["data"]["baseline_note"].is_string());

        let unknown = call(2, "not_a_tool", json!({}));
        assert_eq!(unknown["result"]["isError"], true);
        let msg = unknown["result"]["content"][0]["text"].as_str().unwrap();
        assert!(msg.contains("unknown tool"), "{msg}");

        let bad_since = call(3, "netlens_events", json!({ "since": "2d" }));
        assert_eq!(bad_since["result"]["isError"], true);
        let msg = bad_since["result"]["content"][0]["text"].as_str().unwrap();
        assert!(msg.contains("bounded query window"), "{msg}");

        let blocked = call(
            4,
            "netlens_export",
            json!({ "since": "60s", "redact": false }),
        );
        assert_eq!(blocked["result"]["isError"], true);
        let msg = blocked["result"]["content"][0]["text"].as_str().unwrap();
        assert!(msg.contains("confirm_unredacted"), "{msg}");

        let redacted = call(5, "netlens_export", json!({ "since": "60s" }));
        assert_eq!(redacted["result"]["isError"], false);
        let text = redacted["result"]["content"][0]["text"].as_str().unwrap();
        let bundle: Value = serde_json::from_str(text).unwrap();
        assert_eq!(bundle["schema_version"], "netlens.export.v1");
        assert_eq!(bundle["redact_destinations"], true);

        let investigate = call(
            6,
            "netlens_investigate",
            json!({ "process": "no-such-netlens-process", "since": "60s" }),
        );
        assert_eq!(investigate["result"]["isError"], false);
        let text = investigate["result"]["content"][0]["text"]
            .as_str()
            .unwrap();
        let envelope: Value = serde_json::from_str(text).unwrap();
        assert_eq!(envelope["command"], "investigate");
        assert!(envelope["data"]["subject"].is_null());

        let missing = call(7, "netlens_investigate", json!({ "since": "60s" }));
        assert_eq!(missing["result"]["isError"], true);
        let msg = missing["result"]["content"][0]["text"].as_str().unwrap();
        assert!(msg.contains("process"), "{msg}");

        let compare = call(
            8,
            "netlens_compare",
            json!({ "since_a": "2h", "since_b": "1h" }),
        );
        assert_eq!(compare["result"]["isError"], false);
        let text = compare["result"]["content"][0]["text"].as_str().unwrap();
        let envelope: Value = serde_json::from_str(text).unwrap();
        assert_eq!(envelope["command"], "compare");
        assert!(envelope["data"]["changes"].is_array());

        let bad_compare = call(
            9,
            "netlens_compare",
            json!({ "since_a": "1h", "since_b": "2h" }),
        );
        assert_eq!(bad_compare["result"]["isError"], true);
        let msg = bad_compare["result"]["content"][0]["text"]
            .as_str()
            .unwrap();
        assert!(msg.contains("greater"), "{msg}");

        let graph = call(10, "netlens_network_graph", json!({ "since": "60s" }));
        assert_eq!(graph["result"]["isError"], false);
        let text = graph["result"]["content"][0]["text"].as_str().unwrap();
        let envelope: Value = serde_json::from_str(text).unwrap();
        assert_eq!(envelope["command"], "network_graph");
        assert!(envelope["data"]["nodes"].is_array());
        assert!(envelope["data"]["edges"].is_array());

        let history = call(11, "netlens_process_history", json!({ "since": "60s" }));
        assert_eq!(history["result"]["isError"], false);
        let text = history["result"]["content"][0]["text"].as_str().unwrap();
        let envelope: Value = serde_json::from_str(text).unwrap();
        assert_eq!(envelope["command"], "process_history");
        assert!(envelope["data"]["processes"].is_array());

        let explain = call(
            12,
            "netlens_explain",
            json!({ "process": "no-such-netlens-process", "since": "60s" }),
        );
        assert_eq!(explain["result"]["isError"], false);
        let text = explain["result"]["content"][0]["text"].as_str().unwrap();
        let envelope: Value = serde_json::from_str(text).unwrap();
        assert_eq!(envelope["command"], "explain");
        assert!(envelope["data"]["summary"].is_string());

        let trace = call(
            13,
            "netlens_trace",
            json!({ "process": "no-such-netlens-process", "since": "60s" }),
        );
        assert_eq!(trace["result"]["isError"], false);
        let text = trace["result"]["content"][0]["text"].as_str().unwrap();
        let envelope: Value = serde_json::from_str(text).unwrap();
        assert_eq!(envelope["command"], "trace");
        assert!(envelope["data"]["chain"].is_array());

        let report = call(14, "netlens_report", json!({ "since": "60s" }));
        assert_eq!(report["result"]["isError"], false);
        let text = report["result"]["content"][0]["text"].as_str().unwrap();
        let bundle: Value = serde_json::from_str(text).unwrap();
        assert_eq!(bundle["schema_version"], "netlens.report.v1");
        assert_eq!(bundle["redact_destinations"], true);

        let report_md = call(
            15,
            "netlens_report",
            json!({ "since": "60s", "format": "markdown" }),
        );
        assert_eq!(report_md["result"]["isError"], false);
        let text = report_md["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("# NetLens incident report"));

        let blocked_report = call(
            16,
            "netlens_report",
            json!({ "since": "60s", "redact": false }),
        );
        assert_eq!(blocked_report["result"]["isError"], true);
        let msg = blocked_report["result"]["content"][0]["text"]
            .as_str()
            .unwrap();
        assert!(msg.contains("confirm_unredacted"), "{msg}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn protocol_errors_and_notifications_are_handled() {
        let dir = tmpdir("protocol");
        let store = Store::at(&dir);
        assert!(handle_line(&store, "{not json").unwrap().contains("-32700"));
        assert!(
            handle_message(
                &store,
                &json!({ "jsonrpc": "2.0", "method": "notifications/initialized" })
            )
            .is_none()
        );
        let unknown = handle_message(
            &store,
            &json!({ "jsonrpc": "2.0", "id": 9, "method": "unknown/method" }),
        )
        .unwrap();
        assert_eq!(unknown["error"]["code"], -32601);
        let bad_params = handle_message(
            &store,
            &json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": { "name": "netlens_status", "arguments": [] }
            }),
        )
        .unwrap();
        assert_eq!(bad_params["error"]["code"], -32602);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
