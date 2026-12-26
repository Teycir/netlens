//! Model Context Protocol (MCP) server over stdio. It exposes every read-only
//! NetLens query as an MCP tool with JSON input schemas. It never writes state
//! (export returns text, and redaction is on by default).

use crate::diagnose::{Topic, diagnose};
use crate::intel;
use crate::model::*;
use crate::query::{self, ConnectionFilter, EventFilter, SortBy};
use crate::store::Store;
use serde_json::{Value, json};
use std::io::{self, BufRead, Write};

const DEFAULT_PROTOCOL_VERSION: &str = "2025-06-18";

/// Run the MCP stdio loop: one JSON-RPC message per input line, one response
/// line per request. Notifications and blank lines produce no output.
pub fn run(store: &Store) -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    for line in stdin.lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        if let Some(resp) = handle_line(store, &line) {
            writeln!(out, "{resp}")?;
            out.flush()?;
        }
    }
    Ok(())
}

/// Handle one JSON-RPC line. Returns `None` for notifications.
pub fn handle_line(store: &Store, line: &str) -> Option<String> {
    let msg: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(e) => {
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
        return Some(error_response(Value::Null, -32600, "invalid request"));
    };
    let id = obj.get("id").cloned();
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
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
        _ => Some(error_response(
            id,
            -32601,
            format!("method not found: {method}"),
        )),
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
    let version = params
        .get("protocolVersion")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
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

fn read_only_annotations() -> Value {
    json!({
        "readOnlyHint": true,
        "destructiveHint": false,
        "idempotentHint": true,
        "openWorldHint": false
    })
}

fn tool(name: &str, title: &str, description: &str, properties: Value) -> Value {
    json!({
        "name": name,
        "title": title,
        "description": description,
        "inputSchema": {
            "type": "object",
            "properties": properties,
            "additionalProperties": false
        },
        "annotations": read_only_annotations()
    })
}

fn since_property() -> Value {
    json!({
        "type": "string",
        "description": "Time window such as 45s, 10m, 2h, or 1d. Default 10m; maximum 24h."
    })
}

fn limit_property() -> Value {
    json!({
        "type": "integer",
        "minimum": 1,
        "maximum": 500,
        "description": "Maximum rows to return. Default 50."
    })
}

fn process_property() -> Value {
    json!({
        "type": "string",
        "description": "Process selector: name (case-insensitive), numeric PID, or exact identity pid@start_time_ticks."
    })
}

fn min_samples_property() -> Value {
    json!({
        "type": "integer",
        "minimum": 1,
        "maximum": 10000,
        "description": "Earlier samples required in the window before a process is evaluated. Default 6."
    })
}

/// All MCP tool definitions.
pub fn tools() -> Vec<Value> {
    vec![
        tool(
            "netlens_status",
            "NetLens status",
            "Monitoring state, interface rates, socket totals, coverage, limits, permissions, and privacy facts.",
            json!({ "since": since_property() }),
        ),
        tool(
            "netlens_processes",
            "NetLens processes",
            "Processes ranked by connection activity score (not bytes), connections, pid, or name over a history window.",
            json!({
                "since": since_property(),
                "sort_by": {
                    "type": "string",
                    "enum": ["activity", "traffic", "connections", "pid", "name"],
                    "description": "Sort key. traffic is an alias for activity."
                },
                "limit": limit_property()
            }),
        ),
        tool(
            "netlens_connections",
            "NetLens connections",
            "Current sockets from the latest snapshot, with optional process, state, and protocol filters. Ambiguous sockets list bounded owner_candidates.",
            json!({
                "process": process_property(),
                "state": {
                    "type": "string",
                    "description": "Kernel state such as established, syn_sent, listen, or unconnected (case-insensitive)."
                },
                "protocol": {
                    "type": "string",
                    "description": "Protocol such as tcp, tcp6, udp, or udp6."
                },
                "limit": limit_property()
            }),
        ),
        tool(
            "netlens_events",
            "NetLens events",
            "Explainable heuristic events in a window, with evidence, explanation, and confidence. Filter by kind, search text, or minimum severity.",
            json!({
                "since": since_property(),
                "kind": {
                    "type": "string",
                    "description": "Event kind, for example repeated_connection_failure, traffic_spike, process_started_network_activity, or connection_behavior_change."
                },
                "search": {
                    "type": "string",
                    "description": "Case-insensitive text search across event title, explanation, kind, process, and evidence values."
                },
                "min_severity": {
                    "type": "string",
                    "enum": ["info", "notice", "attention"],
                    "description": "Minimum severity to include."
                },
                "limit": limit_property()
            }),
        ),
        tool(
            "netlens_diagnose",
            "NetLens diagnose",
            "Evidence-oriented troubleshooting for connectivity, slow, or bandwidth topics. Returns observations, candidate explanations, limitations, and suggested checks. Never a confirmed cause.",
            json!({
                "topic": {
                    "type": "string",
                    "enum": ["connectivity", "slow", "bandwidth"],
                    "description": "Troubleshooting topic."
                },
                "process": process_property(),
                "since": since_property()
            }),
        ),
        tool(
            "netlens_baselines",
            "NetLens baselines",
            "Per-process connection baselines from stored history: known destinations, known ports, UTC active hours, socket and activity peaks, and baseline_ready.",
            json!({
                "since": since_property(),
                "process": process_property(),
                "min_samples": min_samples_property(),
                "limit": limit_property()
            }),
        ),
        tool(
            "netlens_anomalies",
            "NetLens anomalies",
            "Evidence-backed deviations from per-process baselines: new_destination, port_anomaly, connection_burst, new_listener, and destination_churn. Unusual activity is not proof of malicious activity.",
            json!({
                "since": since_property(),
                "process": process_property(),
                "min_samples": min_samples_property(),
                "limit": limit_property()
            }),
        ),
        {
            let mut t = tool(
                "netlens_investigate",
                "NetLens investigate",
                "Combined read-only investigation of one process: resolved identity, recorded identities, baseline, anomalies, related events, limitations, and suggested checks.",
                json!({
                    "process": process_property(),
                    "since": since_property(),
                    "min_samples": min_samples_property(),
                    "limit": limit_property()
                }),
            );
            t["inputSchema"]["required"] = json!(["process"]);
            t
        },
        {
            let mut t = tool(
                "netlens_compare",
                "NetLens compare",
                "Compare two adjacent history windows. Window A is the older period from since_a ago to since_b ago; window B is the recent period from since_b ago to now. Requires since_a greater than since_b.",
                json!({
                    "since_a": {
                        "type": "string",
                        "description": "Older window start such as 2h. Must be greater than since_b. Window A runs from since_a ago to since_b ago."
                    },
                    "since_b": {
                        "type": "string",
                        "description": "Recent window start such as 1h. Window B runs from since_b ago to now."
                    },
                    "limit": limit_property()
                }),
            );
            t["inputSchema"]["required"] = json!(["since_a", "since_b"]);
            t
        },
        tool(
            "netlens_network_graph",
            "NetLens network graph",
            "Graph of process, parent, user, executable, namespace, remote endpoint, and port relationships from stored history. Returns bounded nodes and edges with evidence and limitations.",
            json!({
                "since": since_property(),
                "process": process_property(),
                "limit": limit_property()
            }),
        ),
        tool(
            "netlens_process_history",
            "NetLens process history",
            "Per-process history from stored frames: first/last seen, destinations, listener counts, deep attribution fields (parent, user, executable, fingerprint, namespace), and identity field changes.",
            json!({
                "since": since_property(),
                "process": process_property(),
                "limit": limit_property()
            }),
        ),
        tool(
            "netlens_export",
            "NetLens export",
            "Bounded export of stored frames and events as JSON or JSONL text. Redaction is on by default. Unredacted export requires redact=false and confirm_unredacted=true.",
            json!({
                "since": since_property(),
                "format": {
                    "type": "string",
                    "enum": ["json", "jsonl"],
                    "description": "Output format. Default json."
                },
                "redact": {
                    "type": "boolean",
                    "description": "Replace endpoints and URLs with redacted:<class>. Default true. Best-effort, not guaranteed anonymity."
                },
                "confirm_unredacted": {
                    "type": "boolean",
                    "description": "Must be true to allow redact=false. Unredacted output contains remote addresses, ports, PIDs, and process names."
                }
            }),
        ),
    ]
}

fn handle_tools_call(store: &Store, id: Value, params: &Value) -> Value {
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return error_response(id, -32602, "tools/call requires a string name");
    };
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    if !args.is_object() {
        return error_response(id, -32602, "tools/call arguments must be an object");
    }
    match call_tool(store, name, &args) {
        Ok(text) => result_response(
            id,
            json!({
                "content": [{ "type": "text", "text": text }],
                "isError": false
            }),
        ),
        Err(e) => result_response(
            id,
            json!({
                "content": [{ "type": "text", "text": e }],
                "isError": true
            }),
        ),
    }
}

fn arg_opt_string(args: &Value, name: &str) -> Result<Option<String>, String> {
    match args.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(format!("argument '{name}' must be a string")),
    }
}

fn arg_string(args: &Value, name: &str, default: &str) -> Result<String, String> {
    Ok(arg_opt_string(args, name)?.unwrap_or_else(|| default.to_string()))
}

fn arg_since(args: &Value, default: &str) -> Result<u64, String> {
    query::parse_since(&arg_string(args, "since", default)?)
}

fn arg_u32(args: &Value, name: &str, default: u32, min: u32, max: u32) -> Result<u32, String> {
    match args.get(name) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Number(n)) => {
            let v = n
                .as_u64()
                .ok_or_else(|| format!("argument '{name}' must be a non-negative integer"))?;
            Ok(v.clamp(u64::from(min), u64::from(max)) as u32)
        }
        Some(_) => Err(format!("argument '{name}' must be an integer")),
    }
}

fn arg_limit(args: &Value) -> Result<u32, String> {
    arg_u32(args, "limit", query::DEFAULT_LIMIT, 1, query::MAX_LIMIT)
}

fn arg_bool(args: &Value, name: &str, default: bool) -> Result<bool, String> {
    match args.get(name) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(format!("argument '{name}' must be a boolean")),
    }
}

/// Execute one tool and return JSON text for the MCP content block.
pub fn call_tool(store: &Store, name: &str, args: &Value) -> Result<String, String> {
    let now = now_ms();
    match name {
        "netlens_status" => {
            let since_s = arg_since(args, "10m")?;
            let (loaded, data) = query::status(store, since_s);
            let q = json!({ "since_s": since_s });
            to_text(&query::envelope("status", q, &loaded, &data))
        }
        "netlens_processes" => {
            let since_s = arg_since(args, "10m")?;
            let sort_by = arg_string(args, "sort_by", "activity")?;
            let sort = SortBy::parse(&sort_by)?;
            let limit = arg_limit(args)?;
            let (loaded, data) = query::processes(store, since_s, sort, limit, now);
            let q = json!({
                "since_s": since_s,
                "sort_by": sort.as_str(),
                "limit": limit
            });
            to_text(&query::envelope("processes", q, &loaded, &data))
        }
        "netlens_connections" => {
            let process = arg_opt_string(args, "process")?;
            let state = arg_opt_string(args, "state")?;
            let protocol = arg_opt_string(args, "protocol")?;
            let limit = arg_limit(args)?;
            let filter = ConnectionFilter {
                process: process.clone(),
                state: state.clone(),
                protocol: protocol.clone(),
            };
            let (loaded, data) = query::connections(store, filter, limit, now);
            let q = json!({
                "process": process,
                "state": state,
                "protocol": protocol,
                "limit": limit
            });
            to_text(&query::envelope("connections", q, &loaded, &data))
        }
        "netlens_events" => {
            let since_s = arg_since(args, "10m")?;
            let kind = arg_opt_string(args, "kind")?;
            let search = arg_opt_string(args, "search")?;
            let min_severity_raw = arg_opt_string(args, "min_severity")?;
            let min_severity = match &min_severity_raw {
                Some(s) => Some(Severity::parse(s).ok_or_else(|| {
                    format!("invalid min_severity '{s}': use info, notice, or attention")
                })?),
                None => None,
            };
            let limit = arg_limit(args)?;
            let filter = EventFilter {
                kind: kind.clone(),
                search: search.clone(),
                min_severity,
            };
            let (loaded, data) = query::events_query(store, since_s, filter, limit, now);
            let q = json!({
                "since_s": since_s,
                "kind": kind,
                "search": search,
                "min_severity": min_severity_raw,
                "limit": limit
            });
            to_text(&query::envelope("events", q, &loaded, &data))
        }
        "netlens_diagnose" => {
            let topic_raw = arg_string(args, "topic", "connectivity")?;
            let topic = Topic::parse(&topic_raw)?;
            let process = arg_opt_string(args, "process")?;
            let since_s = arg_since(args, "10m")?;
            let (loaded, data) = diagnose(store, topic, process.as_deref(), since_s, now);
            let q = json!({
                "since_s": since_s,
                "topic": topic.as_str(),
                "process": process
            });
            to_text(&query::envelope("diagnose", q, &loaded, &data))
        }
        "netlens_baselines" => {
            let since_s = arg_since(args, "10m")?;
            let process = arg_opt_string(args, "process")?;
            let min_samples = arg_u32(
                args,
                "min_samples",
                intel::DEFAULT_MIN_BASELINE_SAMPLES,
                1,
                intel::MAX_MIN_BASELINE_SAMPLES,
            )?;
            let limit = arg_limit(args)?;
            let (loaded, data) =
                intel::baselines(store, since_s, process.as_deref(), min_samples, limit, now);
            let q = json!({
                "since_s": since_s,
                "process": process,
                "min_baseline_samples": min_samples,
                "limit": limit
            });
            to_text(&query::envelope("baselines", q, &loaded, &data))
        }
        "netlens_anomalies" => {
            let since_s = arg_since(args, "10m")?;
            let process = arg_opt_string(args, "process")?;
            let min_samples = arg_u32(
                args,
                "min_samples",
                intel::DEFAULT_MIN_BASELINE_SAMPLES,
                1,
                intel::MAX_MIN_BASELINE_SAMPLES,
            )?;
            let limit = arg_limit(args)?;
            let (loaded, data) =
                intel::anomalies(store, since_s, process.as_deref(), min_samples, limit, now);
            let q = json!({
                "since_s": since_s,
                "process": process,
                "min_baseline_samples": min_samples,
                "limit": limit
            });
            to_text(&query::envelope("anomalies", q, &loaded, &data))
        }
        "netlens_investigate" => {
            let process = arg_opt_string(args, "process")?
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| "argument 'process' is required".to_string())?;
            let since_s = arg_since(args, "10m")?;
            let min_samples = arg_u32(
                args,
                "min_samples",
                intel::DEFAULT_MIN_BASELINE_SAMPLES,
                1,
                intel::MAX_MIN_BASELINE_SAMPLES,
            )?;
            let limit = arg_limit(args)?;
            let (loaded, data) =
                intel::investigate(store, since_s, &process, min_samples, limit, now);
            let q = json!({
                "since_s": since_s,
                "process": process,
                "min_baseline_samples": min_samples,
                "limit": limit
            });
            to_text(&query::envelope("investigate", q, &loaded, &data))
        }
        "netlens_compare" => {
            let since_a_raw = arg_opt_string(args, "since_a")?
                .ok_or_else(|| "argument 'since_a' is required".to_string())?;
            let since_b_raw = arg_opt_string(args, "since_b")?
                .ok_or_else(|| "argument 'since_b' is required".to_string())?;
            let since_a_s = query::parse_since(&since_a_raw)?;
            let since_b_s = query::parse_since(&since_b_raw)?;
            let limit = arg_limit(args)?;
            let (loaded, data) = intel::compare(store, since_a_s, since_b_s, limit, now)?;
            let q = json!({
                "since_a_s": since_a_s,
                "since_b_s": since_b_s,
                "limit": limit
            });
            to_text(&query::envelope("compare", q, &loaded, &data))
        }
        "netlens_network_graph" => {
            let since_s = arg_since(args, "10m")?;
            let process = arg_opt_string(args, "process")?;
            let limit = arg_limit(args)?;
            let (loaded, data) =
                crate::graph::network_graph(store, since_s, process.as_deref(), limit, now);
            let q = json!({
                "since_s": since_s,
                "process": process,
                "limit": limit
            });
            to_text(&query::envelope("network_graph", q, &loaded, &data))
        }
        "netlens_process_history" => {
            let since_s = arg_since(args, "10m")?;
            let process = arg_opt_string(args, "process")?;
            let limit = arg_limit(args)?;
            let (loaded, data) =
                crate::graph::process_history(store, since_s, process.as_deref(), limit, now);
            let q = json!({
                "since_s": since_s,
                "process": process,
                "limit": limit
            });
            to_text(&query::envelope("process_history", q, &loaded, &data))
        }
        "netlens_export" => {
            let since_s = arg_since(args, "10m")?;
            let format = arg_string(args, "format", "json")?;
            if format != "json" && format != "jsonl" {
                return Err(format!("invalid format '{format}': use json or jsonl"));
            }
            let redact = arg_bool(args, "redact", true)?;
            let confirm_unredacted = arg_bool(args, "confirm_unredacted", false)?;
            if !redact && !confirm_unredacted {
                return Err(
                    "unredacted export is blocked: set redact=false and confirm_unredacted=true, \
                     or keep redact=true"
                        .into(),
                );
            }
            let (_, bundle) = query::build_export(store, since_s, redact, now);
            if format == "jsonl" {
                Ok(query::export_jsonl(&bundle))
            } else {
                serde_json::to_string_pretty(&bundle).map_err(|e| e.to_string())
            }
        }
        other => Err(format!("unknown tool: {other}")),
    }
}

fn to_text<T: serde::Serialize>(value: &T) -> Result<String, String> {
    serde_json::to_string(value).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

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
            "netlens_network_graph",
            "netlens_process_history",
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
