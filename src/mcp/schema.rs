use serde_json::{Value, json};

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

/// The argument names a tool takes, or `None` for an unknown tool.
pub(super) fn argument_names(tool: &str) -> Option<Vec<String>> {
    let tool = tools().into_iter().find(|t| t["name"] == tool)?;
    let properties = tool["inputSchema"]["properties"].as_object()?;
    Some(properties.keys().cloned().collect())
}

pub(super) fn accepts(tool: &str, argument: &str) -> bool {
    argument_names(tool).is_some_and(|names| names.iter().any(|n| n == argument))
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
                    "description": "Sort key. Default activity; traffic is an alias for it."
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
                    "description": "Event kind, for example repeated_connection_failure, traffic_spike, process_started_network_activity, connection_behavior_change, or events_suppressed."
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
                    "description": "Troubleshooting topic. Default connectivity."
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
                "churn_min": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 1024,
                    "description": "Minimum new remote endpoints in one sample for destination_churn. Default 3."
                },
                "burst_min_sockets": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 1000000,
                    "description": "Minimum latest socket count before connection_burst is considered. Default 4."
                },
                "burst_factor": {
                    "type": "number",
                    "minimum": 1.0,
                    "maximum": 1000.0,
                    "description": "Latest sockets must be at least this multiple of the baseline average for connection_burst. Default 2.0."
                },
                "burst_min_above_max": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 1000000,
                    "description": "Latest sockets must exceed the baseline maximum by at least this many for connection_burst. Default 2."
                },
                "recent_s": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 86400,
                    "description": "Also judge samples taken this many seconds before the newest one. 0 judges only the newest. Default 60."
                },
                "udp_hold_s": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 86400,
                    "description": "Seconds an unconnected UDP socket on a temporary port must stay open to count as a new listener. Default 30."
                },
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
            "netlens_timeline",
            "NetLens timeline",
            "Bounded incident timeline reconstructed from stored history for one process selector or the whole window: first/last observations, new destinations, listening increases, and identity changes. Over the limit, the newest entries are kept. Each entry carries evidence, confidence, and limitations.",
            json!({
                "since": {
                    "type": "string",
                    "description": "Time window such as 45s, 10m, 2h, or 1d. Default 1h; maximum 24h."
                },
                "process": process_property(),
                "limit": limit_property()
            }),
        ),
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
        {
            let mut t = tool(
                "netlens_explain",
                "NetLens explain",
                "Plain-language evidence summary for one process selector, derived from investigation findings, baseline facts, events, limits, and suggested checks. Never claims a confirmed cause.",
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
                "netlens_trace",
                "NetLens trace",
                "Follow one process identity and its parent chain across stored history frames. Returns chain nodes, parent edges, observed gaps, limits, and evidence.",
                json!({
                    "process": process_property(),
                    "since": since_property(),
                    "depth": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 16,
                        "description": "Maximum parent links to follow. Default 8."
                    }
                }),
            );
            t["inputSchema"]["required"] = json!(["process"]);
            t
        },
        tool(
            "netlens_report",
            "NetLens incident report",
            "Incident report in JSON or Markdown from stored history, with optional process focus, findings, parent chain, limits, and suggested checks. Redaction is on by default. Unredacted output requires redact=false and confirm_unredacted=true.",
            json!({
                "since": since_property(),
                "process": process_property(),
                "format": {
                    "type": "string",
                    "enum": ["json", "markdown", "md"],
                    "description": "Output format. Default json."
                },
                "redact": {
                    "type": "boolean",
                    "description": "Replace endpoints, URLs, and destination port values with redacted tokens. Default true. Best-effort, not guaranteed anonymity."
                },
                "confirm_unredacted": {
                    "type": "boolean",
                    "description": "Must be true to allow redact=false. Unredacted reports contain remote addresses, ports, PIDs, and process names."
                },
                "min_samples": min_samples_property(),
                "limit": limit_property()
            }),
        ),
        tool(
            "netlens_export",
            "NetLens export",
            "Raw stored frames and events as JSON or JSONL text: large, so use it only when raw data is needed. Returns the newest samples that fit. Redaction is on by default. Unredacted export requires redact=false and confirm_unredacted=true.",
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
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 500,
                    "description": "Newest samples and events to include. Default 50."
                }
            }),
        ),
    ]
}
