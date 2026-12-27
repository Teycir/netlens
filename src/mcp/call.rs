use crate::diagnose::{Topic, diagnose};
use crate::graph;
use crate::intel;
use crate::model::*;
use crate::query::{self, ConnectionFilter, EventFilter, SortBy};
use crate::report;
use crate::store::Store;
use serde_json::{Value, json};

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

fn arg_f64(args: &Value, name: &str, default: f64, min: f64, max: f64) -> Result<f64, String> {
    match args.get(name) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Number(n)) => {
            let v = n
                .as_f64()
                .ok_or_else(|| format!("argument '{name}' must be a number"))?;
            Ok(v.clamp(min, max))
        }
        Some(_) => Err(format!("argument '{name}' must be a number")),
    }
}

fn arg_bool(args: &Value, name: &str, default: bool) -> Result<bool, String> {
    match args.get(name) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(format!("argument '{name}' must be a boolean")),
    }
}

fn arg_min_samples(args: &Value) -> Result<u32, String> {
    arg_u32(
        args,
        "min_samples",
        intel::DEFAULT_MIN_BASELINE_SAMPLES,
        1,
        intel::MAX_MIN_BASELINE_SAMPLES,
    )
}

fn arg_depth(args: &Value) -> Result<u32, String> {
    let depth = arg_u32(
        args,
        "depth",
        graph::DEFAULT_TRACE_DEPTH,
        1,
        graph::MAX_TRACE_DEPTH,
    )?;
    Ok(graph::effective_trace_depth(Some(depth)))
}

/// An argument a tool does not take must not be ignored: the caller would read
/// an unfiltered result as a filtered one.
fn check_argument_names(tool: &str, args: &Value) -> Result<(), String> {
    let Some(known) = super::schema::argument_names(tool) else {
        return Ok(());
    };
    let unknown = args
        .as_object()
        .and_then(|a| a.keys().find(|key| !known.contains(key)));
    match unknown {
        Some(key) => Err(format!(
            "{tool} does not take '{key}'; it accepts: {}",
            known.join(", ")
        )),
        None => Ok(()),
    }
}

/// Execute one tool and return JSON text for the MCP content block.
pub fn call_tool(store: &Store, name: &str, args: &Value) -> Result<String, String> {
    check_argument_names(name, args)?;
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
            let min_samples = arg_min_samples(args)?;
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
            let min_samples = arg_min_samples(args)?;
            let limit = arg_limit(args)?;
            let thresholds = intel::AnomalyThresholds {
                churn_min_destinations: arg_u32(args, "churn_min", 3, 1, 1024)? as usize,
                burst_min_latest_sockets: arg_u32(args, "burst_min_sockets", 4, 1, 1_000_000)?,
                burst_factor: arg_f64(args, "burst_factor", 2.0, 1.0, 1000.0)?,
                burst_min_above_max: arg_u32(args, "burst_min_above_max", 2, 0, 1_000_000)?,
                recent_s: arg_u32(args, "recent_s", intel::DEFAULT_RECENT_S as u32, 0, 86_400)?
                    .into(),
                udp_hold_s: arg_u32(
                    args,
                    "udp_hold_s",
                    intel::DEFAULT_UDP_HOLD_S as u32,
                    1,
                    86_400,
                )?
                .into(),
            }
            .clamped();
            let (loaded, data) = intel::anomalies_with_thresholds(
                store,
                since_s,
                process.as_deref(),
                min_samples,
                limit,
                now,
                thresholds,
            );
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
            let min_samples = arg_min_samples(args)?;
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
        "netlens_timeline" => {
            let since_s = arg_since(args, "1h")?;
            let process = arg_opt_string(args, "process")?;
            let limit = arg_limit(args)?;
            let (loaded, data) = intel::timeline(store, since_s, process.as_deref(), limit, now);
            let q = json!({
                "since_s": since_s,
                "process": process,
                "limit": limit
            });
            to_text(&query::envelope("timeline", q, &loaded, &data))
        }
        "netlens_network_graph" => {
            let since_s = arg_since(args, "10m")?;
            let process = arg_opt_string(args, "process")?;
            let limit = arg_limit(args)?;
            let (loaded, data) =
                graph::network_graph(store, since_s, process.as_deref(), limit, now);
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
                graph::process_history(store, since_s, process.as_deref(), limit, now);
            let q = json!({
                "since_s": since_s,
                "process": process,
                "limit": limit
            });
            to_text(&query::envelope("process_history", q, &loaded, &data))
        }
        "netlens_explain" => {
            let process = arg_opt_string(args, "process")?
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| "argument 'process' is required".to_string())?;
            let since_s = arg_since(args, "10m")?;
            let min_samples = arg_min_samples(args)?;
            let limit = arg_limit(args)?;
            let (loaded, data) = intel::explain(store, since_s, &process, min_samples, limit, now);
            let q = json!({
                "since_s": since_s,
                "process": process,
                "min_baseline_samples": min_samples,
                "limit": limit
            });
            to_text(&query::envelope("explain", q, &loaded, &data))
        }
        "netlens_trace" => {
            let process = arg_opt_string(args, "process")?
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| "argument 'process' is required".to_string())?;
            let since_s = arg_since(args, "10m")?;
            let depth = arg_depth(args)?;
            let (loaded, data) = graph::trace(store, since_s, &process, depth, now);
            let q = json!({
                "since_s": since_s,
                "process": process,
                "depth": depth
            });
            to_text(&query::envelope("trace", q, &loaded, &data))
        }
        "netlens_report" => {
            let since_s = arg_since(args, "10m")?;
            let process = arg_opt_string(args, "process")?;
            let format = arg_string(args, "format", "json")?
                .trim()
                .to_ascii_lowercase();
            if !matches!(format.as_str(), "json" | "markdown" | "md") {
                return Err(format!(
                    "invalid format '{format}': use json, markdown, or md"
                ));
            }
            let redact = arg_bool(args, "redact", true)?;
            let confirm_unredacted = arg_bool(args, "confirm_unredacted", false)?;
            if !redact && !confirm_unredacted {
                return Err(
                    "unredacted report is blocked: set redact=false and confirm_unredacted=true, \
                     or keep redact=true"
                        .into(),
                );
            }
            let min_samples = arg_min_samples(args)?;
            let limit = arg_limit(args)?;
            let (_, bundle) = report::build_report(
                store,
                since_s,
                process.as_deref(),
                min_samples,
                limit,
                now,
                redact,
            );
            if matches!(format.as_str(), "markdown" | "md") {
                Ok(report::report_markdown(&bundle))
            } else {
                report::report_json(&bundle)
            }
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
            let limit = arg_limit(args)? as usize;
            let (_, mut bundle) = query::build_export(store, since_s, redact, now);
            // Keep the newest; the totals still report what the window holds.
            let frames = bundle.frames.len().saturating_sub(limit);
            bundle.frames.drain(..frames);
            bundle.frames_truncated |= frames > 0;
            let events = bundle.events.len().saturating_sub(limit);
            bundle.events.drain(..events);
            bundle.events_truncated |= events > 0;
            if format == "jsonl" {
                Ok(query::export_jsonl(&bundle))
            } else {
                to_text(&bundle)
            }
        }
        other => Err(format!("unknown tool: {other}")),
    }
}

fn to_text<T: serde::Serialize>(value: &T) -> Result<String, String> {
    serde_json::to_string(value).map_err(|e| e.to_string())
}
