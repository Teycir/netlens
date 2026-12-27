//! NetLens — office-friendly, agent-friendly Linux network activity monitor.
//!
//! Modules:
//! * `logging`  — small structured logger for debugging (levels, text/JSON, file)
//! * `collect`  — read-only `/proc` and `/proc/net` collectors, socket attribution
//! * `model`    — shared data model, JSON envelopes, units
//! * `deep`     — reusable accumulator for optional deep attribution fields
//! * `endpoints` — shared endpoint parsing helpers
//! * `selector` — shared process selector parsing and matching
//! * `events`   — explainable notable-event detection over incremental frames
//! * `expected` — behaviour marked as expected, and the remaining alerts
//! * `store`    — bounded local JSONL history/events, latest snapshot, heartbeat
//! * `monitor`  — collector loop core (sole writer to the store)
//! * `query`    — read-only query layer for agents: bounded, envelope-wrapped
//! * `diagnose` — evidence-oriented troubleshooting summaries
//! * `intel`    — read-only baselines, anomalies, investigate, compare
//! * `graph`    — read-only network graph and process history from stored frames
//! * `mcp`      — Model Context Protocol server exposing read-only tools over stdio
//! * `tui`      — interactive terminal UI

pub mod collect;
pub mod deep;
pub mod diagnose;
pub mod endpoints;
pub mod events;
pub mod expected;
pub mod graph;
pub mod intel;
pub mod logging;
pub mod mcp;
pub mod model;
pub mod monitor;
pub mod query;
pub mod report;
pub mod selector;
pub mod store;
pub mod tui;
