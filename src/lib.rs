//! NetLens — office-friendly, agent-friendly Linux network activity monitor.
//!
//! Modules:
//! * `collect`  — read-only `/proc` and `/proc/net` collectors, socket attribution
//! * `model`    — shared data model, JSON envelopes, units
//! * `events`   — explainable notable-event detection over incremental frames
//! * `store`    — bounded local JSONL history/events, latest snapshot, heartbeat
//! * `monitor`  — collector loop core (sole writer to the store)
//! * `query`    — read-only query layer for agents: bounded, envelope-wrapped
//! * `diagnose` — evidence-oriented troubleshooting summaries
//! * `intel`    — read-only baselines and anomaly findings from stored history
//! * `graph`    — read-only network graph and process history from stored frames
//! * `mcp`      — Model Context Protocol server exposing read-only tools over stdio
//! * `tui`      — interactive terminal UI

pub mod collect;
pub mod diagnose;
pub mod events;
pub mod graph;
pub mod intel;
pub mod mcp;
pub mod model;
pub mod monitor;
pub mod query;
pub mod store;
pub mod tui;
