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
//! * `tui`      — interactive terminal UI

pub mod collect;
pub mod diagnose;
pub mod events;
pub mod model;
pub mod monitor;
pub mod query;
pub mod store;
pub mod tui;
