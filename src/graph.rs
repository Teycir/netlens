//! Read-only deep attribution views built from stored history frames:
//! `network_graph` and `process_history`. Never writes state or changes system
//! configuration.
//!
//! * `network` — bounded graph of process, parent, user, executable, namespace,
//!   endpoint, and port relationships.
//! * `history` — per-process history, deep fields, and identity changes.

mod history;
mod network;
mod trace;

pub use history::{IdentityChange, ProcessHistoryData, ProcessHistoryRow, process_history};
pub use network::{GraphData, GraphEdge, GraphNode, network_graph};
pub use trace::{
    DEFAULT_TRACE_DEPTH, MAX_TRACE_DEPTH, TraceData, TraceEdge, TraceNode, TraceSubject,
    effective_trace_depth, trace,
};
