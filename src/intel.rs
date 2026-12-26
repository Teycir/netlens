//! Read-only intelligence layer. It reads stored history frames, builds simple
//! per-process baselines, and reports deviations from those baselines. It never
//! writes state, spawns processes, or changes system configuration.
//!
//! The layer is split by concern:
//! * `baseline` — per-process baselines from stored frames
//! * `anomaly` — deviations from earlier samples for the same identity
//! * `investigate` — one combined process report
//! * `compare` — differences between two adjacent windows

mod anomaly;
mod baseline;
mod compare;
mod explain;
mod investigate;
#[cfg(test)]
mod tests;

pub use anomaly::{
    AnomaliesData, Anomaly, AnomalyThresholds, anomalies, anomalies_with_thresholds,
};
pub use baseline::{BaselineData, ProcessBaseline, baselines};
pub use compare::{CompareData, ProcessChange, compare};
pub use explain::{ExplainData, ExplainFinding, explain};
pub use investigate::{InvestigateData, ProcessSubject, investigate};

/// Default number of earlier samples required before anomaly checks run.
pub const DEFAULT_MIN_BASELINE_SAMPLES: u32 = 6;
/// Upper bound accepted for `--min-samples`.
pub const MAX_MIN_BASELINE_SAMPLES: u32 = 10_000;
/// Maximum destinations kept per process in baseline output.
pub const MAX_BASELINE_DESTINATIONS: usize = 32;

/// Clamp a caller-supplied minimum sample count.
pub fn effective_min_samples(value: Option<u32>) -> u32 {
    value
        .unwrap_or(DEFAULT_MIN_BASELINE_SAMPLES)
        .clamp(1, MAX_MIN_BASELINE_SAMPLES)
}
