//! Endpoint helpers shared by baselines, anomalies, comparisons, and graphs.

use crate::model::ProcFrame;

/// Extract the destination port from `addr:port` or `[v6]:port`.
pub fn remote_port(endpoint: &str) -> Option<u16> {
    if let Some(rest) = endpoint.strip_prefix('[') {
        let (_, port) = rest.split_once("]:")?;
        port.parse::<u16>().ok()
    } else {
        let (_, port) = endpoint.rsplit_once(':')?;
        port.parse::<u16>().ok()
    }
}

/// Iterate over all remote endpoints recorded for one process frame, including
/// connecting endpoints.
pub fn endpoints_of(frame: &ProcFrame) -> impl Iterator<Item = &String> {
    frame.remotes.iter().chain(frame.connecting_remotes.iter())
}
