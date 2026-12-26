//! Shared process selector parsing and matching.
//!
//! A selector accepts a process name (case-insensitive), a numeric PID, or an
//! exact identity `pid@start_time_ticks`. The exact form separates recycled PIDs.

use crate::model::ProcFrame;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProcessSelector {
    PidStart(u32, u64),
    Pid(u32),
    Name(String),
}

impl ProcessSelector {
    /// Parse a selector string. Blank or missing input returns `None`, meaning
    /// no filter was supplied.
    pub fn parse(filter: Option<&str>) -> Option<Self> {
        let filter = filter?.trim();
        if filter.is_empty() {
            return None;
        }
        if let Some((pid, start)) = filter.split_once('@')
            && let (Ok(pid), Ok(start)) = (pid.parse::<u32>(), start.parse::<u64>())
        {
            return Some(Self::PidStart(pid, start));
        }
        if let Ok(pid) = filter.parse::<u32>() {
            return Some(Self::Pid(pid));
        }
        Some(Self::Name(filter.to_string()))
    }

    pub fn matches(&self, pid: u32, start_time_ticks: u64, name: &str) -> bool {
        match self {
            Self::PidStart(expected_pid, expected_start) => {
                pid == *expected_pid && start_time_ticks == *expected_start
            }
            Self::Pid(expected_pid) => pid == *expected_pid,
            Self::Name(expected_name) => name.eq_ignore_ascii_case(expected_name),
        }
    }

    pub fn matches_frame(&self, frame: &ProcFrame) -> bool {
        self.matches(frame.pid, frame.start_time_ticks, &frame.name)
    }
}

/// Parse a selector string into a reusable selector value.
pub fn parse_selector(filter: Option<&str>) -> Option<ProcessSelector> {
    ProcessSelector::parse(filter)
}

/// Match one process identity against an optional selector.
pub fn matches_selector(
    pid: u32,
    start_time_ticks: u64,
    name: &str,
    selector: Option<&ProcessSelector>,
) -> bool {
    selector.is_none_or(|s| s.matches(pid, start_time_ticks, name))
}
