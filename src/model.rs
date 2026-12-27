//! Data model shared by the collector, the history store, the read-only query
//! layer, the TUI, and the JSON envelope emitted to agents.

use serde::{Deserialize, Deserializer, Serialize};

/// Characters that can forge, hide or reorder terminal and report lines.
fn is_unsafe_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
        )
}

/// Replace unsafe characters in text that another process or a state file
/// controls (process names, executable paths) with `?`.
pub fn clean_text(s: String) -> String {
    if s.chars().any(is_unsafe_char) {
        s.chars()
            .map(|c| if is_unsafe_char(c) { '?' } else { c })
            .collect()
    } else {
        s
    }
}

fn de_clean<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    String::deserialize(d).map(clean_text)
}

fn de_clean_opt<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Option::<String>::deserialize(d).map(|o| o.map(clean_text))
}

fn de_clean_vec<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    Vec::<String>::deserialize(d).map(|v| v.into_iter().map(clean_text).collect())
}

/// Version tag for every machine-readable query response.
pub const SCHEMA_VERSION: &str = "netlens.query.v1";

/// Which interface returned data, and what the caller may assume about it.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DataSource {
    /// `"history"` | `"history+live_snapshot"` | `"live_snapshot"` | `"none"`
    pub kind: String,
    /// History window actually covered by stored samples, in seconds.
    pub history_window_s: u64,
    /// Oldest stored sample used (ISO-8601 UTC), when any.
    pub oldest_sample: Option<String>,
    /// Newest stored sample used (ISO-8601 UTC), when any.
    pub newest_sample: Option<String>,
    /// True when the monitor heartbeat was fresh at query time.
    pub monitor_running: bool,
    /// Human-readable caveats about coverage.
    pub caveats: Vec<String>,
}

/// Unit conventions advertised in every envelope.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Units {
    pub rates: &'static str,
    pub durations: &'static str,
    pub timestamps: &'static str,
    pub activity: &'static str,
}

impl Default for Units {
    fn default() -> Self {
        Self {
            rates: "bytes_per_second",
            durations: "seconds",
            timestamps: "ISO-8601 UTC; internal ts_ms is unix epoch milliseconds",
            activity: "connection_activity_score (NOT bytes; per-process byte counters are not read)",
        }
    }
}

/// Attribution confidence summary for the whole result set.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AttributionSummary {
    /// `"full"` | `"partial"` | `"none"` | `"unknown"`
    pub level: String,
    pub sockets_attributed: u64,
    pub sockets_unattributed: u64,
    pub sockets_ambiguous: u64,
    pub caveats: Vec<String>,
}

/// Wrapper written to stdout for every read-only query.
#[derive(Clone, Debug, Serialize)]
pub struct Envelope<T> {
    pub schema_version: &'static str,
    pub generated_at: String,
    pub command: String,
    pub query: serde_json::Value,
    pub data_source: DataSource,
    pub units: Units,
    pub attribution: AttributionSummary,
    pub data: T,
}

/// Which process (if any) owns a socket.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Attribution {
    /// Inode mapped to exactly one process.
    Attributed,
    /// Inode mapped to more than one process (e.g. shared fd after fork).
    Ambiguous,
    /// No process could be mapped to the inode.
    Unattributed,
}

/// A candidate owner of a shared socket.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct OwnerIdentity {
    pub pid: u32,
    /// Linux starttime ticks; `0` when unavailable.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub start_time_ticks: u64,
    #[serde(deserialize_with = "de_clean")]
    pub process: String,
}

/// A single connection or socket as observed at one moment.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Connection {
    /// `"tcp"` | `"tcp6"` | `"udp"` | `"udp6"`
    pub protocol: String,
    /// Local endpoint, `addr:port`.
    pub local: String,
    /// Remote endpoint when the kernel exposes one, `addr:port`.
    pub remote: Option<String>,
    /// Kernel TCP/UDP state name, e.g. `established`, `syn_sent`, `listen`.
    pub state: String,
    pub inode: u64,
    /// Exclusive owner PID. `None` for `ambiguous` (shared) sockets; use
    /// `owner_candidates` instead.
    pub pid: Option<u32>,
    /// Process start time paired with `pid`; `None` when unattributed or legacy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_time_ticks: Option<u64>,
    #[serde(default, deserialize_with = "de_clean_opt")]
    pub process: Option<String>,
    pub attribution: Attribution,
    /// Why attribution is missing or ambiguous; `null` when attributed.
    pub attribution_reason: Option<String>,
    /// Observed owners, sorted by PID and starttime, capped at
    /// `MAX_OWNER_CANDIDATES`. Populated only when `attribution` is `ambiguous`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub owner_candidates: Vec<OwnerIdentity>,
    /// True when more candidate owners existed than `owner_candidates` holds.
    #[serde(default, skip_serializing_if = "is_false")]
    pub owner_candidates_truncated: bool,
    /// Inferred: a local listener accepted this connection, so its peer is not
    /// counted as a destination.
    #[serde(default, skip_serializing_if = "is_false")]
    pub accepted: bool,
}

/// Per-process network activity derived from sockets.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ProcInfo {
    pub pid: u32,
    /// `/proc/<pid>/stat` field 22 (starttime, USER_HZ ticks since boot).
    /// Distinguishes recycled PIDs across samples; 0 when unavailable.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub start_time_ticks: u64,
    #[serde(deserialize_with = "de_clean")]
    pub name: String,
    /// Sockets owned by this process at this sample.
    pub sockets: u32,
    /// Sockets in an established / connected state.
    pub established: u32,
    /// Sockets in `syn_sent` (connection attempts not yet answered).
    pub connecting: u32,
    /// Listening sockets (TCP) or bound UDP sockets.
    pub listening: u32,
    /// Unconnected UDP sockets on a temporary port: counted in `listening`,
    /// but not treated as a service.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub transient_udp: u32,
    /// Local endpoints behind `transient_udp`, capped like `listeners`. One
    /// that stays open can receive from anyone, which `anomalies` checks.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "de_clean_vec")]
    pub transient_udp_endpoints: Vec<String>,
    /// Documented connection-activity score, never bytes.
    pub activity: u32,
    /// Distinct remote endpoints, capped for bounded output. Excludes clients
    /// of connections accepted on a listening port.
    #[serde(default, deserialize_with = "de_clean_vec")]
    pub remotes: Vec<String>,
    /// Distinct remote endpoints seen on sockets in a connecting state.
    #[serde(default, deserialize_with = "de_clean_vec")]
    pub connecting_remotes: Vec<String>,
    /// Distinct local endpoints of listening/bound sockets, capped.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "de_clean_vec")]
    pub listeners: Vec<String>,
    /// True when `remotes` was capped.
    pub remotes_truncated: bool,
    /// True when `connecting_remotes` was capped.
    #[serde(default, skip_serializing_if = "is_false")]
    pub connecting_remotes_truncated: bool,
    /// True when `listeners` was capped.
    #[serde(default, skip_serializing_if = "is_false")]
    pub listeners_truncated: bool,
    /// Parent PID from `/proc/<pid>/stat`, when readable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ppid: Option<u32>,
    /// Real UID from `/proc/<pid>/status`, when readable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    /// Login name for `uid` from `/etc/passwd`, when found.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "de_clean_opt")]
    pub user: Option<String>,
    /// Executable path from `/proc/<pid>/exe`, bounded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "de_clean_opt")]
    pub exe: Option<String>,
    /// Executable inode from metadata, when readable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe_inode: Option<u64>,
    /// Executable device from metadata, when readable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe_device: Option<u64>,
    /// Fast FNV-1a fingerprint of a readable small executable, when computed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe_hash: Option<String>,
    /// Network namespace link target from `/proc/<pid>/ns/net`, when readable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "de_clean_opt")]
    pub net_ns: Option<String>,
    /// Container ID parsed from `/proc/<pid>/cgroup`, when readable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "de_clean_opt")]
    pub container_id: Option<String>,
}

/// One network interface counter reading.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct IfaceSample {
    #[serde(deserialize_with = "de_clean")]
    pub name: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

/// Observed coverage / limitations for one snapshot.
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct Coverage {
    pub pids_scanned: u32,
    pub pids_fd_visible: u32,
    pub pids_permission_denied: u32,
    /// Distinct network namespaces whose socket tables were read.
    #[serde(default)]
    pub netns_scanned: u32,
    pub sockets_total: u32,
    pub sockets_attributed: u32,
    pub sockets_unattributed: u32,
    pub sockets_ambiguous: u32,
    /// True when more processes existed than one sample inspects.
    #[serde(default, skip_serializing_if = "is_false")]
    pub pids_truncated: bool,
    pub note: String,
}

/// A full point-in-time observation. Written to `latest.json`, never to history.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Snapshot {
    pub ts_ms: i64,
    pub ifaces: Vec<IfaceSample>,
    pub connections: Vec<Connection>,
    pub processes: Vec<ProcInfo>,
    pub coverage: Coverage,
}

/// Compact per-process frame stored in `history.jsonl`.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProcFrame {
    pub pid: u32,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub start_time_ticks: u64,
    #[serde(deserialize_with = "de_clean")]
    pub name: String,
    pub sockets: u32,
    pub established: u32,
    pub connecting: u32,
    pub listening: u32,
    /// Unconnected UDP sockets on a temporary port: counted in `listening`,
    /// but not treated as a service.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub transient_udp: u32,
    /// Local endpoints behind `transient_udp`, capped like `listeners`. One
    /// that stays open can receive from anyone, which `anomalies` checks.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "de_clean_vec")]
    pub transient_udp_endpoints: Vec<String>,
    pub activity: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "de_clean_vec")]
    pub remotes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "de_clean_vec")]
    pub connecting_remotes: Vec<String>,
    /// Local endpoints (`addr:port`) of listening or bound sockets, capped.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "de_clean_vec")]
    pub listeners: Vec<String>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub remotes_truncated: u32,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub connecting_remotes_truncated: u32,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub listeners_truncated: u32,
    /// Optional deep attribution fields. Older history frames load as `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ppid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "de_clean_opt")]
    pub user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "de_clean_opt")]
    pub exe: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe_inode: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe_device: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "de_clean_opt")]
    pub exe_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "de_clean_opt")]
    pub net_ns: Option<String>,
    /// Container ID parsed from `/proc/<pid>/cgroup`, when readable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "de_clean_opt")]
    pub container_id: Option<String>,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

fn is_false(v: &bool) -> bool {
    !*v
}

fn is_zero_u64(n: &u64) -> bool {
    *n == 0
}

/// Identity of a process across samples. Includes Linux PID start time so a
/// recycled PID is not conflated with an earlier process.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProcKey {
    pub pid: u32,
    pub start_time_ticks: u64,
}

impl ProcInfo {
    pub fn key(&self) -> ProcKey {
        ProcKey {
            pid: self.pid,
            start_time_ticks: self.start_time_ticks,
        }
    }
}

impl ProcFrame {
    /// Listening sockets that offer a service, for change detection.
    pub fn service_listening(&self) -> u32 {
        self.listening.saturating_sub(self.transient_udp)
    }

    /// True when either destination list was capped, so destination diffs may
    /// be unreliable.
    pub fn destinations_incomplete(&self) -> bool {
        self.remotes_truncated != 0 || self.connecting_remotes_truncated != 0
    }

    /// True when `listeners` was capped. v0.10.2 folded listener truncation
    /// into `remotes_truncated`, so a full list with that flag also counts.
    pub fn listeners_incomplete(&self) -> bool {
        self.listeners_truncated != 0
            || (self.remotes_truncated != 0
                && self.listeners.len() >= crate::collect::MAX_LISTENERS_PER_PROCESS)
    }

    pub fn key(&self) -> ProcKey {
        ProcKey {
            pid: self.pid,
            start_time_ticks: self.start_time_ticks,
        }
    }
}

/// Compact frame persisted per sample interval and consumed by the detector.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Frame {
    pub ts_ms: i64,
    pub ifaces: Vec<IfaceSample>,
    pub procs: Vec<ProcFrame>,
    pub sockets_total: u32,
    pub sockets_unattributed: u32,
    pub sockets_ambiguous: u32,
    pub pids_permission_denied: u32,
    /// True when the per-sample process limit was reached.
    #[serde(default, skip_serializing_if = "is_false")]
    pub pids_truncated: bool,
}

impl From<&Snapshot> for Frame {
    fn from(s: &Snapshot) -> Self {
        Self {
            ts_ms: s.ts_ms,
            ifaces: s.ifaces.clone(),
            procs: s
                .processes
                .iter()
                .map(|p| ProcFrame {
                    pid: p.pid,
                    start_time_ticks: p.start_time_ticks,
                    name: p.name.clone(),
                    sockets: p.sockets,
                    established: p.established,
                    connecting: p.connecting,
                    listening: p.listening,
                    transient_udp: p.transient_udp,
                    transient_udp_endpoints: p.transient_udp_endpoints.clone(),
                    activity: p.activity,
                    remotes: p.remotes.clone(),
                    connecting_remotes: p.connecting_remotes.clone(),
                    listeners: p.listeners.clone(),
                    remotes_truncated: u32::from(p.remotes_truncated),
                    connecting_remotes_truncated: u32::from(p.connecting_remotes_truncated),
                    listeners_truncated: u32::from(p.listeners_truncated),
                    ppid: p.ppid,
                    uid: p.uid,
                    user: p.user.clone(),
                    exe: p.exe.clone(),
                    exe_inode: p.exe_inode,
                    exe_device: p.exe_device,
                    exe_hash: p.exe_hash.clone(),
                    net_ns: p.net_ns.clone(),
                    container_id: p.container_id.clone(),
                })
                .collect(),
            sockets_total: s.coverage.sockets_total,
            sockets_unattributed: s.coverage.sockets_unattributed,
            sockets_ambiguous: s.coverage.sockets_ambiguous,
            pids_permission_denied: s.coverage.pids_permission_denied,
            pids_truncated: s.coverage.pids_truncated,
        }
    }
}

/// Severity of a notable event, used for filtering only.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Notice,
    Attention,
}

impl Severity {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "info" => Some(Self::Info),
            "notice" => Some(Self::Notice),
            "attention" => Some(Self::Attention),
            _ => None,
        }
    }
}

/// One supporting observation behind an event.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EvidenceItem {
    #[serde(deserialize_with = "de_clean")]
    pub label: String,
    #[serde(deserialize_with = "de_clean")]
    pub value: String,
}

/// A notable, explainable observation.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Event {
    pub ts_ms: i64,
    #[serde(deserialize_with = "de_clean")]
    pub ts: String,
    /// Stable machine kind, e.g. `repeated_connection_failure`.
    #[serde(deserialize_with = "de_clean")]
    pub kind: String,
    pub severity: Severity,
    pub pid: Option<u32>,
    /// Process start time paired with `pid`; `None` for system events/legacy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_time_ticks: Option<u64>,
    #[serde(default, deserialize_with = "de_clean_opt")]
    pub process: Option<String>,
    /// Short plain-language headline. Never calls a peer malicious.
    #[serde(deserialize_with = "de_clean")]
    pub title: String,
    /// Plain-language explanation of what was observed.
    #[serde(deserialize_with = "de_clean")]
    pub explanation: String,
    pub evidence: Vec<EvidenceItem>,
    /// `"high"` | `"medium"` | `"low"`
    #[serde(deserialize_with = "de_clean")]
    pub confidence: String,
}

/// Envelope's `data` for `status`.
#[derive(Clone, Debug, Serialize)]
pub struct StatusData {
    pub monitoring_state: String,
    pub paused: bool,
    pub monitor: MonitorStatus,
    pub rates: Vec<IfaceRate>,
    pub totals: StatusTotals,
    pub coverage: Coverage,
    pub limits: LimitsInfo,
    pub permissions: PermissionsInfo,
    pub self_usage: SelfUsage,
    pub privacy: PrivacyInfo,
}

#[derive(Clone, Debug, Serialize)]
pub struct MonitorStatus {
    pub running: bool,
    pub pid: Option<u32>,
    pub started_at: Option<String>,
    pub last_heartbeat: Option<String>,
    pub heartbeat_age_s: Option<u64>,
    pub interval_ms: u64,
    pub retention_s: u64,
    pub history_samples: u64,
    pub history_bytes: u64,
    pub persistence_failures: u64,
    pub last_persistence_error: Option<String>,
    pub last_persist_ok: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct IfaceRate {
    pub name: String,
    pub rx_bytes_per_s: f64,
    pub tx_bytes_per_s: f64,
}

#[derive(Clone, Debug, Serialize)]
pub struct StatusTotals {
    pub connections_total: u32,
    pub established: u32,
    pub listening: u32,
    pub connecting: u32,
    pub processes_with_sockets: u32,
}

#[derive(Clone, Debug, Serialize)]
pub struct LimitsInfo {
    pub max_query_window_s: u64,
    pub default_query_window_s: u64,
    pub default_limit: u32,
    pub max_limit: u32,
    pub max_history_bytes: u64,
    pub max_remotes_per_process: u32,
    pub max_history_frames_read: u64,
    pub packet_payloads_collected: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct PermissionsInfo {
    pub effective_uid: u32,
    pub can_read_own_proc: bool,
    pub can_attribute_all_processes: bool,
    pub privileges_required: bool,
    pub explanation: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct SelfUsage {
    pub rss_kib: Option<u64>,
    pub cpu_ticks_user: Option<u64>,
    pub cpu_ticks_system: Option<u64>,
    pub note: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct PrivacyInfo {
    pub packet_payloads_collected: bool,
    pub stores_destination_addresses: bool,
    pub export_redaction_available: bool,
    pub network_configuration_changes: bool,
    pub note: &'static str,
}

/// Small deterministic ISO-8601 UTC formatter (no chrono dependency).
/// UTC hour (0-23) for an epoch-millisecond timestamp.
pub fn utc_hour(ts_ms: i64) -> u8 {
    ts_ms
        .div_euclid(3_600_000)
        .rem_euclid(24)
        .try_into()
        .unwrap_or(0)
}

/// UTC weekday (0=Sunday .. 6=Saturday) for an epoch-millisecond timestamp.
pub fn utc_weekday(ts_ms: i64) -> u8 {
    // 1970-01-01 was a Thursday (4 when Sunday=0).
    ts_ms
        .div_euclid(86_400_000)
        .rem_euclid(7)
        .checked_add(4)
        .map(|d| (d % 7) as u8)
        .unwrap_or(0)
}

pub fn iso_utc_from_ms(ts_ms: i64) -> String {
    let secs = ts_ms.div_euclid(1000);
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        y,
        m,
        d,
        sod / 3600,
        (sod % 3600) / 60,
        sod % 60
    )
}

/// Howard Hinnant's civil-from-days algorithm.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (y + i64::from(m <= 2), m, d)
}

/// Current unix time in milliseconds.
pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Format a byte rate for humans.
pub fn human_rate(bps: f64) -> String {
    const UNITS: [&str; 5] = ["B/s", "KiB/s", "MiB/s", "GiB/s", "TiB/s"];
    let mut v = bps.max(0.0);
    let mut i = 0;
    while v >= 1024.0 && i + 1 < UNITS.len() {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{v:.0} {}", UNITS[i])
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

/// Format a duration in seconds for humans.
pub fn human_duration_s(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m{:02}s", secs / 60, secs % 60)
    } else {
        format!("{}h{:02}m", secs / 3600, (secs % 3600) / 60)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_epoch_and_known_dates() {
        assert_eq!(iso_utc_from_ms(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso_utc_from_ms(1_700_000_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(iso_utc_from_ms(-1000), "1969-12-31T23:59:59Z");
    }

    #[test]
    fn human_formatting() {
        assert_eq!(human_rate(512.0), "512 B/s");
        assert_eq!(human_rate(2048.0), "2.0 KiB/s");
        assert_eq!(human_duration_s(59), "59s");
        assert_eq!(human_duration_s(605), "10m05s");
        assert_eq!(human_duration_s(3661), "1h01m");
    }
}
