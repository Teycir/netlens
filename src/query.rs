//! Read-only query layer. Both the CLI and the future MCP surface call these
//! functions; nothing here writes to disk, spawns processes, or changes system
//! state.

use crate::collect::{collect_snapshot, effective_uid};
use crate::events;
use crate::model::*;
use crate::store::*;
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_QUERY_WINDOW_S: u64 = 24 * 3600;
pub const DEFAULT_QUERY_WINDOW_S: u64 = 10 * 60;
pub const DEFAULT_LIMIT: u32 = 50;
pub const MAX_LIMIT: u32 = 500;
pub const MAX_EXPORT_FRAMES: usize = 5000;
pub const MAX_EXPORT_EVENTS: usize = 2000;
pub const REMOTES_IN_ROW: usize = 8;
/// A `latest.json` older than this is not trusted as a "current" snapshot.
pub const LATEST_STALE_MS: i64 = 10_000;

/// Parse `10m`, `30s`, `2h`, `1d` (bare number = seconds).
pub fn parse_since(s: &str) -> Result<u64, String> {
    let s = s.trim();
    if s.is_empty() {
        return Err("empty --since value".into());
    }
    let (num, mult) = match s.chars().last().unwrap() {
        's' => (&s[..s.len() - 1], 1u64),
        'm' => (&s[..s.len() - 1], 60),
        'h' => (&s[..s.len() - 1], 3600),
        'd' => (&s[..s.len() - 1], 86_400),
        c if c.is_ascii_digit() => (s, 1),
        _ => return Err(format!("invalid --since '{s}': use e.g. 30s, 10m, 2h, 1d")),
    };
    let n: u64 = num
        .parse()
        .map_err(|_| format!("invalid --since '{s}': expected a number with optional s/m/h/d"))?;
    let secs = n
        .checked_mul(mult)
        .ok_or_else(|| format!("--since '{s}' overflows"))?;
    if secs == 0 {
        return Err("--since must be at least 1 second".into());
    }
    if secs > MAX_QUERY_WINDOW_S {
        return Err(format!(
            "--since '{s}' exceeds the bounded query window of {} ({}h)",
            MAX_QUERY_WINDOW_S,
            MAX_QUERY_WINDOW_S / 3600
        ));
    }
    Ok(secs)
}

/// Clamp a caller-supplied limit into `1..=MAX_LIMIT`.
pub fn effective_limit(limit: Option<u32>) -> u32 {
    limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT)
}

// ---------------------------------------------------------------------------
// Loading
// ---------------------------------------------------------------------------

pub struct Loaded {
    pub frames: Vec<Frame>,
    pub live_snapshot: Option<Snapshot>,
    pub latest_fresh: bool,
    /// Stored snapshot retained only when `latest_fresh` is true.
    pub latest_snapshot: Option<Snapshot>,
    pub hb: Option<Heartbeat>,
    pub monitor_running: bool,
    pub since_ms: i64,
    pub now_ms: i64,
    pub history_was_empty: bool,
    /// I/O or parse errors from reading state files, surfaced to callers.
    pub read_error: Option<String>,
}

pub fn is_latest_fresh(snap: &Snapshot, now_ms: i64, hb: Option<&Heartbeat>) -> bool {
    let limit = hb
        .map(|h| {
            i64::try_from(h.interval_ms.saturating_mul(3))
                .unwrap_or(i64::MAX)
                .max(LATEST_STALE_MS)
        })
        .unwrap_or(LATEST_STALE_MS);
    now_ms
        .checked_sub(snap.ts_ms)
        .is_some_and(|age| (0..=limit).contains(&age))
}

/// Load history frames for the window. When no history exists and
/// `live_if_empty` is set, take one read-only live `/proc` snapshot.
pub fn load(store: &Store, since_s: u64, now_ms: i64, live_if_empty: bool) -> Loaded {
    let since_ms = now_ms - (since_s as i64) * 1000;
    let mut read_errors: Vec<String> = Vec::new();
    let hb = match store.try_read_heartbeat() {
        Ok(v) => v,
        Err(e) => {
            read_errors.push(format!("monitor.json: {e}"));
            None
        }
    };
    let monitor_running = hb.as_ref().is_some_and(|h| heartbeat_fresh(h, now_ms));
    // Read and parse history once, then reuse the frames for the window.
    let mut frames = match store.try_read_frames(since_ms) {
        Ok(v) => v,
        Err(e) => {
            read_errors.push(format!("history.jsonl: {e}"));
            Vec::new()
        }
    };
    let history_was_empty = frames.is_empty();
    let mut live_snapshot = None;
    if frames.is_empty() && live_if_empty {
        let snap = collect_snapshot(now_ms);
        frames.push(Frame::from(&snap));
        live_snapshot = Some(snap);
    }
    let latest_snapshot = match store.try_read_latest() {
        Ok(snap) => snap.filter(|s| is_latest_fresh(s, now_ms, hb.as_ref())),
        Err(e) => {
            read_errors.push(format!("latest.json: {e}"));
            None
        }
    };
    let latest_fresh = latest_snapshot.is_some();
    let read_error = if read_errors.is_empty() {
        None
    } else {
        Some(read_errors.join("; "))
    };
    Loaded {
        frames,
        live_snapshot,
        latest_fresh,
        latest_snapshot,
        hb,
        monitor_running,
        since_ms,
        now_ms,
        history_was_empty,
        read_error,
    }
}

pub fn data_source(loaded: &Loaded, history_requested_s: u64) -> DataSource {
    let kind = if loaded.history_was_empty && loaded.live_snapshot.is_some() {
        "live_snapshot"
    } else if loaded.history_was_empty {
        "none"
    } else if loaded.latest_fresh {
        "history+live_snapshot"
    } else {
        "history"
    };
    let mut caveats = Vec::new();
    if loaded.history_was_empty {
        let message = if loaded.live_snapshot.is_some() {
            "No stored history exists for this window; results come from a single live /proc \
             snapshot. Rates, history-based events, and trend comparisons are unavailable."
                .to_string()
        } else {
            "No stored history exists for this window. History-based events, baselines, \
             anomalies, and comparisons are unavailable; run `netlens monitor` to collect \
             history."
                .to_string()
        };
        caveats.push(message);
    }
    if !loaded.monitor_running {
        caveats.push(
            "No fresh monitor heartbeat; run `netlens monitor` or `netlens tui` to collect \
             history and events."
                .into(),
        );
    }
    if let Some(hb) = &loaded.hb {
        if loaded.monitor_running && hb.paused {
            caveats.push("The monitor is currently paused; history stops advancing.".into());
        }
        if loaded.monitor_running && hb.limited {
            caveats.push(
                "The collector is shedding history detail to stay within its resource budget."
                    .into(),
            );
        }
    }
    if let Some(err) = &loaded.read_error {
        caveats.push(format!(
            "State files could not be read ({err}); results may be incomplete."
        ));
    }
    let oldest = loaded.frames.first().map(|f| iso_utc_from_ms(f.ts_ms));
    let newest = loaded.frames.last().map(|f| iso_utc_from_ms(f.ts_ms));
    DataSource {
        kind: kind.into(),
        history_window_s: if loaded.history_was_empty {
            0
        } else {
            history_requested_s
        },
        oldest_sample: oldest,
        newest_sample: newest,
        monitor_running: loaded.monitor_running,
        caveats,
    }
}

pub fn attribution_summary(loaded: &Loaded) -> AttributionSummary {
    let cov = loaded
        .live_snapshot
        .as_ref()
        .map(|s| s.coverage.clone())
        .or_else(|| {
            loaded.frames.last().map(|f| Coverage {
                pids_scanned: 0,
                pids_fd_visible: 0,
                pids_permission_denied: f.pids_permission_denied,
                sockets_total: f.sockets_total,
                sockets_attributed: f
                    .sockets_total
                    .saturating_sub(f.sockets_unattributed + f.sockets_ambiguous),
                sockets_unattributed: f.sockets_unattributed,
                sockets_ambiguous: f.sockets_ambiguous,
                note: String::new(),
            })
        })
        .unwrap_or_default();
    let known = cov.sockets_attributed + cov.sockets_unattributed + cov.sockets_ambiguous;
    let level = if known == 0 {
        "unknown"
    } else if cov.sockets_unattributed + cov.sockets_ambiguous == 0 {
        "full"
    } else if cov.sockets_attributed == 0 {
        "none"
    } else {
        "partial"
    };
    let mut caveats = Vec::new();
    if cov.pids_permission_denied > 0 {
        caveats.push(format!(
            "{} process(es) could not be inspected for file descriptors; sockets owned by them \
             appear as unattributed.",
            cov.pids_permission_denied
        ));
    }
    if cov.sockets_unattributed > 0 {
        caveats.push(format!(
            "{} socket(s) could not be attributed to a process (kernel-owned, closed owner, or \
             owned by another user).",
            cov.sockets_unattributed
        ));
    }
    if cov.sockets_ambiguous > 0 {
        caveats.push(format!(
            "{} socket(s) are shared between multiple processes; they are excluded from \
             per-process statistics and list all observed owner candidates separately.",
            cov.sockets_ambiguous
        ));
    }
    AttributionSummary {
        level: level.into(),
        sockets_attributed: cov.sockets_attributed as u64,
        sockets_unattributed: cov.sockets_unattributed as u64,
        sockets_ambiguous: cov.sockets_ambiguous as u64,
        caveats,
    }
}

pub fn envelope<T>(
    command: &str,
    query: serde_json::Value,
    loaded: &Loaded,
    data: T,
) -> Envelope<T> {
    let history_requested = query
        .get("since_s")
        .and_then(|v| v.as_u64())
        .unwrap_or(DEFAULT_QUERY_WINDOW_S);
    Envelope {
        schema_version: SCHEMA_VERSION,
        generated_at: iso_utc_from_ms(loaded.now_ms),
        command: command.to_string(),
        query,
        data_source: data_source(loaded, history_requested),
        units: Units::default(),
        attribution: attribution_summary(loaded),
        data,
    }
}

// ---------------------------------------------------------------------------
// status
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, serde::Serialize)]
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

fn rate_between(a: &Frame, b: &Frame) -> Vec<IfaceRate> {
    let dt = (b.ts_ms - a.ts_ms) as f64 / 1000.0;
    if dt <= 0.0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    for ib in &b.ifaces {
        let Some(ia) = a.ifaces.iter().find(|x| x.name == ib.name) else {
            continue;
        };
        out.push(IfaceRate {
            name: ib.name.clone(),
            rx_bytes_per_s: ib.rx_bytes.saturating_sub(ia.rx_bytes) as f64 / dt,
            tx_bytes_per_s: ib.tx_bytes.saturating_sub(ia.tx_bytes) as f64 / dt,
        });
    }
    out
}

/// Compute current interface rates from history, or from two live samples if
/// no history exists. Read-only.
pub fn status(store: &Store, since_s: u64) -> (Loaded, StatusData) {
    let now = now_ms();
    let mut loaded = load(store, since_s, now, false);
    let (lines, bytes) = match store.try_history_stats() {
        Ok(v) => v,
        Err(e) => {
            let msg = format!("history.jsonl: {e}");
            loaded.read_error = Some(match loaded.read_error.take() {
                Some(prev) => format!("{prev}; {msg}"),
                None => msg,
            });
            (0, 0)
        }
    };
    let hb = loaded.hb.clone();
    let monitor_running = loaded.monitor_running;

    // Rates: prefer last two history frames; otherwise take two quick live samples.
    let rates = if loaded.frames.len() >= 2 {
        let n = loaded.frames.len();
        rate_between(&loaded.frames[n - 2], &loaded.frames[n - 1])
    } else {
        let a = collect_snapshot(now);
        std::thread::sleep(std::time::Duration::from_millis(250));
        let now2 = now_ms();
        let b = collect_snapshot(now2);
        let fa = Frame::from(&a);
        let fb = Frame::from(&b);
        let rates = rate_between(&fa, &fb);
        loaded.frames = vec![fa, fb];
        loaded.live_snapshot = Some(b);
        loaded.history_was_empty = true;
        rates
    };
    let last_snap: Option<Snapshot> = loaded
        .live_snapshot
        .clone()
        .or_else(|| loaded.latest_snapshot.clone());
    let last_frame = loaded.frames.last().cloned();

    let (total, est, lis, conn) = last_snap
        .as_ref()
        .map(|s| {
            let cs = &s.connections;
            (
                cs.len() as u32,
                cs.iter().filter(|c| c.state == "established").count() as u32,
                cs.iter()
                    .filter(|c| c.state == "listen" || c.state == "unconnected")
                    .count() as u32,
                cs.iter()
                    .filter(|c| {
                        matches!(c.state.as_str(), "syn_sent" | "syn_recv" | "new_syn_recv")
                    })
                    .count() as u32,
            )
        })
        .or_else(|| {
            last_frame.as_ref().map(|f| {
                (
                    f.sockets_total,
                    f.procs.iter().map(|p| p.established).sum(),
                    f.procs.iter().map(|p| p.listening).sum(),
                    f.procs.iter().map(|p| p.connecting).sum(),
                )
            })
        })
        .unwrap_or((0, 0, 0, 0));

    let coverage = last_snap.map(|s| s.coverage).unwrap_or_else(|| Coverage {
        sockets_total: last_frame.as_ref().map(|f| f.sockets_total).unwrap_or(0),
        sockets_unattributed: last_frame
            .as_ref()
            .map(|f| f.sockets_unattributed)
            .unwrap_or(0),
        sockets_ambiguous: last_frame
            .as_ref()
            .map(|f| f.sockets_ambiguous)
            .unwrap_or(0),
        pids_permission_denied: last_frame
            .as_ref()
            .map(|f| f.pids_permission_denied)
            .unwrap_or(0),
        ..Default::default()
    });

    let paused = hb.as_ref().is_some_and(|h| h.paused);
    let limited = hb.as_ref().is_some_and(|h| h.limited) && monitor_running;
    let state = if monitor_running && paused {
        "paused"
    } else if limited {
        "limited"
    } else if monitor_running {
        "running"
    } else {
        "not_running"
    };

    let monitor = MonitorStatus {
        running: monitor_running,
        pid: hb.as_ref().map(|h| h.pid),
        started_at: hb.as_ref().map(|h| iso_utc_from_ms(h.started_at_ms)),
        last_heartbeat: hb.as_ref().map(|h| iso_utc_from_ms(h.updated_at_ms)),
        heartbeat_age_s: hb.as_ref().map(|h| heartbeat_age_s(h, now)),
        interval_ms: hb
            .as_ref()
            .map(|h| h.interval_ms)
            .unwrap_or(DEFAULT_INTERVAL_MS),
        retention_s: hb
            .as_ref()
            .map(|h| h.retention_s)
            .unwrap_or(DEFAULT_RETENTION_S),
        history_samples: lines,
        history_bytes: bytes,
        persistence_failures: hb.as_ref().map(|h| h.persistence_failures).unwrap_or(0),
        last_persistence_error: hb.as_ref().and_then(|h| h.last_persistence_error.clone()),
        last_persist_ok: hb
            .as_ref()
            .and_then(|h| h.last_persist_ok_ms)
            .map(iso_utc_from_ms),
    };

    let uid = effective_uid();
    let data = StatusData {
        monitoring_state: state.into(),
        paused,
        monitor,
        rates,
        totals: StatusTotals {
            connections_total: total,
            established: est,
            listening: lis,
            connecting: conn,
            processes_with_sockets: last_frame
                .as_ref()
                .map(|f| f.procs.len() as u32)
                .unwrap_or(0),
        },
        coverage,
        limits: LimitsInfo {
            max_query_window_s: MAX_QUERY_WINDOW_S,
            default_query_window_s: DEFAULT_QUERY_WINDOW_S,
            default_limit: DEFAULT_LIMIT,
            max_limit: MAX_LIMIT,
            max_history_bytes: hb
                .as_ref()
                .map(|h| h.max_bytes)
                .unwrap_or(DEFAULT_MAX_BYTES),
            max_remotes_per_process: crate::collect::MAX_REMOTES_PER_PROCESS as u32,
            max_history_frames_read: MAX_HISTORY_FRAMES_READ as u64,
            packet_payloads_collected: false,
        },
        permissions: PermissionsInfo {
            effective_uid: uid,
            can_read_own_proc: true,
            can_attribute_all_processes: uid == 0,
            privileges_required: false,
            explanation:
                "NetLens reads /proc and /proc/net as the current user. It never requests \
                          elevation. Without root, sockets owned by other users (or the kernel) \
                          are reported as unattributed rather than guessed."
                    .into(),
        },
        self_usage: crate::collect::self_usage(),
        privacy: PrivacyInfo {
            packet_payloads_collected: false,
            stores_destination_addresses: true,
            export_redaction_available: true,
            network_configuration_changes: false,
            note: "History stores connection metadata (addresses, ports, state) and byte counters \
                   per interface. Packet payloads are never collected and firewall/routing \
                   configuration is never modified.",
        },
    };
    (loaded, data)
}

// ---------------------------------------------------------------------------
// processes
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SortBy {
    Activity,
    Connections,
    Pid,
    Name,
}

impl SortBy {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "activity" | "traffic" => Ok(Self::Activity),
            "connections" => Ok(Self::Connections),
            "pid" => Ok(Self::Pid),
            "name" => Ok(Self::Name),
            other => Err(format!(
                "invalid --sort-by '{other}': use activity|traffic, connections, pid, or name"
            )),
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Activity => "activity",
            Self::Connections => "connections",
            Self::Pid => "pid",
            Self::Name => "name",
        }
    }
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct ProcessRow {
    pub pid: u32,
    /// Linux process start time (USER_HZ ticks since boot); distinguishes recycled PIDs.
    pub start_time_ticks: u64,
    pub name: String,
    pub latest_activity: u32,
    pub peak_activity: u32,
    pub latest_sockets: u32,
    pub latest_established: u32,
    pub latest_connecting: u32,
    pub latest_listening: u32,
    pub samples_present: u32,
    pub samples_in_window: u32,
    pub first_seen: String,
    pub last_seen: String,
    pub remote_endpoints: Vec<String>,
    pub remote_endpoints_truncated: bool,
    pub activity_unit: &'static str,
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct ProcessesData {
    pub window_s: u64,
    pub samples_in_window: usize,
    pub total_processes: usize,
    pub sort_by: String,
    pub processes: Vec<ProcessRow>,
    pub truncated: bool,
    pub activity_note: &'static str,
}

pub fn processes(
    store: &Store,
    since_s: u64,
    sort_by: SortBy,
    limit: u32,
    now: i64,
) -> (Loaded, ProcessesData) {
    let loaded = load(store, since_s, now, true);
    let limit = limit as usize;
    struct Acc {
        pid: u32,
        start_time_ticks: u64,
        name: String,
        latest: ProcFrame,
        peak: u32,
        present: u32,
        first: i64,
        last: i64,
        remotes: BTreeSet<String>,
    }
    let mut map: BTreeMap<ProcKey, Acc> = BTreeMap::new();
    let samples = loaded.frames.len() as u32;
    for f in &loaded.frames {
        for p in &f.procs {
            let a = map.entry(p.key()).or_insert_with(|| Acc {
                pid: p.pid,
                start_time_ticks: p.start_time_ticks,
                name: p.name.clone(),
                latest: p.clone(),
                peak: p.activity,
                present: 0,
                first: f.ts_ms,
                last: f.ts_ms,
                remotes: BTreeSet::new(),
            });
            a.latest = p.clone();
            a.name = p.name.clone();
            a.peak = a.peak.max(p.activity);
            a.present += 1;
            a.last = f.ts_ms;
            a.remotes.extend(p.remotes.iter().cloned());
        }
    }
    let total = map.len();
    let mut rows: Vec<ProcessRow> = map
        .into_values()
        .map(|a| {
            let mut remotes: Vec<String> = a.remotes.into_iter().collect();
            let trunc = remotes.len() > REMOTES_IN_ROW;
            remotes.truncate(REMOTES_IN_ROW);
            ProcessRow {
                pid: a.pid,
                start_time_ticks: a.start_time_ticks,
                name: a.name,
                latest_activity: a.latest.activity,
                peak_activity: a.peak,
                latest_sockets: a.latest.sockets,
                latest_established: a.latest.established,
                latest_connecting: a.latest.connecting,
                latest_listening: a.latest.listening,
                samples_present: a.present,
                samples_in_window: samples,
                first_seen: iso_utc_from_ms(a.first),
                last_seen: iso_utc_from_ms(a.last),
                remote_endpoints: remotes,
                remote_endpoints_truncated: trunc || a.latest.remotes_truncated != 0,
                activity_unit: "connection_activity_score_not_bytes",
            }
        })
        .collect();
    match sort_by {
        SortBy::Activity => rows.sort_by(|a, b| {
            b.latest_activity
                .cmp(&a.latest_activity)
                .then(b.latest_established.cmp(&a.latest_established))
                .then(a.pid.cmp(&b.pid))
        }),
        SortBy::Connections => rows.sort_by(|a, b| {
            b.latest_sockets
                .cmp(&a.latest_sockets)
                .then(a.pid.cmp(&b.pid))
        }),
        SortBy::Pid => rows.sort_by_key(|r| r.pid),
        SortBy::Name => rows.sort_by(|a, b| {
            a.name
                .to_lowercase()
                .cmp(&b.name.to_lowercase())
                .then(a.pid.cmp(&b.pid))
        }),
    }
    let truncated = rows.len() > limit;
    rows.truncate(limit);
    let data = ProcessesData {
        window_s: since_s,
        samples_in_window: loaded.frames.len(),
        total_processes: total,
        sort_by: sort_by.as_str().into(),
        processes: rows,
        truncated,
        activity_note: "activity is a connection-state score (established x2, connecting x3, \
                        other non-listening x1). Per-process byte counters are not read, so this \
                        is not a bandwidth measurement.",
    };
    (loaded, data)
}

// ---------------------------------------------------------------------------
// connections
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, serde::Serialize)]
pub struct ConnectionsData {
    pub snapshot_at: String,
    pub snapshot_age_s: u64,
    pub snapshot_stale: bool,
    pub process_filter: Option<String>,
    pub state_filter: Option<String>,
    pub protocol_filter: Option<String>,
    pub connections: Vec<Connection>,
    pub total_matching: usize,
    pub truncated: bool,
    pub note: &'static str,
}

#[derive(Clone, Debug, Default)]
pub struct ConnectionFilter {
    pub process: Option<String>,
    pub state: Option<String>,
    pub protocol: Option<String>,
}

fn matches_process(c: &Connection, filter: &str) -> bool {
    if let Ok(pid) = filter.parse::<u32>() {
        return c.pid == Some(pid);
    }
    c.process
        .as_deref()
        .is_some_and(|n| n.eq_ignore_ascii_case(filter))
}

pub fn connections(
    store: &Store,
    filter: ConnectionFilter,
    limit: u32,
    now: i64,
) -> (Loaded, ConnectionsData) {
    let mut loaded = load(store, DEFAULT_QUERY_WINDOW_S, now, false);
    let (snap, stale) = match loaded.latest_snapshot.clone() {
        Some(s) => (s, false),
        None => (collect_snapshot(now), true),
    };
    loaded.live_snapshot = Some(snap.clone());
    let mut rows: Vec<Connection> = snap
        .connections
        .iter()
        .filter(|c| {
            filter
                .process
                .as_deref()
                .is_none_or(|p| matches_process(c, p))
                && filter
                    .state
                    .as_deref()
                    .is_none_or(|s| c.state.eq_ignore_ascii_case(s))
                && filter
                    .protocol
                    .as_deref()
                    .is_none_or(|p| c.protocol.eq_ignore_ascii_case(p))
        })
        .cloned()
        .collect();
    rows.sort_by(|a, b| {
        (a.pid.is_none(), a.pid)
            .cmp(&(b.pid.is_none(), b.pid))
            .then(
                a.process
                    .as_deref()
                    .unwrap_or("")
                    .cmp(b.process.as_deref().unwrap_or("")),
            )
            .then(a.protocol.cmp(&b.protocol))
            .then(a.remote.cmp(&b.remote))
            .then(a.local.cmp(&b.local))
    });
    let total = rows.len();
    let truncated = total > limit as usize;
    rows.truncate(limit as usize);
    let data = ConnectionsData {
        snapshot_at: iso_utc_from_ms(snap.ts_ms),
        snapshot_age_s: ((now - snap.ts_ms).max(0) / 1000) as u64,
        snapshot_stale: stale,
        process_filter: filter.process,
        state_filter: filter.state,
        protocol_filter: filter.protocol,
        connections: rows,
        total_matching: total,
        truncated,
        note: "Connections reflect one point-in-time /proc/net snapshot. NetLens does not keep a \
               per-connection history; use `events` for observed changes over a window.",
    };
    (loaded, data)
}

// ---------------------------------------------------------------------------
// events
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, serde::Serialize)]
pub struct EventsData {
    pub window_s: u64,
    pub derivation: String,
    pub samples_considered: usize,
    pub total_matching: usize,
    pub events: Vec<Event>,
    pub truncated: bool,
}

fn severity_rank(s: Severity) -> u8 {
    match s {
        Severity::Info => 0,
        Severity::Notice => 1,
        Severity::Attention => 2,
    }
}

#[derive(Clone, Debug, Default)]
pub struct EventFilter {
    pub kind: Option<String>,
    pub search: Option<String>,
    pub min_severity: Option<Severity>,
}

pub fn events_query(
    store: &Store,
    since_s: u64,
    filter: EventFilter,
    limit: u32,
    now: i64,
) -> (Loaded, EventsData) {
    let mut loaded = load(store, since_s, now, true);
    let since_ms = loaded.since_ms;
    let stored_events = store.try_read_events(since_ms);
    let (mut list, derivation) = match stored_events {
        Err(e) => {
            let msg = format!("events.jsonl: {e}");
            loaded.read_error = Some(match loaded.read_error.take() {
                Some(prev) => format!("{prev}; {msg}"),
                None => msg,
            });
            (Vec::new(), "none")
        }
        Ok(stored) if !stored.is_empty() => (stored, "stored_events"),
        Ok(_) if loaded.frames.len() >= 2 && !loaded.history_was_empty => {
            let mut evs = events::replay(&loaded.frames);
            events::dedupe(&mut evs);
            (evs, "replayed_from_history")
        }
        Ok(_) => (Vec::new(), "none"),
    };
    list.retain(|e| {
        filter
            .kind
            .as_deref()
            .is_none_or(|k| e.kind.eq_ignore_ascii_case(k))
            && filter
                .min_severity
                .is_none_or(|m| severity_rank(e.severity) >= severity_rank(m))
            && filter.search.as_deref().is_none_or(|q| {
                let q = q.to_lowercase();
                e.title.to_lowercase().contains(&q)
                    || e.explanation.to_lowercase().contains(&q)
                    || e.kind.to_lowercase().contains(&q)
                    || e.process
                        .as_deref()
                        .is_some_and(|p| p.to_lowercase().contains(&q))
                    || e.evidence
                        .iter()
                        .any(|ev| ev.value.to_lowercase().contains(&q))
            })
    });
    events::sort_newest_first(&mut list);
    let total = list.len();
    let truncated = total > limit as usize;
    list.truncate(limit as usize);
    if derivation == "none" && loaded.history_was_empty {
        // No history: keep the empty event list; caveats in data_source explain why.
    }
    let data = EventsData {
        window_s: since_s,
        derivation: derivation.into(),
        samples_considered: loaded.frames.len(),
        total_matching: total,
        events: list,
        truncated,
    };
    (loaded, data)
}

// ---------------------------------------------------------------------------
// Export + redaction
// ---------------------------------------------------------------------------

/// Classify an endpoint (`addr:port` or `[v6]:port`) without exposing it.
pub fn endpoint_class(ep: &str) -> &'static str {
    let ep = ep.trim();
    let host = if let Some(rest) = ep.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else if ep.parse::<std::net::Ipv6Addr>().is_ok() || ep.parse::<std::net::Ipv4Addr>().is_ok() {
        ep
    } else {
        ep.rsplit_once(':').map(|(h, _)| h).unwrap_or(ep)
    };
    let host = host.trim();
    if let Ok(v4) = host.parse::<std::net::Ipv4Addr>() {
        let o = v4.octets();
        return if v4.is_loopback() {
            "loopback"
        } else if o == [0, 0, 0, 0] {
            "unspecified"
        } else if v4.is_private() {
            "private"
        } else if v4.is_link_local() {
            "link_local"
        } else if v4.is_multicast() {
            "multicast"
        } else {
            "public"
        };
    }
    if let Ok(v6) = host.parse::<std::net::Ipv6Addr>() {
        let s = v6.segments();
        return if v6.is_loopback() {
            "loopback"
        } else if v6.is_unspecified() {
            "unspecified"
        } else if (s[0] & 0xfe00) == 0xfc00 {
            "private"
        } else if (s[0] & 0xffc0) == 0xfe80 {
            "link_local"
        } else if v6.is_multicast() {
            "multicast"
        } else {
            "public"
        };
    }
    "hostname_or_unknown"
}

pub fn redact_endpoint(ep: &str) -> String {
    format!("redacted:{}", endpoint_class(ep))
}

fn redact_vec(v: &[String]) -> Vec<String> {
    let mut out: Vec<String> = v.iter().map(|e| redact_endpoint(e)).collect();
    out.sort();
    out.dedup();
    out
}

pub fn redact_frame(f: &Frame) -> Frame {
    Frame {
        ifaces: f.ifaces.clone(),
        procs: f
            .procs
            .iter()
            .map(|p| ProcFrame {
                remotes: redact_vec(&p.remotes),
                connecting_remotes: redact_vec(&p.connecting_remotes),
                ..p.clone()
            })
            .collect(),
        ..f.clone()
    }
}

fn is_port(s: &str) -> bool {
    !s.is_empty() && s.len() <= 5 && s.parse::<u16>().is_ok()
}

fn looks_like_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || !host.chars().any(|c| c.is_ascii_alphabetic()) {
        return false;
    }
    if !host
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
    {
        return false;
    }
    if host != "localhost" && !host.contains('.') {
        return false;
    }
    host.split('.')
        .all(|l| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-'))
}

fn url_class(s: &str) -> Option<&'static str> {
    let scheme_end = s.find("://")?;
    let scheme = &s[..scheme_end];
    let mut chars = scheme.chars();
    if !chars.next()?.is_ascii_alphabetic()
        || !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    {
        return None;
    }
    let rest = &s[scheme_end + 3..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() {
        return None;
    }
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority);
    if host_port.is_empty() {
        return None;
    }
    let host = if let Some(bracket_rest) = host_port.strip_prefix('[') {
        match bracket_rest.split_once(']') {
            Some((host, _)) => host,
            // Malformed bracketed host: still redact the URL.
            None => return Some("hostname_or_unknown"),
        }
    } else {
        match host_port.rsplit_once(':') {
            Some((host, port)) if !host.contains(':') && is_port(port) => host,
            Some((host, _)) if !host.contains(':') => host,
            _ => host_port,
        }
    };
    if host.is_empty() {
        Some("hostname_or_unknown")
    } else {
        Some(endpoint_class(host))
    }
}

/// Redact URL tokens as a whole before the generic token scanner. This keeps
/// punctuation, query strings, malformed ports, and non-ASCII hostnames inside
/// the redacted span until the next delimiter.
fn redact_urls(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut pos = 0usize;
    while let Some(rel) = text[pos..].find("://") {
        let marker = pos + rel;
        let mut scheme_start = marker;
        while scheme_start > pos {
            let b = bytes[scheme_start - 1];
            if b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.') {
                scheme_start -= 1;
            } else {
                break;
            }
        }
        let scheme = &text[scheme_start..marker];
        let valid_scheme = scheme
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_alphabetic())
            && scheme
                .bytes()
                .skip(1)
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
        if !valid_scheme {
            out.push_str(&text[pos..marker + 3]);
            pos = marker + 3;
            continue;
        }
        let rest_start = marker + 3;
        let mut raw_end = text.len();
        for (i, c) in text[rest_start..].char_indices() {
            if c.is_whitespace() || matches!(c, ',' | ';' | '"' | '\'' | '<' | '>' | '`') {
                raw_end = rest_start + i;
                break;
            }
        }
        let mut cand_end = raw_end;
        while let Some(ch) = text[scheme_start..cand_end].chars().next_back() {
            let trim = matches!(
                ch,
                '.' | ',' | ';' | ':' | '!' | '?' | ')' | '}' | '"' | '\''
            ) || (ch == ']' && !text[scheme_start..cand_end].contains('['));
            if !trim {
                break;
            }
            cand_end -= ch.len_utf8();
        }
        let cand = &text[scheme_start..cand_end];
        if let Some(class) = url_class(cand) {
            out.push_str(&text[pos..scheme_start]);
            out.push_str("redacted:");
            out.push_str(class);
            out.push_str(&text[cand_end..raw_end]);
            pos = raw_end;
        } else {
            out.push_str(&text[pos..raw_end]);
            pos = raw_end;
        }
    }
    out.push_str(&text[pos..]);
    out
}

/// Return the token if it is a bare IP or `addr:port` endpoint. Single-label
/// hostnames without a dotted name are not classified to avoid corrupting
/// prose such as `pid:123`.
fn endpoint_token(s: &str) -> Option<&str> {
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s.strip_prefix('[') {
        let (host, port) = rest.split_once("]:")?;
        if is_port(port) && host.parse::<std::net::Ipv6Addr>().is_ok() {
            return Some(s);
        }
        return None;
    }
    if s.parse::<std::net::Ipv6Addr>().is_ok() || s.parse::<std::net::Ipv4Addr>().is_ok() {
        return Some(s);
    }
    let (host, port) = s.rsplit_once(':')?;
    if !is_port(port) {
        return None;
    }
    if host.parse::<std::net::Ipv4Addr>().is_ok() || looks_like_hostname(host) {
        Some(s)
    } else {
        None
    }
}

/// Redact endpoint-looking tokens without relying on evidence labels. This
/// covers prose and new event types that use unknown labels.
fn redact_endpoint_tokens(text: &str) -> String {
    let text = redact_urls(text);
    let mut out = String::with_capacity(text.len());
    for part in text.split_inclusive(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '=')) {
        let kept =
            part.trim_end_matches(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '='));
        let (token, delim) = part.split_at(kept.len());
        let start = token
            .find(|c: char| !matches!(c, '(' | '{' | '"' | '\''))
            .unwrap_or(token.len());
        let tail = &token[start..];
        let cand_len = tail.trim_end_matches([')', '}', '"', '\'', '.', ':']).len();
        if cand_len > 0 {
            let cand_end = start + cand_len;
            let cand = &token[start..cand_end];
            if endpoint_token(cand).is_some() {
                out.push_str(&token[..start]);
                out.push_str(&redact_endpoint(cand));
                out.push_str(&token[cand_end..]);
                out.push_str(delim);
                continue;
            }
        }
        out.push_str(part);
    }
    out
}

pub fn redact_event(ev: &Event) -> Event {
    let evidence = ev
        .evidence
        .iter()
        .map(|e| EvidenceItem {
            label: e.label.clone(),
            value: redact_endpoint_tokens(&e.value),
        })
        .collect();
    Event {
        title: redact_endpoint_tokens(&ev.title),
        explanation: redact_endpoint_tokens(&ev.explanation),
        evidence,
        ..ev.clone()
    }
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct ExportBundle {
    pub schema_version: &'static str,
    pub exported_at: String,
    pub window_s: u64,
    pub redact_destinations: bool,
    pub data_source: DataSource,
    pub units: Units,
    pub attribution: AttributionSummary,
    pub frames_total: usize,
    pub frames_truncated: bool,
    pub frames: Vec<Frame>,
    pub events_total: usize,
    pub events_truncated: bool,
    pub events: Vec<Event>,
}

pub fn build_export(store: &Store, since_s: u64, redact: bool, now: i64) -> (Loaded, ExportBundle) {
    let mut loaded = load(store, since_s, now, false);
    let frames_total = loaded.frames.len();
    let frames_truncated = frames_total > MAX_EXPORT_FRAMES;
    let frames: Vec<Frame> = loaded
        .frames
        .iter()
        .skip(frames_total.saturating_sub(MAX_EXPORT_FRAMES))
        .map(|f| if redact { redact_frame(f) } else { f.clone() })
        .collect();
    let raw_events = match store.try_read_events(loaded.since_ms) {
        Ok(v) => v,
        Err(e) => {
            let msg = format!("events.jsonl: {e}");
            loaded.read_error = Some(match loaded.read_error.take() {
                Some(prev) => format!("{prev}; {msg}"),
                None => msg,
            });
            Vec::new()
        }
    };
    let events_total = raw_events.len();
    let events_truncated = events_total > MAX_EXPORT_EVENTS;
    let events: Vec<Event> = raw_events
        .iter()
        .rev()
        .take(MAX_EXPORT_EVENTS)
        .rev()
        .map(|e| if redact { redact_event(e) } else { e.clone() })
        .collect();
    let ds = data_source(&loaded, since_s);
    let attr = attribution_summary(&loaded);
    let bundle = ExportBundle {
        schema_version: "netlens.export.v1",
        exported_at: iso_utc_from_ms(now),
        window_s: since_s,
        redact_destinations: redact,
        data_source: ds,
        units: Units::default(),
        attribution: attr,
        frames_total,
        frames_truncated,
        frames,
        events_total,
        events_truncated,
        events,
    };
    (loaded, bundle)
}

/// Serialize an export as JSONL: a meta record followed by frame/event records.
pub fn export_jsonl(bundle: &ExportBundle) -> String {
    let mut out = String::new();
    let meta = serde_json::json!({
        "record": "export_meta",
        "schema_version": bundle.schema_version,
        "exported_at": bundle.exported_at,
        "window_s": bundle.window_s,
        "redact_destinations": bundle.redact_destinations,
        "data_source": bundle.data_source,
        "units": bundle.units,
        "attribution": bundle.attribution,
        "frames_total": bundle.frames_total,
        "frames_truncated": bundle.frames_truncated,
        "events_total": bundle.events_total,
        "events_truncated": bundle.events_truncated,
    });
    out.push_str(&meta.to_string());
    out.push('\n');
    for f in &bundle.frames {
        let mut v = serde_json::to_value(f).unwrap_or(serde_json::Value::Null);
        if let Some(o) = v.as_object_mut() {
            o.insert("record".into(), "frame".into());
        }
        out.push_str(&v.to_string());
        out.push('\n');
    }
    for e in &bundle.events {
        let mut v = serde_json::to_value(e).unwrap_or(serde_json::Value::Null);
        if let Some(o) = v.as_object_mut() {
            o.insert("record".into(), "event".into());
        }
        out.push_str(&v.to_string());
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_bounds_since() {
        assert_eq!(parse_since("30s").unwrap(), 30);
        assert_eq!(parse_since("10m").unwrap(), 600);
        assert_eq!(parse_since("2h").unwrap(), 7200);
        assert_eq!(parse_since("1d").unwrap(), 86_400);
        assert_eq!(parse_since("45").unwrap(), 45);
        assert!(parse_since("2d").unwrap_err().contains("exceeds"));
        assert!(parse_since("0m").unwrap_err().contains("at least"));
        assert!(parse_since("abc").is_err());
    }

    #[test]
    fn clamps_limit() {
        assert_eq!(effective_limit(None), 50);
        assert_eq!(effective_limit(Some(0)), 1);
        assert_eq!(effective_limit(Some(99999)), 500);
        assert_eq!(effective_limit(Some(20)), 20);
    }

    #[test]
    fn classifies_and_redacts_endpoints() {
        assert_eq!(endpoint_class("127.0.0.1:8080"), "loopback");
        assert_eq!(endpoint_class("10.0.0.5:443"), "private");
        assert_eq!(endpoint_class("169.254.1.2:53"), "link_local");
        assert_eq!(endpoint_class("8.8.8.8:53"), "public");
        assert_eq!(endpoint_class("[::1]:80"), "loopback");
        assert_eq!(endpoint_class("[fe80::1]:443"), "link_local");
        assert_eq!(redact_endpoint("8.8.8.8:53"), "redacted:public");
    }

    #[test]
    fn redacts_frames_destinations_completely() {
        let f = Frame {
            ts_ms: 1,
            ifaces: vec![],
            procs: vec![ProcFrame {
                pid: 1,
                start_time_ticks: 1,
                name: "app".into(),
                sockets: 1,
                established: 1,
                connecting: 0,
                listening: 0,
                activity: 2,
                remotes: vec!["203.0.113.9:443".into(), "10.0.0.2:22".into()],
                connecting_remotes: vec![],
                remotes_truncated: 0,
                ..Default::default()
            }],
            sockets_total: 1,
            sockets_unattributed: 0,
            sockets_ambiguous: 0,
            pids_permission_denied: 0,
        };
        let r = redact_frame(&f);
        let json = serde_json::to_string(&r).unwrap();
        assert!(!json.contains("203.0.113.9"));
        assert!(!json.contains("10.0.0.2"));
        assert!(json.contains("redacted:public"));
        assert!(json.contains("redacted:private"));
    }

    #[test]
    fn redacts_event_text_and_evidence() {
        let ev = Event {
            ts_ms: 1,
            ts: iso_utc_from_ms(1),
            kind: "repeated_connection_failure".into(),
            severity: Severity::Attention,
            pid: Some(4),
            start_time_ticks: Some(40),
            process: Some("curl".into()),
            title: "curl has repeated unanswered connection attempts".into(),
            explanation: "Sockets from curl toward 198.51.100.4:443 stayed connecting.".into(),
            evidence: vec![EvidenceItem {
                label: "remote_endpoint".into(),
                value: "198.51.100.4:443".into(),
            }],
            confidence: "medium".into(),
        };
        let r = redact_event(&ev);
        let json = serde_json::to_string(&r).unwrap();
        assert!(!json.contains("198.51.100.4"));
        assert!(json.contains("redacted:public"));
    }

    #[test]
    fn redacts_unknown_labels_prose_and_bare_addresses() {
        let ev = Event {
            ts_ms: 1,
            ts: iso_utc_from_ms(1),
            kind: "future_event_kind".into(),
            severity: Severity::Info,
            pid: Some(4),
            start_time_ticks: Some(40),
            process: Some("curl".into()),
            title: "Peer 203.0.113.9 moved to [2001:db8::1]:443".into(),
            explanation:
                "(198.51.100.4:443), fe80::1 and example.com:8443 were seen; pid:123 stayed.".into(),
            evidence: vec![
                EvidenceItem {
                    label: "peer".into(),
                    value: "198.51.100.7:80".into(),
                },
                EvidenceItem {
                    label: "targets".into(),
                    value: "203.0.113.8, [fd00::1]:443".into(),
                },
            ],
            confidence: "low".into(),
        };
        let r = redact_event(&ev);
        let json = serde_json::to_string(&r).unwrap();
        for leak in [
            "203.0.113.9",
            "198.51.100.4",
            "198.51.100.7",
            "203.0.113.8",
            "2001:db8",
            "fd00::1",
            "fe80::1",
            "example.com",
            "8443",
            "2001:db8::2",
            "8080",
            "intranet.local",
            "https://",
            "http://",
        ] {
            assert!(!json.contains(leak), "leaked {leak}: {json}");
        }
        assert!(json.contains("pid:123 stayed"));
        assert!(json.contains("redacted:public"));
        assert!(json.contains("redacted:private"));
        assert!(json.contains("redacted:link_local"));
        assert!(json.contains("redacted:hostname_or_unknown"));
    }

    #[test]
    fn redacts_adversarial_url_forms() {
        let cases: Vec<(&str, &[&str])> = vec![
            (
                "See (https://example.com:443/path). Next.",
                &["example.com", "443", "/path"],
            ),
            (
                "One https://203.0.113.20/a, two https://203.0.113.21:8443/b.",
                &["203.0.113.20", "203.0.113.21", "8443"],
            ),
            (
                "https://203.0.113.22:9443/api?token=secret&next=https%3A%2F%2F198.51.100.77%3A9000",
                &["203.0.113.22", "9443", "secret", "198.51.100.77", "9000"],
            ),
            (
                "https://münchen.example/status and https://xn--mnchen-3ya.example/ok",
                &["münchen.example", "xn--mnchen-3ya.example"],
            ),
            (
                "http://[2001:db8::7]:8080/health and https://[::1]/local",
                &["2001:db8::7", "8080", "::1"],
            ),
            (
                "https://example.com:notaport/path https://[broken-host/path",
                &["example.com", "notaport", "broken-host"],
            ),
        ];
        for (input, leaks) in cases {
            let output = redact_endpoint_tokens(input);
            assert!(
                !output.contains("https://"),
                "URL remained: {input} -> {output}"
            );
            assert!(
                !output.contains("http://"),
                "URL remained: {input} -> {output}"
            );
            for leak in leaks {
                assert!(!output.contains(leak), "leaked {leak}: {input} -> {output}");
            }
        }
        assert!(redact_endpoint_tokens("https://").contains("https://"));
        assert_eq!(
            redact_endpoint_tokens("remote=198.51.100.8:443; pid:123"),
            "remote=redacted:public; pid:123"
        );
    }

    #[test]
    fn status_ignores_stale_latest_snapshot() {
        let dir = std::env::temp_dir().join(format!("netlens-stale-status-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::at(&dir);
        let now = now_ms();
        for ts in [now - 1000, now] {
            store
                .append_frame(&Frame {
                    ts_ms: ts,
                    ifaces: vec![],
                    procs: vec![],
                    sockets_total: 7,
                    sockets_unattributed: 0,
                    sockets_ambiguous: 0,
                    pids_permission_denied: 0,
                })
                .unwrap();
        }
        let conn = Connection {
            protocol: "tcp".into(),
            local: "127.0.0.1:1".into(),
            remote: Some("198.51.100.1:443".into()),
            state: "established".into(),
            inode: 1,
            pid: None,
            start_time_ticks: None,
            process: None,
            attribution: Attribution::Unattributed,
            attribution_reason: Some("test".into()),
            owner_candidates: vec![],
            owner_candidates_truncated: false,
        };
        let mut snap = Snapshot {
            ts_ms: now - 100_000_000,
            ifaces: vec![],
            connections: vec![conn],
            processes: vec![],
            coverage: Coverage::default(),
        };
        store.write_latest(&snap).unwrap();
        let (_, stale) = status(&store, 600);
        // Stale latest.json is ignored; totals fall back to the history frame.
        assert_eq!(stale.totals.connections_total, 7);
        assert_eq!(stale.totals.established, 0);
        snap.ts_ms = now;
        store.write_latest(&snap).unwrap();
        let (_, fresh) = status(&store, 600);
        assert_eq!(fresh.totals.connections_total, 1);
        assert_eq!(fresh.totals.established, 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn endpoint_classes_cover_ipv4_ipv6_and_hostnames() {
        assert_eq!(endpoint_class("127.0.0.1:80"), "loopback");
        assert_eq!(endpoint_class("10.1.2.3:443"), "private");
        assert_eq!(endpoint_class("169.254.1.1:1"), "link_local");
        assert_eq!(endpoint_class("224.0.0.1:5353"), "multicast");
        assert_eq!(endpoint_class("0.0.0.0:0"), "unspecified");
        assert_eq!(endpoint_class("8.8.8.8:53"), "public");
        assert_eq!(endpoint_class("[::1]:443"), "loopback");
        assert_eq!(endpoint_class("[fe80::1]:443"), "link_local");
        assert_eq!(endpoint_class("[fd00::1]:443"), "private");
        assert_eq!(endpoint_class("[2001:db8::1]:443"), "public");
        assert_eq!(endpoint_class("example.com:443"), "hostname_or_unknown");
        assert_eq!(redact_endpoint("[2001:db8::1]:443"), "redacted:public");
        assert_eq!(redact_endpoint("192.168.1.9:22"), "redacted:private");
    }

    #[test]
    fn export_truncates_frames_and_events_to_configured_maxima() {
        let dir = std::env::temp_dir().join(format!("netlens-export-cap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = Store::at(&dir);
        let now = 5_000_000i64;
        let frame = Frame {
            ts_ms: now - 1000,
            ifaces: vec![],
            procs: vec![],
            sockets_total: 0,
            sockets_unattributed: 0,
            sockets_ambiguous: 0,
            pids_permission_denied: 0,
        };
        let frame_line = serde_json::to_string(&frame).unwrap();
        let mut hist = String::new();
        for _ in 0..=MAX_EXPORT_FRAMES {
            hist.push_str(&frame_line);
            hist.push('\n');
        }
        std::fs::write(store.history_path(), hist).unwrap();
        let ev = Event {
            ts_ms: now - 500,
            ts: iso_utc_from_ms(now - 500),
            kind: "traffic_spike".into(),
            severity: Severity::Notice,
            pid: None,
            start_time_ticks: None,
            process: None,
            title: "Interface eth0 moved sharply".into(),
            explanation: "test".into(),
            evidence: vec![],
            confidence: "low".into(),
        };
        let ev_line = serde_json::to_string(&ev).unwrap();
        let mut events = String::new();
        for _ in 0..=MAX_EXPORT_EVENTS {
            events.push_str(&ev_line);
            events.push('\n');
        }
        std::fs::write(store.events_path(), events).unwrap();

        let (_, bundle) = build_export(&store, 60, false, now);
        assert_eq!(bundle.schema_version, "netlens.export.v1");
        assert_eq!(bundle.frames_total, MAX_EXPORT_FRAMES + 1);
        assert_eq!(bundle.frames.len(), MAX_EXPORT_FRAMES);
        assert!(bundle.frames_truncated);
        assert_eq!(bundle.events_total, MAX_EXPORT_EVENTS + 1);
        assert_eq!(bundle.events.len(), MAX_EXPORT_EVENTS);
        assert!(bundle.events_truncated);
        assert!(!bundle.redact_destinations);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn process_aggregation_separates_recycled_pid_by_start_time() {
        let dir = std::env::temp_dir().join(format!("netlens-pid-reuse-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::at(&dir);
        let base = 9_000_000i64;
        for (ts, start) in [(base - 2000, 100), (base - 1000, 100), (base, 200)] {
            store
                .append_frame(&Frame {
                    ts_ms: ts,
                    ifaces: vec![],
                    procs: vec![ProcFrame {
                        pid: 7,
                        start_time_ticks: start,
                        name: "curl".into(),
                        sockets: 1,
                        established: 1,
                        connecting: 0,
                        listening: 0,
                        activity: 2,
                        remotes: vec![],
                        connecting_remotes: vec![],
                        remotes_truncated: 0,
                        ..Default::default()
                    }],
                    sockets_total: 1,
                    sockets_unattributed: 0,
                    sockets_ambiguous: 0,
                    pids_permission_denied: 0,
                })
                .unwrap();
        }
        let (_, data) = processes(&store, 60, SortBy::Pid, 50, base);
        assert_eq!(data.total_processes, 2);
        assert_eq!(data.processes.len(), 2);
        let old = data
            .processes
            .iter()
            .find(|p| p.start_time_ticks == 100)
            .unwrap();
        let new = data
            .processes
            .iter()
            .find(|p| p.start_time_ticks == 200)
            .unwrap();
        assert_eq!(old.samples_present, 2);
        assert_eq!(new.samples_present, 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_errors_appear_as_data_source_caveats() {
        let dir = std::env::temp_dir().join(format!("netlens-read-error-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = Store::at(&dir);
        std::fs::create_dir(store.history_path()).unwrap();
        std::fs::write(store.events_path(), "\u{0}").unwrap();
        std::fs::write(store.latest_path(), "{broken").unwrap();
        let now = now_ms();
        let loaded = load(&store, 60, now, false);
        assert!(loaded.read_error.is_some());
        let ds = data_source(&loaded, 60);
        assert!(
            ds.caveats
                .iter()
                .any(|c| c.contains("State files could not be read")),
            "caveats: {:?}",
            ds.caveats
        );
        // events_query and build_export also surface events.jsonl read errors.
        let (ev_loaded, ev_data) = events_query(&store, 60, EventFilter::default(), 50, now);
        assert!(ev_loaded.read_error.is_some());
        assert_eq!(ev_data.events.len(), 0);
        let (exp_loaded, _) = build_export(&store, 60, true, now);
        assert!(exp_loaded.read_error.is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
