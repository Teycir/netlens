//! Collector loop shared by `netlens monitor` and `netlens tui`.
//! This is the only component that writes to the local store.

use crate::collect::Sampler;
use crate::events::Detector;
use crate::logging::Level;
use crate::model::*;
use crate::store::*;
use std::path::Path;

/// Wall-clock interval between age-enforcement sweeps of history.
const RETENTION_SWEEP_MS: i64 = 30_000;

/// Collector CLI bounds. Defaults are in `store`.
pub const MIN_INTERVAL_MS: u64 = 250;
pub const MAX_INTERVAL_MS: u64 = 3_600_000;
pub const MIN_RETENTION_S: u64 = 1;
pub const MAX_RETENTION_S: u64 = 86_400;
pub const MIN_MAX_BYTES: u64 = 1024;
pub const MAX_MAX_BYTES: u64 = 1024 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct MonitorConfig {
    pub interval_ms: u64,
    pub retention_s: u64,
    pub max_bytes: u64,
}

impl MonitorConfig {
    /// Validate explicit bounds for `monitor` and `tui`.
    pub fn validate(&self) -> Result<(), String> {
        if !(MIN_INTERVAL_MS..=MAX_INTERVAL_MS).contains(&self.interval_ms) {
            return Err(format!(
                "--interval-ms must be between {MIN_INTERVAL_MS} and {MAX_INTERVAL_MS}"
            ));
        }
        if !(MIN_RETENTION_S..=MAX_RETENTION_S).contains(&self.retention_s) {
            return Err(format!(
                "--retention-s must be between {MIN_RETENTION_S} and {MAX_RETENTION_S}"
            ));
        }
        if !(MIN_MAX_BYTES..=MAX_MAX_BYTES).contains(&self.max_bytes) {
            return Err(format!(
                "--max-bytes must be between {MIN_MAX_BYTES} and {MAX_MAX_BYTES}"
            ));
        }
        Ok(())
    }
}

impl Default for MonitorConfig {
    fn default() -> Self {
        Self {
            interval_ms: DEFAULT_INTERVAL_MS,
            retention_s: DEFAULT_RETENTION_S,
            max_bytes: DEFAULT_MAX_BYTES,
        }
    }
}

/// What one collector tick produced.
pub struct Tick {
    pub snapshot: Snapshot,
    pub frame: Frame,
    pub events: Vec<Event>,
    /// True when this tick's history frame was shed to respect the budget.
    pub shed: bool,
    /// True when every attempted write in this tick succeeded.
    pub persistence_ok: bool,
    /// Persistence errors from this tick, if any.
    pub persistence_errors: Vec<String>,
}

pub struct MonitorCore {
    pub cfg: MonitorConfig,
    pub store: Store,
    detector: Detector,
    sampler: Sampler,
    started_at_ms: i64,
    start_time_ticks: u64,
    pub paused: bool,
    pub limited: bool,
    last_retention_sweep_ms: i64,
    persisted_ticks: u64,
    persistence_failures: u64,
    last_persistence_error: Option<String>,
    last_persist_ok_ms: Option<i64>,
}

impl MonitorCore {
    pub fn new(cfg: MonitorConfig, store: Store) -> Self {
        crate::log_event!(
            Level::Debug,
            "monitor",
            "collector initialized",
            "state_dir" => store.dir.display().to_string(),
            "interval_ms" => cfg.interval_ms,
            "retention_s" => cfg.retention_s,
            "max_bytes" => cfg.max_bytes,
            "pid" => std::process::id(),
        );
        let detector = Detector::with_interval_ms(cfg.interval_ms);
        let previous = store.try_read_latest().unwrap_or_else(|error| {
            crate::log_event!(
                Level::Warn,
                "monitor",
                "previous snapshot unreadable, accepted connections not restored",
                "error" => error
            );
            None
        });
        Self {
            cfg,
            store,
            detector,
            sampler: Sampler::resume(previous.as_ref()),
            started_at_ms: now_ms(),
            start_time_ticks: crate::collect::process_start_time(std::process::id()),
            paused: false,
            limited: false,
            last_retention_sweep_ms: 0,
            persisted_ticks: 0,
            persistence_failures: 0,
            last_persistence_error: None,
            last_persist_ok_ms: None,
        }
    }

    pub fn set_paused(&mut self, paused: bool) {
        self.paused = paused;
        crate::log_event!(Level::Info, "monitor", "pause changed", "paused" => paused);
        let _ = self.write_heartbeat();
    }

    pub fn persistence_failures(&self) -> u64 {
        self.persistence_failures
    }

    pub fn last_persistence_error(&self) -> Option<&str> {
        self.last_persistence_error.as_deref()
    }

    fn note_persistence_error(
        &mut self,
        errors: &mut Vec<String>,
        what: &str,
        err: impl std::fmt::Display,
    ) {
        let msg = format!("{what}: {err}");
        crate::log_event!(
            Level::Error,
            "monitor",
            "persistence error",
            "what" => what,
            "error" => msg.clone(),
        );
        self.persistence_failures = self.persistence_failures.saturating_add(1);
        self.last_persistence_error = Some(msg.clone());
        errors.push(msg);
    }

    /// Refresh liveness without collecting or persisting a sample.
    pub fn write_heartbeat(&mut self) -> std::io::Result<()> {
        let hb = self.heartbeat();
        let res = self.store.write_heartbeat(&hb);
        if let Err(e) = &res {
            self.persistence_failures = self.persistence_failures.saturating_add(1);
            self.last_persistence_error = Some(format!("heartbeat: {e}"));
        }
        res
    }

    pub fn heartbeat(&self) -> Heartbeat {
        Heartbeat {
            pid: std::process::id(),
            start_time_ticks: self.start_time_ticks,
            started_at_ms: self.started_at_ms,
            updated_at_ms: now_ms(),
            paused: self.paused,
            interval_ms: self.cfg.interval_ms,
            retention_s: self.cfg.retention_s,
            max_bytes: self.cfg.max_bytes,
            limited: self.limited,
            persistence_failures: self.persistence_failures,
            last_persistence_error: self.last_persistence_error.clone(),
            last_persist_ok_ms: self.last_persist_ok_ms,
        }
    }

    /// File length, treating only `NotFound` as zero. Other metadata errors are
    /// recorded instead of being mistaken for a missing or empty file.
    fn file_size(&mut self, errors: &mut Vec<String>, what: &str, path: &Path) -> Option<u64> {
        match std::fs::metadata(path) {
            Ok(m) => Some(m.len()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(0),
            Err(e) => {
                self.note_persistence_error(errors, what, e);
                None
            }
        }
    }

    /// Append one event only if it fits the per-file budget. Space is made by
    /// trimming older events before the append, so successful collector appends
    /// under the single-writer lock do not exceed the cap.
    fn append_event_within_budget(&mut self, ev: &Event, ts: i64, errors: &mut Vec<String>) {
        let max = self.cfg.max_bytes;
        let len = match serde_json::to_string(ev) {
            Ok(line) => line.len() as u64 + 1,
            Err(e) => {
                self.note_persistence_error(errors, "event serialization", e);
                return;
            }
        };
        if len > max {
            self.limited = true;
            return;
        }
        let path = self.store.events_path();
        let cur = match self.file_size(errors, "events metadata", &path) {
            Some(v) => v,
            None => return,
        };
        if cur.saturating_add(len) > max {
            let target = max - len;
            if let Err(e) = self
                .store
                .try_trim_events_strict(self.cfg.retention_s, target, ts)
            {
                self.note_persistence_error(errors, "events trim", e);
                self.limited = true;
                return;
            }
            let after = match self.file_size(errors, "events metadata", &path) {
                Some(v) => v,
                None => return,
            };
            if after.saturating_add(len) > max {
                self.limited = true;
                return;
            }
        }
        if let Err(e) = self.store.append_event(ev) {
            self.note_persistence_error(errors, "event", e);
        }
    }

    /// Collect one sample. When `persist` is false (paused), nothing is written
    /// to history or events and the heartbeat is still refreshed.
    pub fn tick(&mut self, persist: bool) -> Tick {
        let tick_started = std::time::Instant::now();
        let ts = now_ms();
        let snapshot = self.sampler.sample(ts);
        let frame = Frame::from(&snapshot);

        if !persist || self.paused {
            let mut errors = Vec::new();
            if let Err(e) = self.write_heartbeat() {
                crate::log_event!(
                    Level::Error,
                    "monitor",
                    "heartbeat write failed",
                    "error" => e.to_string(),
                );
                errors.push(format!("heartbeat: {e}"));
            }
            crate::log_event!(
                Level::Debug,
                "monitor",
                "paused tick",
                "persist" => persist,
                "paused" => self.paused,
                "duration_ms" => tick_started.elapsed().as_millis() as u64,
                "errors" => errors.len(),
            );
            return Tick {
                snapshot,
                frame,
                events: Vec::new(),
                shed: false,
                persistence_ok: errors.is_empty(),
                persistence_errors: errors,
            };
        }

        let mut errors = Vec::new();
        self.limited = false;
        let history_path = self.store.history_path();
        let events_path = self.store.events_path();

        // Pre-append trim of files already over budget. Metadata and trim
        // errors are recorded, not treated as "nothing to trim".
        if let Some(len) = self.file_size(&mut errors, "events metadata", &events_path)
            && len > self.cfg.max_bytes
            && let Err(e) =
                self.store
                    .try_trim_events_strict(self.cfg.retention_s, self.cfg.max_bytes, ts)
        {
            self.note_persistence_error(&mut errors, "events trim", e);
        }
        if let Some(len) = self.file_size(&mut errors, "history metadata", &history_path)
            && len > self.cfg.max_bytes
            && let Err(e) =
                self.store
                    .try_trim_history_strict(self.cfg.retention_s, self.cfg.max_bytes, ts)
        {
            self.note_persistence_error(&mut errors, "history trim", e);
        }
        // Age-based sweep: first tick plus at least every 30s of wall time,
        // independent of the sampling interval. Advance the timestamp only when
        // both retention trims succeed, so a failed sweep retries on the next tick.
        if self.last_retention_sweep_ms == 0
            || ts.saturating_sub(self.last_retention_sweep_ms) >= RETENTION_SWEEP_MS
        {
            let mut sweep_ok = true;
            if let Err(e) =
                self.store
                    .try_trim_history_full(self.cfg.retention_s, self.cfg.max_bytes, ts, true)
            {
                self.note_persistence_error(&mut errors, "history trim", e);
                sweep_ok = false;
            }
            if let Err(e) =
                self.store
                    .try_trim_events(self.cfg.retention_s, self.cfg.max_bytes, ts, true)
            {
                self.note_persistence_error(&mut errors, "events trim", e);
                sweep_ok = false;
            }
            if sweep_ok {
                self.last_retention_sweep_ms = ts;
            }
        }

        // History: trim before append so successful collector appends under the
        // single-writer lock do not exceed the cap.
        let mut shed = false;
        if !shed {
            match serde_json::to_string(&frame).map(|l| l.len() as u64 + 1) {
                Ok(len) if len > self.cfg.max_bytes => {
                    shed = true;
                    self.limited = true;
                }
                Ok(len) => {
                    let mut room = false;
                    match self.file_size(&mut errors, "history metadata", &history_path) {
                        Some(cur) if cur.saturating_add(len) <= self.cfg.max_bytes => {
                            room = true;
                        }
                        Some(_) => {
                            let target = self.cfg.max_bytes.saturating_sub(len);
                            if let Err(e) =
                                self.store
                                    .try_trim_history_strict(self.cfg.retention_s, target, ts)
                            {
                                self.note_persistence_error(&mut errors, "history trim", e);
                            }
                            if let Some(after) =
                                self.file_size(&mut errors, "history metadata", &history_path)
                            {
                                if after.saturating_add(len) <= self.cfg.max_bytes {
                                    room = true;
                                } else {
                                    shed = true;
                                    self.limited = true;
                                }
                            }
                        }
                        None => {}
                    }
                    if room {
                        match self.store.append_frame(&frame) {
                            Ok(()) => {
                                self.persisted_ticks = self.persisted_ticks.saturating_add(1);
                            }
                            Err(e) => {
                                self.note_persistence_error(&mut errors, "history", e);
                            }
                        }
                    }
                }
                Err(e) => {
                    self.note_persistence_error(&mut errors, "history serialization", e);
                }
            }
        }
        let events = self.detector.observe(&frame);
        for ev in &events {
            self.append_event_within_budget(ev, ts, &mut errors);
        }
        if let Err(e) = self.store.write_latest(&snapshot) {
            self.note_persistence_error(&mut errors, "latest snapshot", e);
        }
        // Advertise the success timestamp only in a heartbeat that is then
        // written successfully; a failed heartbeat write must not advance state.
        let data_ok = errors.is_empty();
        let mut hb = self.heartbeat();
        if data_ok {
            hb.last_persist_ok_ms = Some(ts);
        }
        match self.store.write_heartbeat(&hb) {
            Ok(()) => {
                if data_ok {
                    self.last_persist_ok_ms = Some(ts);
                }
            }
            Err(e) => {
                self.note_persistence_error(&mut errors, "heartbeat", e);
            }
        }

        if shed {
            crate::log_event!(
                Level::Warn,
                "monitor",
                "history budget exceeded; shedding frames",
                "max_bytes" => self.cfg.max_bytes,
                "persisted_ticks" => self.persisted_ticks,
            );
        }
        crate::log_event!(
            Level::Debug,
            "monitor",
            "tick complete",
            "duration_ms" => tick_started.elapsed().as_millis() as u64,
            "sockets" => snapshot.connections.len(),
            "processes" => snapshot.processes.len(),
            "connections_total" => snapshot.coverage.sockets_total,
            "unattributed" => snapshot.coverage.sockets_unattributed,
            "ambiguous" => snapshot.coverage.sockets_ambiguous,
            "denied_pids" => snapshot.coverage.pids_permission_denied,
            "events" => events.len(),
            "shed" => shed,
            "errors" => errors.len(),
            "persisted_ticks" => self.persisted_ticks,
        );
        Tick {
            snapshot,
            frame,
            events,
            shed,
            persistence_ok: errors.is_empty(),
            persistence_errors: errors,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collect::collect_snapshot;

    fn tmp(tag: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!(
            "netlens-monitor-test-{tag}-{}-{}",
            std::process::id(),
            now_ms()
        ));
        let _ = std::fs::remove_dir_all(&p);
        p
    }

    fn core(tag: &str) -> (MonitorCore, std::path::PathBuf) {
        let dir = tmp(tag);
        let cfg = MonitorConfig {
            interval_ms: 1000,
            retention_s: 60,
            max_bytes: 1024 * 1024,
        };
        (MonitorCore::new(cfg, Store::at(&dir)), dir)
    }

    #[test]
    fn config_rejects_out_of_range_bounds() {
        assert!(MonitorConfig::default().validate().is_ok());
        for cfg in [
            MonitorConfig {
                interval_ms: MIN_INTERVAL_MS - 1,
                ..Default::default()
            },
            MonitorConfig {
                interval_ms: MAX_INTERVAL_MS + 1,
                ..Default::default()
            },
            MonitorConfig {
                retention_s: 0,
                ..Default::default()
            },
            MonitorConfig {
                retention_s: MAX_RETENTION_S + 1,
                ..Default::default()
            },
            MonitorConfig {
                max_bytes: 0,
                ..Default::default()
            },
            MonitorConfig {
                max_bytes: MAX_MAX_BYTES + 1,
                ..Default::default()
            },
        ] {
            assert!(cfg.validate().is_err(), "{cfg:?}");
        }
    }

    #[test]
    fn tick_persists_frame_latest_and_heartbeat() {
        let (mut m, dir) = core("tick");
        let t = m.tick(true);
        assert!(!t.shed);
        let store = &m.store;
        assert_eq!(store.read_frames(0).len(), 1);
        assert!(store.read_latest().is_some());
        let hb = store.read_heartbeat().expect("heartbeat");
        assert_eq!(hb.pid, std::process::id());
        assert_eq!(hb.interval_ms, 1000);
        assert!(!hb.paused);
        assert_eq!(hb.persistence_failures, 0);
        assert!(hb.last_persistence_error.is_none());
        assert!(hb.last_persist_ok_ms.is_some());
        assert_eq!(m.persisted_ticks, 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn paused_tick_writes_no_history_or_latest() {
        let (mut m, dir) = core("paused");
        m.tick(true);
        let frames_before = m.store.read_frames(0).len();
        m.set_paused(true);
        let t = m.tick(true); // paused dominates persist=true
        assert!(t.events.is_empty());
        assert_eq!(m.store.read_frames(0).len(), frames_before);
        let hb = m.store.read_heartbeat().unwrap();
        assert!(hb.paused);
        assert_eq!(m.persisted_ticks, 1);
        m.set_paused(false);
        m.tick(true);
        assert_eq!(m.store.read_frames(0).len(), frames_before + 1);
        let hb = m.store.read_heartbeat().unwrap();
        assert!(!hb.paused);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tick_without_persist_does_not_write_history() {
        let (mut m, dir) = core("nopersist");
        m.tick(false);
        assert!(m.store.read_frames(0).is_empty());
        assert!(m.store.read_heartbeat().is_some());
        assert_eq!(m.persisted_ticks, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn oversized_history_flags_limited_and_sheds_frame() {
        let mut m = MonitorCore::new(
            MonitorConfig {
                interval_ms: 1000,
                retention_s: 60,
                max_bytes: 1,
            },
            Store::at(tmp("budget")),
        );
        // Pre-seed a frame so history exists over the 1-byte cap.
        m.store
            .append_frame(&Frame::from(&collect_snapshot(now_ms())))
            .unwrap();
        let t = m.tick(true);
        assert!(t.shed);
        assert!(m.limited);
        let hb = m.store.read_heartbeat().unwrap();
        assert!(hb.limited);
        let _ = std::fs::remove_dir_all(&m.store.dir);
    }

    #[test]
    fn first_tick_drops_events_older_than_retention() {
        let (mut m, dir) = core("eventsweep");
        let now = now_ms();
        m.store
            .append_event(&Event {
                ts_ms: now - 10 * 60 * 1000,
                ts: iso_utc_from_ms(now - 10 * 60 * 1000),
                kind: "old_event".into(),
                severity: Severity::Info,
                pid: None,
                start_time_ticks: None,
                process: None,
                title: "old".into(),
                explanation: "old".into(),
                evidence: vec![],
                confidence: "low".into(),
            })
            .unwrap();
        m.tick(true);
        let events = m.store.read_events(0);
        assert!(events.iter().all(|e| e.kind != "old_event"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn first_tick_drops_frames_older_than_retention() {
        let (mut m, dir) = core("sweep");
        let now = now_ms();
        m.store
            .append_frame(&Frame {
                ts_ms: now - 10 * 60 * 1000,
                ifaces: vec![],
                procs: vec![],
                sockets_total: 0,
                sockets_unattributed: 0,
                sockets_ambiguous: 0,
                pids_permission_denied: 0,
                pids_truncated: false,
            })
            .unwrap();
        m.tick(true);
        let frames = m.store.read_frames(0);
        // Old frame swept on startup; only this tick's fresh frame remains.
        assert_eq!(frames.len(), 1);
        assert!(frames[0].ts_ms >= now);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn persistence_failure_does_not_increment_persisted_ticks() {
        let base = tmp("failingdir");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let dir = base.join("not-a-directory");
        std::fs::write(&dir, b"file blocks directory creation").unwrap();
        let cfg = MonitorConfig {
            interval_ms: 1000,
            retention_s: 60,
            max_bytes: 1024 * 1024,
        };
        let mut m = MonitorCore::new(cfg, Store::at(&dir));
        let t = m.tick(true);
        assert!(!t.persistence_ok);
        assert!(!t.persistence_errors.is_empty());
        assert_eq!(m.persisted_ticks, 0);
        assert!(m.persistence_failures() >= 3);
        assert!(m.last_persistence_error().is_some());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn persistence_errors_are_exported_in_heartbeat_health() {
        let (mut m, dir) = core("healthexport");
        // Make history.jsonl a directory so history append fails while latest
        // and the heartbeat can still succeed.
        std::fs::create_dir_all(m.store.history_path()).unwrap();
        let t = m.tick(true);
        assert!(!t.persistence_ok);
        assert!(
            t.persistence_errors
                .iter()
                .any(|e| e.starts_with("history:"))
        );
        assert_eq!(m.persisted_ticks, 0);
        let hb = m.store.read_heartbeat().expect("heartbeat written");
        assert!(hb.persistence_failures >= 1);
        assert!(
            hb.last_persistence_error
                .as_deref()
                .is_some_and(|e| e.starts_with("history:"))
        );
        assert!(hb.last_persist_ok_ms.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn failed_heartbeat_does_not_advance_last_persist_ok() {
        let (mut m, dir) = core("heartbeatfail");
        // A directory at monitor.json makes the atomic rename fail.
        std::fs::create_dir_all(m.store.heartbeat_path()).unwrap();
        let t = m.tick(true);
        assert!(!t.persistence_ok);
        assert!(
            t.persistence_errors
                .iter()
                .any(|e| e.starts_with("heartbeat:")),
            "{:?}",
            t.persistence_errors
        );
        assert!(
            m.last_persist_ok_ms.is_none(),
            "must not advance on heartbeat failure"
        );
        // A later successful tick advances it normally.
        std::fs::remove_dir_all(m.store.heartbeat_path()).unwrap();
        let t = m.tick(true);
        assert!(t.persistence_ok, "{:?}", t.persistence_errors);
        let hb = m.store.read_heartbeat().expect("heartbeat written");
        assert_eq!(hb.last_persist_ok_ms, m.last_persist_ok_ms);
        assert!(hb.last_persist_ok_ms.is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn retention_sweep_retries_promptly_after_failure() {
        let (mut m, dir) = core("sweepretry");
        std::fs::create_dir_all(&dir).unwrap();
        let first = m.tick(true);
        assert!(first.persistence_ok, "{:?}", first.persistence_errors);
        let first_sweep = m.last_retention_sweep_ms;
        assert!(first_sweep > 0);

        // Pretend the next sweep is due, then make the history trim fail.
        m.last_retention_sweep_ms = now_ms() - RETENTION_SWEEP_MS - 1;
        let due_sweep = m.last_retention_sweep_ms;
        std::fs::remove_file(m.store.history_path()).unwrap();
        std::os::unix::fs::symlink("history.jsonl", m.store.history_path()).unwrap();
        let failed = m.tick(true);
        assert!(!failed.persistence_ok);
        assert!(
            failed
                .persistence_errors
                .iter()
                .any(|e| e.starts_with("history trim:")),
            "{:?}",
            failed.persistence_errors
        );
        assert_eq!(
            m.last_retention_sweep_ms, due_sweep,
            "failed sweep must not advance the timestamp"
        );

        // Repair the path. The next tick retries the sweep without waiting 30s.
        std::fs::remove_file(m.store.history_path()).unwrap();
        let retried = m.tick(true);
        assert!(retried.persistence_ok, "{:?}", retried.persistence_errors);
        assert!(
            m.last_retention_sweep_ms > due_sweep,
            "successful retry must advance the timestamp"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn metadata_errors_are_propagated_not_treated_as_missing() {
        let (mut m, dir) = core("metadataerr");
        std::fs::create_dir_all(&dir).unwrap();
        // Self-referential symlinks make metadata fail with ELOOP.
        std::os::unix::fs::symlink("history.jsonl", m.store.history_path()).unwrap();
        std::os::unix::fs::symlink("events.jsonl", m.store.events_path()).unwrap();
        let t = m.tick(true);
        assert!(!t.persistence_ok);
        assert!(
            t.persistence_errors
                .iter()
                .any(|e| e.starts_with("history metadata:")),
            "{:?}",
            t.persistence_errors
        );
        assert!(
            t.persistence_errors
                .iter()
                .any(|e| e.starts_with("events metadata:")),
            "{:?}",
            t.persistence_errors
        );
        assert!(m.last_persist_ok_ms.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn event_budget_is_enforced_before_each_append() {
        let ev = |ts_ms: i64| Event {
            ts_ms,
            ts: iso_utc_from_ms(ts_ms),
            kind: "traffic_spike".into(),
            severity: Severity::Notice,
            pid: None,
            start_time_ticks: None,
            process: None,
            title: "Interface eth0 moved sharply".into(),
            explanation: "test event for budget enforcement".into(),
            evidence: vec![],
            confidence: "low".into(),
        };
        let line_len = serde_json::to_string(&ev(1000)).unwrap().len() as u64 + 1;
        let (mut m, dir) = core("eventbudget");
        m.cfg.max_bytes = line_len * 2 + 10;
        let mut errors = Vec::new();
        for ts in [1000, 2000, 3000] {
            m.append_event_within_budget(&ev(ts), ts, &mut errors);
            let len = std::fs::metadata(m.store.events_path())
                .map(|x| x.len())
                .unwrap_or(0);
            assert!(len <= m.cfg.max_bytes, "events exceeded cap: {len}");
        }
        assert!(errors.is_empty(), "{errors:?}");
        let kept = m.store.read_events(0);
        assert_eq!(kept.len(), 2);
        assert_eq!(kept.last().unwrap().ts_ms, 3000);

        // A single event larger than the whole budget is skipped and flagged.
        m.cfg.max_bytes = line_len - 1;
        m.limited = false;
        m.append_event_within_budget(&ev(4000), 4000, &mut errors);
        assert!(m.limited);
        assert_eq!(m.store.read_events(0).len(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn history_and_events_stay_within_per_file_cap_after_append() {
        let (mut m, dir) = core("strictbudget");
        let frame_len = serde_json::to_string(&Frame::from(&collect_snapshot(now_ms())))
            .unwrap()
            .len() as u64
            + 1;
        m.cfg.max_bytes = frame_len + 64;
        for _ in 0..4 {
            let t = m.tick(true);
            assert!(t.persistence_ok, "{:?}", t.persistence_errors);
            assert!(
                std::fs::metadata(m.store.history_path())
                    .map(|x| x.len())
                    .unwrap_or(0)
                    <= m.cfg.max_bytes
            );
            assert!(
                std::fs::metadata(m.store.events_path())
                    .map(|x| x.len())
                    .unwrap_or(0)
                    <= m.cfg.max_bytes
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
