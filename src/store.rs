//! Local, bounded history store under `$XDG_STATE_HOME/netlens` (override with
//! `NETLENS_STATE_DIR`). Only the collector (`monitor` / `tui`) writes here;
//! read-only query commands never create or modify store files.

use crate::model::*;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// Maximum frames parsed for one query (bounds read time and memory).
pub const MAX_HISTORY_FRAMES_READ: usize = 20_000;
/// Default retention window, seconds.
pub const DEFAULT_RETENTION_S: u64 = 3600;
/// Default max history file size, bytes.
pub const DEFAULT_MAX_BYTES: u64 = 16 * 1024 * 1024;
/// Default sample interval, milliseconds.
pub const DEFAULT_INTERVAL_MS: u64 = 2000;
/// A heartbeat older than this multiple of the interval is stale.
const HEARTBEAT_STALE_MULT: u64 = 4;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Heartbeat {
    pub pid: u32,
    /// Linux starttime ticks for `pid`; `0` for a legacy heartbeat where
    /// process identity cannot be verified beyond PID existence.
    #[serde(default)]
    pub start_time_ticks: u64,
    pub started_at_ms: i64,
    pub updated_at_ms: i64,
    pub paused: bool,
    pub interval_ms: u64,
    pub retention_s: u64,
    pub max_bytes: u64,
    /// True when the collector is already shedding detail to stay inside budget.
    #[serde(default)]
    pub limited: bool,
    /// Total failed persistence operations reported by the collector.
    #[serde(default)]
    pub persistence_failures: u64,
    /// Most recent persistence error message, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_persistence_error: Option<String>,
    /// Timestamp of the last tick whose data writes all succeeded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_persist_ok_ms: Option<i64>,
}

/// Resolve the state directory without creating it.
pub fn state_dir() -> PathBuf {
    if let Ok(p) = std::env::var("NETLENS_STATE_DIR")
        && !p.is_empty()
    {
        return PathBuf::from(p);
    }
    default_state_dir()
}

/// The location NetLens picks when NETLENS_STATE_DIR is not set.
fn default_state_dir() -> PathBuf {
    if let Ok(x) = std::env::var("XDG_STATE_HOME")
        && !x.is_empty()
    {
        return PathBuf::from(x).join("netlens");
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    PathBuf::from(home).join(".local/state/netlens")
}

#[derive(Clone, Debug)]
pub struct Store {
    pub dir: PathBuf,
}

/// Held for the lifetime of a collector process; dropping it releases the lock.
#[derive(Debug)]
pub struct CollectorLock {
    _file: File,
    pub path: PathBuf,
}

/// Chunk size for backward reads.
const REV_READ_CHUNK: usize = 256 * 1024;

/// Largest JSONL record readers return. Longer records are discarded without
/// being buffered whole, which bounds reader memory for any file size.
const MAX_RECORD_BYTES: usize = 16 * 1024 * 1024;

/// Visit the lines of a file from newest to oldest without loading it whole.
/// `visit` returns false to stop early. A missing file yields no lines; other
/// I/O errors are returned. Lines that are not valid UTF-8 or exceed
/// `MAX_RECORD_BYTES` are skipped.
fn for_each_line_rev(path: &Path, visit: impl FnMut(&str) -> bool) -> std::io::Result<()> {
    for_each_line_rev_capped(path, MAX_RECORD_BYTES, visit)
}

fn for_each_line_rev_capped(
    path: &Path,
    max_record: usize,
    visit: impl FnMut(&str) -> bool,
) -> std::io::Result<()> {
    match File::open(path) {
        Ok(file) => walk_lines_rev(file, max_record, visit),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// [`for_each_line_rev`] over a file the caller has already opened, so it can
/// apply its own checks first.
fn walk_lines_rev(
    mut file: File,
    max_record: usize,
    mut visit: impl FnMut(&str) -> bool,
) -> std::io::Result<()> {
    let mut emit = |line: &[u8]| -> bool {
        if line.is_empty() || line.len() > max_record {
            return true;
        }
        std::str::from_utf8(line).map_or(true, &mut visit)
    };
    let mut pos = file.metadata()?.len();
    // Tail of the line that continues into older data.
    let mut pending: Vec<u8> = Vec::new();
    // Set while skipping a line already known to exceed the cap.
    let mut oversized = false;
    let mut chunk = vec![0u8; REV_READ_CHUNK];
    while pos > 0 {
        let start = pos.saturating_sub(REV_READ_CHUNK as u64);
        let len = (pos - start) as usize;
        file.seek(SeekFrom::Start(start))?;
        file.read_exact(&mut chunk[..len])?;
        pos = start;
        let data = &chunk[..len];
        let Some(last_nl) = data.iter().rposition(|&b| b == b'\n') else {
            if !oversized {
                if pending.len() + len > max_record {
                    oversized = true;
                    pending.clear();
                } else {
                    pending.splice(0..0, data.iter().copied());
                }
            }
            continue;
        };
        // The bytes after the last newline, plus `pending`, form one line.
        let tail = &data[last_nl + 1..];
        if !oversized && tail.len() + pending.len() <= max_record {
            let mut line = tail.to_vec();
            line.extend_from_slice(&pending);
            if !emit(&line) {
                return Ok(());
            }
        }
        oversized = false;
        pending.clear();
        let mut parts = data[..last_nl].rsplit(|&b| b == b'\n').peekable();
        while let Some(part) = parts.next() {
            if parts.peek().is_some() {
                if !emit(part) {
                    return Ok(());
                }
            } else if part.len() > max_record {
                oversized = true;
            } else {
                pending.extend_from_slice(part);
            }
        }
    }
    // `pending` is the first line of the file.
    if !oversized {
        emit(&pending);
    }
    Ok(())
}

/// Trim a chronological JSONL file to a fresh suffix that fits the byte budget.
/// Malformed lines and lines over `MAX_RECORD_BYTES` (which no reader returns)
/// are dropped. When `keep_oversize_newest` is true, the newest fresh record is
/// retained even if it alone exceeds `max_bytes`; strict callers pass false so
/// the file never exceeds the cap.
///
/// The file is read in chunks and only surviving records are held, so memory
/// follows the byte budget rather than the file size.
fn trim_jsonl<T: DeserializeOwned>(
    path: &Path,
    retention_s: u64,
    max_bytes: u64,
    now_ms: i64,
    enforce_age: bool,
    timestamp: impl Fn(&T) -> i64,
    keep_oversize_newest: bool,
) -> std::io::Result<bool> {
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    let over_budget = meta.len() > max_bytes;
    if !over_budget && !enforce_age {
        return Ok(false);
    }
    // Over budget: cut below the cap so the following appends fit without
    // rewriting the whole file on every sample. An age sweep of a file that
    // already fits drops only stale records.
    let target = if over_budget {
        max_bytes - max_bytes / 4
    } else {
        u64::MAX
    };
    let cutoff = now_ms.saturating_sub((retention_s as i64).saturating_mul(1000));
    let mut newest_first: Vec<String> = Vec::new();
    let mut bytes: u64 = 0;
    let mut found_stale = false;
    let file = open_state_file(OpenOptions::new().read(true), path)?;
    walk_lines_rev(file, MAX_RECORD_BYTES, |line| {
        let Ok(value) = serde_json::from_str::<T>(line) else {
            return true; // one damaged record must not stop every later trim
        };
        if timestamp(&value) < cutoff {
            found_stale = true;
            return false; // lines are chronological; older lines follow
        }
        let len = line.len() as u64 + 1;
        // The newest record is kept whenever it fits the hard cap, or always
        // for `keep_oversize_newest`, so a caller can report "limited" instead
        // of losing history.
        let keep = bytes.saturating_add(len) <= target
            || (newest_first.is_empty() && (len <= max_bytes || keep_oversize_newest));
        if keep {
            newest_first.push(line.to_owned());
            bytes = bytes.saturating_add(len);
        }
        keep
    })?;
    if !over_budget && !found_stale {
        return Ok(false);
    }
    replace_state_file(path, |out| {
        newest_first.iter().rev().try_for_each(|line| {
            out.write_all(line.as_bytes())?;
            out.write_all(b"\n")
        })
    })?;
    Ok(true)
}

impl Store {
    pub fn new() -> Self {
        Self { dir: state_dir() }
    }

    pub fn at(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    pub fn history_path(&self) -> PathBuf {
        self.dir.join("history.jsonl")
    }
    pub fn events_path(&self) -> PathBuf {
        self.dir.join("events.jsonl")
    }
    pub fn latest_path(&self) -> PathBuf {
        self.dir.join("latest.json")
    }
    pub fn heartbeat_path(&self) -> PathBuf {
        self.dir.join("monitor.json")
    }

    fn ensure_dir(&self) -> std::io::Result<()> {
        ensure_private_dir(&self.dir)
    }

    /// Take the single-collector lock for this state directory. The lock is
    /// advisory (flock) and released when the returned guard is dropped.
    pub fn lock_collector(&self) -> std::io::Result<CollectorLock> {
        self.ensure_dir()?;
        let path = self.dir.join("monitor.lock");
        let mut file = open_state_file(
            OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600),
            &path,
        )?;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
        match file.try_lock() {
            Ok(()) => {
                let _ = file.set_len(0);
                let _ = writeln!(file, "{}", std::process::id());
                let _ = file.flush();
                Ok(CollectorLock { _file: file, path })
            }
            Err(std::fs::TryLockError::WouldBlock) => Err(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                format!(
                    "another netlens collector is already writing to {}; stop it first (read-only queries work alongside a collector)",
                    self.dir.display()
                ),
            )),
            Err(std::fs::TryLockError::Error(e)) => Err(e),
        }
    }

    // ---- writes (collector only) ----

    pub fn append_frame(&self, frame: &Frame) -> std::io::Result<()> {
        self.ensure_dir()?;
        let line =
            serde_json::to_string(frame).map_err(|e| std::io::Error::other(e.to_string()))?;
        let mut f = open_private_append(&self.history_path())?;
        writeln!(f, "{line}")?;
        Ok(())
    }

    pub fn append_event(&self, ev: &Event) -> std::io::Result<()> {
        self.ensure_dir()?;
        let line = serde_json::to_string(ev).map_err(|e| std::io::Error::other(e.to_string()))?;
        let mut f = open_private_append(&self.events_path())?;
        writeln!(f, "{line}")?;
        Ok(())
    }

    pub fn write_latest(&self, snap: &Snapshot) -> std::io::Result<()> {
        self.ensure_dir()?;
        let json = serde_json::to_vec(snap).map_err(|e| std::io::Error::other(e.to_string()))?;
        write_state_file(&self.latest_path(), &json)
    }

    pub fn write_heartbeat(&self, hb: &Heartbeat) -> std::io::Result<()> {
        self.ensure_dir()?;
        let json = serde_json::to_vec(hb).map_err(|e| std::io::Error::other(e.to_string()))?;
        write_state_file(&self.heartbeat_path(), &json)
    }

    /// Trim history to the retention window and byte budget (keeps newest).
    pub fn trim_history(&self, retention_s: u64, max_bytes: u64, now_ms: i64) -> bool {
        self.trim_history_full(retention_s, max_bytes, now_ms, false)
    }

    /// Fallible trim used by the collector so I/O errors are reported.
    pub fn try_trim_history(
        &self,
        retention_s: u64,
        max_bytes: u64,
        now_ms: i64,
    ) -> std::io::Result<bool> {
        self.try_trim_history_full(retention_s, max_bytes, now_ms, false)
    }

    /// As [`trim_history`]; when `enforce_age` is false the rewrite only happens
    /// if the file is over `max_bytes` (age is checked on the periodic sweep).
    pub fn trim_history_full(
        &self,
        retention_s: u64,
        max_bytes: u64,
        now_ms: i64,
        enforce_age: bool,
    ) -> bool {
        self.try_trim_history_full(retention_s, max_bytes, now_ms, enforce_age)
            .unwrap_or(false)
    }

    /// Fallible form of [`trim_history_full`].
    pub fn try_trim_history_full(
        &self,
        retention_s: u64,
        max_bytes: u64,
        now_ms: i64,
        enforce_age: bool,
    ) -> std::io::Result<bool> {
        trim_jsonl(
            &self.history_path(),
            retention_s,
            max_bytes,
            now_ms,
            enforce_age,
            |f: &Frame| f.ts_ms,
            true,
        )
    }

    /// Enforce the history byte cap without retaining an oversized record.
    pub fn trim_history_strict(&self, retention_s: u64, max_bytes: u64, now_ms: i64) -> bool {
        self.try_trim_history_strict(retention_s, max_bytes, now_ms)
            .unwrap_or(false)
    }

    /// Fallible form of [`trim_history_strict`].
    pub fn try_trim_history_strict(
        &self,
        retention_s: u64,
        max_bytes: u64,
        now_ms: i64,
    ) -> std::io::Result<bool> {
        trim_jsonl(
            &self.history_path(),
            retention_s,
            max_bytes,
            now_ms,
            false,
            |f: &Frame| f.ts_ms,
            false,
        )
    }

    /// Trim events with the same retention window and per-file byte budget as history.
    pub fn trim_events(
        &self,
        retention_s: u64,
        max_bytes: u64,
        now_ms: i64,
        enforce_age: bool,
    ) -> bool {
        self.try_trim_events(retention_s, max_bytes, now_ms, enforce_age)
            .unwrap_or(false)
    }

    /// Fallible form of [`trim_events`].
    pub fn try_trim_events(
        &self,
        retention_s: u64,
        max_bytes: u64,
        now_ms: i64,
        enforce_age: bool,
    ) -> std::io::Result<bool> {
        trim_jsonl(
            &self.events_path(),
            retention_s,
            max_bytes,
            now_ms,
            enforce_age,
            |e: &Event| e.ts_ms,
            true,
        )
    }

    /// Enforce the events byte cap without retaining an oversized record.
    pub fn trim_events_strict(&self, retention_s: u64, max_bytes: u64, now_ms: i64) -> bool {
        self.try_trim_events_strict(retention_s, max_bytes, now_ms)
            .unwrap_or(false)
    }

    /// Fallible form of [`trim_events_strict`].
    pub fn try_trim_events_strict(
        &self,
        retention_s: u64,
        max_bytes: u64,
        now_ms: i64,
    ) -> std::io::Result<bool> {
        trim_jsonl(
            &self.events_path(),
            retention_s,
            max_bytes,
            now_ms,
            false,
            |e: &Event| e.ts_ms,
            false,
        )
    }

    // ---- reads (any command; never writes) ----

    /// Frames with `ts_ms >= since_ms`, oldest first, capped at
    /// `MAX_HISTORY_FRAMES_READ` (newest kept). Reads the file backwards in
    /// chunks so memory stays bounded regardless of history size. I/O errors
    /// are returned; malformed lines are skipped so one damaged record cannot
    /// block recovery.
    pub fn try_read_frames(&self, since_ms: i64) -> std::io::Result<Vec<Frame>> {
        let mut frames: Vec<Frame> = Vec::new();
        for_each_line_rev(&self.history_path(), |line| {
            if let Ok(f) = serde_json::from_str::<Frame>(line) {
                if f.ts_ms < since_ms {
                    return false;
                }
                frames.push(f);
                if frames.len() >= MAX_HISTORY_FRAMES_READ {
                    return false;
                }
            }
            true
        })?;
        frames.reverse();
        Ok(frames)
    }

    pub fn read_frames(&self, since_ms: i64) -> Vec<Frame> {
        self.try_read_frames(since_ms).unwrap_or_default()
    }

    pub fn try_read_recent_frames(&self, n: usize) -> std::io::Result<Vec<Frame>> {
        if n == 0 {
            return Ok(Vec::new());
        }
        let mut frames: Vec<Frame> = Vec::new();
        for_each_line_rev(&self.history_path(), |line| {
            if let Ok(f) = serde_json::from_str::<Frame>(line) {
                frames.push(f);
                if frames.len() >= n {
                    return false;
                }
            }
            true
        })?;
        frames.reverse();
        Ok(frames)
    }

    pub fn read_recent_frames(&self, n: usize) -> Vec<Frame> {
        self.try_read_recent_frames(n).unwrap_or_default()
    }

    /// Events with `ts_ms >= since_ms`, oldest first (caller sorts/filters).
    pub fn try_read_events(&self, since_ms: i64) -> std::io::Result<Vec<Event>> {
        let mut events: Vec<Event> = Vec::new();
        for_each_line_rev(&self.events_path(), |line| {
            if let Ok(e) = serde_json::from_str::<Event>(line) {
                if e.ts_ms < since_ms {
                    return false;
                }
                events.push(e);
            }
            true
        })?;
        events.reverse();
        Ok(events)
    }

    pub fn read_events(&self, since_ms: i64) -> Vec<Event> {
        self.try_read_events(since_ms).unwrap_or_default()
    }

    pub fn try_read_latest(&self) -> std::io::Result<Option<Snapshot>> {
        let bytes = match fs::read(self.latest_path()) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    }

    pub fn read_latest(&self) -> Option<Snapshot> {
        self.try_read_latest().ok().flatten()
    }

    pub fn try_read_heartbeat(&self) -> std::io::Result<Option<Heartbeat>> {
        let bytes = match fs::read(self.heartbeat_path()) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    }

    pub fn read_heartbeat(&self) -> Option<Heartbeat> {
        self.try_read_heartbeat().ok().flatten()
    }

    /// Count non-empty history lines with bounded memory (no whole-file load).
    /// Returns the I/O error when the file exists but cannot be read.
    pub fn try_history_stats(&self) -> std::io::Result<(u64, u64)> {
        let file = match File::open(self.history_path()) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((0, 0)),
            Err(e) => return Err(e),
        };
        let bytes = file.metadata()?.len();
        // Counted as bytes: a damaged record must not hide the rest.
        let mut reader = BufReader::new(file);
        let mut lines = 0u64;
        let mut in_line = false;
        loop {
            let chunk = reader.fill_buf()?;
            if chunk.is_empty() {
                break;
            }
            for &byte in chunk {
                if byte != b'\n' {
                    in_line = true;
                } else if std::mem::take(&mut in_line) {
                    lines = lines.saturating_add(1);
                }
            }
            let read = chunk.len();
            reader.consume(read);
        }
        Ok((lines.saturating_add(u64::from(in_line)), bytes))
    }

    pub fn history_stats(&self) -> (u64, u64) {
        self.try_history_stats().unwrap_or((0, 0))
    }
}

impl Default for Store {
    fn default() -> Self {
        Self::new()
    }
}

/// Effective UID of this process.
fn euid() -> u32 {
    // SAFETY: geteuid takes no arguments and cannot fail.
    unsafe { libc::geteuid() }
}

/// Create a directory (and parents) with owner-only permissions (0700) and
/// refuse one that belongs to another user, who could otherwise redirect our
/// writes (for example a root collector pointed at a user's directory). An
/// existing directory keeps its mode unless it is the default NetLens location.
pub fn ensure_private_dir(dir: &Path) -> std::io::Result<()> {
    let existed = dir.is_dir();
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true).mode(0o700);
    match builder.create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    let owner = fs::metadata(dir)?.uid();
    if owner != euid() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "{} belongs to uid {owner}, not uid {}; refusing to write there. Set \
                 NETLENS_STATE_DIR to a directory owned by this user",
                dir.display(),
                euid()
            ),
        ));
    }
    if existed && dir.starts_with(default_state_dir()) {
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

/// Open a file inside the state directory. Symlinks are never followed, and the
/// result must be a regular file with a single link, owned by this user, so a
/// planted link cannot redirect a write. Callers must not pass truncate, which
/// would act before these checks.
fn open_state_file(opts: &mut OpenOptions, path: &Path) -> std::io::Result<File> {
    let refuse = |why: &str| {
        std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("refusing to use {}: {why}", path.display()),
        )
    };
    let file = opts
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| match e.raw_os_error() {
            Some(libc::ELOOP) => refuse("it is a symbolic link"),
            _ => e,
        })?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.nlink() > 1 || meta.uid() != euid() {
        return Err(refuse(
            "not a singly-linked regular file owned by this user",
        ));
    }
    Ok(file)
}

/// Write a file containing captured metadata with owner-only permissions.
pub fn write_private_file(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
    f.write_all(data)?;
    f.flush()
}

/// Open a JSONL file for append. If a crash left a partial last line without a
/// newline, terminate it first so the next record starts on its own line and
/// remains readable; the damaged line is still skipped by parsers.
fn open_private_append(path: &Path) -> std::io::Result<File> {
    let mut f = open_state_file(
        OpenOptions::new()
            .read(true)
            .create(true)
            .append(true)
            .mode(0o600),
        path,
    )?;
    let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
    let len = f.metadata()?.len();
    if len > 0 {
        let mut last = [0u8; 1];
        f.seek(SeekFrom::Start(len - 1))?;
        f.read_exact(&mut last)?;
        if last[0] != b'\n' {
            f.write_all(b"\n")?;
        }
    }
    Ok(f)
}

/// Atomically replace a file inside the state directory. The temporary file is
/// created exclusively, and the rename replaces a link instead of following it.
pub fn write_state_file(path: &Path, data: &[u8]) -> std::io::Result<()> {
    replace_state_file(path, |out| out.write_all(data))
}

/// [`write_state_file`] for content produced piece by piece. The target is left
/// untouched, and the temporary file removed, if anything fails.
fn replace_state_file(
    path: &Path,
    fill: impl FnOnce(&mut BufWriter<File>) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    match fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let written = open_state_file(
        OpenOptions::new().write(true).create_new(true).mode(0o600),
        &tmp,
    )
    .and_then(|file| {
        let mut out = BufWriter::new(file);
        fill(&mut out)?;
        out.flush()
    })
    .and_then(|()| fs::rename(&tmp, path));
    if written.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    written
}

/// True when the PID still exists in `/proc` (Linux, current namespace).
pub fn pid_alive(pid: u32) -> bool {
    pid != 0 && Path::new(&format!("/proc/{pid}")).exists()
}

/// Heartbeat freshness helper.
pub fn heartbeat_age_s(hb: &Heartbeat, now_ms: i64) -> u64 {
    ((now_ms - hb.updated_at_ms).max(0) / 1000) as u64
}

/// Freshness from timestamps only (no PID liveness check).
pub fn heartbeat_time_fresh(hb: &Heartbeat, now_ms: i64) -> bool {
    let limit = hb
        .interval_ms
        .saturating_mul(HEARTBEAT_STALE_MULT)
        .saturating_add(3000);
    let limit_ms = i64::try_from(limit).unwrap_or(i64::MAX);
    // Future-dated heartbeats survive a clock rollback and must not be
    // mistaken for a live collector.
    now_ms
        .checked_sub(hb.updated_at_ms)
        .is_some_and(|age| (0..=limit_ms).contains(&age))
}

/// Fresh timestamp AND the recording process identity still exists. When the
/// heartbeat carries starttime ticks, PID reuse is rejected. A killed
/// collector is reported stale immediately instead of waiting for timeout.
pub fn heartbeat_fresh(hb: &Heartbeat, now_ms: i64) -> bool {
    heartbeat_time_fresh(hb, now_ms)
        && if hb.start_time_ticks == 0 {
            pid_alive(hb.pid)
        } else {
            crate::collect::process_start_time(hb.pid) == hb.start_time_ticks
        }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reverse_line_reader_handles_chunks_boundaries_and_garbage() {
        let dir = tmpdir("revlines");
        let path = dir.join("lines.jsonl");
        // Lines longer than one chunk exercise the pending-line path; include
        // a missing trailing newline, empty lines, and a malformed record.
        let long = "x".repeat(REV_READ_CHUNK + 100);
        let mut content = String::new();
        for i in 0..40 {
            content.push_str(&format!("{{\"n\":{i},\"pad\":\"{long}\"}}\n"));
        }
        content.push_str("not-json\n\n{\"n\":99}"); // no trailing newline
        fs::write(&path, &content).unwrap();

        let mut seen: Vec<String> = Vec::new();
        for_each_line_rev(&path, |l| {
            seen.push(l.to_string());
            true
        })
        .unwrap();
        // Newest first: last line first, first line last.
        assert_eq!(seen.first().map(String::as_str), Some("{\"n\":99}"));
        assert!(seen.iter().any(|l| l.contains("\"n\":0,")));
        assert!(seen.iter().any(|l| l.contains("\"n\":39,")));
        assert!(!seen.iter().any(|l| l.is_empty()));
        // 40 json lines + "not-json" + the unterminated last line; the raw
        // reader yields every line, JSON validity is the caller's concern.
        assert_eq!(seen.len(), 42);

        // Early stop: only the newest line is visited.
        let mut count = 0usize;
        for_each_line_rev(&path, |_| {
            count += 1;
            false
        })
        .unwrap();
        assert_eq!(count, 1);

        // Missing file is not an error.
        let mut n = 0usize;
        for_each_line_rev(&dir.join("absent"), |_| {
            n += 1;
            true
        })
        .unwrap();
        assert_eq!(n, 0);
        let _ = fs::remove_dir_all(&dir);
    }

    fn tmpdir(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("netlens-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    fn frame(ts: i64) -> Frame {
        Frame {
            ts_ms: ts,
            ifaces: vec![],
            procs: vec![],
            sockets_total: 0,
            sockets_unattributed: 0,
            sockets_ambiguous: 0,
            pids_permission_denied: 0,
            pids_truncated: false,
        }
    }

    #[test]
    fn appends_and_reads_frames() {
        let dir = tmpdir("frames");
        let s = Store::at(&dir);
        for i in 0..5 {
            s.append_frame(&frame(i * 1000)).unwrap();
        }
        let all = s.read_frames(0);
        assert_eq!(all.len(), 5);
        let recent = s.read_frames(2500);
        assert_eq!(recent.len(), 2);
        assert_eq!(recent[0].ts_ms, 3000);
        let inclusive = s.read_frames(2000);
        assert_eq!(inclusive.len(), 3);
        assert_eq!(inclusive[0].ts_ms, 2000);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn trim_keeps_newest_within_budget() {
        let dir = tmpdir("trim");
        let s = Store::at(&dir);
        for i in 0..100 {
            s.append_frame(&frame(i * 1000)).unwrap();
        }
        let before = fs::metadata(s.history_path()).unwrap().len();
        assert!(s.trim_history(3600, before / 4, 100_000));
        let after_frames = s.read_frames(0);
        assert!(!after_frames.is_empty());
        assert_eq!(after_frames.last().unwrap().ts_ms, 99_000);
        assert!(fs::metadata(s.history_path()).unwrap().len() <= before / 4 + 400);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn trim_respects_retention_window() {
        let dir = tmpdir("retention");
        let s = Store::at(&dir);
        s.append_frame(&frame(1_000)).unwrap();
        s.append_frame(&frame(2_000)).unwrap();
        s.append_frame(&frame(3_000)).unwrap();
        // Force a trim by asking for a tiny budget.
        assert!(s.trim_history(3600, 1, 100_000));
        let f = s.read_frames(0);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].ts_ms, 3000);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn trim_keeps_a_newest_suffix_of_a_file_spanning_many_read_chunks() {
        let dir = tmpdir("trimchunks");
        let s = Store::at(&dir);
        let line = |ts: i64| serde_json::to_string(&frame(ts)).unwrap() + "\n";
        let total = 8 * REV_READ_CHUNK / line(1_000_000).len();
        let mut data = Vec::new();
        for i in 0..total {
            if i == total - 10 {
                data.extend_from_slice(b"\xff damaged record\n");
            }
            data.extend_from_slice(line(1_000_000 + i as i64).as_bytes());
        }
        fs::write(s.history_path(), &data).unwrap();
        let budget = 3 * REV_READ_CHUNK as u64;
        assert!(
            s.try_trim_history(3600, budget, 1_000_000 + total as i64)
                .unwrap()
        );
        let out = fs::read(s.history_path()).unwrap();
        assert!(out.len() as u64 <= budget - budget / 4);
        assert!(std::str::from_utf8(&out).is_ok(), "damaged record dropped");
        let kept: Vec<i64> = s.read_frames(0).iter().map(|f| f.ts_ms).collect();
        let newest = 1_000_000 + total as i64 - 1;
        let oldest = newest - kept.len() as i64 + 1;
        assert!(kept.len() > total / 4);
        assert_eq!(kept, (oldest..=newest).collect::<Vec<_>>());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1, "no temporary file");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn age_sweep_leaves_a_file_with_nothing_stale_untouched() {
        let dir = tmpdir("freshsweep");
        let s = Store::at(&dir);
        let data = format!(
            "{}\nnot json\n",
            serde_json::to_string(&frame(99_000)).unwrap()
        );
        fs::write(s.history_path(), &data).unwrap();
        assert!(
            !s.try_trim_history_full(60, u64::MAX, 100_000, true)
                .unwrap()
        );
        assert_eq!(fs::read_to_string(s.history_path()).unwrap(), data);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn trims_events_by_bytes_and_retention() {
        let dir = tmpdir("eventtrim");
        let s = Store::at(&dir);
        let event = |ts_ms: i64| Event {
            ts_ms,
            ts: iso_utc_from_ms(ts_ms),
            kind: "test_event".into(),
            severity: Severity::Info,
            pid: None,
            start_time_ticks: None,
            process: None,
            title: format!("event at {ts_ms}"),
            explanation: "x".into(),
            evidence: vec![],
            confidence: "low".into(),
        };
        for i in 1..=5 {
            s.append_event(&event(i * 1000)).unwrap();
        }
        assert!(s.trim_events(3600, 1, 100_000, false));
        let kept = s.read_events(0);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].ts_ms, 5000);

        let now = 10_000_000;
        s.append_event(&event(now - 120_000)).unwrap();
        s.append_event(&event(now - 1000)).unwrap();
        assert!(s.trim_events(60, u64::MAX, now, true));
        let kept = s.read_events(0);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].ts_ms, now - 1000);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn strict_trims_never_exceed_byte_cap() {
        let dir = tmpdir("strictcap");
        let s = Store::at(&dir);
        s.append_frame(&frame(1000)).unwrap();
        let cap = fs::metadata(s.history_path())
            .unwrap()
            .len()
            .saturating_sub(1);
        assert!(s.trim_history_strict(3600, cap, 100_000));
        assert!(fs::metadata(s.history_path()).unwrap().len() <= cap);
        assert!(s.read_frames(0).is_empty());

        let ev = Event {
            ts_ms: 1000,
            ts: iso_utc_from_ms(1000),
            kind: "test".into(),
            severity: Severity::Info,
            pid: None,
            start_time_ticks: None,
            process: None,
            title: "event".into(),
            explanation: "x".into(),
            evidence: vec![],
            confidence: "low".into(),
        };
        s.append_event(&ev).unwrap();
        let cap = fs::metadata(s.events_path())
            .unwrap()
            .len()
            .saturating_sub(1);
        assert!(s.trim_events_strict(3600, cap, 100_000));
        assert!(fs::metadata(s.events_path()).unwrap().len() <= cap);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reads_do_not_create_files() {
        let dir = tmpdir("readonly").join("nested");
        let s = Store::at(&dir);
        assert!(s.read_frames(0).is_empty());
        assert!(s.read_events(0).is_empty());
        assert!(s.read_latest().is_none());
        assert!(s.read_heartbeat().is_none());
        assert!(!dir.exists());
        let _ = fs::remove_dir_all(dir.parent().unwrap());
    }

    #[test]
    fn append_recovers_after_truncated_last_record() {
        let dir = tmpdir("truncated");
        let s = Store::at(&dir);
        // Simulate a crash mid-write: partial JSON with no trailing newline.
        fs::write(s.history_path(), "{\"ts_ms\":1000,\"ifaces\":[").unwrap();
        s.append_frame(&frame(2000)).unwrap();
        let frames = s.read_frames(0);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].ts_ms, 2000);

        fs::write(s.events_path(), "{\"ts_ms\":1000").unwrap();
        let ev = Event {
            ts_ms: 2000,
            ts: iso_utc_from_ms(2000),
            kind: "test".into(),
            severity: Severity::Info,
            pid: None,
            start_time_ticks: None,
            process: None,
            title: "event".into(),
            explanation: "x".into(),
            evidence: vec![],
            confidence: "low".into(),
        };
        s.append_event(&ev).unwrap();
        let events = s.read_events(0);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].ts_ms, 2000);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn failed_atomic_write_removes_temp_file_on_write_and_rename_errors() {
        let dir = tmpdir("atomicfail");
        let s = Store::at(&dir);
        // A directory at the target path makes rename fail after the temp write.
        fs::create_dir(s.latest_path()).unwrap();
        let snap = Snapshot {
            ts_ms: 1,
            ifaces: vec![],
            connections: vec![],
            processes: vec![],
            coverage: Coverage::default(),
        };
        assert!(s.write_latest(&snap).is_err());
        let tmp = s
            .latest_path()
            .with_extension(format!("tmp.{}", std::process::id()));
        assert!(!tmp.exists(), "temp file left behind: {}", tmp.display());

        // A stale temporary file from an earlier crash is replaced, even when
        // it is read-only.
        fs::remove_dir(s.latest_path()).unwrap();
        fs::write(&tmp, b"old").unwrap();
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o400)).unwrap();
        s.write_latest(&snap).unwrap();
        assert!(!tmp.exists(), "temp file left behind");
        assert!(s.try_read_latest().unwrap().is_some());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fallible_reads_and_trims_return_io_errors() {
        let dir = tmpdir("ioerrors");
        let s = Store::at(&dir);
        // Missing files are not errors.
        assert!(s.try_read_frames(0).unwrap().is_empty());
        assert!(s.try_read_events(0).unwrap().is_empty());
        assert!(s.try_read_latest().unwrap().is_none());
        assert!(s.try_read_heartbeat().unwrap().is_none());
        assert_eq!(s.try_history_stats().unwrap(), (0, 0));
        assert!(!s.try_trim_history_strict(60, 0, 100_000).unwrap());

        // A path that cannot be read as a file must return an error.
        fs::create_dir(s.history_path()).unwrap();
        assert!(s.try_read_frames(0).is_err());
        assert!(s.try_read_recent_frames(1).is_err());
        assert!(s.try_history_stats().is_err());
        assert!(s.try_trim_history_strict(60, 0, 100_000).is_err());
        assert!(s.try_trim_history_full(60, 0, 100_000, true).is_err());

        fs::create_dir(s.events_path()).unwrap();
        assert!(s.try_read_events(0).is_err());
        assert!(s.try_trim_events_strict(60, 0, 100_000).is_err());

        fs::write(s.latest_path(), "{not json").unwrap();
        assert!(s.try_read_latest().is_err());
        fs::write(s.heartbeat_path(), "{not json").unwrap();
        assert!(s.try_read_heartbeat().is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_lines_are_skipped_not_fatal() {
        let dir = tmpdir("corrupt");
        let s = Store::at(&dir);
        s.append_frame(&frame(1000)).unwrap();
        let mut content = fs::read_to_string(s.history_path()).unwrap();
        content.push_str("not json at all\n");
        content.push_str(&serde_json::to_string(&frame(2000)).unwrap());
        content.push('\n');
        fs::write(s.history_path(), content).unwrap();
        let frames = s.read_frames(0);
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].ts_ms, 1000);
        assert_eq!(frames[1].ts_ms, 2000);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn heartbeat_freshness_uses_interval_and_stale_multiplier() {
        let hb = Heartbeat {
            pid: 1,
            start_time_ticks: 0,
            started_at_ms: 0,
            updated_at_ms: 10_000,
            paused: false,
            interval_ms: 2000,
            retention_s: 3600,
            max_bytes: DEFAULT_MAX_BYTES,
            limited: false,
            persistence_failures: 0,
            last_persistence_error: None,
            last_persist_ok_ms: None,
        };
        // 2000 * 4 + 3000 = 11000ms tolerance.
        assert!(heartbeat_fresh(&hb, 21_000));
        assert!(!heartbeat_fresh(&hb, 21_001));
        assert_eq!(heartbeat_age_s(&hb, 15_000), 5);
        assert_eq!(heartbeat_age_s(&hb, 9_000), 0);
    }

    #[test]
    fn state_files_and_dirs_are_owner_only() {
        let base = tmpdir("perms");
        let dir = base.join("nested").join("netlens");
        let s = Store::at(&dir);
        s.append_frame(&frame(1000)).unwrap();
        s.write_heartbeat(&Heartbeat {
            pid: std::process::id(),
            start_time_ticks: 0,
            started_at_ms: 0,
            updated_at_ms: 1000,
            paused: false,
            interval_ms: 1000,
            retention_s: 60,
            max_bytes: 1024,
            limited: false,
            persistence_failures: 0,
            last_persistence_error: None,
            last_persist_ok_ms: None,
        })
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir), 0o700);
        for f in [s.history_path(), s.heartbeat_path()] {
            assert_eq!(mode(&f), 0o600, "{}", f.display());
        }
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn collector_lock_excludes_second_holder_and_releases_on_drop() {
        let dir = tmpdir("lock");
        let a = Store::at(&dir);
        let lock = a.lock_collector().expect("first lock");
        assert!(lock.path.exists());
        let err = a.lock_collector().expect_err("second lock must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);
        assert!(err.to_string().contains("another netlens collector"));
        drop(lock);
        let again = a.lock_collector().expect("lock released after drop");
        drop(again);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn heartbeat_rejects_future_timestamp_and_pid_reuse() {
        let pid = std::process::id();
        let start = crate::collect::process_start_time(pid);
        assert!(start > 0);
        let base = Heartbeat {
            pid,
            start_time_ticks: start,
            started_at_ms: 0,
            updated_at_ms: 10_000,
            paused: false,
            interval_ms: 2000,
            retention_s: 3600,
            max_bytes: DEFAULT_MAX_BYTES,
            limited: false,
            persistence_failures: 0,
            last_persistence_error: None,
            last_persist_ok_ms: None,
        };
        assert!(heartbeat_fresh(&base, 11_000));
        assert!(!heartbeat_time_fresh(&base, 9_000), "future heartbeat");
        let reused = Heartbeat {
            start_time_ticks: start + 1,
            ..base
        };
        assert!(
            !heartbeat_fresh(&reused, 11_000),
            "same pid, different starttime"
        );
    }

    #[test]
    fn heartbeat_requires_live_pid() {
        let hb = Heartbeat {
            pid: u32::MAX,
            start_time_ticks: 0,
            started_at_ms: 0,
            updated_at_ms: 10_000,
            paused: false,
            interval_ms: 2000,
            retention_s: 3600,
            max_bytes: DEFAULT_MAX_BYTES,
            limited: false,
            persistence_failures: 0,
            last_persistence_error: None,
            last_persist_ok_ms: None,
        };
        assert!(heartbeat_time_fresh(&hb, 11_000));
        assert!(
            !heartbeat_fresh(&hb, 11_000),
            "dead pid must be stale immediately"
        );
    }

    #[test]
    fn zero_recent_frames_returns_nothing() {
        let dir = tmpdir("recent-zero");
        let store = Store::at(&dir);
        store.append_frame(&frame(1)).unwrap();
        assert!(store.try_read_recent_frames(0).unwrap().is_empty());
        assert_eq!(store.try_read_recent_frames(1).unwrap().len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reverse_line_reader_discards_oversized_records() {
        let dir = tmpdir("oversized");
        let path = dir.join("lines.jsonl");
        let huge = "x".repeat(REV_READ_CHUNK * 3);
        let exact = "e".repeat(64);
        let over = "o".repeat(65);
        let content = format!("{huge}\nfirst\n{huge}\n{exact}\n{over}\nlast\n{huge}");
        fs::write(&path, content).unwrap();
        let mut seen: Vec<String> = Vec::new();
        for_each_line_rev_capped(&path, 64, |l| {
            seen.push(l.to_string());
            true
        })
        .unwrap();
        assert_eq!(seen, vec!["last".to_string(), exact, "first".to_string()]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn planted_links_are_never_written_through() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let base = tmpdir("links");
        let dir = base.join("state");
        fs::create_dir_all(&dir).unwrap();
        let victim = base.join("victim");
        fs::write(&victim, "keep me\n").unwrap();
        fs::set_permissions(&victim, fs::Permissions::from_mode(0o644)).unwrap();
        let s = Store::at(&dir);
        for name in ["monitor.lock", "history.jsonl", "events.jsonl"] {
            symlink(&victim, dir.join(name)).unwrap();
        }
        assert!(s.lock_collector().is_err());
        assert!(s.append_frame(&frame(1000)).is_err());
        assert!(s.try_trim_history_strict(60, 0, 100_000).is_err());
        // A planted temporary-file link is removed, not followed.
        let tmp = format!("latest.tmp.{}", std::process::id());
        symlink(&victim, dir.join(tmp)).unwrap();
        write_state_file(&s.latest_path(), b"{}").unwrap();
        // Hard links are refused as well.
        fs::remove_file(dir.join("history.jsonl")).unwrap();
        fs::hard_link(&victim, dir.join("history.jsonl")).unwrap();
        assert!(s.append_frame(&frame(1000)).is_err());
        assert_eq!(fs::read_to_string(&victim).unwrap(), "keep me\n");
        let mode = fs::metadata(&victim).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn existing_directory_keeps_its_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tmpdir("keepmode");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        Store::at(&dir).append_frame(&frame(1000)).unwrap();
        let mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn invalid_utf8_record_does_not_block_trimming() {
        let dir = tmpdir("badutf8");
        let s = Store::at(&dir);
        s.append_frame(&frame(1000)).unwrap();
        let mut f = open_private_append(&s.history_path()).unwrap();
        f.write_all(b"\xff\xfe broken\n").unwrap();
        for i in 2..20 {
            s.append_frame(&frame(i * 1000)).unwrap();
        }
        let cap = fs::metadata(s.history_path()).unwrap().len() / 2;
        assert!(s.try_trim_history_strict(3600, cap, 100_000).unwrap());
        assert_eq!(s.read_frames(0).last().unwrap().ts_ms, 19_000);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn over_budget_trim_leaves_headroom() {
        let dir = tmpdir("headroom");
        let s = Store::at(&dir);
        for i in 0..200 {
            s.append_frame(&frame(i * 1000)).unwrap();
        }
        let cap = fs::metadata(s.history_path()).unwrap().len() - 1;
        assert!(s.trim_history_strict(3600, cap, 300_000));
        let after = fs::metadata(s.history_path()).unwrap().len();
        assert!(after <= cap - cap / 4, "{after} of {cap}");
        assert!(after > cap / 2, "trimmed too far: {after} of {cap}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn history_stats_counts_lines_that_are_not_utf8() {
        let dir = tmpdir("badbytes");
        let s = Store::at(&dir);
        fs::write(s.history_path(), b"{}\n\xff\xfe\n\n{}").unwrap();
        let stats = s.try_history_stats();
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(stats.unwrap(), (3, 9));
    }
}
