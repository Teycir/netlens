//! Small dependency-free logger for fast debugging.
//!
//! Levels: `off`, `error`, `warn`, `info`, `debug`. Output goes to stderr or
//! an explicitly selected log file (owner-only permissions). Formats: `text`
//! and `json` (one JSON object per line). Logging is opt-in through CLI flags
//! or environment variables; when uninitialized it is a no-op.

use crate::model::iso_utc_from_ms;
use serde_json::{Map, Value};
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

pub const ENV_LOG_LEVEL: &str = "NETLENS_LOG_LEVEL";
pub const ENV_LOG_FORMAT: &str = "NETLENS_LOG_FORMAT";
pub const ENV_LOG_FILE: &str = "NETLENS_LOG_FILE";
pub const DEFAULT_LEVEL: Level = Level::Warn;
pub const DEFAULT_FORMAT: LogFormat = LogFormat::Text;

/// Log severity, ordered from least to most verbose.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Off,
    Error,
    Warn,
    Info,
    Debug,
}

impl Level {
    pub fn parse(value: &str) -> Result<Self, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "off" | "none" => Ok(Self::Off),
            "error" | "err" => Ok(Self::Error),
            "warn" | "warning" => Ok(Self::Warn),
            "info" => Ok(Self::Info),
            "debug" => Ok(Self::Debug),
            other => Err(format!(
                "invalid log level '{other}': use off, error, warn, info, or debug"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
        }
    }

    /// True when a record at `requested` should be emitted at this configured level.
    pub fn allows(self, requested: Level) -> bool {
        self != Self::Off && requested != Self::Off && requested <= self
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogFormat {
    Text,
    Json,
}

impl LogFormat {
    pub fn parse(value: &str) -> Result<Self, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "text" | "plain" => Ok(Self::Text),
            "json" | "jsonl" => Ok(Self::Json),
            other => Err(format!("invalid log format '{other}': use text or json")),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Json => "json",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogConfig {
    pub level: Level,
    pub format: LogFormat,
    /// Append logs to this path instead of stderr.
    pub file: Option<PathBuf>,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            level: DEFAULT_LEVEL,
            format: DEFAULT_FORMAT,
            file: None,
        }
    }
}

fn env_nonempty(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

/// Resolve logging configuration from CLI values, then environment values,
/// then defaults.
pub fn config_from(
    level_arg: Option<&str>,
    format_arg: Option<&str>,
    file_arg: Option<&Path>,
) -> Result<LogConfig, String> {
    let level = match level_arg {
        Some(v) => Level::parse(v)?,
        None => match env_nonempty(ENV_LOG_LEVEL) {
            Some(v) => Level::parse(&v)?,
            None => DEFAULT_LEVEL,
        },
    };
    let format = match format_arg {
        Some(v) => LogFormat::parse(v)?,
        None => match env_nonempty(ENV_LOG_FORMAT) {
            Some(v) => LogFormat::parse(&v)?,
            None => DEFAULT_FORMAT,
        },
    };
    let file = match file_arg {
        Some(p) => Some(p.to_path_buf()),
        None => env_nonempty(ENV_LOG_FILE).map(PathBuf::from),
    };
    Ok(LogConfig {
        level,
        format,
        file,
    })
}

struct Logger {
    level: Level,
    format: LogFormat,
    out: Mutex<Box<dyn Write + Send>>,
}

static LOGGER: OnceLock<Logger> = OnceLock::new();

/// Initialize the process-wide logger once. `Off` opens no file.
pub fn init(config: LogConfig) -> Result<(), String> {
    let out: Box<dyn Write + Send> = if config.level == Level::Off {
        Box::new(io::sink())
    } else if let Some(path) = &config.file {
        Box::new(open_log_file(path)?)
    } else {
        Box::new(io::stderr())
    };
    let logger = Logger {
        level: config.level,
        format: config.format,
        out: Mutex::new(out),
    };
    LOGGER
        .set(logger)
        .map_err(|_| "logging is already initialized".to_string())
}

fn open_log_file(path: &Path) -> Result<std::fs::File, String> {
    OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("cannot open log file {}: {e}", path.display()))
}

/// True when logging is initialized and would emit a record at `level`.
pub fn enabled(level: Level) -> bool {
    LOGGER
        .get()
        .is_some_and(|logger| logger.level.allows(level))
}

/// Emit one structured record when the configured level allows it.
pub fn log(level: Level, component: &str, message: &str, fields: &[(&str, &str)]) {
    if !enabled(level) {
        return;
    }
    let owned: Vec<(&str, String)> = fields
        .iter()
        .map(|(key, value)| (*key, (*value).to_string()))
        .collect();
    emit(level, component, message, &owned);
}

/// Low-level record emitter used by `log_event!`.
pub fn emit(level: Level, component: &str, message: &str, fields: &[(&str, String)]) {
    let Some(logger) = LOGGER.get() else {
        return;
    };
    if !logger.level.allows(level) {
        return;
    }
    let line = format_line(
        crate::model::now_ms(),
        level,
        logger.format,
        component,
        message,
        fields,
    );
    let mut out = match logger.out.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    let _ = writeln!(out, "{line}");
    let _ = out.flush();
}

fn format_timestamp(ts_ms: i64) -> String {
    let secs = ts_ms.div_euclid(1000);
    let millis = ts_ms.rem_euclid(1000);
    let base = iso_utc_from_ms(secs * 1000);
    format!("{}.{millis:03}Z", base.trim_end_matches('Z'))
}

fn quote_value(value: &str) -> String {
    if value.is_empty()
        || value
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '=' | '"' | '\\'))
    {
        format!("{value:?}")
    } else {
        value.to_string()
    }
}

/// Format one log record without writing it.
pub fn format_line(
    ts_ms: i64,
    level: Level,
    format: LogFormat,
    component: &str,
    message: &str,
    fields: &[(&str, String)],
) -> String {
    let ts = format_timestamp(ts_ms);
    match format {
        LogFormat::Text => {
            let mut out = format!(
                "{} {:<5} {}: {}",
                ts,
                level.as_str().to_ascii_uppercase(),
                component,
                message
            );
            for (key, value) in fields {
                out.push(' ');
                out.push_str(key);
                out.push('=');
                out.push_str(&quote_value(value));
            }
            out
        }
        LogFormat::Json => {
            let mut map = Map::new();
            map.insert("ts".into(), Value::String(ts));
            map.insert("level".into(), Value::String(level.as_str().into()));
            map.insert("component".into(), Value::String(component.into()));
            map.insert("message".into(), Value::String(message.into()));
            for (key, value) in fields {
                map.insert((*key).to_string(), Value::String(value.clone()));
            }
            Value::Object(map).to_string()
        }
    }
}

/// Emit a structured log record. Fields are evaluated only when enabled.
#[macro_export]
macro_rules! log_event {
    ($level:expr, $component:expr, $message:expr $(, $key:expr => $value:expr)* $(,)?) => {{
        let level = $level;
        if $crate::logging::enabled(level) {
            $crate::logging::emit(
                level,
                $component,
                $message,
                &[$(($key, ($value).to_string())),*],
            );
        }
    }};
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_levels_formats_and_checks_filtering() {
        assert_eq!(Level::parse("DEBUG").unwrap(), Level::Debug);
        assert_eq!(Level::parse("warning").unwrap(), Level::Warn);
        assert_eq!(Level::parse("none").unwrap(), Level::Off);
        assert!(Level::parse("loud").is_err());
        assert_eq!(LogFormat::parse("JSONL").unwrap(), LogFormat::Json);
        assert!(LogFormat::parse("xml").is_err());
        assert!(Level::Warn.allows(Level::Error));
        assert!(Level::Warn.allows(Level::Warn));
        assert!(!Level::Warn.allows(Level::Info));
        assert!(!Level::Off.allows(Level::Error));
    }

    #[test]
    fn formats_text_records_with_fields() {
        let line = format_line(
            1_700_000_000_123,
            Level::Warn,
            LogFormat::Text,
            "monitor",
            "persistence error",
            &[("what", "history".into()), ("error", "disk full".into())],
        );
        assert_eq!(
            line,
            "2023-11-14T22:13:20.123Z WARN  monitor: persistence error what=history error=\"disk full\""
        );
    }

    #[test]
    fn formats_json_records_flat() {
        let line = format_line(
            1_700_000_000_123,
            Level::Debug,
            LogFormat::Json,
            "mcp",
            "tool call",
            &[("tool", "netlens_status".into())],
        );
        let value: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(value["ts"], "2023-11-14T22:13:20.123Z");
        assert_eq!(value["level"], "debug");
        assert_eq!(value["component"], "mcp");
        assert_eq!(value["message"], "tool call");
        assert_eq!(value["tool"], "netlens_status");
    }
}
