//! Behaviour the user has marked as expected, and the alerts that remain.
//!
//! Rules live in `expected.json` in the state directory. They hide findings
//! from `anomalies` and `alerts`; stored history and events are never changed,
//! and every hidden finding is counted.

use crate::model::*;
use crate::query::{self, ConnectionFilter};
use crate::store::{Store, write_state_file};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::io::{Error, ErrorKind};
use std::os::unix::fs::DirBuilderExt;

const MAX_RULES: usize = 500;
/// First port of the default Linux temporary range. UDP sockets above it are
/// usually short-lived clients, so they are not alerted on.
const TEMPORARY_PORT_MIN: u16 = 32768;
const ALERT_WINDOW_S: u64 = 600;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Rule {
    pub program: String,
    /// Executable the rule applies to. `None` matches only a program whose
    /// executable could not be read, so a same-named binary stays flagged.
    #[serde(default)]
    pub exe: Option<String>,
    /// Finding kind, or `None` for every kind.
    #[serde(default)]
    pub kind: Option<String>,
    pub added_at: String,
}

#[derive(Debug, Default)]
pub struct Rules(pub Vec<Rule>);

impl Rules {
    fn path(store: &Store) -> std::path::PathBuf {
        store.dir.join("expected.json")
    }

    pub fn try_load(store: &Store) -> std::io::Result<Self> {
        match std::fs::read(Self::path(store)) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map(Self)
                .map_err(|e| Error::new(ErrorKind::InvalidData, format!("expected.json: {e}"))),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e),
        }
    }

    /// For readers: a damaged file hides nothing.
    pub fn load(store: &Store) -> Self {
        Self::try_load(store).unwrap_or_default()
    }

    fn save(&self, store: &Store) -> std::io::Result<()> {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&store.dir)?;
        let json = serde_json::to_vec_pretty(&self.0).map_err(Error::other)?;
        write_state_file(&Self::path(store), &json)
    }

    pub fn matches(&self, program: &str, exe: Option<&str>, kind: &str) -> bool {
        self.0.iter().any(|r| {
            r.program == program
                && r.exe.as_deref() == exe
                && r.kind.as_deref().is_none_or(|k| k == kind)
        })
    }
}

/// Executables recorded for a program name in the last hour of history.
fn observed_exes(store: &Store, program: &str, now: i64) -> Vec<Option<String>> {
    let loaded = query::load(store, 3600, now, true);
    let mut exes: Vec<Option<String>> = loaded
        .frames
        .iter()
        .flat_map(|f| &f.procs)
        .filter(|p| p.name == program)
        .map(|p| p.exe.clone())
        .collect();
    if exes.is_empty() {
        exes = crate::collect::collect_snapshot(now)
            .processes
            .into_iter()
            .filter(|p| p.name == program)
            .map(|p| p.exe)
            .collect();
    }
    exes.sort();
    exes.dedup();
    exes
}

/// Add rules for `program`, one per executable. Returns the rules added.
pub fn add(
    store: &Store,
    program: &str,
    exe: Option<&str>,
    kind: Option<&str>,
    now: i64,
) -> std::io::Result<Vec<Rule>> {
    let exes = match exe {
        // An empty path means "the one that could not be read".
        Some(e) => vec![(!e.is_empty()).then(|| e.to_string())],
        None => observed_exes(store, program, now),
    };
    if exes.is_empty() {
        return Err(Error::new(
            ErrorKind::NotFound,
            format!(
                "no process named {program} seen in the last hour; pass --exe PATH \
                 (empty if its executable cannot be read)"
            ),
        ));
    }
    // `expect list` shows a rule without a kind as "all".
    let kind = kind.filter(|k| *k != "all");
    let mut rules = Rules::try_load(store)?;
    let mut added = Vec::new();
    for exe in exes {
        let known = rules
            .0
            .iter()
            .any(|r| r.program == program && r.exe == exe && r.kind.as_deref() == kind);
        if !known {
            let rule = Rule {
                program: program.to_string(),
                exe,
                kind: kind.map(str::to_string),
                added_at: iso_utc_from_ms(now),
            };
            rules.0.push(rule.clone());
            added.push(rule);
        }
    }
    if rules.0.len() > MAX_RULES {
        return Err(Error::other(format!("more than {MAX_RULES} rules")));
    }
    rules.save(store)?;
    Ok(added)
}

/// Remove the rules for `program`, narrowed by `kind` ("all" is the rule that
/// covers every kind) and by executable (empty: the one that could not be read).
pub fn remove(
    store: &Store,
    program: &str,
    kind: Option<&str>,
    exe: Option<&str>,
) -> std::io::Result<usize> {
    let mut rules = Rules::try_load(store)?;
    let before = rules.0.len();
    rules.0.retain(|r| {
        !(r.program == program
            && kind.is_none_or(|k| r.kind.as_deref().unwrap_or("all") == k)
            && exe.is_none_or(|e| r.exe.as_deref().unwrap_or("") == e))
    });
    let removed = before - rules.0.len();
    if removed > 0 {
        rules.save(store)?;
    }
    Ok(removed)
}

#[derive(Clone, Debug, Serialize)]
pub struct Alert {
    /// Stable identity, so one finding is only announced once.
    pub key: String,
    pub kind: String,
    pub program: String,
    /// Executable to pass to `expect add --exe`; empty when unreadable.
    pub exe: String,
    pub title: String,
    pub body: String,
}

#[derive(Debug, Default, Serialize)]
pub struct AlertsData {
    pub alerts: Vec<Alert>,
    pub suppressed_expected: usize,
}

fn open_to_network(local: &str) -> bool {
    !["127.", "[::1]", "[::ffff:127."]
        .iter()
        .any(|p| local.starts_with(p))
}

/// Network-open listeners and recent `attention` events, minus expected ones.
pub fn alerts(store: &Store, now: i64) -> AlertsData {
    let rules = Rules::load(store);
    // Every socket: a row limit would silently drop whatever sorts last.
    let (loaded, sockets) = query::connections(store, ConnectionFilter::default(), u32::MAX, now);
    // The same snapshot the sockets came from, so this works without a collector.
    let exes: HashMap<u32, Option<String>> = loaded
        .live_snapshot
        .iter()
        .flat_map(|s| &s.processes)
        .map(|p| (p.pid, p.exe.clone()))
        .collect();
    let exe_of = |pid: Option<u32>| pid.and_then(|p| exes.get(&p).cloned().flatten());

    let mut found = BTreeMap::new();
    let mut hidden = BTreeMap::new();
    let mut put = |alert: Alert, expected: bool| {
        let into = if expected { &mut hidden } else { &mut found };
        into.insert(alert.key.clone(), alert);
    };

    for c in &sockets.connections {
        let port = c
            .local
            .rsplit(':')
            .next()
            .and_then(|p| p.parse::<u16>().ok());
        let Some(port) = port else { continue };
        let tcp = c.protocol.starts_with("tcp") && c.state == "listen";
        let udp =
            c.protocol.starts_with("udp") && c.state == "unconnected" && port < TEMPORARY_PORT_MIN;
        if !(tcp || udp) || !open_to_network(&c.local) {
            continue;
        }
        let program = c.process.clone().unwrap_or_else(|| "unknown".into());
        let proto = c.protocol.trim_end_matches('6');
        let exe = exe_of(c.pid);
        let expected = rules.matches(&program, exe.as_deref(), "new_listener");
        put(
            Alert {
                key: format!("listen|{program}|{proto}|{port}"),
                kind: "new_listener".into(),
                title: format!("{program} is listening on {proto} port {port}"),
                body: format!("Open to the network at {}.", c.local),
                program,
                exe: exe.unwrap_or_default(),
            },
            expected,
        );
    }

    let since = now - ALERT_WINDOW_S as i64 * 1000;
    let mut events = store.read_events(since);
    events.retain(|e| e.severity == Severity::Attention);
    // An event's process may have exited, or its PID been reused, since it was
    // recorded, so look its executable up by PID and start time.
    let mut recorded: HashMap<(u32, u64), String> = HashMap::new();
    if !events.is_empty() {
        let live = loaded.live_snapshot.iter().flat_map(|s| &s.processes);
        recorded.extend(live.filter_map(|p| Some(((p.pid, p.start_time_ticks), p.exe.clone()?))));
        let history = store.read_frames(since);
        recorded.extend(
            history
                .iter()
                .flat_map(|f| &f.procs)
                .filter_map(|p| Some(((p.pid, p.start_time_ticks), p.exe.clone()?))),
        );
    }

    for e in events {
        let program = e.process.clone().unwrap_or_else(|| "unknown".into());
        let remote = e
            .evidence
            .iter()
            .find(|i| i.label == "remote_endpoint")
            .map_or("", |i| i.value.as_str());
        let exe = e
            .pid
            .zip(e.start_time_ticks)
            .and_then(|id| recorded.get(&id).cloned());
        let expected = rules.matches(&program, exe.as_deref(), &e.kind);
        put(
            Alert {
                key: format!("event|{}|{program}|{remote}", e.kind),
                kind: e.kind.clone(),
                title: e.title.clone(),
                body: "Differs from normal operation. The report has the evidence.".into(),
                program,
                exe: exe.unwrap_or_default(),
            },
            expected,
        );
    }

    AlertsData {
        alerts: found.into_values().collect(),
        suppressed_expected: hidden.len(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> Store {
        let dir = std::env::temp_dir().join(format!("netlens-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        Store::at(dir)
    }

    #[test]
    fn a_rule_is_tied_to_executable_and_kind_and_can_be_removed() {
        let store = temp("rules");
        let add_one = |at| {
            add(
                &store,
                "srv",
                Some("/usr/bin/srv"),
                Some("new_listener"),
                at,
            )
        };
        assert_eq!(add_one(0).unwrap().len(), 1);
        assert!(add_one(1).unwrap().is_empty());
        let rules = Rules::load(&store);
        assert!(rules.matches("srv", Some("/usr/bin/srv"), "new_listener"));
        assert!(!rules.matches("srv", Some("/tmp/srv"), "new_listener"));
        assert!(!rules.matches("srv", None, "new_listener"));
        assert!(!rules.matches("srv", Some("/usr/bin/srv"), "connection_burst"));
        assert_eq!(remove(&store, "srv", None, None).unwrap(), 1);
        assert!(Rules::load(&store).0.is_empty());
        let _ = std::fs::remove_dir_all(&store.dir);
    }

    #[test]
    fn a_damaged_file_hides_nothing_and_is_not_overwritten() {
        let store = temp("damaged");
        std::fs::create_dir_all(&store.dir).unwrap();
        std::fs::write(Rules::path(&store), "not json").unwrap();
        assert!(Rules::load(&store).0.is_empty());
        assert!(add(&store, "srv", Some("/x"), None, 0).is_err());
        assert_eq!(
            std::fs::read_to_string(Rules::path(&store)).unwrap(),
            "not json"
        );
        let _ = std::fs::remove_dir_all(&store.dir);
    }

    #[test]
    fn loopback_is_not_open_to_the_network() {
        assert!(!open_to_network("127.0.0.1:80"));
        assert!(!open_to_network("[::1]:80"));
        assert!(open_to_network("0.0.0.0:80"));
        assert!(open_to_network("[::]:80"));
    }
}
