//! Read-only troubleshooting summaries. Statements are phrased as evidence and
//! candidates; NetLens never claims a definitive cause it has not observed.

use crate::model::*;
use crate::query::{self, EventFilter, Loaded};
use crate::store::Store;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Topic {
    Connectivity,
    Slow,
    Bandwidth,
}

impl Topic {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "connectivity" | "cannot-connect" | "connect" => Ok(Self::Connectivity),
            "slow" | "slowdown" => Ok(Self::Slow),
            "bandwidth" | "traffic" => Ok(Self::Bandwidth),
            other => Err(format!(
                "invalid --topic '{other}': use connectivity, slow, or bandwidth"
            )),
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Connectivity => "connectivity",
            Self::Slow => "slow",
            Self::Bandwidth => "bandwidth",
        }
    }
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct Subject {
    pub pid: u32,
    /// `/proc/<pid>/stat` starttime ticks; `0` for untagged legacy evidence.
    pub start_time_ticks: u64,
    pub name: String,
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct Candidate {
    pub statement: String,
    /// `"high"` | `"medium"` | `"low"`
    pub confidence: String,
    pub supporting_evidence: Vec<String>,
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct Diagnosis {
    pub topic: String,
    pub subject: Option<Subject>,
    /// Distinct recorded identities for an ambiguous numeric PID selector.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub subject_identities: Vec<Subject>,
    pub summary: String,
    pub observations: Vec<String>,
    pub candidate_explanations: Vec<Candidate>,
    pub limitations: Vec<String>,
    pub suggested_checks: Vec<String>,
}

#[derive(Clone, Copy)]
enum Selector<'a> {
    PidStart(u32, u64),
    Pid(u32),
    Name(&'a str),
}

fn selector(filter: &str) -> Selector<'_> {
    if let Some((pid, start)) = filter.split_once('@')
        && let (Ok(pid), Ok(start)) = (pid.parse::<u32>(), start.parse::<u64>())
    {
        return Selector::PidStart(pid, start);
    }
    match filter.parse::<u32>() {
        Ok(pid) => Selector::Pid(pid),
        Err(_) => Selector::Name(filter),
    }
}

fn ident(pid: u32, start_time_ticks: u64, name: &str) -> Subject {
    Subject {
        pid,
        start_time_ticks,
        name: name.to_string(),
    }
}

fn event_ident(e: &Event) -> Option<Subject> {
    let pid = e.pid?;
    let name = e.process.clone().unwrap_or_else(|| format!("pid {pid}"));
    Some(ident(pid, e.start_time_ticks.unwrap_or(0), &name))
}

#[derive(Default)]
struct Lookup {
    subject: Option<Subject>,
    proc: Option<ProcFrame>,
    /// Timestamp of the sample `proc` came from.
    seen_ts: i64,
    identities: Vec<Subject>,
    /// One line per identity when a name matched several processes.
    name_matches: Option<String>,
}

struct Found {
    subject: Subject,
    proc: Option<(i64, ProcFrame)>,
    last_ts: i64,
    failures: usize,
}

/// Resolve a process selector across stored frames and event-only history.
/// A numeric PID picks the newest incarnation. A name picks, in order: a
/// process with failure evidence or pending connections, one present in the
/// latest sample, then the most recently seen.
fn resolve_subject(loaded: &Loaded, events: &[Event], filter: Option<&str>) -> Lookup {
    let Some(filter) = filter else {
        return Lookup::default();
    };
    let wanted = selector(filter);
    let matches = |pid: u32, start: u64, name: &str| match wanted {
        Selector::PidStart(p, s) => pid == p && start == s,
        Selector::Pid(p) => pid == p,
        Selector::Name(n) => name.eq_ignore_ascii_case(n),
    };
    let mut found: Vec<Found> = Vec::new();
    for frame in loaded.frames.iter().rev() {
        for p in &frame.procs {
            if matches(p.pid, p.start_time_ticks, &p.name)
                && !found.iter().any(|f| {
                    f.subject.pid == p.pid && f.subject.start_time_ticks == p.start_time_ticks
                })
            {
                found.push(Found {
                    subject: ident(p.pid, p.start_time_ticks, &p.name),
                    proc: Some((frame.ts_ms, p.clone())),
                    last_ts: frame.ts_ms,
                    failures: 0,
                });
            }
        }
    }
    for e in events {
        let Some(s) = event_ident(e) else { continue };
        if !matches(s.pid, s.start_time_ticks, &s.name) {
            continue;
        }
        match found.iter_mut().find(|f| event_matches(e, &f.subject)) {
            Some(f) => f.last_ts = f.last_ts.max(e.ts_ms),
            None => found.push(Found {
                subject: s,
                proc: None,
                last_ts: e.ts_ms,
                failures: 0,
            }),
        }
    }
    for f in &mut found {
        f.failures = events
            .iter()
            .filter(|e| e.kind == "repeated_connection_failure" && event_matches(e, &f.subject))
            .count();
    }
    let latest_ts = loaded.frames.last().map(|f| f.ts_ms);
    let connecting = |f: &Found| {
        f.proc
            .as_ref()
            .filter(|(ts, _)| Some(*ts) == latest_ts)
            .map_or(0, |(_, p)| p.connecting)
    };
    let by_name = matches!(wanted, Selector::Name(_));
    // `min_by_key` keeps the first of equal keys, which is the newest.
    let best = found.iter().enumerate().min_by_key(|(_, f)| {
        std::cmp::Reverse(if by_name {
            (
                f.failures > 0 || connecting(f) > 0,
                f.proc
                    .as_ref()
                    .is_some_and(|(ts, _)| Some(*ts) == latest_ts),
                f.last_ts,
            )
        } else {
            (f.proc.is_some(), false, f.last_ts)
        })
    });
    let Some((best, _)) = best else {
        return Lookup::default();
    };
    let name_matches = (by_name && found.len() > 1).then(|| {
        let list = found
            .iter()
            .take(10)
            .map(|f| {
                format!(
                    "{}@{} ({} connecting, {} failure event(s))",
                    f.subject.pid,
                    f.subject.start_time_ticks,
                    connecting(f),
                    f.failures
                )
            })
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "{} processes matched this name: {list}. This summary covers {}@{}; select another \
             with `--process <pid>@<start_time_ticks>`.",
            found.len(),
            found[best].subject.pid,
            found[best].subject.start_time_ticks
        )
    });
    let mut identities: Vec<Subject> = found.iter().map(|f| f.subject.clone()).collect();
    identities.sort_by_key(|s| (s.start_time_ticks, s.pid));
    let chosen = found.swap_remove(best);
    let (seen_ts, proc) = chosen.proc.map_or((0, None), |(ts, p)| (ts, Some(p)));
    Lookup {
        subject: Some(chosen.subject),
        proc,
        seen_ts,
        identities,
        name_matches,
    }
}

fn event_matches(e: &Event, s: &Subject) -> bool {
    e.pid == Some(s.pid) && e.start_time_ticks.unwrap_or(0) == s.start_time_ticks
}

fn identity_limitations(lookup_note: Option<&str>, ids: &[Subject]) -> Option<String> {
    if let Some(note) = lookup_note {
        return Some(note.to_string());
    }
    if ids.len() < 2 {
        return None;
    }
    let list = ids
        .iter()
        .map(|s| format!("{}@{} ({})", s.pid, s.start_time_ticks, s.name))
        .collect::<Vec<_>>()
        .join(", ");
    Some(format!(
        "PID reuse: multiple process identities were recorded for this PID: {list}. Select one with `--process <pid>@<start_time_ticks>`; events without matching start time are not attributed."
    ))
}

fn rate_lines(loaded: &Loaded) -> Vec<String> {
    let n = loaded.frames.len();
    if n < 2 {
        return vec![
            "Only one sample is available; interface rates need at least two samples.".into(),
        ];
    }
    let a = &loaded.frames[n - 2];
    let b = &loaded.frames[n - 1];
    let dt = (b.ts_ms - a.ts_ms) as f64 / 1000.0;
    if dt <= 0.0 {
        return vec!["Samples share a timestamp; rates unavailable.".into()];
    }
    let mut out = Vec::new();
    for ib in &b.ifaces {
        let Some(ia) = a.ifaces.iter().find(|x| x.name == ib.name) else {
            continue;
        };
        if ib.name == "lo" {
            continue;
        }
        let rx = ib.rx_bytes.saturating_sub(ia.rx_bytes) as f64 / dt;
        let tx = ib.tx_bytes.saturating_sub(ia.tx_bytes) as f64 / dt;
        out.push(format!(
            "Interface {}: receive {}, transmit {} at the latest sample.",
            ib.name,
            human_rate(rx),
            human_rate(tx)
        ));
        if out.len() >= 6 {
            break;
        }
    }
    out
}

/// Collect the evidence threads used by every topic.
struct Context {
    loaded: Loaded,
    events: Vec<Event>,
    event_derivation: String,
}

fn gather(store: &Store, since_s: u64, now: i64) -> Context {
    let (loaded, ev) = query::events_query(
        store,
        since_s,
        EventFilter::default(),
        query::MAX_LIMIT,
        now,
    );
    Context {
        loaded,
        events: ev.events,
        event_derivation: ev.derivation,
    }
}

fn base_limitations(ctx: &Context) -> Vec<String> {
    let mut v = vec![
        "NetLens reads /proc and /proc/net only: it does not capture packets, payloads, DNS \
         queries, TLS handshakes, or latency measurements."
            .into(),
        "Per-process byte counters are not read; process rankings use a connection-activity \
         score, not bandwidth."
            .into(),
        "Remote host state, ISP conditions, and application behaviour are outside what NetLens \
         can observe."
            .into(),
    ];
    let loaded = &ctx.loaded;
    if let Some(f) = loaded.frames.last() {
        if f.pids_permission_denied > 0 {
            v.push(format!(
                "{} process(es) could not be inspected; their sockets appear as unattributed, and \
                 sockets in a network namespace with no inspectable process are not listed.",
                f.pids_permission_denied
            ));
        }
        if f.pids_truncated {
            v.push("The process limit was reached; some processes were not inspected.".into());
        }
        if f.sockets_unattributed > 0 {
            v.push(format!(
                "{} socket(s) in the last sample were not attributable to any process.",
                f.sockets_unattributed
            ));
        }
    }
    if ctx.event_derivation == "none" {
        v.push(
            "No stored events were available for this window, so event-based evidence is empty."
                .into(),
        );
    } else if ctx.event_derivation == "replayed_from_history" {
        v.push(
            "Events were derived by replaying stored history samples with the same heuristics \
             the live monitor uses."
                .into(),
        );
    }
    v
}

fn diagnose_connectivity(ctx: &Context, filter: Option<&str>) -> Diagnosis {
    let loaded = &ctx.loaded;
    let mut observations = Vec::new();
    let mut candidates = Vec::new();
    let lookup = resolve_subject(loaded, &ctx.events, filter);
    let subject = lookup.subject;
    let proc = lookup.proc;
    let identities = lookup.identities;
    let name_matches = lookup.name_matches;
    let last_ts = loaded
        .frames
        .last()
        .map(|f| iso_utc_from_ms(f.ts_ms))
        .unwrap_or_else(|| "unknown time".into());
    let seen_at = iso_utc_from_ms(lookup.seen_ts);
    let gone = loaded
        .frames
        .last()
        .is_some_and(|f| lookup.seen_ts < f.ts_ms);
    if let Some(p) = &proc {
        if gone {
            observations.push(format!(
                "{} (pid {}) is not in the latest sample ({last_ts}); it has exited or no longer \
                 owns a socket. The counts below are from its last sample.",
                p.name, p.pid
            ));
        }
        observations.push(format!(
            "At {seen_at}, {} (pid {}) owned {} socket(s): {} established, {} connecting, {} \
             listening/unconnected.",
            p.name, p.pid, p.sockets, p.established, p.connecting, p.listening
        ));
        if !p.connecting_remotes.is_empty() {
            observations.push(format!(
                "Connecting sockets were aimed at: {}.",
                p.connecting_remotes
                    .iter()
                    .take(5)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        let fails: Vec<&Event> = ctx
            .events
            .iter()
            .filter(|e| {
                e.kind == "repeated_connection_failure"
                    && subject.as_ref().is_some_and(|s| event_matches(e, s))
            })
            .collect();
        if !fails.is_empty() {
            observations.push(format!(
                "{} repeated-connection-failure event(s) were recorded for {} in this window.",
                fails.len(),
                p.name
            ));
            let mut ev = vec![format!("{} event(s) in window", fails.len())];
            for e in fails.iter().take(3) {
                ev.push(format!("{}: {}", e.ts, e.title));
            }
            candidates.push(Candidate {
                statement: format!(
                    "Connection attempts from {} are not completing the TCP handshake towards at \
                     least one remote endpoint.",
                    p.name
                ),
                confidence: "medium".into(),
                supporting_evidence: ev,
            });
        }
        if !gone && p.established > 0 && fails.is_empty() && p.connecting == 0 {
            candidates.push(Candidate {
                statement: format!(
                    "TCP connections from {} appear established at the last sample. A reported \
                     failure may occur above TCP (name resolution, TLS, authentication, or \
                     application logic), which NetLens does not observe.",
                    p.name
                ),
                confidence: "low".into(),
                supporting_evidence: vec![format!(
                    "{} established socket(s) at {last_ts}",
                    p.established
                )],
            });
        }
        if p.sockets == 0 {
            observations.push(format!(
                "{} (pid {}) has no attributed sockets in the latest sample.",
                p.name, p.pid
            ));
        }
    } else if let Some(s) = &subject {
        // Process exited before the latest sample but has event evidence.
        let fails: Vec<&Event> = ctx
            .events
            .iter()
            .filter(|e| event_matches(e, s) && e.kind == "repeated_connection_failure")
            .collect();
        observations.push(format!(
            "{} (pid {}) does not appear in a stored sample in this window, but {} event(s) were recorded; it may have exited after the activity.",
            s.name, s.pid, ctx.events.iter().filter(|e| event_matches(e, s)).count()
        ));
        if !fails.is_empty() {
            observations.push(format!(
                "{} repeated-connection-failure event(s) were recorded for {} in this window.",
                fails.len(),
                s.name
            ));
            candidates.push(Candidate {
                statement: format!(
                    "Connection attempts from {} were recorded as not completing the TCP handshake before the process disappeared from samples.",
                    s.name
                ),
                confidence: "medium".into(),
                supporting_evidence: fails.iter().take(3).map(|e| format!("{}: {}", e.ts, e.title)).collect(),
            });
        }
    } else if let Some(f) = filter {
        observations.push(format!(
            "No process matching '{f}' owned an attributed socket at {last_ts}. The process may \
             be idle, absent, or its sockets may be attributed to another process or be \
             unattributed."
        ));
        candidates.push(Candidate {
            statement: format!(
                "The process '{f}' has no visible socket, so NetLens has no connection-level \
                 evidence about its connectivity."
            ),
            confidence: "low".into(),
            supporting_evidence: vec!["no matching pid/name in the latest sample".into()],
        });
    } else {
        let (total, unattributed, ambiguous, denied) = loaded
            .frames
            .last()
            .map(|f| {
                (
                    f.sockets_total,
                    f.sockets_unattributed,
                    f.sockets_ambiguous,
                    f.pids_permission_denied,
                )
            })
            .unwrap_or((0, 0, 0, 0));
        observations.push(format!(
            "Latest sample: {total} socket(s), {unattributed} unattributed, {ambiguous} \
             ambiguous; {denied} process(es) could not be inspected."
        ));
        observations
            .push("No process was named; pass --process <pid|name> to focus the summary.".into());
    }
    observations.extend(rate_lines(loaded));
    candidates.push(Candidate {
        statement: "The remote service or network path may be unreachable, slow, or filtering \
                    traffic; NetLens did not observe the remote side and cannot confirm which."
            .into(),
        confidence: "low".into(),
        supporting_evidence: observations.iter().take(3).cloned().collect(),
    });

    let mut checks = vec![
        "Run `netlens connections --process <pid|name> --json` to list the current sockets."
            .to_string(),
        "Run `netlens events --since 10m --kind repeated_connection_failure --json` for \
         failure evidence."
            .to_string(),
        "Check application logs for the corresponding time window.".to_string(),
        "If `unattributed` sockets are high, run the query as the same user or as root to \
         widen attribution (never required for basic use)."
            .to_string(),
    ];
    checks.retain(|c| !c.is_empty());

    Diagnosis {
        topic: Topic::Connectivity.as_str().into(),
        summary: match &subject {
            Some(s) => format!("Observed network evidence for {} (pid {}).", s.name, s.pid),
            None => "Observed network evidence for connectivity; name a process with --process \
                     for a focused summary."
                .into(),
        },
        subject,
        observations,
        candidate_explanations: candidates,
        limitations: {
            let mut l = base_limitations(ctx);
            l.extend(identity_limitations(name_matches.as_deref(), &identities));
            l
        },
        subject_identities: identities,
        suggested_checks: checks,
    }
}

fn diagnose_slow(ctx: &Context, filter: Option<&str>) -> Diagnosis {
    let loaded = &ctx.loaded;
    let mut observations = rate_lines(loaded);
    let lookup = resolve_subject(loaded, &ctx.events, filter);
    let subject = lookup.subject;
    let proc = lookup.proc;
    let identities = lookup.identities;
    let name_matches = lookup.name_matches;
    let seen_at = iso_utc_from_ms(lookup.seen_ts);
    let gone = loaded
        .frames
        .last()
        .is_some_and(|f| lookup.seen_ts < f.ts_ms);
    let spikes: Vec<&Event> = ctx
        .events
        .iter()
        .filter(|e| e.kind == "traffic_spike")
        .collect();
    if !spikes.is_empty() {
        observations.push(format!(
            "{} traffic-spike event(s) were recorded in this window.",
            spikes.len()
        ));
        for e in spikes.iter().take(3) {
            observations.push(format!("{}: {}", e.ts, e.title));
        }
    } else {
        observations.push("No traffic-spike event was recorded in this window.".into());
    }
    let mut candidates = Vec::new();
    if !spikes.is_empty() {
        let mut ev: Vec<String> = spikes
            .iter()
            .take(3)
            .map(|e| format!("{}: {}", e.ts, e.title))
            .collect();
        ev.extend(rate_lines(loaded));
        candidates.push(Candidate {
            statement: "Interface traffic was elevated relative to its recent baseline during \
                        at least one sample in this window."
                .into(),
            confidence: "low".into(),
            supporting_evidence: ev,
        });
    } else {
        candidates.push(Candidate {
            statement: "No interface-level traffic elevation was observed in this window. A \
                        slowdown may be upstream, remote, or not traffic-related."
                .into(),
            confidence: "low".into(),
            supporting_evidence: rate_lines(loaded),
        });
    }
    if let Some(p) = &proc {
        let when = if gone {
            format!("at {seen_at} and is not in the latest sample")
        } else {
            "in the latest sample".to_string()
        };
        observations.push(format!(
            "{} (pid {}) had {} established and {} connecting socket(s) {when}.",
            p.name, p.pid, p.established, p.connecting
        ));
        if !gone && p.connecting > 0 {
            candidates.push(Candidate {
                statement: format!(
                    "{} has connection attempts that have not completed; retransmission waits \
                     can feel slow to users.",
                    p.name
                ),
                confidence: "low".into(),
                supporting_evidence: vec![format!("{} connecting socket(s)", p.connecting)],
            });
        }
    }
    candidates.push(Candidate {
        statement: "NetLens cannot measure round-trip latency or per-process bandwidth, so it \
                    cannot confirm congestion or name the process responsible."
            .into(),
        confidence: "low".into(),
        supporting_evidence: vec!["no latency or per-process byte counters are collected".into()],
    });
    Diagnosis {
        topic: Topic::Slow.as_str().into(),
        subject: subject.clone(),
        subject_identities: identities.clone(),
        summary: "Observed interface rates and connection states compared with recent samples."
            .into(),
        observations,
        candidate_explanations: candidates,
        limitations: {
            let mut l = base_limitations(ctx);
            l.extend(identity_limitations(name_matches.as_deref(), &identities));
            l
        },
        suggested_checks: vec![
            "Run `netlens processes --sort-by traffic --since 10m --json` to see connection \
             activity per process."
                .to_string(),
            "Run `netlens events --since 10m --kind traffic_spike --json` for spikes.".to_string(),
            "Compare with `netlens status --json` for current rates and coverage.".to_string(),
        ],
    }
}

fn diagnose_bandwidth(ctx: &Context, filter: Option<&str>) -> Diagnosis {
    let loaded = &ctx.loaded;
    let mut observations = rate_lines(loaded);
    let lookup = resolve_subject(loaded, &ctx.events, filter);
    let subject = lookup.subject;
    let identities = lookup.identities;
    let name_matches = lookup.name_matches;
    let last = loaded.frames.last();
    let mut top: Vec<&ProcFrame> = last.map(|f| f.procs.iter().collect()).unwrap_or_default();
    top.sort_by(|a, b| b.activity.cmp(&a.activity).then(a.pid.cmp(&b.pid)));
    top.retain(|p| p.activity > 0);
    let mut candidates = Vec::new();
    if top.is_empty() {
        observations
            .push("No process had non-listening network activity in the latest sample.".into());
    } else {
        let names: Vec<String> = top
            .iter()
            .take(5)
            .map(|p| format!("{} (pid {}, activity {})", p.name, p.pid, p.activity))
            .collect();
        observations.push(format!(
            "Top processes by connection activity in the latest sample: {}.",
            names.join(", ")
        ));
        let ev = names.clone();
        candidates.push(Candidate {
            statement: format!(
                "By connection activity (not bytes), {} is the most active process in the latest \
                 sample.",
                top[0].name
            ),
            confidence: "medium".into(),
            supporting_evidence: ev,
        });
    }
    candidates.push(Candidate {
        statement: "System-wide interface counters show how much traffic crossed each interface, \
                    but NetLens cannot attribute those bytes to a specific process on this Linux \
                    configuration."
            .into(),
        confidence: "medium".into(),
        supporting_evidence: rate_lines(loaded),
    });
    if !ctx.events.is_empty() {
        observations.push(format!(
            "{} notable event(s) were recorded in this window; see `netlens events --json`.",
            ctx.events.len()
        ));
    }
    Diagnosis {
        topic: Topic::Bandwidth.as_str().into(),
        subject,
        subject_identities: identities.clone(),
        summary: "Interface rates with a connection-activity ranking of processes; not a \
                  per-process bandwidth measurement."
            .into(),
        observations,
        candidate_explanations: candidates,
        limitations: {
            let mut l = base_limitations(ctx);
            l.extend(identity_limitations(name_matches.as_deref(), &identities));
            l
        },
        suggested_checks: vec![
            "Run `netlens processes --sort-by traffic --since 10m --json` for the ranked list."
                .to_string(),
            "Run `netlens status --json` for current interface rates.".to_string(),
            "For per-process byte accounting, use cgroup/eBPF tooling not included in NetLens."
                .to_string(),
        ],
    }
}

pub fn diagnose(
    store: &Store,
    topic: Topic,
    process: Option<&str>,
    since_s: u64,
    now: i64,
) -> (Loaded, Diagnosis) {
    let ctx = gather(store, since_s, now);
    let d = match topic {
        Topic::Connectivity => diagnose_connectivity(&ctx, process),
        Topic::Slow => diagnose_slow(&ctx, process),
        Topic::Bandwidth => diagnose_bandwidth(&ctx, process),
    };
    (ctx.loaded, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!(
            "netlens-diag-test-{tag}-{}-{}",
            std::process::id(),
            now_ms()
        ));
        let _ = std::fs::remove_dir_all(&p);
        p
    }

    fn frame(ts: i64, p: ProcFrame) -> Frame {
        Frame {
            ts_ms: ts,
            ifaces: vec![
                IfaceSample {
                    name: "lo".into(),
                    rx_bytes: 0,
                    tx_bytes: 0,
                },
                IfaceSample {
                    name: "eth0".into(),
                    rx_bytes: 10_000,
                    tx_bytes: 2_000,
                },
            ],
            procs: vec![p],
            sockets_total: 3,
            sockets_unattributed: 1,
            sockets_ambiguous: 0,
            pids_permission_denied: 4,
            pids_truncated: false,
        }
    }

    fn curl() -> ProcFrame {
        ProcFrame {
            pid: 77,
            start_time_ticks: 770,
            name: "curl".into(),
            sockets: 3,
            established: 0,
            connecting: 2,
            listening: 0,
            activity: 6,
            remotes: vec![],
            connecting_remotes: vec!["198.51.100.9:443".into()],
            remotes_truncated: 0,
            connecting_remotes_truncated: 0,
            listeners_truncated: 0,
            ..Default::default()
        }
    }

    fn seeded_store(tag: &str, now: i64) -> Store {
        let store = Store::at(tmp(tag));
        store.append_frame(&frame(now - 4000, curl())).unwrap();
        store.append_frame(&frame(now - 3000, curl())).unwrap();
        store
            .append_event(&Event {
                ts_ms: now - 3000,
                ts: iso_utc_from_ms(now - 3000),
                kind: "repeated_connection_failure".into(),
                severity: Severity::Attention,
                pid: Some(77),
                start_time_ticks: Some(770),
                process: Some("curl".into()),
                title: "curl has repeated unanswered connection attempts".into(),
                explanation: "Connections from curl stayed in connecting state.".into(),
                evidence: vec![EvidenceItem {
                    label: "remote_endpoint".into(),
                    value: "198.51.100.9:443".into(),
                }],
                confidence: "medium".into(),
            })
            .unwrap();
        store
    }

    #[test]
    fn topic_parse_accepts_aliases_and_rejects_unknown() {
        assert_eq!(Topic::parse("connectivity").unwrap(), Topic::Connectivity);
        assert_eq!(Topic::parse("connect").unwrap(), Topic::Connectivity);
        assert_eq!(Topic::parse("slowdown").unwrap(), Topic::Slow);
        assert_eq!(Topic::parse("traffic").unwrap(), Topic::Bandwidth);
        let e = Topic::parse("bogus").unwrap_err();
        assert!(e.contains("invalid --topic"), "{e}");
    }

    #[test]
    fn connectivity_focuses_process_and_cites_failure_event() {
        let now = 10_000_000i64;
        let store = seeded_store("conn", now);
        let (_, d) = diagnose(&store, Topic::Connectivity, Some("curl"), 60, now);
        assert_eq!(d.topic, "connectivity");
        let subj = d.subject.as_ref().expect("subject resolved by name");
        assert_eq!(subj.pid, 77);
        assert_eq!(subj.name, "curl");
        assert!(
            d.observations.iter().any(|o| o.contains("2 connecting")),
            "{:?}",
            d.observations
        );
        assert!(
            d.observations
                .iter()
                .any(|o| o.contains("198.51.100.9:443")),
            "{:?}",
            d.observations
        );
        assert!(
            d.observations
                .iter()
                .any(|o| o.contains("repeated-connection-failure")),
            "{:?}",
            d.observations
        );
        assert!(
            d.candidate_explanations.iter().any(|c| {
                c.statement.contains("curl")
                    && c.supporting_evidence.iter().any(|e| e.contains("event"))
            }),
            "failure candidate missing: {:?}",
            d.candidate_explanations
        );
        assert!(
            d.limitations
                .iter()
                .any(|l| l.contains("does not capture packets"))
        );
        assert!(
            d.limitations
                .iter()
                .any(|l| l.contains("4 process(es) could not be inspected"))
        );
        assert!(!d.suggested_checks.is_empty());
        for c in &d.candidate_explanations {
            let l = c.statement.to_lowercase();
            assert!(!l.contains("is caused by") && !l.contains("proves"));
            assert!(["high", "medium", "low"].contains(&c.confidence.as_str()));
        }
        let _ = std::fs::remove_dir_all(&store.dir);
    }

    #[test]
    fn connectivity_resolves_pid_and_flags_unknown_process() {
        let now = 10_000_000i64;
        let store = seeded_store("pid", now);
        let (_, d) = diagnose(&store, Topic::Connectivity, Some("77"), 60, now);
        assert_eq!(d.subject.as_ref().unwrap().pid, 77);

        let (_, d) = diagnose(&store, Topic::Connectivity, Some("no-such-proc"), 60, now);
        assert!(d.subject.is_none());
        assert!(
            d.observations
                .iter()
                .any(|o| o.contains("No process matching")),
            "{:?}",
            d.observations
        );
        assert!(!d.candidate_explanations.is_empty());
        let _ = std::fs::remove_dir_all(&store.dir);
    }

    #[test]
    fn exited_process_resolved_from_event_history() {
        let now = 10_000_000i64;
        let store = seeded_store("exited", now);
        // Append a newer sample where curl is gone; cur
        // still appears in the earlier frames/events.
        store
            .append_frame(&frame(
                now - 1000,
                ProcFrame {
                    pid: 99,
                    start_time_ticks: 990,
                    name: "sshd".into(),
                    sockets: 0,
                    established: 0,
                    connecting: 0,
                    listening: 1,
                    activity: 0,
                    remotes: vec![],
                    connecting_remotes: vec![],
                    remotes_truncated: 0,
                    connecting_remotes_truncated: 0,
                    listeners_truncated: 0,
                    ..Default::default()
                },
            ))
            .unwrap();
        let (_, d) = diagnose(&store, Topic::Connectivity, Some("curl"), 60, now);
        let subj = d.subject.expect("resolved from earlier frame");
        assert_eq!(subj.pid, 77);
        assert!(
            d.observations.iter().any(|o| o.contains("2 connecting")),
            "{:?}",
            d.observations
        );
        assert!(
            d.observations
                .iter()
                .any(|o| o.contains("repeated-connection-failure")),
            "{:?}",
            d.observations
        );
        let _ = std::fs::remove_dir_all(&store.dir);
    }

    #[test]
    fn event_only_process_is_still_resolved() {
        let now = 10_000_000i64;
        let store = Store::at(tmp("eventonly"));
        // No frames for curl at all; only a failure event remains.
        store
            .append_event(&Event {
                ts_ms: now - 2000,
                ts: iso_utc_from_ms(now - 2000),
                kind: "repeated_connection_failure".into(),
                severity: Severity::Attention,
                pid: Some(4242),
                start_time_ticks: None,
                process: Some("ghost".into()),
                title: "ghost has repeated unanswered connection attempts".into(),
                explanation: "x".into(),
                evidence: vec![],
                confidence: "medium".into(),
            })
            .unwrap();
        let (_, d) = diagnose(&store, Topic::Connectivity, Some("ghost"), 60, now);
        let subj = d.subject.expect("resolved from event");
        assert_eq!(subj.pid, 4242);
        assert_eq!(subj.name, "ghost");
        assert!(
            d.observations
                .iter()
                .any(|o| o.contains("does not appear in a stored sample")),
            "{:?}",
            d.observations
        );
        assert!(
            d.candidate_explanations
                .iter()
                .any(|c| c.statement.contains("ghost")),
            "{:?}",
            d.candidate_explanations
        );
        let _ = std::fs::remove_dir_all(&store.dir);
    }

    #[test]
    fn event_only_resolution_prefers_newest_and_matches_identity_for_counts() {
        let now = 10_000_000i64;
        let store = Store::at(tmp("eventnewest"));
        let mut older = Event {
            ts_ms: now - 3000,
            ts: iso_utc_from_ms(now - 3000),
            kind: "process_started_network_activity".into(),
            severity: Severity::Info,
            pid: Some(1111),
            start_time_ticks: Some(10),
            process: Some("ghost".into()),
            title: "old".into(),
            explanation: "x".into(),
            evidence: vec![],
            confidence: "low".into(),
        };
        let mut newer = older.clone();
        older.ts = iso_utc_from_ms(older.ts_ms);
        newer.ts_ms = now - 1000;
        newer.ts = iso_utc_from_ms(newer.ts_ms);
        newer.pid = Some(2222);
        newer.start_time_ticks = Some(20);
        newer.title = "new".into();
        store.append_event(&older).unwrap();
        store.append_event(&newer).unwrap();
        let (_, d) = diagnose(&store, Topic::Connectivity, Some("ghost"), 60, now);
        let subj = d.subject.expect("newest event identity");
        assert_eq!(subj.pid, 2222);
        assert_eq!(subj.start_time_ticks, 20);
        assert!(
            d.observations
                .iter()
                .any(|o| o.contains("but 1 event(s) were recorded")),
            "same-name event for another identity was counted: {:?}",
            d.observations
        );
        let _ = std::fs::remove_dir_all(&store.dir);
    }

    #[test]
    fn recycled_pid_requires_start_time_selector() {
        let now = 10_000_000i64;
        let store = seeded_store("recycled", now);
        let mut newer = curl();
        newer.start_time_ticks = 880;
        newer.name = "curl-new".into();
        newer.sockets = 1;
        newer.connecting = 0;
        newer.activity = 0;
        newer.connecting_remotes.clear();
        store.append_frame(&frame(now - 1000, newer)).unwrap();

        let (_, ambiguous) = diagnose(&store, Topic::Connectivity, Some("77"), 60, now);
        let subject = ambiguous.subject.as_ref().unwrap();
        assert_eq!(subject.name, "curl-new");
        assert_eq!(subject.start_time_ticks, 880);
        assert_eq!(ambiguous.subject_identities.len(), 2);
        assert!(
            ambiguous
                .limitations
                .iter()
                .any(|l| l.contains("PID reuse") && l.contains("77@770")),
            "{:?}",
            ambiguous.limitations
        );
        assert!(
            !ambiguous
                .observations
                .iter()
                .any(|o| o.contains("repeated-connection-failure")),
            "old failure attributed to new incarnation: {:?}",
            ambiguous.observations
        );

        let (_, old) = diagnose(&store, Topic::Connectivity, Some("77@770"), 60, now);
        let subject = old.subject.as_ref().unwrap();
        assert_eq!(subject.name, "curl");
        assert_eq!(subject.start_time_ticks, 770);
        assert!(old.subject_identities.len() == 1);
        assert!(
            old.observations
                .iter()
                .any(|o| o.contains("repeated-connection-failure")),
            "{:?}",
            old.observations
        );

        let (_, missing) = diagnose(&store, Topic::Connectivity, Some("77@999"), 60, now);
        assert!(missing.subject.is_none());
        let _ = std::fs::remove_dir_all(&store.dir);
    }

    #[test]
    fn slow_and_bandwidth_topics_expose_evidence_and_limitations() {
        let now = 10_000_000i64;
        let store = seeded_store("slowbw", now);
        for topic in [Topic::Slow, Topic::Bandwidth] {
            let (_, d) = diagnose(&store, topic, None, 60, now);
            assert!(!d.observations.is_empty(), "{topic:?}");
            assert!(!d.candidate_explanations.is_empty(), "{topic:?}");
            assert!(d.limitations.len() >= 3, "{topic:?}");
            assert!(!d.suggested_checks.is_empty(), "{topic:?}");
            assert!(
                d.observations.iter().any(|o| o.contains("Interface eth0")),
                "{:?}",
                d.observations
            );
        }
        let _ = std::fs::remove_dir_all(&store.dir);
    }

    #[test]
    fn empty_store_is_honest_about_missing_samples() {
        let store = Store::at(tmp("empty"));
        let now = 10_000_000i64;
        let (_loaded, d) = diagnose(&store, Topic::Connectivity, Some("curl"), 60, now);
        // With no stored history the query layer may fall back to one live
        // snapshot; either way the missing process must be reported, not invented.
        assert!(
            d.observations
                .iter()
                .any(|o| o.contains("no visible socket")
                    || o.contains("No process matching")
                    || o.contains("no attributed sockets")),
            "{:?}",
            d.observations
        );
        assert!(
            d.observations.iter().any(|o| o.contains("Only one sample")),
            "{:?}",
            d.observations
        );
        assert!(!d.candidate_explanations.is_empty());
        assert!(!d.limitations.is_empty());
        let _ = std::fs::remove_dir_all(&store.dir);
    }

    #[test]
    fn exited_process_is_not_reported_as_still_connected() {
        let now = 10_000_000i64;
        let store = seeded_store("gone", now);
        let other = ProcFrame {
            pid: 99,
            name: "sshd".into(),
            sockets: 1,
            listening: 1,
            ..Default::default()
        };
        store.append_frame(&frame(now - 1000, other)).unwrap();
        for topic in [Topic::Connectivity, Topic::Slow] {
            let (_, d) = diagnose(&store, topic, Some("curl"), 60, now);
            assert!(
                d.observations
                    .iter()
                    .any(|o| o.contains("not in the latest sample")),
                "{topic:?}: {:?}",
                d.observations
            );
            assert!(
                !d.observations
                    .iter()
                    .any(|o| o.contains("socket(s) in the latest sample")),
                "{topic:?}: {:?}",
                d.observations
            );
        }
        let _ = std::fs::remove_dir_all(&store.dir);
    }

    #[test]
    fn name_selector_prefers_the_failing_process() {
        let now = 10_000_000i64;
        let store = seeded_store("twocurls", now);
        let healthy = ProcFrame {
            pid: 88,
            start_time_ticks: 880,
            name: "curl".into(),
            sockets: 1,
            established: 1,
            ..Default::default()
        };
        // The healthy process is listed first in the newest sample.
        let mut newest = frame(now - 1000, healthy);
        newest.procs.push(curl());
        store.append_frame(&newest).unwrap();
        let (_, d) = diagnose(&store, Topic::Connectivity, Some("curl"), 60, now);
        assert_eq!(d.subject.as_ref().unwrap().pid, 77);
        assert_eq!(d.subject_identities.len(), 2);
        assert!(
            d.limitations.iter().any(|l| l.contains("88@880")),
            "{:?}",
            d.limitations
        );
        let _ = std::fs::remove_dir_all(&store.dir);
    }
}
