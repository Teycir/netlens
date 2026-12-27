# Architecture

```
src/
  main.rs              clap CLI: status, processes, connections, events, baselines, anomalies,
                       investigate, compare, network-graph, process-history, explain, trace,
                       report, export, diagnose, mcp, monitor, tui
  lib.rs               module wiring
  logging.rs           opt-in structured logger: levels, text/JSON, stderr or file, log_event!
  model.rs             shared types: Frame, Snapshot, Connection, IfaceSample, ProcSample, Event,
                       Envelope, timestamp/byte formatting, severity, sort modes
  selector.rs          shared process selector parsing and matching (name, PID, pid@start_time)
  endpoints.rs         shared remote endpoint iteration and port extraction
  deep.rs              shared DeepAttribution accumulator and merge for deep /proc fields
  collect.rs           /proc collectors: interfaces, sockets+inodes, FD->PID attribution, live Snapshot
  events.rs            streaming Detector: repeated failures, traffic spikes, new process activity,
                       behaviour changes; every event carries evidence
  store.rs             JSONL store in the state dir: append, chunked backward reads, trimming, heartbeat,
                       monitor info
  monitor.rs           MonitorCore: one tick = collect -> detector -> append frame/events -> trim ->
                       heartbeat
  expected.rs          marks for expected behaviour (writes expected.json) and alerts
  query.rs             read-only query layer facade: status/processes/connections/events data,
                       export; re-exports redaction
  query/redaction.rs   best-effort endpoint/URL/frame/event redaction
  diagnose.rs          evidence-based observations + candidate explanations + limitations per topic
  intel.rs             read-only intelligence facade; re-exports baseline/anomaly/investigate/compare/timeline/explain
  intel/baseline.rs    per-process baselines from stored frames
  intel/anomaly.rs     deviations from earlier samples for the same process identity
  intel/investigate.rs combined single-process report
  intel/compare.rs     differences between two adjacent windows
  intel/timeline.rs    bounded incident timeline reconstructed from stored frames
  intel/explain.rs     plain-language evidence summary for one process identity
  intel/tests.rs       intelligence-layer unit tests
  graph.rs             read-only graph facade; re-exports network/history/trace views
  graph/network.rs     bounded relationship graph from stored frames
  graph/history.rs     per-process history, deep fields, and identity changes
  graph/trace.rs       parent-chain trace across stored frames
  report.rs            incident report bundle (JSON/Markdown) with best-effort redaction
  mcp.rs               MCP stdio server protocol, dispatch, and tests
  mcp/schema.rs        MCP tool definitions and JSON input schemas
  mcp/call.rs          MCP argument validation and dispatch into read-only layers
  tui.rs               ratatui 0.30 + crossterm 0.29 interface
```

## Data flow

```
/proc ──collect::snapshot──▶ Snapshot ──MonitorCore::tick──▶ Frame ──store.append──▶ history.jsonl
                                              │
                                              ├── Detector::observe(frame) ──▶ events.jsonl
                                              └── latest.json + monitor.json heartbeat

query layer ── store.read_frames(since) / read_events() ──▶ status/processes/connections/events/export/diagnose
              (falls back to one live snapshot when no history exists; never writes)
```

The collector is the sole writer and holds an advisory `monitor.lock` so only
one collector may run per state directory; Query commands read JSONL files and, when no
stored frame falls in the requested window, use a single live `/proc` snapshot
and say so in `data_source` (`live_snapshot`) with caveats. They never create
the state directory.

## Heuristics

- **Repeated connection failures**: a process's `connecting` count stays >0 for
  at least 3 samples (gap tolerance 15s); severity rises with streak.
- **Traffic spike**: per-interface rate exceeds 3x a running EMA baseline
  (at least 4 samples) and a 200 KiB/s floor, with a 30s cooldown. Loopback
  (`lo`) is excluded from spike and diagnostics rate summaries to avoid
  double-counting host-local copies.
- **Process activity**: a process first appears with non-listening sockets
  after a baseline frame exists.
- **Behaviour change**: established-connection delta >= 3, or >= 3 new remote
  endpoints in one sample.
- A connecting streak tolerates a gap of 2.5 sample intervals (at least 15s).
- Max 256 events per frame, most severe first; any overflow is counted in an
  `events_suppressed` event. Detection is heuristic and states it.

## Intelligence layer

The `intel` module reads history frames like other queries and never writes.
`baselines` summarizes known remote endpoints, destination ports, UTC active
hours and weekdays, and socket/activity peaks per `(pid, start_time_ticks)`
identity. `anomalies` compares each recent sample (`--recent-s`, default 60)
with the samples before it in the same window: new destination, new destination port, connection burst, new
listener, and destination churn. `new_listener` also diffs bounded local
listen/bind endpoints per frame (`listeners`, cap 16) so port swaps with an
unchanged count are caught; baselines expose `known_listen_endpoints`. Rule
thresholds are tunable per query via
`AnomalyThresholds` (`--churn-min`, `--burst-*` flags; clamped). Processes with
fewer earlier samples than `--min-samples` are skipped. Findings carry evidence,
qualitative confidence, severity, and limitations. See `docs/roadmap.md` for
the staged plan for deeper attribution, graph views, investigations, and
container awareness.

`explain` condenses an `investigate` result into a plain-language summary with
facts, findings, limitations, and suggested checks. `trace` follows recorded
`ppid` links from a process identity up its parent chain across stored frames,
marking ancestors that were not observed in the window. `report` assembles an
incident bundle (`netlens.report.v1`) in JSON or Markdown from explain findings,
an optional trace, window anomalies and events; redaction reuses the query
redaction helpers and unredacted output requires explicit confirmation.

## Deep attribution and graph

Snapshots and history frames carry optional deep fields when `/proc` permissions
allow: parent PID from `/proc/<pid>/stat`, real UID and login name from
`/proc/<pid>/status` plus `/etc/passwd`, executable path from
`/proc/<pid>/exe` (bounded to 512 characters), executable inode and device, an
FNV-1a fingerprint of readable executables up to 4 MiB (cached in process), the
network namespace link from `/proc/<pid>/ns/net`, and a container ID parsed
from `/proc/<pid>/cgroup` (64-hex segment or `<runtime>-<id>.scope` unit for
Docker, Podman/libpod, containerd, and CRI-O). Fields use `serde`
defaults and are omitted when `None`, so older history files still load.
`network-graph` maps process, parent, user, executable, namespace, container,
remote endpoint, and port nodes with evidence-bearing edges (`runs_in_container`
links a process to its parsed container ID), bounded to 2000 nodes,
4000 edges, and 32 endpoints per process. `process-history` summarizes one row
per `(pid, start_time_ticks)` identity with first/last seen, destinations,
listener counts, deep fields, and changes in name, parent, user, executable,
fingerprint, namespace, or container ID. Parent identity is PID only, so PID reuse can
confuse parent links; executable hashes are fast fingerprints, not
cryptographic signatures.

## Attribution limits

`/proc/<pid>/fd` is only readable for processes owned by the current user.
When unprivileged, other-UID PIDs are skipped via `/proc/<pid>` UID metadata and
counted with unreadable PIDs (`pids_permission_denied`); root attempts all. Duplicate FDs within one process do
not create ambiguity. Sockets whose inode appears in multiple processes are
`ambiguous` and carry `owner_candidates[]` with at most 32 observed owners
(sorted by PID and start time). Ambiguous sockets have no exclusive `pid` or
`process`, are excluded from per-process statistics and activity scores, and
`owner_candidates_truncated` marks a longer list; unmatched sockets are
`unattributed`. Process identity is
`(pid, start_time_ticks)` from `/proc/<pid>/stat` field 22, so a recycled PID is
not merged with its predecessor. Process-bearing events and attributed
connections carry the same start time; `diagnose --process <pid>@<ticks>`
selects one identity and values without a matching start time are not attributed.
The collector reads a PID's start time before scanning its fds and verifies it
afterwards; a PID reused during the scan contributes no owners. These counts and caveats accompany every result.

Socket tables are read per network namespace: the fd scan records each
visible PID's `/proc/<pid>/ns/net` inode, and the four proc-net tables are
read once per distinct namespace through `/proc/<pid>/net/*` of a
representative PID. Socket-inode ownership is keyed by
`(inode, netns)`, so identical inode numbers in different namespaces cannot
misattribute. Namespaces whose processes are all invisible (other users'
processes when unprivileged) are not covered; `coverage.netns_scanned`
reports how many namespaces were read.

- **Network namespaces**: socket tables are covered for every namespace that
  contains at least one fd-visible process; namespaces populated only by
  processes the collector cannot inspect remain unread, and their sockets
  are absent rather than unattributed.

## GNOME widget

`widget/` is a client of the CLI and is not part of the Rust crate.

- `gnome/extension.js`: the GNOME 46 top-bar panel. Speeds come from `/proc/net/dev` every 2 s, the rest from `netlens` queries every 10 s. Stopping it removes both timers.
- `gnome/alt_tap.py`: a child process of the panel that prints `toggle` on a double tap of Alt, and exits when its pipe closes.
- `gnome/report.py`: the GTK 4 report window, loaded from `export`, `connections` and `anomalies`.
- `netlens_widget.py`: the indicator menu for other GNOME versions, and `--print`.
- `install.sh`, `netlens.service`: start the collector and widget at login.

## Logging

The `logging` module is a dependency-free structured logger. It supports
`off`, `error`, `warn`, `info`, and `debug` levels, `text` and one-object-per-line
`json` formats, and stderr or an owner-only append file. Global CLI flags
`--log-level`, `--log-format`, and `--log-file` override `NETLENS_LOG_LEVEL`,
`NETLENS_LOG_FORMAT`, and `NETLENS_LOG_FILE`. The default level is `warn`.
Records carry a UTC millisecond timestamp, level, component, message, and
fields. CLI, monitor, query loading, MCP tool calls, and TUI errors emit logs;
fields are evaluated only when the level is enabled. Logs contain no packet
payloads or destination lists, but debug command options can include process
selectors and paths. See `docs/logging.md`.

## Bounds and safety

- Query window capped at 24h; results limited (default 50, max 500; export
  frames 5000, events 2000). History reads capped at 20 000 frames.
- History and events bounded per file by byte cap and retention. Budgets are
  enforced before each append (space is trimmed first for the serialized record),
  so successful collector operations under the single-writer model do not
  exceed the cap. An over-budget trim keeps about three quarters of it (assuming normal filesystem behavior and no external edits to
  state files). Oversized records are skipped and `limited` is reported.
  Metadata errors other than `NotFound` are recorded as persistence failures.
  `last_persist_ok` advances only after the heartbeat write succeeds, and the
  retention sweep timestamp advances only after both trims succeed.
- Ambiguous owner candidates per socket: 32 (`owner_candidates_truncated`).
- Collector persistence failures are counted and exposed in heartbeat/status;
  `persisted_ticks` advances only after a successful history write.
- Redaction is best-effort pattern matching, not a guarantee of anonymity.
- No packet capture, no payload fields in any type (`has_payload: false`),
  no writes outside the state dir, no network configuration or firewall calls.
- TUI pause stops collection and freezes the view while the heartbeat stays fresh.
- Crash recovery: a partial last JSONL line is skipped by readers, and the next
  collector append terminates it with a newline first so new records stay
  readable. State-file read errors are propagated: queries add a
  `data_source` caveat, the collector records persistence errors, and the TUI
  shows a message. Failed atomic writes remove their temp file on both write
  and rename errors. Published JSON Schemas live in `docs/schema/` and tests
  validate the export meta line and JSONL record discriminators.
