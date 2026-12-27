# Changelog

Each feature release gets a new annotated tag (`vX.Y.Z`), a GitHub release, and an entry in this file. Small fixes use a patch tag.

## v0.13.0 — 2026-12-27

**Added**
- `install.sh` at the repository root installs the prebuilt release binary (or falls back to `cargo install --git`), with `--widget` to set up the GNOME widget too. Tag pushes now produce a GitHub release with a checksummed `x86_64-unknown-linux-gnu` tarball.

## v0.12.0 — 2026-12-27

**Added**
- The report window labels destinations by provider from cached public prefix lists — AWS region and service, GCP region, DigitalOcean city, Cloudflare, and Tor exit nodes (amber) — downloaded into `~/.local/share/netlens/providers/` and refreshed weekly (Tor daily). It also links each public destination to its bgp.he.net page — the address, AS number and prefix each get their own link — with open buttons on socket rows, local addresses and IPs inside event evidence. Well-known listening ports link to the IANA service-names database, program cards filter the report to that program, tiles and socket-state legend entries jump to the relevant tab, and enriched results show RPKI status. A header toggle enriches destinations online through the free ipctl.io API (ASN, prefix, company, city, reverse DNS, RPKI), off by default and cached for a week in `~/.local/share/netlens/lookups.json`. Top-destination counts filter the Network tab to that address, anomaly rows get an Explain button that runs `netlens explain` in a dialog, and a header toggle refreshes the report every 30 seconds.

**Fixed**
- "Open full report" failed when a report window from before an update was still open.
- A damaged owner database left the report window empty.
- With more than 500 sockets, `alerts` could miss a new listener, and the report under-counted sockets and could leave out listening ports.
- "Mark as expected" on a connection-failure alert did not stick when the program had already exited.
- Undo in the report removed the program's rules for other executables too. `expect remove` now takes `--exe`, and `--kind all`.
- `expect add` without `--exe` now fails for a program it has not seen, where it saved a rule that matched nothing.
- A stopped widget could still raise an alert from a check already under way.

## v0.11.0 — 2026-12-27

**Added**
- Desktop alerts from the GNOME panel for new network-open listeners and `attention` events (`netlens alerts`).
- `netlens expect add|list|remove` marks behaviour as expected; `anomalies` reports how many findings that hid (`suppressed_expected`).
- The report window shows destination owners from an optional local ip2asn database, and clicking a program in the panel opens the report filtered to it.
- A GNOME top-bar widget with live speeds and a summary menu, and `widget/install.sh` to start it and the collector at login.
- On the GNOME 46 panel, a "Stop widget" button, and a quick double tap of one Alt key (not both keys together) that stops and starts the widget (X11 only).
- "Open full report" opens a window with charts for speed, sockets, programs, destinations, listening ports and events.
- A temporary-port UDP socket that stays open for `--udp-hold-s` (30 s) raises `new_listener`.
- `connections` rows carry `accepted`, and a restarted collector still knows its accepted connections.

**Security**
- A process whose name is not valid UTF-8 is no longer dropped from attribution, which had hidden it from baselines and anomalies.
- A process whose main thread has exited is attributed through its remaining threads.
- The MCP server survives request lines that are not UTF-8 and caps them at 1 MiB instead of running out of memory.

**Changed**
- `anomalies` judges every sample from the last 60 s, not only the newest (`--recent-s`; `0` restores the old behaviour), and lists at most 8 findings of a kind per process.
- History and event trimming no longer loads the whole file.
- The default per-file cap (`--max-bytes`) is 16 MiB, up from 8 MiB, so an hour of history fits on a busy desktop.
- Lookups to a resolver on this host no longer count as destinations in `anomalies`.
- A process that often reaches new destinations, such as a browser, gets `info` or `notice` findings with `low` confidence for them.
- A process gets at most one `connection_behavior_change` notice per minute; its further changes in that minute are logged as `info`.
- `Cargo.toml` declares `rust-version = "1.89"`, so an older toolchain says why it cannot build.
- MCP results are at most 50,000 bytes: the server lowers `limit` and says so. `netlens_export` takes `limit` (default 50) and returns compact JSON.
- An MCP tool rejects an argument it does not take instead of ignoring it.
- The `netlens` skill gives the right CLI flags for `export` and explains history retention and result size.

**Fixed**
- `timeline` keeps the newest entries when there are more than `limit`; it kept the oldest.
- UDP clients and servers that are shutting down no longer raise anomalies.
- `timeline` and `compare` no longer count temporary-port UDP sockets.

## v0.10.3 — 2026-12-27

**Security**
- Links in the state directory are never followed, and directories owned by another user are refused.
- Process-controlled text is sanitized, and executables are hashed through `/proc/<pid>/exe`.

**Changed**
- The default state directory is tightened to `0700`; an existing `NETLENS_STATE_DIR` keeps its permissions.
- `compare` returns a warning and no changes when either window is empty.
- An over-budget history trim keeps about 75% of the cap.
- The per-sample event limit goes from 8 to 256, with overflow counted in `events_suppressed`.
- JSON schemas list the new `pids_truncated` field. `libc` is now a direct dependency.

**Fixed**
- Per-endpoint failure events are kept.
- `diagnose` process selection, slow-interval detection, new-endpoint evidence, IPv4-mapped address classes and process names ending in `)`.
- Byte-safe history trimming, no error when piping into `head`, and report truncation, limits and unread network namespaces are stated.
- Network-namespace socket tables are read only through a PID whose start time and namespace still match, checked before and after the read. `coverage.netns_scanned` counts only validated namespaces.
- `timeline` marks destination entries `low` confidence when the first sample of an identity was truncated.
- `baseline_ready` now counts earlier samples only, matching the anomaly engine.
- Requesting zero recent history frames returns none.
- History and event readers discard records over 16 MiB without buffering them whole.
- Remote, connecting, and listener truncation are tracked separately (`connecting_remotes_truncated` and `listeners_truncated` are new), and confidence follows the list each finding uses.

**Testing**
- 159 tests passing: 134 unit, 21 CLI integration, 4 schema conformance.
- `cargo fmt -- --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo build --release` pass.

## v0.10.2 — 2026-12-26

**Added**
- Listening-port history: each frame now records bounded local listen/bind endpoints per process (`listeners`, cap 16), flowing through snapshots, `history.jsonl`, `latest.json`, and exports. `baselines` rows gain `known_listen_endpoints` and `listen_endpoints_truncated`.
- `new_listener` anomalies now diff listener endpoints, not just counts — a process swapping listening ports while keeping the same count is still flagged, with `new_listen_endpoint` evidence items. History recorded before this change falls back to count comparison with an explicit limitation.
- Listener endpoints are redacted alongside remote endpoints in `--redact` exports.

**Testing**
- 134 tests passing: 110 unit, 20 CLI integration, 4 schema conformance.
- `cargo fmt -- --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo build --release` pass.

## v0.10.1 — 2026-12-26

**Changed**
- Anomaly `confidence` is no longer flat: it derives from baseline depth (earlier sample count), deviation magnitude (per-kind strength such as burst ratio or baseline set size), and observation completeness. Truncated endpoint observations still cap destination findings at `low`. Findings on thin baselines now report `low` instead of `medium`.

**Testing**
- 132 tests passing: 108 unit, 20 CLI integration, 4 schema conformance.
- `cargo fmt -- --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo build --release` pass.

## v0.10.0 — 2026-12-26

**Added**
- `timeline` command and `netlens_timeline` MCP tool: bounded incident reconstruction from stored history for a process selector or a whole window. Entries cover first/last observations, new destinations, listening-socket increases, and deep-attribution identity changes, each with timestamp, evidence, confidence, and limitations. The first sample of each identity seeds baselines without emitting events; entries are capped by `--limit` (default 50, max 500) with `total_entries` reporting the uncapped count.
- Destination entries drop to `low` confidence with an explicit limitation when endpoint observations were truncated.
- Query schema gains `timeline` / `timelineData` / `timelineEntry` definitions (16 MCP tools total).

**Testing**
- 131 tests passing: 107 unit, 20 CLI integration, 4 schema conformance.
- `cargo fmt -- --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo build --release` pass.

## v0.9.0 — 2026-12-26

**Added**
- Namespace-aware socket collection: proc-net tables are read once per network namespace via `/proc/<pid>/net/*` for every namespace containing a visible process, and socket-inode ownership is keyed by `(inode, netns)` so inodes cannot leak across namespaces. `coverage.netns_scanned` reports how many namespaces were read.
- `baselines` rows gain `earlier_samples_in_window`, the sample count anomaly readiness is judged against.
- `compare` rows gain `observations_incomplete` when either window had truncated endpoint observations.
- Bounded-memory history: frames, recent frames, and events are read with chunked backward line iteration instead of loading whole JSONL files.
- MCP `initialize` negotiates the protocol version against a supported list (`2024-11-05`, `2025-03-26`, `2025-06-18`).

**Fixed**
- `trace` no longer resolves a parent identity that started after the child; temporally implausible parents are reported as unobserved instead of guessed.
- `network-graph` parent nodes no longer report their own PID as `ppid`, and edges referencing nodes removed by truncation are dropped.
- Destination-based anomaly findings (`new_destination`, `port_anomaly`, `destination_churn`) drop to `low` confidence with an explicit truncation limitation when endpoint observations were capped, reducing false-positive risk.

**Testing**
- 128 tests passing: 106 unit, 19 CLI integration, 4 schema conformance.
- `cargo fmt -- --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo build --release` pass.

## v0.8.0 — 2026-12-26

**Added**
- Configurable anomaly thresholds: `anomalies` gains `--churn-min`, `--burst-min-sockets`, `--burst-factor`, and `--burst-min-above-max` (all clamped); the effective values are echoed in `data.thresholds` and printed in human output. `netlens_anomalies` accepts the same settings as `churn_min`, `burst_min_sockets`, `burst_factor`, and `burst_min_above_max`.
- Baseline weekday bucket: `baselines` rows now include `active_days_utc` (UTC weekdays 0=Sunday..6=Saturday) alongside `active_hours_utc`.

**Changed**
- Package version is now 0.8.0.
- `docs/roadmap.md` completes the intelligence layer section; all planned items are now released.

**Testing**
- 125 tests passing: 102 unit, 19 CLI integration, 4 schema conformance.
- `cargo fmt -- --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo build --release` pass.

## v0.7.0 — 2026-12-26

**Added**
- Container awareness: `container_id` parsed best-effort from `/proc/<pid>/cgroup` for Docker, Podman/libpod, containerd, and CRI-O (64-hex path segments and `<runtime>-<id>.scope` units, cgroup v1 and v2).
- `container_id` flows through snapshots, history frames, `process-history` rows, `trace` chain nodes, and `network-graph` process nodes; `container_id` is tracked as an identity change.
- `network-graph` gains a `container` node kind and `runs_in_container` edge for host-to-container attribution, with limitations documenting that absent container nodes do not prove host execution.
- JSON Schema updates: `container_id` on graph/history/trace defs, `container` node kind, `runs_in_container` edge relation.

**Changed**
- Package version is now 0.7.0.
- `docs/roadmap.md` completes the containers and namespaces section.
- `docs/privacy.md` now documents all deep attribution reads including cgroup.

**Testing**
- 122 tests passing: 100 unit, 18 CLI integration, 4 schema conformance.
- `cargo fmt -- --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo build --release` pass.

## v0.6.0 — 2026-12-26

**Added**
- `netlens explain --process <id>`: plain-language evidence summary for one process identity — subject, facts, anomaly/event findings with evidence and confidence, limitations, and suggested checks. Never claims a confirmed cause.
- `netlens trace --process <id>`: follows a process identity and its parent chain across stored history frames, with chain nodes, `has_parent` edges, observed gaps, depth limits, and PID-reuse caveats.
- `netlens report` (alias `incident-report`): incident report in JSON (`netlens.report.v1`) or Markdown, with optional process focus, findings, parent chain, limitations, and suggested checks. Redaction is on by default; unredacted output requires `--yes` (CLI) or `redact=false` + `confirm_unredacted=true` (MCP). `--out` writes an owner-only file.
- MCP tools `netlens_explain`, `netlens_trace`, and `netlens_report`.
- JSON Schemas: `explain`/`trace` added to `netlens.query.v1`; new `netlens.report.v1` schema for report bundles.

**Changed**
- Package version is now 0.6.0.
- `docs/roadmap.md` marks the investigation-exports items complete.

**Testing**
- Tests cover explain/trace/report CLI output, report redaction gating and `--out`, MCP tools, and schema conformance for all three published schemas.
- `cargo fmt -- --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo build --release` pass.

## v0.5.0 — 2026-12-26

**Added**
- Structured opt-in debug logging: global flags `--log-level`, `--log-format`, and `--log-file`, plus `NETLENS_LOG_LEVEL`, `NETLENS_LOG_FORMAT`, and `NETLENS_LOG_FILE`.
- Log levels `off`, `error`, `warn`, `info`, and `debug`; `text` or flat one-object-per-line `json` output; stderr or an owner-only append log file.
- Logging in the CLI, monitor ticks and persistence errors, query loading and read errors, MCP tool calls and protocol errors, and TUI errors and exports.
- `docs/logging.md` with controls, examples, fields, and privacy notes.

**Changed**
- Refactored shared helpers into `selector`, `endpoints`, `deep`, and `model::utc_hour`.
- Split `intel`, `graph`, and `mcp` into focused modules while preserving public paths and JSON output.
- Moved query redaction into `query/redaction.rs` and updated architecture documentation.
- Package version is now 0.5.0.

**Testing**
- 116 tests passing: 96 unit, 17 CLI integration, 3 schema conformance.
- `cargo fmt -- --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo build --release` pass.

## v0.4.0 — 2026-12-26

**Added**
- Optional deep process fields in snapshots and history frames: parent PID, real UID, user name, executable path, executable inode/device, fast FNV-1a executable fingerprint (readable files up to 4 MiB), and network namespace. Older history frames load with these fields set to null.
- `netlens network-graph` (alias `network_graph`): graph nodes and edges for process, parent, user, executable, namespace, remote endpoint, and port relationships, with evidence, limits, and caps.
- `netlens process-history` (alias `process_history`): first/last seen, destinations, listener counts, deep fields, executable fingerprint changes, and observed identity field changes.
- MCP tools `netlens_network_graph` and `netlens_process_history`.
- JSON Schema definitions for graph and process-history query data.

**Changed**
- Package version is now 0.4.0.
- Collector reads optional `/proc` attribution fields and caches executable fingerprints.
- Tests cover deep attribution fields, graph relationships, process history, MCP tools, and schema shapes.

**Testing**
- 113 tests passing: 93 unit, 17 CLI integration, 3 schema conformance.
- `cargo fmt -- --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo build --release` pass.

## v0.3.0 — 2026-12-26

**Added**
- `netlens investigate --process <id>`: one read-only result with resolved subject, recorded identities, baseline, anomalies, related events, limitations, and suggested checks.
- `netlens compare --since-a <older> --since-b <recent>`: compare adjacent history windows and list new, gone, and changed process identities with new destinations, new ports, peak socket/activity deltas, and evidence.
- MCP tools `netlens_investigate` and `netlens_compare` with required-argument schemas.
- JSON Schema definitions for `investigate` and `compare` query data.

**Changed**
- Package version is now 0.3.0.
- `data_source` reports kind `none` with a clearer caveat when a query reads no history and no live snapshot.
- `tests/cli.rs` and `tests/schema.rs` cover the new commands and schema shapes.

**Testing**
- 110 tests passing: 91 unit, 16 CLI integration, 3 schema conformance.
- `cargo fmt -- --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo build --release` pass.

## v0.2.0 — 2026-12-26

**Added**
- `netlens baselines`: per-process baselines from stored history with known remote endpoints, known ports, UTC active hours, socket and activity peaks, sample count, and `baseline_ready`.
- `netlens anomalies`: evidence-backed deviations from baselines. Kinds: `new_destination`, `port_anomaly`, `connection_burst`, `new_listener`, `destination_churn`.
- `netlens mcp`: MCP server over stdio exposing all read-only features as tools, with JSON input schemas, read-only annotations, and redacted export by default.
- JSON Schema definitions for the new `baselines` and `anomalies` query data and tools documentation in `docs/mcp.md`.
- Feature plan in `docs/roadmap.md`.
- README changelog section.

**Changed**
- Package version is now 0.2.0.
- `tests/cli.rs` and `tests/schema.rs` cover the new commands, anomaly rules, schema shapes, and MCP stdio protocol.

**Testing**
- 109 tests passing: 91 unit, 15 CLI integration, 3 schema conformance.
- `cargo fmt -- --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo build --release` pass.

## v0.1.0 — 2026-12-26

**Added**
- Initial public release: read-only Linux network snapshots, bounded history collector, explainable events, evidence-oriented `diagnose`, JSON envelopes, published query/export schemas, privacy-aware export with `--redact`, `monitor`, and `tui`.
- Reliability work: PID reuse protection, ambiguous socket candidates, crash recovery, strict storage caps, persistence health, read-error caveats, owner-only state files, and single-writer lock.
