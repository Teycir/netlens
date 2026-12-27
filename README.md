<!-- donation:eth:start -->
<div align="center">

## Support Development

If this project helps your work, support ongoing maintenance and new features.

**ETH Donation Wallet**  
`0x11282eE5726B3370c8B480e321b3B2aA13686582`

<a href="https://etherscan.io/address/0x11282eE5726B3370c8B480e321b3B2aA13686582">
  <img src="publiceth.svg" alt="Ethereum donation QR code" width="220" />
</a>

_Scan the QR code or copy the wallet address above._

</div>
<!-- donation:eth:end -->

<div align="center">

![License](https://img.shields.io/badge/license-MIT-green?style=for-the-badge)
![Language](https://img.shields.io/badge/language-Rust-orange?style=for-the-badge)
![Platform](https://img.shields.io/badge/platform-Linux-blue?style=for-the-badge)
![Mode](https://img.shields.io/badge/mode-read--only-brightgreen?style=for-the-badge)
![Interface](https://img.shields.io/badge/interface-TUI%20%2B%20CLI-purple?style=for-the-badge)

# NetLens

**Read-only network activity for Linux, with a terminal UI and a JSON CLI built for agents.**

No packet capture. No payloads. No configuration changes. Just clear answers about what your machine is connected to.

<br>

[Demo](#️-terminal-preview) · [Quick Start](#-quick-start) · [Commands](#-commands) · [Agent Interface](#-agent-interface) · [Privacy](#-privacy-and-safety) · [Report Bug](https://github.com/Teycir/netlens/issues)

</div>

---

## 📑 Table of Contents

- [Overview](#-overview)
- [Features](#-features)
- [Terminal Preview](#️-terminal-preview)
- [Quick Start](#-quick-start)
- [Commands](#-commands)
- [Activity Score](#-activity-score-not-bandwidth)
- [TUI Keys](#️-tui-keys)
- [Agent Interface](#-agent-interface)
- [Architecture](#️-architecture)
- [Privacy and Safety](#-privacy-and-safety)
- [Testing and Status](#-testing-and-status)
- [Documentation](#-documentation)
- [Changelog](#-changelog)
- [Contributing](#-contributing)
- [License](#-license)

---

## 🔎 Overview

**NetLens** shows which processes on a Linux machine have network sockets, which endpoints they talk to, and how that activity changes over time. It reads only `/proc` and `/proc/net`.

It is built for two kinds of users:

- **People at a terminal** who want a fast, readable view of current network activity.
- **Automation and AI agents** that need bounded, structured, machine-readable answers with explicit confidence and caveats.

NetLens does not guess. When a socket cannot be attributed to one process, it says so. When history is missing or unreadable, it says so. When a question depends on the remote side, latency, DNS, or payloads, it states that limitation instead of inventing a cause.

### Why NetLens?

| Concern | How NetLens handles it |
|---|---|
| Read-only queries | Queries never create or change state files |
| Process identity | Uses PID plus `/proc/<pid>/stat` start time, so recycled PIDs stay separate |
| Shared sockets | Marked `ambiguous` with bounded `owner_candidates`; excluded from process totals |
| Storage bounds | History and events are capped per file and trimmed before appends |
| Failures | Persistence and read errors are exposed in status, heartbeat, and data-source caveats |
| Privacy | No payloads, no packet capture, no DNS capture, no TLS inspection, no network changes |
| Redaction | `export --redact` replaces endpoints and URLs with `redacted:<class>` (best-effort) |

---

## ✨ Features

- 🔍 **Live snapshots** — processes, sockets, TCP/UDP IPv4 and IPv6 state from `/proc` and `/proc/net`.
- 🧭 **Attribution confidence** — `attributed`, `unattributed`, or `ambiguous`, with counts and caveats next to results.
- 🕰️ **Bounded history** — optional collector writes compact frames to `history.jsonl` and events to `events.jsonl`.
- ⚡ **Explainable events** — repeated connection failures, traffic spikes, new process activity, behaviour changes. Every event carries its evidence.
- 📈 **Baselines and anomalies** — per-process known destinations, ports, active hours, socket peaks, and deviations such as new destinations, new ports, connection bursts, new listeners, and destination churn.
- 🧩 **Investigation and comparison** — `investigate` combines identity, baseline, anomalies, events, limits, and suggested checks for one process. `compare` shows what changed between two adjacent windows. `timeline` reconstructs a bounded incident timeline from stored history.
- 🗣️ **Explanations, traces, and reports** — `explain` gives a plain-language evidence summary for one process, `trace` follows its parent chain across the window, and `report` exports a shareable incident bundle in JSON or Markdown with redaction.
- 🕸️ **Deep attribution and graph** — optional parent PID, UID/user, executable path and fingerprint, network namespace, and container ID. `network-graph` maps relationships including `container` nodes; `process-history` lists first/last seen, destinations, listener counts, and identity changes.
- 🩺 **Evidence-oriented diagnostics** — `diagnose` returns observations, candidate explanations, limitations, and suggested checks. It never claims a confirmed cause.
- 🤖 **Agent-friendly JSON** — one envelope on every query, stable `schema_version`, and published JSON Schemas.
- 🔌 **MCP server** — `netlens mcp` exposes every read-only feature as an MCP tool over stdio for AI agents.
- 🔒 **Privacy first** — no packet payloads, no packet capture, no firewall/routing/interface changes.
- 💾 **Safe persistence** — single-writer lock, owner-only files, atomic writes, crash recovery, strict byte caps.

---

## 🖥️ Terminal Preview

![Terminal demo: NetLens ranks three processes, diagnoses the unanswered connection attempts of sync-agent, then shows them in the TUI](docs/assets/demo.gif)

<sub>Recorded with demo processes in an isolated network namespace, on documentation-only IP addresses. Regenerate it with [`docs/demo/demo.tape`](docs/demo/demo.tape).</sub>

```text
$ netlens processes --sort-by activity
$ netlens connections --process firefox
$ netlens events --since 15m
$ netlens diagnose --topic connectivity --process firefox
```

---

## 🚀 Quick Start

### Requirements

- Linux
- Rust toolchain (edition 2024)

### Build from source

```bash
git clone https://github.com/Teycir/netlens.git
cd netlens

cargo build --release        # target/release/netlens
cargo test --all-targets     # unit + CLI integration + schema tests
```

### Run read-only queries

```bash
# One-shot view from a live /proc snapshot (no state written)
./target/release/netlens status
./target/release/netlens processes --sort-by activity
./target/release/netlens connections --process chrome
./target/release/netlens events --since 15m
./target/release/netlens diagnose --topic connectivity --process chrome
./target/release/netlens investigate --process chrome
./target/release/netlens compare --since-a 2h --since-b 1h
./target/release/netlens network-graph --process chrome
./target/release/netlens process-history --process chrome

# Select an exact process identity after PID reuse
./target/release/netlens diagnose --topic connectivity --process 1234@567890
```

### Start collecting history

```bash
# Writes under $NETLENS_STATE_DIR or ~/.local/state/netlens
./target/release/netlens monitor --interval-ms 2000 --retention-s 3600

# Interactive TUI (collects while open; q to quit)
./target/release/netlens tui

# MCP server over stdio for AI agents (read-only tools)
./target/release/netlens mcp
```

State directory resolution: `NETLENS_STATE_DIR` > `$XDG_STATE_HOME/netlens` > `$HOME/.local/state/netlens`. Files: `history.jsonl`, `events.jsonl`, `latest.json`, `monitor.json` (heartbeat).

### Debug logging

All commands accept global flags `--log-level` (`off|error|warn|info|debug`, default `warn`), `--log-format` (`text|json`), and `--log-file PATH`. Environment variables `NETLENS_LOG_LEVEL`, `NETLENS_LOG_FORMAT`, and `NETLENS_LOG_FILE` do the same; CLI flags win. Logs go to stderr by default, or append to the file with mode `0600`.

```bash
netlens --log-level debug status --json > status.json
netlens monitor --log-level debug --log-file /tmp/netlens-debug.log
NETLENS_LOG_FORMAT=json NETLENS_LOG_LEVEL=debug netlens events --since 5m 2>events.log
```

See [`docs/logging.md`](docs/logging.md) for levels, fields, and privacy notes.

---

## 🧰 Commands

| Command | Writes? | Notes |
|---|---|---|
| `status` | no | Monitoring state, totals, interface rates, attribution quality |
| `processes` | no | Ranked by `activity` score, `traffic` (alias), `connections`, `pid`, or `name` |
| `connections` | no | `--process`, `--state`, `--protocol` filters; `--limit` |
| `events` | no | Derived from stored events or replayed from history frames |
| `baselines` | no | Per-process connection baselines from stored history |
| `anomalies` | no | Evidence-backed deviations from per-process baselines |
| `investigate` | no | One process: identity, baseline, anomalies, related events, limits, suggested checks |
| `compare` | no | Compare two adjacent windows: A from `--since-a` to `--since-b`, B from `--since-b` to now |
| `timeline` | no | Bounded incident timeline from stored history: observations, new destinations, listener increases, identity changes |
| `explain` | no | Plain-language evidence summary for one process identity |
| `trace` | no | One process identity and its parent chain across the window |
| `report` | only when `--out` is given | Incident report in JSON or Markdown; `--redact` or `--yes` |
| `network-graph` | no | Graph of process, parent, user, executable, namespace, endpoint, and port relationships |
| `process-history` | no | Per-process first/last seen, destinations, listener counts, deep fields, identity changes |
| `export` | only when `--out` is given | JSON or JSONL bundle; bounded frames and events; `--redact` or `--yes` |
| `mcp` | no | MCP server over stdio; exposes all read-only queries as tools |
| `diagnose` | no | `--topic connectivity|slow|bandwidth`; `--process <name|pid|pid@start_time_ticks>` |
| `monitor` | yes | Collector loop; trims history and events by retention and byte cap |
| `tui` | yes | ratatui interface; pause freezes the view while the heartbeat continues |

All query commands accept `--json` and print **JSON to stdout, diagnostics to stderr**. Usage errors exit with code `2`.

### Bounds

- `--since`: duration suffix (`45s`, `10m`, `2h`, `1d`) or epoch seconds. Default window 600s, maximum 86,400s (24h); exceeding it is an error.
- `--limit`: default 50, clamped to 1..500 for queries; export allows up to 5,000 frames and 2,000 events.
- `compare`: requires `--since-a` greater than `--since-b` and both within the 24h maximum. Each change lists new destinations, new ports, and peak deltas. If either window is empty, it returns a warning and no changes.
- `network-graph`: caps output at 2000 nodes and 4000 edges, 32 endpoints per process, and uses `--limit` for process identities (default 50, max 500).
- `monitor` defaults: interval 2000 ms, retention 3600s, per-file cap 16 MiB. Valid bounds: interval 250 ms–1 h, retention 1–86400 s, cap 1 KiB–1 GiB.
- History and events are each capped per file. The collector trims older records before appending so successful collector operations under the single-writer model do not exceed the cap. Records larger than the cap are skipped and `limited` is reported. An over-budget trim keeps about 75% of the cap.
- Each sample records at most 256 events; overflow is counted in an `events_suppressed` event.

---

## 📊 Activity Score (Not Bandwidth)

Per-process byte counters are **not read**. Process ranking uses:

```text
activity_score = established * 2 + connecting * 3 + other_non_listening * 1
```

It is labelled as connection activity everywhere it appears. Interface-level `rx_bytes` and `tx_bytes` from `/proc/net/dev` are used for interface rate charts and spike detection only.

---

## ⌨️ TUI Keys

| Key | Action |
|---|---|
| `1`–`4` | Tabs: Overview, Processes, Events, Help |
| `Tab` / `Shift-Tab` | Cycle tabs |
| `j` / `k` or arrows | Move selection |
| `g` / `G` | Top / bottom |
| `Enter` | Process detail |
| `f` | Cycle sort |
| `/` | Filter (Enter apply, Esc cancel) |
| `r` | Reload events |
| `space` / `p` | Pause / resume collection |
| `e` | Export redacted bundle (asks `y`) |
| `?` / `h` | Help tab |
| `q` / `Ctrl-C` | Quit |

---

## 🤖 Agent Interface

Every read-only query with `--json` prints one envelope with `schema_version: "netlens.query.v1"`. Exports use `schema_version: "netlens.export.v1"`.

```json
{
  "schema_version": "netlens.query.v1",
  "generated_at": "2026-12-26T18:26:05Z",
  "command": "status",
  "query": { "since_s": 600 },
  "data_source": {
    "kind": "history+live_snapshot",
    "history_window_s": 600,
    "monitor_running": true,
    "caveats": []
  },
  "units": {
    "activity": "connection_activity_score (NOT bytes; per-process byte counters are not read)"
  },
  "attribution": {
    "level": "partial",
    "sockets_ambiguous": 0,
    "caveats": []
  },
  "data": {}
}
```

Important guarantees for agents:

- `data_source.caveats` lists reasons to distrust completeness: missing history, stale heartbeat, read errors, narrower history window, or limited mode.
- `attribution.level` is `full`, `partial`, `none`, or `unknown`.
- Ambiguous sockets have no exclusive `pid` or `process`; they carry bounded `owner_candidates` and are excluded from process totals.
- `events` include evidence entries and a plain-language explanation. Every explanation is an observation, not a confirmed diagnosis.

Published schemas (JSON Schema draft 2020-12):

- [`docs/schema/netlens.query.v1.schema.json`](docs/schema/netlens.query.v1.schema.json)
- [`docs/schema/netlens.export.v1.schema.json`](docs/schema/netlens.export.v1.schema.json)
- [`docs/schema/netlens.report.v1.schema.json`](docs/schema/netlens.report.v1.schema.json)

See [`docs/agent-interface.md`](docs/agent-interface.md) for every command shape, filter, exit code, and JSONL record rule. For MCP clients, run `netlens mcp`; see [`docs/mcp.md`](docs/mcp.md) for configuration, tool names, arguments, and safety rules.

---

## 🏗️ Architecture

```text
/proc ──collect::snapshot──▶ Snapshot ──MonitorCore::tick──▶ Frame ──store.append──▶ history.jsonl
                                              │
                                              ├── Detector::observe(frame) ──▶ events.jsonl
                                              └── latest.json + monitor.json heartbeat

query layer ── store reads ──▶ status / processes / connections / events / export / diagnose
              (falls back to one live snapshot when no history exists; never writes)
```

| Module | Role |
|---|---|
| `collect` | `/proc` and `/proc/net` collectors, socket attribution, PID identity checks |
| `logging` | Structured opt-in debug logs with levels, text/JSON, stderr or file |
| `model` | Shared types, units, timestamps, JSON envelope |
| `events` | Streaming heuristic detector; every event carries evidence |
| `store` | Bounded JSONL store, atomic writes, heartbeat, trim logic, crash recovery |
| `monitor` | Collector loop; sole writer to the store |
| `query` | Read-only query layer and redaction |
| `diagnose` | Evidence-based observations, candidate explanations, limitations |
| `tui` | ratatui + crossterm interface |

The collector is the only writer and holds an advisory `monitor.lock`, so only one collector runs per state directory. Read-only queries never create the state directory.

---

## 🔐 Privacy and Safety

NetLens is intentionally small in what it reads and stores:

- **Never collected:** packet payloads, packet captures, DNS queries, TLS/application data.
- **Never changed:** firewall, routing, interface, or network configuration.
- **Stored only by `monitor` / `tui`:** compact history frames, derived events, latest snapshot, heartbeat, and redacted exports.
- **Local protection:** the state directory is created with mode `0700`; state and export files are mode `0600`. The collector never follows symlinks or hard links inside it, and refuses to write to a directory owned by another user (so a root collector cannot write into your own state directory; give it a separate `NETLENS_STATE_DIR`).
- **Redaction:** `export --redact` maps endpoints and URLs to `redacted:<class>` (`loopback`, `unspecified`, `private`, `link_local`, `multicast`, `public`, `hostname_or_unknown`). This is best-effort pattern matching, not a guarantee of anonymity. Review exports before sharing them.
- **Unredacted export:** requires `--yes` because it contains remote addresses, ports, PIDs, and process names.

Attribution limits are reported, not hidden:

- Unprivileged users cannot inspect file descriptors of other users' processes. Those sockets appear unattributed.
- Socket tables are read per network namespace through an inspectable process. A namespace holding only other users' processes (some containers) is not listed at all.
- Shared sockets are `ambiguous` and list bounded candidates instead of assigning one owner.
- Remote-side conditions such as server health, ISP state, and latency are not observable.

Read [`docs/privacy.md`](docs/privacy.md) for the full data-handling model.

---

## 🧪 Testing and Status

**Version:** v0.10.3  
**Tests:** 159 passing (134 unit, 21 CLI integration, 4 schema conformance)  
**Checks:** `cargo fmt -- --check`, `cargo clippy --all-targets -- -D warnings`, `cargo build --release`

Covered behavior includes PID reuse, ambiguous sockets, stale snapshots, persistence error health, strict storage caps, crash recovery, JSONL redaction, JSON Schema conformance, concurrent collector/query use, retention sweeps, read-only state preservation, baseline/anomaly rules, investigate/compare outputs, deep attribution graph/history, container ID parsing and graph attribution, explain/trace/report outputs and redaction gating, timeline reconstruction, MCP protocol/tool handling, and log formatting/filtering.

Not yet measured: CPU and memory benchmarks, high-process-count stress tests, and 24–72 hour stability runs. Treat v0.10.3 as a release candidate for local use and testing.

---

## 📚 Documentation

- [`docs/agent-interface.md`](docs/agent-interface.md) — JSON envelope, per-command shapes, exit codes, JSONL rules, and schema links.
- [`docs/privacy.md`](docs/privacy.md) — collected fields, state files, redaction rules, and what is never collected.
- [`docs/architecture.md`](docs/architecture.md) — modules, data flow, heuristics, bounds, and crash recovery.
- [`docs/logging.md`](docs/logging.md) — log levels, formats, flags, environment variables, and privacy.
- [`docs/roadmap.md`](docs/roadmap.md) — staged feature plan: intelligence layer, graph, investigations, and containers.
- [`docs/mcp.md`](docs/mcp.md) — MCP server setup, tool list, arguments, and agent flow.
- [`docs/schema/`](docs/schema/) — JSON Schemas for `netlens.query.v1`, `netlens.export.v1`, and `netlens.report.v1`.

---

## 📜 Changelog

Each feature release gets a new annotated tag (`vX.Y.Z`), a GitHub release, and an entry in this section. Small fixes use a patch tag.

### Unreleased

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

**Added**
- A temporary-port UDP socket that stays open for `--udp-hold-s` (30 s) raises `new_listener`.
- `connections` rows carry `accepted`, and a restarted collector still knows its accepted connections.

**Fixed**
- UDP clients and servers that are shutting down no longer raise anomalies.
- `timeline` and `compare` no longer count temporary-port UDP sockets.

### v0.10.3 — 2026-12-27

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

### v0.10.2 — 2026-12-26

**Added**
- Listening-port history: each frame now records bounded local listen/bind endpoints per process (`listeners`, cap 16), flowing through snapshots, `history.jsonl`, `latest.json`, and exports. `baselines` rows gain `known_listen_endpoints` and `listen_endpoints_truncated`.
- `new_listener` anomalies now diff listener endpoints, not just counts — a process swapping listening ports while keeping the same count is still flagged, with `new_listen_endpoint` evidence items. History recorded before this change falls back to count comparison with an explicit limitation.
- Listener endpoints are redacted alongside remote endpoints in `--redact` exports.

**Testing**
- 134 tests passing: 110 unit, 20 CLI integration, 4 schema conformance.
- `cargo fmt -- --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo build --release` pass.

### v0.10.1 — 2026-12-26

**Changed**
- Anomaly `confidence` is no longer flat: it derives from baseline depth (earlier sample count), deviation magnitude (per-kind strength such as burst ratio or baseline set size), and observation completeness. Truncated endpoint observations still cap destination findings at `low`. Findings on thin baselines now report `low` instead of `medium`.

**Testing**
- 132 tests passing: 108 unit, 20 CLI integration, 4 schema conformance.
- `cargo fmt -- --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo build --release` pass.

### v0.10.0 — 2026-12-26

**Added**
- `timeline` command and `netlens_timeline` MCP tool: bounded incident reconstruction from stored history for a process selector or a whole window. Entries cover first/last observations, new destinations, listening-socket increases, and deep-attribution identity changes, each with timestamp, evidence, confidence, and limitations. The first sample of each identity seeds baselines without emitting events; entries are capped by `--limit` (default 50, max 500) with `total_entries` reporting the uncapped count.
- Destination entries drop to `low` confidence with an explicit limitation when endpoint observations were truncated.
- Query schema gains `timeline` / `timelineData` / `timelineEntry` definitions (16 MCP tools total).

**Testing**
- 131 tests passing: 107 unit, 20 CLI integration, 4 schema conformance.
- `cargo fmt -- --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo build --release` pass.

### v0.9.0 — 2026-12-26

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

### v0.8.0 — 2026-12-26

**Added**
- Configurable anomaly thresholds: `anomalies` gains `--churn-min`, `--burst-min-sockets`, `--burst-factor`, and `--burst-min-above-max` (all clamped); the effective values are echoed in `data.thresholds` and printed in human output. `netlens_anomalies` accepts the same settings as `churn_min`, `burst_min_sockets`, `burst_factor`, and `burst_min_above_max`.
- Baseline weekday bucket: `baselines` rows now include `active_days_utc` (UTC weekdays 0=Sunday..6=Saturday) alongside `active_hours_utc`.

**Changed**
- Package version is now 0.8.0.
- `docs/roadmap.md` completes the intelligence layer section; all planned items are now released.

**Testing**
- 125 tests passing: 102 unit, 19 CLI integration, 4 schema conformance.
- `cargo fmt -- --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo build --release` pass.

### v0.7.0 — 2026-12-26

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

### v0.6.0 — 2026-12-26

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

### v0.5.0 — 2026-12-26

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

### v0.4.0 — 2026-12-26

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

### v0.3.0 — 2026-12-26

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

### v0.2.0 — 2026-12-26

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

### v0.1.0 — 2026-12-26

**Added**
- Initial public release: read-only Linux network snapshots, bounded history collector, explainable events, evidence-oriented `diagnose`, JSON envelopes, published query/export schemas, privacy-aware export with `--redact`, `monitor`, and `tui`.
- Reliability work: PID reuse protection, ambiguous socket candidates, crash recovery, strict storage caps, persistence health, read-error caveats, owner-only state files, and single-writer lock.

---

## 💼 Contributing

Contributions are welcome. Open an issue or submit a pull request on GitHub.

Useful areas:

- Linux integration testing across distributions and namespaces
- CPU and memory benchmarks and long-running stability tests
- Attribution coverage for unprivileged users
- Documentation and agent integration examples

Please keep NetLens read-only except `monitor` and `tui`, and keep the public JSON contracts compatible.

---

## 📜 License

MIT License. See [`LICENSE`](LICENSE) for details.

---

## 🔗 Links

- **Repository:** [github.com/Teycir/netlens](https://github.com/Teycir/netlens)
- **Issues:** [github.com/Teycir/netlens/issues](https://github.com/Teycir/netlens/issues)
- **Author:** [teycirbensoltane.tn](https://teycirbensoltane.tn)

---

<div align="center">

**Built with Rust and care by [Teycir Ben Soltane](https://teycirbensoltane.tn)**

</div>
