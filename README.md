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
![Interface](https://img.shields.io/badge/interface-TUI%20%C2%B7%20GUI%20%C2%B7%20CLI%20%C2%B7%20MCP-purple?style=for-the-badge)

# NetLens

**Read-only network activity for Linux, with a terminal UI and a JSON CLI built for agents.**

No packet capture. No payloads. No configuration changes. Just clear answers about what your machine is connected to.

<br>

```bash
# Prebuilt binary — no Rust needed
curl -fsSL https://raw.githubusercontent.com/Teycir/netlens/main/install.sh | sh

# Or from crates.io (needs Rust 1.89+)
cargo install netlens
```

<br>

[Demo](#️-terminal-preview) · [Install](#install) · [Quick Start](#-quick-start) · [Commands](#-commands) · [Agent Interface](#-agent-interface) · [Privacy](#-privacy-and-safety) · [Report Bug](https://github.com/Teycir/netlens/issues)

</div>

---

## 📑 Table of Contents

- [Overview](#-overview)
- [What Makes NetLens Different](#what-makes-netlens-different)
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

**NetLens** shows which processes on a Linux machine have network sockets, which endpoints they talk to, and how that activity changes over time. It reads `/proc`, plus `/etc/passwd` for user names.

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

### What Makes NetLens Different

Most network tools fall into two camps: packet analyzers (tcpdump, Wireshark) that see payloads but need root and produce floods of data, or dashboards (ntopng, bandwhich) that show traffic but can't tell you *why* something is unusual. NetLens is neither:

- **It answers questions, not just shows traffic.** `netlens diagnose` returns observations, candidate explanations, limitations, and suggested checks — and explicitly refuses to claim a confirmed cause it can't prove. `investigate`, `explain`, `compare`, `timeline`, and `report` turn raw sockets into an incident narrative with evidence attached.
- **It learns what's normal.** Baselines track each process's known destinations, ports, active hours, and socket peaks. Deviations — a new destination, a new listener, a connection burst — become events with evidence, so attention goes to change instead of noise.
- **It is honest about uncertainty.** Sockets shared between processes are marked `ambiguous` with bounded owner candidates, never silently attributed. PID reuse is handled with start-time identity. Missing history and read errors are surfaced as caveats, not hidden.
- **It is built for agents as a first-class citizen.** Every query returns one JSON envelope with a stable `schema_version` and published JSON Schemas, exit codes an agent can branch on, and a full MCP server (`netlens mcp`) exposing the read-only queries over stdio. An AI assistant can ask "what is chrome talking to?" and get a structured, self-describing answer.
- **It enriches without phoning home.** Owner names come from a database *you* download; provider labels (AWS/GCP/Cloudflare/Tor) come from cached public prefix lists; the optional online lookup is off by default, weekly-cached, and touches nothing but the address being looked up. There are no accounts, no telemetry, no API keys.
- **It is safe to leave running.** Pure `/proc` reads — no packet capture, no payloads, no firewall or interface changes, owner-only state files with strict size caps, and a single-writer lock. Queries never mutate state.

---

## ✨ Features

- 🔍 **Live snapshots** — processes, sockets, TCP/UDP IPv4 and IPv6 state from `/proc` and `/proc/net`.
- 🧭 **Attribution confidence** — `attributed`, `unattributed`, or `ambiguous`, with counts and caveats next to results.
- 🕰️ **Bounded history** — optional collector writes compact frames to `history.jsonl` and events to `events.jsonl`.
- ⚡ **Explainable events** — repeated connection failures, traffic spikes, new process activity, behaviour changes. Every event carries its evidence.
- 📈 **Baselines and anomalies** — per-process known destinations, ports, active hours, socket peaks, and deviations such as new destinations, new ports, connection bursts, new listeners, and destination churn. A UDP socket held open on a temporary port counts as a listener, lookups to a local resolver are ignored, and a process that often reaches new destinations is ranked lower for them.
- 🧩 **Investigation and comparison** — `investigate` combines identity, baseline, anomalies, events, limits, and suggested checks for one process. `compare` shows what changed between two adjacent windows. `timeline` reconstructs a bounded incident timeline from stored history.
- 🗣️ **Explanations, traces, and reports** — `explain` gives a plain-language evidence summary for one process, `trace` follows its parent chain across the window, and `report` exports a shareable incident bundle in JSON or Markdown with redaction.
- 🕸️ **Deep attribution and graph** — optional parent PID, UID/user, executable path and fingerprint, network namespace, and container ID. `network-graph` maps relationships including `container` nodes; `process-history` lists first/last seen, destinations, listener counts, and identity changes.
- 🩺 **Evidence-oriented diagnostics** — `diagnose` returns observations, candidate explanations, limitations, and suggested checks. It never claims a confirmed cause.
- 🤖 **Agent-friendly JSON** — one envelope on every query, stable `schema_version`, and published JSON Schemas.
- 🔌 **MCP server** — `netlens mcp` exposes the read-only queries as MCP tools over stdio for AI agents.
- 🖥️ **GNOME widget** — live speeds in the top bar, a graphical report window, and a quick double tap of one Alt key to stop or start it.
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
- Rust 1.89 or newer (edition 2024)

### Install

```bash
# Prebuilt binary from the latest GitHub release (no Rust needed)
curl -fsSL https://raw.githubusercontent.com/Teycir/netlens/main/install.sh | sh

# ...or with the GNOME widget and login autostart:
curl -fsSL https://raw.githubusercontent.com/Teycir/netlens/main/install.sh | sh -s -- --widget
```

The script falls back to `cargo install netlens` (or `--git` from the repository) when no prebuilt binary matches your machine. With a Rust toolchain, `cargo install netlens` installs straight from crates.io.

### Build from source

```bash
git clone https://github.com/Teycir/netlens.git
cd netlens

cargo build --release        # target/release/netlens
cargo test --all-targets     # unit + CLI integration + schema tests
cargo install --path .       # optional: puts `netlens` on your PATH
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

### Top-bar widget and start at login (GNOME)

<img src="docs/assets/widget.png" width="320" alt="NetLens panel under the top bar with live speeds, a graph, connection counts, busiest programs, notices, and the report and stop buttons (demo data)">

```bash
cargo build --release
widget/install.sh            # collector (systemd user service) and widget, both at login
widget/install.sh --remove   # stop both from starting at login
~/.local/bin/netlens-widget --print   # a text summary in a terminal
```

On GNOME 46 the widget is a Shell panel. After installing, restart GNOME Shell (X11: Alt+F2, `r`, Enter) or log in again; the installer switches user extensions on if they are off. Other GNOME versions get a plainer indicator menu, which needs GNOME's AppIndicator extension and has no stop control or report window. The installer needs `python3-gi` and `gir1.2-ayatanaappindicator3-0.1`.

The screenshots use made-up programs in an isolated network namespace; regenerate them with [`docs/demo/screenshots.sh`](docs/demo/screenshots.sh). The owner names come from a small stand-in database.

#### Stop and start

Tap one Alt key twice quickly (less than 0.4 s apart) to stop the widget, and do the same to start it. That means the same key, twice in a row, not both Alt keys pressed together. The "Stop widget" button stops it too. Stopping hides the widget and ends its polling; the collector keeps recording. A stopped widget starts again at your next login.

To see the double tap from any window, `widget/gnome/alt_tap.py` reads X11 raw key events, including those for other keys. It uses only key codes and timing, stores nothing, and prints only when Alt is tapped twice. It does not run on the lock screen. It needs X11: in a Wayland session it exits, and the Stop button is disabled.

#### Report window

![Report overview: totals, speed and socket graphs, sockets by state, and top destinations with their owners (demo data)](docs/assets/report.png)

| Programs | Network |
|---|---|
| ![One timeline per program with open and peak connections (demo data)](docs/assets/programs.png) | ![Listening ports marked as open or local, with Mark as expected buttons, and sockets with destination owners (demo data)](docs/assets/network.png) |
| **Events** | |
| ![Anomalies, the list of behaviour marked as expected with Undo, and recent events (demo data)](docs/assets/events.png) | |

"Open full report" opens a window with four tabs (Overview, Programs, Network, Events) covering the last 10 minutes or hour. Hover a graph to read its values, and use the refresh button for new data. It shows real addresses. The only thing it writes is your list of expected behaviour. It needs `python3-gi-cairo`, `gir1.2-gtk-4.0` and `gir1.2-adw-1`.

#### Alerts

<img src="docs/assets/alert.png" width="512" alt="Desktop notification: dev-server is listening on TCP port 8080, open to the network (demo data)">

The panel raises a desktop notification when a program starts listening on a port open to the network, or an event reaches `attention` severity. Each finding is announced once, and whatever is already listening when alerts first run is recorded without a notification. UDP sockets on temporary ports (32768 and up) are not alerted on. A stopped or screen-locked widget raises nothing until it resumes.

#### Mark as expected

Use the button on a notification, on an open listening port or on an anomaly, or the CLI. Marked findings leave `anomalies` and alerts, are counted (`suppressed_expected`), and stay in history and events. A mark applies to the program name **and** its executable, so a same-named binary elsewhere is still flagged. It does not tell scripts apart when they share an interpreter such as `python3`. Undo it on the report's Events tab or with `expect remove`. `--kind` and `--exe` narrow what `expect remove` takes out.

```bash
netlens expect add kdeconnectd --kind new_listener
netlens expect list
netlens expect remove kdeconnectd
netlens alerts
```

#### Destination owners

The report can show who owns a public address, from a database you download yourself. Get `ip2asn-combined.tsv.gz` from [iptoasn.com](https://iptoasn.com/) and put it in `~/.local/share/netlens/`. Lookups are local.

Destination addresses link to their [bgp.he.net](https://bgp.he.net) page. Provider labels — AWS region and service, GCP region, DigitalOcean city, Cloudflare, Tor exit node — come from public prefix lists cached in `~/.local/share/netlens/providers/`, and the AS number, prefix and RPKI status in enriched results are shown alongside. Well-known listening ports link to the IANA service-names database, IPs inside event evidence get an open button, program cards filter the report to that program, the tiles and socket-state legend jump to the relevant tab, top-destination counts filter to that address, anomaly rows can be explained in a dialog (`netlens explain`), and a header toggle refreshes every 30 seconds. A header toggle can also enrich destinations online through the free [ipctl.io](https://ipctl.io) API (ASN, prefix, company, city, reverse DNS, RPKI). It is off by default, each address is fetched at most once a week, and answers are cached in `~/.local/share/netlens/lookups.json`.

Click a program in the panel to open the report filtered to it.

The widget's actions on the system are the "Start monitoring" button, opening the report window, and saving marks and announced alerts in the NetLens state directory.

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
| `expect` | `add` and `remove` | Mark behaviour as expected, list, undo |
| `alerts` | no | Network-open listeners and `attention` events not marked as expected |
| `status` | no | Monitoring state, totals, interface rates, attribution quality |
| `processes` | no | Ranked by `activity` score, `traffic` (alias), `connections`, `pid`, or `name` |
| `connections` | no | `--process`, `--state`, `--protocol` filters; `--limit` |
| `events` | no | Derived from stored events or replayed from history frames |
| `baselines` | no | Per-process connection baselines from stored history |
| `anomalies` | no | Evidence-backed deviations from per-process baselines in recent samples |
| `investigate` | no | One process: identity, baseline, anomalies, related events, limits, suggested checks |
| `compare` | no | Compare two adjacent windows: A from `--since-a` to `--since-b`, B from `--since-b` to now |
| `timeline` | no | Bounded incident timeline from stored history: observations, new destinations, listener increases, identity changes |
| `explain` | no | Plain-language evidence summary for one process identity |
| `trace` | no | One process identity and its parent chain across the window |
| `report` | only when `--out` is given | Incident report in JSON or Markdown; `--redact` or `--yes` |
| `network-graph` | no | Graph of process, parent, user, executable, namespace, endpoint, and port relationships |
| `process-history` | no | Per-process first/last seen, destinations, listener counts, deep fields, identity changes |
| `export` | only when `--out` is given | JSON or JSONL bundle; bounded frames and events; `--redact` or `--yes` |
| `mcp` | no | MCP server over stdio; exposes the read-only query commands as tools |
| `diagnose` | no | `--topic connectivity|slow|bandwidth`; `--process <name|pid|pid@start_time_ticks>` |
| `monitor` | yes | Collector loop; trims history and events by retention and byte cap |
| `tui` | yes | ratatui interface; pause freezes the view while the heartbeat continues |

All query commands accept `--json` and print **JSON to stdout, diagnostics to stderr**. Usage errors exit with code `2`.

### Bounds

- `--since`: duration suffix (`45s`, `10m`, `2h`, `1d`) or epoch seconds. Default window 600s (`timeline`: 1h), maximum 86,400s (24h); exceeding it is an error.
- `--limit`: default 50, clamped to 1..500 for queries; export allows up to 5,000 frames and 2,000 events.
- `anomalies`: judges every sample from the last 60 s (`--recent-s`), flags a temporary-port UDP socket held for 30 s (`--udp-hold-s`), and lists at most 8 findings of a kind per process.
- `mcp`: a request line is capped at 1 MiB.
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
| `g` / `G` or `Home` / `End` | Top / bottom |
| `Enter` | Process detail |
| `f` | Cycle sort |
| `/` | Filter (Enter apply, Esc cancel) |
| `Esc` | Clear the filter and close process detail |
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

query ── store reads ──▶ status / processes / connections / events / export / diagnose
intel, graph, report ──▶ baselines, anomalies, investigations, graph, traces, reports
mcp ──▶ the same read-only queries as tools over stdio

Queries never write state. Those that show current activity fall back to one live
snapshot when the collector has no fresh one.
```

| Module | Role |
|---|---|
| `collect` | `/proc` and `/proc/net` collectors, socket attribution, PID identity checks |
| `deep` | Accumulates the optional deep attribution fields across history frames |
| `endpoints` | Endpoint helpers shared by baselines, anomalies, comparisons, and graphs |
| `selector` | Process selector parsing and matching (`name`, `pid`, `pid@start_time_ticks`) |
| `logging` | Structured opt-in debug logs with levels, text/JSON, stderr or file |
| `model` | Shared types, units, timestamps, JSON envelope |
| `events` | Streaming heuristic detector; every event carries evidence |
| `store` | Bounded JSONL store, atomic writes, heartbeat, trim logic, crash recovery |
| `monitor` | Collector loop; sole writer to the store |
| `query` | Read-only query layer and redaction |
| `expected` | Expected-behaviour marks (`expected.json`) and the `alerts`/`expect` commands |
| `diagnose` | Evidence-based observations, candidate explanations, limitations |
| `intel` | Baselines, anomalies, `investigate`, `compare`, `explain`, `timeline` |
| `graph` | `network-graph`, `process-history`, `trace` |
| `report` | Incident reports in JSON and Markdown |
| `mcp` | MCP server over stdio |
| `tui` | ratatui + crossterm interface |

The collector is the only writer and holds an advisory `monitor.lock`, so only one collector runs per state directory. Read-only queries never create the state directory.

---

## 🔐 Privacy and Safety

NetLens is intentionally small in what it reads and stores:

- **Never collected:** packet payloads, packet captures, DNS queries, TLS/application data.
- **GNOME widget only:** its Alt listener receives X11 key events while the widget is installed and the screen is unlocked, and keeps none of them. See [`docs/privacy.md`](docs/privacy.md#gnome-widget).
- **Never changed:** firewall, routing, interface, or network configuration.
- **Written to disk:** `monitor` and `tui` store compact history frames, derived events, the latest snapshot, and a heartbeat. Export and report files are written only when you ask (`--out`, or `e` in the TUI), and logs only with `--log-file`.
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

**Version:** v0.13.0 (see the [changelog](CHANGELOG.md))  
**Tests:** 212 passing (191 Rust — 162 unit, 22 CLI integration, 3 expected-behaviour, 4 schema conformance — plus 21 widget)  
**Checks:** `cargo fmt -- --check`, `cargo clippy --all-targets -- -D warnings`, `cargo build --release`

Covered behavior includes PID reuse, ambiguous sockets, stale snapshots, persistence error health, strict storage caps, crash recovery, JSONL redaction, JSON Schema conformance, concurrent collector/query use, retention sweeps, read-only state preservation, baseline/anomaly rules, investigate/compare outputs, deep attribution graph/history, container ID parsing and graph attribution, explain/trace/report outputs and redaction gating, timeline reconstruction, MCP protocol/tool handling, log formatting/filtering, non-UTF-8 process names, processes whose main thread has exited, damaged history bytes, malformed and oversized MCP input, and UDP clients and server shutdown.

Not yet measured: CPU and memory benchmarks, high-process-count stress tests, and 24–72 hour stability runs. Treat v0.13.0 as a release candidate for local use and testing.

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

The latest release, v0.13.0 (2026-12-27), adds one-command install via `install.sh`, prebuilt release binaries, and crates.io publishing. v0.12.0 made the report window interactive: destinations link to bgp.he.net, provider prefix lists label AWS/GCP/Cloudflare/Tor destinations, an opt-in toggle enriches addresses online, anomaly rows can be explained in a dialog, and the report auto-refreshes. v0.11.0 added the GNOME top-bar widget and report window, desktop alerts, marks for expected behaviour and offline destination owners.

See [`CHANGELOG.md`](CHANGELOG.md) for the full history.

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
