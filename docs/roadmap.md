# NetLens feature plan

NetLens stays a read-only, local evidence tool. It shows what Linux network
activity happened, what supports that finding, and what to inspect next. It does
not capture packets, change network configuration, or embed an LLM.

## Principles

- Keep the collector small, deterministic, and read-only except for its own state files.
- Put historical analysis in a separate intelligence layer that reads stored frames.
- Report deviations, not verdicts. An unusual connection is not proof of malicious activity.
- Keep severity and confidence separate. Use qualitative confidence (`high`, `medium`, `low`) with evidence counts.
- Every finding includes evidence and limitations.
- Stay within `/proc` metadata. No payloads, no packet capture, no DNS capture, no TLS inspection.

## Intelligence layer (released)

- [x] Per-process baselines from history frames: known destinations, known ports, activity hours, socket and activity peaks.
- [x] Baseline readiness flag when enough samples exist. Skip anomaly checks for processes below the threshold.
- [x] Anomaly rules:
  - [x] `new_destination`: endpoint in the latest sample not seen in earlier samples for the same process identity.
  - [x] `port_anomaly`: destination port in the latest sample not seen in earlier samples.
  - [x] `connection_burst`: latest socket count well above the baseline average and maximum.
  - [x] `new_listener`: latest listening count above the baseline maximum.
  - [x] `destination_churn`: at least 3 new destinations in the latest sample.
- [x] Read-only commands: `baselines` and `anomalies`, with JSON envelopes and published schemas.
- [x] MCP stdio server exposing all read-only commands as tools, with redacted export by default.
- [x] `investigate --process <id>`: combine identity, baseline, anomalies, events, and limits in one result.
- [x] `compare --since-a ... --since-b ...`: show what changed between two windows.
- [x] More baseline time buckets and configurable thresholds.

## Deep attribution and graph (released)

- [x] Collect parent PID, UID/user name, executable path, and network namespace from `/proc` (read-only).
- [x] `network-graph` (`network_graph`): process, parent, executable, user, remote endpoint, port, and namespace relationships.
- [x] `process-history` (`process_history`): first seen, last seen, destinations, listeners, and identity changes.
- [x] Executable fingerprint (inode, device, optional FNV-1a hash when readable) to spot binary changes.
- [x] Keep new fields optional so older history files still load.

## Investigation exports and agent access (next)

- [x] `explain`: plain-language evidence summary for one process or finding (v0.6.0).
- [x] `trace`: follow a process identity and its parent chain across the selected window (v0.6.0).
- [x] `investigate`: structured report with evidence, confidence, and limitations (basic process investigation in v0.3.0).
- [x] MCP adapter over the read-only query layer (`netlens mcp`, see [`mcp.md`](mcp.md)). Keep the adapter thin; no model calls inside NetLens.
- [x] Incident report export in JSON and Markdown, with redaction support (v0.6.0).

## Containers and namespaces

- [x] Detect network namespace membership from `/proc/<pid>/ns/net` (v0.4.0 `net_ns` field).
- [x] Map container IDs from cgroups for Docker, Podman, and containerd when readable (v0.7.0).
- [x] Report host-to-container attribution and namespace limits (`container` graph nodes, `container_id` on history/trace rows, best-effort caveats).
- [x] Keep container fields optional and bounded. Document that unprivileged users may not see all namespaces.

## Incident reconstruction (v0.10.0)

- [x] `timeline`: bounded reconstruction of what stored history observed for a process selector or a whole window — first/last observations, new destinations, listener increases, and deep-attribution identity changes, each with evidence, confidence, and limitations.
- [x] MCP tool `netlens_timeline` and `netlens.timeline`-style query schema coverage.

## Detection gaps (v0.11.0)

- [x] `anomalies` judges every sample in a recent window, so a deviation does not vanish when the next sample arrives.
- [x] A temporary-port UDP socket held open is reported as a new listener.
- [x] Accepted connections are remembered across a collector restart.

## Listening-port history (v0.10.2)

- [x] Frames record bounded local listen/bind endpoints per process (`listeners`, cap 16), flowing through snapshots, history, redacted exports, and baselines (`known_listen_endpoints`).
- [x] `new_listener` detects endpoint-level changes, including port swaps that keep the listening count flat; older history without endpoint data falls back to count comparison with a stated limitation.

## Confidence scoring (v0.10.1)

- [x] Anomaly confidence derives from baseline depth (earlier sample count), deviation magnitude (per-kind strength), and observation completeness instead of a flat `medium`. Truncated endpoint observations still cap destination findings at `low`.

## Review hardening (v0.9.0)

- [x] Namespace-aware socket collection: proc-net tables are read once per network namespace via `/proc/<pid>/net/*`; socket-inode ownership is keyed by `(inode, netns)` so inodes cannot leak across namespaces.
- [x] Bounded memory for history and event reads: chunked backward line iteration replaces whole-file loads.
- [x] Trace parent resolution only selects identities that started no later than the child; temporally implausible parents are reported as unobserved.
- [x] Graph edges are filtered to nodes that survive truncation; parent nodes no longer report their own PID as `ppid`.
- [x] Truncation-aware evidence quality: destination-based anomaly findings drop to `low` confidence with an explicit limitation; `compare` rows gain `observations_incomplete`; the network graph notes incomplete endpoint coverage.
- [x] Baseline rows expose `earlier_samples_in_window`, the count anomaly readiness is judged against.
- [x] MCP `initialize` negotiates the protocol version against a supported list instead of echoing any request.

## Review hardening (v0.10.3)

- [x] Namespace table reads revalidate PID start time and namespace before and after reading.
- [x] Timeline and baseline readiness treat incomplete or insufficient baselines consistently.
- [x] History readers cap record size; zero-frame reads return nothing.
- [x] Separate truncation flags for remote, connecting, and listener endpoints.
- [x] History and event trimming read the file in chunks and hold only the records they keep.

## Alerts and widget (v0.11.0)

- [x] Desktop alerts from the widget when a program starts listening on a port open to the network, or an event reaches `attention` severity. One alert per finding, worded as a deviation, not a verdict.
- [x] Mark as expected: record that a program's behaviour is normal so it stops being flagged. Writes only to NetLens state files, and can be listed and undone.
- [x] Destination owners: show the company or country behind an address from an optional offline database, with no network lookups.
- [x] Click a program in the panel to open the report filtered to it.

## Report interactivity (v0.12.0)

- [x] Destinations link to bgp.he.net (address, AS, prefix); provider prefix lists label AWS/GCP/DigitalOcean/Cloudflare destinations and Tor exits offline.
- [x] Opt-in online enrichment via ipctl.io (ASN, prefix, geo, PTR, RPKI), cached weekly; RPKI-invalid shown in amber.
- [x] Internal navigation: program cards filter, tiles and socket-state legend jump to tabs, top-destination counts filter the Network tab, listening ports link to IANA.
- [x] Anomaly rows offer `netlens explain` in a dialog; header toggle auto-refreshes every 30 s.

## Install and distribution (v0.13.0)

- [x] `install.sh` one-command install (prebuilt binary, sha256-verified, cargo fallback, `--widget`).
- [x] Tag-push release workflow attaching `x86_64-unknown-linux-gnu` tarballs; published to crates.io.

## Later

- [ ] OpenTelemetry or Prometheus export after the local JSON contracts are stable.
- [ ] Fleet or multi-machine collection only after single-host performance and stability are measured.
- [ ] Per-program bandwidth. It needs kernel socket statistics beyond `/proc`, and TCP counters would miss UDP traffic such as QUIC, so decide on the `/proc` rule first.

## Not planned

- Full packet capture or payload collection.
- Firewall, blocking, or traffic interception.
- Generic port scanner.
- Full SIEM or complex graphical dashboard.
- Embedded LLM in the collector or daemon.
