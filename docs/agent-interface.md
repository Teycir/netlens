# Agent interface

Every read-only query prints one JSON object (the **envelope**) to stdout when
`--json` is passed. Diagnostics go to stderr. Exit code `0` on success, `2` on
usage/validation errors (e.g. `--since` beyond 24h or an unparseable duration).
Queries never create or modify the state directory.

## JSON Schemas

- Query envelope and per-command `data`: [`schema/netlens.query.v1.schema.json`](schema/netlens.query.v1.schema.json)
- Export bundle (and JSONL frame/event shapes): [`schema/netlens.export.v1.schema.json`](schema/netlens.export.v1.schema.json)
- Incident report bundle: [`schema/netlens.report.v1.schema.json`](schema/netlens.report.v1.schema.json)

All use JSON Schema draft 2020-12. Tests validate live CLI output against them,
including the `export_meta` JSONL record and the `frame` / `event` record
discriminators. State-file read errors appear as `data_source.caveats`.

## MCP server

`netlens mcp` exposes every read-only command as an MCP tool over stdio, with
JSON input schemas and the same envelopes described here. See
[`mcp.md`](mcp.md) for configuration, tool names, and arguments. The MCP server
never writes state and redacts exports by default.

## JSONL export records

JSONL exports start with one `{"record":"export_meta",...}` line validated by
`$defs.exportMeta`. Each later line has string `record` equal to `frame` or
`event` and must match `$defs.jsonlFrame` or `$defs.jsonlEvent`.

## Envelope (`schema_version: "netlens.query.v1"`)

```json
{
  "schema_version": "netlens.query.v1",
  "generated_at": "2026-12-26T18:26:05Z",
  "command": "status",
  "query": { "since_s": 600 },
  "data_source": {
    "kind": "history+live_snapshot",
    "history_window_s": 600,
    "oldest_sample": "2026-12-26T18:16:05Z",
    "newest_sample": "2026-12-26T18:26:05Z",
    "monitor_running": true,
    "caveats": []
  },
  "units": {
    "rates": "bytes_per_second",
    "durations": "seconds",
    "timestamps": "ISO-8601 UTC; internal ts_ms is unix epoch milliseconds",
    "activity": "connection_activity_score (NOT bytes; per-process byte counters are not read)"
  },
  "attribution": {
    "level": "partial",
    "sockets_attributed": 34,
    "sockets_unattributed": 20,
    "sockets_ambiguous": 0,
    "caveats": ["..."]
  },
  "data": { }
}
```

- `data_source.kind`: `history+live_snapshot`, `live_snapshot`, or `none`.
- `data_source.caveats`: reasons to distrust completeness (no history, stale
  heartbeat, history window narrower than requested, etc.).
- `attribution.level`: `full` | `partial` | `none`; `level != "full"` means
  unattributed sockets exist and per-process views are incomplete.

## `status --json` → `data`

- `monitoring_state`: `not_running` | `running` | `paused` | `limited`
- `monitor`: `{ running, pid, started_at, last_heartbeat, heartbeat_age_s, interval_ms, retention_s, history_samples, history_bytes, persistence_failures, last_persistence_error, last_persist_ok }` (`persistence_failures` counts failed writes, `last_persistence_error` is the latest error or null, `last_persist_ok` is the last tick whose data writes, including the heartbeat write, all succeeded or null)
- `rates`: array of per-interface `{ name, rx_bytes_per_s, tx_bytes_per_s }` from the latest two samples
- `totals`: `{ connections_total, established, connecting, ... }` for the latest sample
- `coverage`, `permissions`: probe scope and whether other users' processes were readable (`coverage.netns_scanned` counts distinct network namespaces whose socket tables were read)
- `self_usage`: NetLens' own RSS / CPU usage
- `limits`: `{ max_query_window_s, default_query_window_s, default_limit, max_limit, max_history_bytes, max_remotes_per_process, max_history_frames_read, packet_payloads_collected: false }` (`max_history_bytes` is the cap of each file: `history.jsonl` and `events.jsonl`; collector CLI bounds are interval 250 ms-1 h, retention 1-86400 s, max bytes 1 KiB-1 GiB)
- `privacy`: `{ packet_payloads_collected: false, stores_destination_addresses, export_redaction_available, network_configuration_changes: false, note }`

## `processes --json` → `data`

`--sort-by activity|traffic|connections|pid|name` (`traffic` is an alias for
`activity`), `--limit` clamped to 500, optional `--process` filter.

- `window_s`, `sort_by`: resolved sort key, `truncated`
- `samples_in_window`: number of frames in the window
- `total_processes`: total before limit
- `processes[]`: `{ pid, start_time_ticks, name, latest_activity, peak_activity, latest_sockets, latest_established, latest_connecting, latest_listening, samples_present, samples_in_window, first_seen, last_seen, remote_endpoints, remote_endpoints_truncated, activity_unit }`
  (`start_time_ticks` is `/proc/<pid>/stat` field 22; samples with the same PID but a different start time are kept as separate processes)
- `activity_note`: explains the score is connection activity, not bytes

Remote endpoints in stored history (and so in baselines, anomalies,
comparisons, timelines and graphs) are destinations only. A connection whose
local address and port match a listener in the same network namespace is
treated as accepted, and its client is left out; a running collector keeps
treating it so after the listener closes, and across a collector restart
(from `latest.json`). `/proc` does not record direction, so this is inferred:
a process that connects out from a listened-on port is left out too, and a
connection whose listener closed before the collector ever saw it is recorded
as a destination. NetLens does not guess from port numbers, because that would
let a process hide a destination by choosing its source port. `connections`
still lists every peer and marks accepted rows `accepted: true`.

An unconnected UDP socket on a temporary port (the kernel's
`ip_local_port_range`) is counted in `listening` but is not treated as a
service: it is listed in `transient_udp_endpoints` (cap 16), not `listeners`.
`anomalies` raises `new_listener` for one that appears after a process's first
sample and stays open for `--udp-hold-s`. `compare` and `timeline` leave these
sockets out.

## `connections --json` → `data`

Filters: `--process <pid|name>` (exact, name case-insensitive),
`--state <kernel state>` (exact, case-insensitive: `established`, `syn_sent`,
`listen`, `unconnected`, ...), `--protocol <tcp|tcp6|udp|udp6|raw|...>`, `--limit`
clamped to 500.

- `snapshot_at`, `snapshot_age_s`, `snapshot_stale`
- `process_filter`, `state_filter`, `protocol_filter`, `total_matching`, `truncated`, `note`
- `connections[]`: `{ protocol, state, local, remote, pid, start_time_ticks, process, attribution, attribution_reason, inode, owner_candidates?, owner_candidates_truncated? }` — no payload fields (`start_time_ticks` absent when unattributed/legacy). `owner_candidates[]` has at most 32 observed `{ pid, start_time_ticks?, process }` entries, sorted by PID and start time, and is present only for `ambiguous`. For `ambiguous`, `pid`, `process`, and `start_time_ticks` are absent/null, and the socket is excluded from per-process statistics (including activity scores). `owner_candidates_truncated: true` means more candidates existed than the cap.

## `events --json` → `data`

Filters: `--kind`, `--search`, `--min-severity info|notice|attention` (exact lowercase), `--limit`.

- `window_s`, `derivation`: `stored_events` | `replayed_from_history`, `samples_considered`
- `total_matching`, `truncated`, `events[]`: `{ ts_ms, ts, kind, severity, pid, start_time_ticks, process, title, explanation, evidence[{label,value}], confidence: "high"|"medium"|"low" }` (`start_time_ticks` omitted for system events and legacy records)

Event kinds: `repeated_connection_failure`, `traffic_spike`,
`process_started_network_activity`, `connection_behavior_change`. Every event
includes the evidence entries (`label`, `value`) that produced it and a plain
language explanation. Severity levels are `info`, `notice`, `attention`.
`events_suppressed` counts events beyond the 256-per-sample safety bound.

## `baselines --json` → `data`

Filters: `--process <pid|name|pid@start_time_ticks>` (exact name case-insensitive),
`--min-samples` (default 6, clamped 1..10000), `--limit` clamped to 500.

- `window_s`, `min_baseline_samples`, `samples_in_window`, `total_processes`,
  `processes[]`, `truncated`, `baseline_note`
- `processes[]`: `{ pid, start_time_ticks, name, samples_in_window, earlier_samples_in_window, baseline_ready, first_seen, last_seen, latest_sockets, peak_sockets, latest_activity, peak_activity, known_remote_endpoints, remote_endpoints_truncated, known_ports, known_listen_endpoints, listen_endpoints_truncated, active_hours_utc, active_days_utc }`
  (`known_remote_endpoints` is capped at 32 and sorted; `known_ports`,
  `known_listen_endpoints`, `active_hours_utc`, and `active_days_utc` are
  sorted; `baseline_ready` is
  true when `earlier_samples_in_window >= min_baseline_samples`. `active_days_utc`
  holds UTC weekdays 0=Sunday..6=Saturday. `earlier_samples_in_window`
  excludes the newest frame and is the count anomaly readiness is judged
  against: anomalies evaluate a process only when it has at least
  `min_baseline_samples` earlier samples)

## `anomalies --json` → `data`

Same filters and bounds as `baselines`, plus threshold overrides:
`--churn-min` (default 3, clamped 1..1024), `--burst-min-sockets` (default 4,
clamped 1..1000000), `--burst-factor` (default 2.0, clamped 1.0..1000.0), and
`--burst-min-above-max` (default 2, clamped 0..1000000), `--recent-s` (default
60, clamped 0..86400) and `--udp-hold-s` (default 30, clamped 1..86400). The
effective values are echoed in `data.thresholds`. The newest sample, and every
sample up to `recent_s` seconds before it, is compared with the earlier samples
in the same window for the same `(pid, start_time_ticks)` identity;
`--recent-s 0` judges only the newest. A deviation seen in several samples is
reported once, and `last_seen` is the time of the flagged sample. Evidence
labels starting `latest_` describe that sample. At most 8 findings of a kind
are listed per process, newest first; `total_anomalies` counts the rest and
`truncated` is then true. Processes without at least `min_baseline_samples`
earlier samples are skipped and counted in `processes_below_baseline`.

- `window_s`, `min_baseline_samples`, `thresholds`, `samples_in_window`,
  `evaluated_processes`, `processes_below_baseline`, `total_anomalies`,
  `anomalies[]`, `truncated`, `note`
- `anomalies[]`: `{ kind, severity, confidence, pid, start_time_ticks, process, title, explanation, evidence[{label,value}], first_seen, last_seen, limitations[] }`
- `kind`: `new_destination` | `port_anomaly` | `connection_burst` |
  `new_listener` | `destination_churn`
- `new_listener` fires on a listening-count increase OR on local listen/bind
  endpoints (`addr:port`, capped at 16 per process per frame) not seen in
  baseline samples — so a port swap with an unchanged count is still caught.
  When baseline history predates listener-endpoint collection, the finding
  falls back to count comparison and says so in `limitations`. Evidence may
  include `new_listen_endpoint` items. A temporary-port UDP socket held open
  counts too (see above), with a limitation saying it may be a long-running
  client.
- `severity`: `info` | `notice` | `attention`; `confidence`: `high` | `medium` | `low`.
  Severity and confidence are separate. Confidence is a heuristic
  evidence-strength tier, not a calibrated probability. It combines three signals:
  baseline depth (earlier sample count), deviation magnitude (per-kind
  strength, e.g. burst ratio or baseline set size), and observation
  completeness. Destination-based findings (`new_destination`, `port_anomaly`,
  `destination_churn`) drop to `low` confidence and gain a truncation
  limitation when endpoint observations were capped in the window.
  `new_listener` does the same only when the listener list itself was capped. Every
  finding is a deviation from the local baseline, not proof of malicious
  activity.
- A lookup to a resolver on this host (port 53 on a loopback address) is not a
  destination: it raises no `new_destination`, `port_anomaly`, or churn.
- A process that reached new destinations in at least 3 earlier samples (its
  first sample aside) is expected to do so again. Its `new_destination` findings
  are `info`, its `destination_churn` is `notice`, both have `low` confidence,
  and `baseline_samples_with_new_destinations` gives the count.

Thresholds (defaults shown; override with the flags above): `connection_burst`
requires at least `--burst-min-sockets` sockets, at least
`--burst-min-above-max` above the baseline maximum, and at least `--burst-factor`
times the baseline average. `destination_churn` requires at least `--churn-min`
new destinations in one sample. Port anomalies are
only reported when the baseline already observed destination ports for that
process identity.

## `investigate --process <id> --json` → `data`

Combines identity, baseline, anomalies, related events, limitations, and
suggested checks for one process selector in a single read-only result.

- Query args: `--process` (required; name, numeric PID, or
  `pid@start_time_ticks`), `--since` (default 10m), `--min-samples` (default 6),
  `--limit` (default 50, clamped to 1..500; caps anomalies and events).
- `window_s`, `min_baseline_samples`, `process`, `samples_in_window`
- `subject`: `{ pid, start_time_ticks, name }` for the newest matching identity, else null
- `recorded_identities[]`: all matching identities in the window, sorted by identity
- `baseline`: `ProcessBaseline` row (same shape as `baselines`) or null
- `total_anomalies`, `anomalies[]`, `anomalies_truncated`
- `events_derivation`: `stored_events` | `replayed_from_history` | `none`
- `total_events`, `events[]`, `events_truncated`: events matched by PID and start time
- `limitations[]`: missing baseline, missing events, selector misses, and observation limits
- `suggested_checks[]`: CLI commands for the next step

## `compare --since-a <older> --since-b <recent> --json` → `data`

Compares two adjacent windows. Window A is `[since_a ago, since_b ago)`; window
B is `[since_b ago, now]`. `--since-a` must be greater than `--since-b`.

- `since_a_s`, `since_b_s`, `window_a_start`, `window_a_end`, `window_b_start`,
  `window_b_end`, `samples_a`, `samples_b`, `processes_a`, `processes_b`
- `total_changes`, `changes[]`, `truncated`, `note`
- `changes[]`: `{ pid, start_time_ticks, name, status, new_destinations[],
  new_destinations_truncated, new_ports[], new_ports_truncated,
  observations_incomplete, peak_sockets_a, peak_sockets_b, peak_sockets_delta,
  peak_activity_a, peak_activity_b, peak_activity_delta,
  max_listening_a, max_listening_b, evidence[{label,value}] }`
- `status`: `new` (only in B) | `gone` (only in A) | `changed`
- Changed rows list destinations and ports seen in B but not A, up to 8 endpoints
  and 16 ports; `peak_*_delta` is B minus A. `observations_incomplete` is true
  when either window had truncated endpoint observations for that identity, so
  destination diffs may be unreliable. Differences are local observations,
  not proof of a cause or malicious activity.

When either window holds no stored samples, `changes` is empty and `warning`
explains why (`samples_a` / `samples_b` show which side).

## `timeline --since <window> [--process <id>] --json` → `data`

Reconstructs a bounded incident timeline from stored history. Without
`--process`, entries cover every identity in the window; with `--process`
(name, numeric PID, or `pid@start_time_ticks`), only matching identities.
`--since` defaults to 1h; `--limit` defaults to 50, max 500 entries.

- `window_s`, `process` (selector echo or null), `samples_in_window`,
  `identities_tracked`, `total_entries`, `entries[]`, `truncated`, `note`
- `entries[]`: `{ ts_ms, ts, category, pid, start_time_ticks, process,
  title, detail, evidence[{label,value}], confidence, limitations[] }`
- Categories: `process_observed` (first sample of an identity in the window),
  `process_last_seen` (identity absent from the newest sample),
  `new_destination` (remote endpoint not seen in earlier samples of that
  identity), `listener_increase` (listening socket count rose),
  `identity_change` (deep attribution field changed: ppid, uid, user, exe,
  exe_hash, net_ns, container_id)
- The first sample of each identity seeds endpoint and identity baselines
  without emitting events; only later changes appear. Entries are sorted by
  timestamp, oldest first. Over `limit`, the newest entries are kept;
  `total_entries` reports the uncapped count.
- `confidence` is `high` for direct observations and `low` when endpoint
  observations were truncated (`remotes_truncated` or
  `connecting_remotes_truncated`), meaning destination
  entries may be incomplete or include false positives.
- Entries describe local observations from stored `/proc` metadata samples,
  not packet captures; they are evidence for reconstruction, not proof of
  cause or intent.

## `network-graph --json` → `data`

CLI aliases: `network-graph`, `network_graph`. Query args: `--since`
(default 10m), `--process` (optional selector), `--limit` (default 50, max 500
process identities).

- `window_s`, `samples_in_window`, `total_processes`, `processes_included`,
  `nodes[]`, `edges[]`, `truncated`, `limitations[]`, `note`
- `nodes[]`: `{ id, kind, label, pid, ppid, start_time_ticks, uid, user, exe,
  exe_inode, exe_device, exe_hash, net_ns, container_id }` with nulls where
  unavailable
- Node kinds: `process` | `parent_process` | `user` | `executable` |
  `namespace` | `container` | `endpoint` | `port`
- `edges[]`: `{ source, target, relation, evidence[{label,value}] }`
- Relations: `has_parent`, `runs_as`, `executes`, `in_namespace`,
  `runs_in_container`, `connects_to`, `uses_port`
- `container` nodes carry `container_id`, parsed best-effort from
  `/proc/<pid>/cgroup`; an absent node does not prove host execution
- Caps: 2000 nodes, 4000 edges, 32 endpoints per process; `truncated` marks a cap.
  Parent identity is PID only; parent names resolve from processes in the window.

## `process-history --json` → `data`

CLI aliases: `process-history`, `process_history`. Same args as
`network-graph`.

- `window_s`, `samples_in_window`, `total_processes`, `processes[]`,
  `truncated`, `limitations[]`, `note`
- `processes[]`: `{ pid, start_time_ticks, name, first_seen, last_seen,
  samples_in_window, latest_activity, peak_activity, latest_sockets,
  peak_sockets, latest_listening, max_listening, listening_seen,
  destinations[], destinations_truncated, active_hours_utc[], ppid, uid, user,
  exe, exe_inode, exe_device, exe_hash, net_ns, container_id,
  exe_fingerprint_changed,
  identity_changes[], identity_changes_truncated }`
- `identity_changes[]`: `{ field, from, to, observed_at }`. Tracked fields:
  `name`, `ppid`, `uid`, `user`, `exe`, `exe_inode`, `exe_device`, `exe_hash`,
  `net_ns`, `container_id`. Missing values do not count as changes. Executable fingerprint
  change means inode, device, or hash changed within one identity.
- Destinations cap at 32; identity changes cap at 32; old history frames without
  deep fields still load and show nulls.

## `explain --process <id> --json` → `data`

CLI args: `--process` (required selector: name, numeric PID, or
`pid@start_time_ticks`), `--since` (default 10m), `--min-samples` (default 6),
`--limit`.

Plain-language evidence summary for one process identity, derived from the
`investigate` result. It reports observations, never a confirmed cause.

- `window_s`, `min_baseline_samples`, `process`, `samples_in_window`
- `subject`: `{ pid, start_time_ticks, name }` or null; `recorded_identities[]`
  lists every identity the selector matched
- `summary`: one-paragraph plain-language summary
- `facts[]`: short factual statements (identity, baseline readiness, peaks)
- `findings[]`: `{ source: anomaly|event, kind, severity, confidence,
  observed_at, summary, evidence[{label,value}], limitations[] }`
- `findings_truncated`, `limitations[]`, `suggested_checks[]`

## `trace --process <id> --json` → `data`

CLI args: `--process` (required), `--since` (default 10m), `--depth`
(default 8, clamped to `MAX_TRACE_DEPTH`).

Follows one process identity and its parent chain across stored history frames.

- `window_s`, `samples_in_window`, `process`, `max_depth`
- `subject`: `{ pid, start_time_ticks, name }` or null; `recorded_identities[]`
- `chain[]`: `{ pid, start_time_ticks, name, relation, observed_in_window,
  samples_in_window, first_seen, last_seen, peak_sockets, peak_activity,
  max_listening, destinations[], destinations_truncated, ppid, uid, user, exe,
  exe_hash, net_ns, container_id }` — `relation` is `subject`, `parent`, or `ancestor`;
  unobserved ancestors appear with `observed_in_window: false`
- `edges[]`: `{ child_pid, child_start_time_ticks, parent_pid,
  parent_start_time_ticks, relation: has_parent, evidence[] }`
- `truncated`, `limitations[]`, `note`

Parent links use recorded `ppid` values; PID reuse can confuse them, and the
chain follows parents only — no children, causation, or remote-side state.

## `diagnose --json` → `data`

- `topic`: `connectivity` | `slow` | `bandwidth`
- `subject`: `{ pid, start_time_ticks, name }` when `--process` resolves, else null; `start_time_ticks: 0` denotes untagged legacy evidence
- `subject_identities[]`: on numeric-PID ambiguity after PID reuse, every recorded `{ pid, start_time_ticks, name }` (omitted otherwise)
- `--process`: name, numeric PID, or exact identity `<pid>@<start_time_ticks>`; event evidence is matched by both PID and start time
- `summary`
- `observations[]`: facts computed from the samples/events in the window
- `candidate_explanations[]`: `{ statement, confidence: high|medium|low, supporting_evidence[] }`
  — phrased as possibilities, never a confirmed root cause
- `limitations[]`: what NetLens cannot see (payloads, DNS, latency, remote side, per-process bytes)
- `suggested_checks[]`: commands the operator can run

## `export`

Bounded bundle. Without `--redact`, `--yes` is required; otherwise exit `2`.
With `--redact`, endpoints are mapped to `redacted:<class>` (private, loopback,
link_local, unspecified, multicast, public, hostname_or_unknown). Redaction
covers process endpoints and event titles, explanations, and evidence values.
Endpoint-shaped tokens are redacted regardless of the evidence label, and URLs
with an authority (including query strings, malformed ports, bracketed IPv6,
and userinfo) are redacted as a whole. This is best-effort pattern matching, not
a guarantee of destination anonymity.

- `--format json` — one bundle object, `schema_version: "netlens.export.v1"`
- `--format jsonl` — first line `{"record":"export_meta",...}` then one
  `{"record":"frame",...}` or `{"record":"event",...}` per line
- `--out PATH` writes the file instead of stdout; `--since` defaults to 15m;
  at most 5000 frames and 2000 events.

## `report`

Incident report in JSON or Markdown, `schema_version: "netlens.report.v1"`
(validated by `schema/netlens.report.v1.schema.json`). Not an envelope: the
bundle is the top-level object.

- `--since` (default 10m), `--process` (optional focus), `--format json|markdown|md`
  (default `json`), `--min-samples`, `--limit`
- `--out PATH` writes the file instead of stdout (owner-only permissions)
- Unredacted output contains destination addresses: it requires `--yes`,
  otherwise exit `2`. `--redact` maps endpoints to `redacted:<class>` using the
  same best-effort rules as `export`.
- Bundle fields: `generated_at`, `window_s`, `process`, `redact_destinations`,
  `data_source`, `units`, `attribution`, `summary`, `subject`, `facts[]`,
  `findings[]` (`explain` findings: anomaly/event source, severity,
  confidence, evidence, limitations), `findings_truncated`, `trace` (a
  `trace`-shaped object when `--process` is given, else null), `limitations[]`,
  `suggested_checks[]`.
- Without `--process`, findings are built from window anomalies and events.

## `alerts`

Listeners open to the network and `attention` events not marked as expected.
Not an envelope: the top-level object is `{"alerts": [...], "suppressed_expected": N}`.

- Each alert: `key` (stable dedup key), `kind` (`new_listener`, …), `program`,
  `exe`, `title`, `body`.
- `expect add|remove` writes the expected-behaviour rules that suppress alerts
  and anomaly findings; `expect list` prints them. These are the only commands
  that change state outside `monitor`/`tui`.
