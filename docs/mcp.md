# MCP server

`netlens mcp` runs a Model Context Protocol server over standard input and
output. AI agents can call every read-only NetLens feature without parsing
shell output. Each response is the same JSON envelope used by `--json`, so
caveats, attribution confidence, evidence, and limits stay visible to the agent.

The MCP server never writes state files. It does not start the collector. Run
`netlens monitor` separately when you want stored history for `baselines`,
`anomalies`, `investigate`, `compare`, `network-graph`, `process-history`,
`events`, and `export`.

## Configure an MCP client

Use the absolute path to the built binary. Example for a generic stdio MCP
client:

```json
{
  "mcpServers": {
    "netlens": {
      "command": "/home/you/Repos/netlens/target/release/netlens",
      "args": ["mcp"],
      "env": {
        "NETLENS_STATE_DIR": "/home/you/.local/state/netlens"
      }
    }
  }
}
```

When `NETLENS_STATE_DIR` is omitted, NetLens uses `$XDG_STATE_HOME/netlens` or
`$HOME/.local/state/netlens`. No environment variable is required to read live
`/proc` snapshots.

## Tools

| Tool | Equivalent CLI | Key arguments |
|---|---|---|
| `netlens_status` | `status --json` | `since` |
| `netlens_processes` | `processes --json` | `since`, `sort_by`, `limit` |
| `netlens_connections` | `connections --json` | `process`, `state`, `protocol`, `limit` |
| `netlens_events` | `events --json` | `since`, `kind`, `search`, `min_severity`, `limit` |
| `netlens_diagnose` | `diagnose --json` | `topic`, `process`, `since` |
| `netlens_baselines` | `baselines --json` | `since`, `process`, `min_samples`, `limit` |
| `netlens_anomalies` | `anomalies --json` | `since`, `process`, `min_samples`, `churn_min`, `burst_min_sockets`, `burst_factor`, `burst_min_above_max`, `recent_s`, `udp_hold_s`, `limit` |
| `netlens_investigate` | `investigate --json` | `process` (required), `since`, `min_samples`, `limit` |
| `netlens_compare` | `compare --json` | `since_a` and `since_b` (required; `since_a` greater), `limit` |
| `netlens_timeline` | `timeline --json` | `since` (default 1h), `process`, `limit` |
| `netlens_network_graph` | `network-graph --json` | `since`, `process`, `limit` |
| `netlens_process_history` | `process-history --json` | `since`, `process`, `limit` |
| `netlens_explain` | `explain --json` | `process` (required), `since`, `min_samples`, `limit` |
| `netlens_trace` | `trace --json` | `process` (required), `since`, `depth` |
| `netlens_report` | `report` | `since`, `process`, `format`, `redact`, `confirm_unredacted`, `min_samples`, `limit` |
| `netlens_export` | `export --redact` | `since`, `format`, `redact`, `confirm_unredacted`, `limit` (newest samples and events, default 50) |

All tools are read-only. `process` accepts a name, numeric PID, or
`pid@start_time_ticks`. `since` accepts `45s`, `10m`, `2h`, or `1d`; default is
10m (`timeline`: 1h) and the maximum is 24h. Limits clamp to 1..500. An
argument that a tool does not take is an error, not ignored.

A result is at most 50,000 bytes, so it fits an agent's context. Above that,
the server halves `limit` until it fits and adds a second text block that says
so; the first block is unchanged in shape. A tool with no `limit` returns an
error instead. For a complete export, use `netlens export --redact --out`.

`netlens_export` and `netlens_report` return text, not a file. Redaction is on
by default for both. An unredacted result requires `redact: false` and
`confirm_unredacted: true`. `netlens_report` accepts `format: "json"` (default)
or `"markdown"` and returns the `netlens.report.v1` bundle. Redaction is
best-effort pattern matching, not a guarantee of anonymity.

`monitor` and `tui` are not MCP tools because they write state. Start the
collector yourself when you need history, then let agents query it.

## Protocol support

- Transport: stdio, one JSON-RPC 2.0 message per line.
- A line over 1 MiB (`-32600`) or one that is not UTF-8 (`-32700`) gets an
  error response, and the server keeps serving.
- Methods: `initialize`, `ping`, `tools/list`, `tools/call`.
- Notifications such as `notifications/initialized` produce no response.
- Server: name `netlens`, version from `Cargo.toml`.
- Capabilities: `tools` with `listChanged: false`.

Example call:

```json
{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"netlens_anomalies","arguments":{"since":"15m","min_samples":6}}}
```

Tool errors return a normal result with `isError: true` and a text explanation.
Protocol errors use JSON-RPC error codes (`-32700` parse error, `-32600` invalid
request, `-32601` method not found, `-32602` invalid params).

## Recommended agent flow

1. Call `netlens_status` to check monitoring state, data-source caveats, and attribution quality.
2. Call `netlens_anomalies` or `netlens_events` to find candidate findings. Use `netlens_compare` with `since_a` greater than `since_b` to see what changed between two windows.
3. Call `netlens_processes` and `netlens_connections` to inspect the process and sockets.
4. Call `netlens_investigate` with `process` to get identity, baseline, anomalies, related events, limitations, and suggested checks in one result. Use `netlens_baselines` or `netlens_diagnose` for deeper detail.
5. Call `netlens_timeline` to reconstruct what happened for a process or across a window: first/last observations, new destinations, listener increases, and identity changes, each with evidence and confidence.
6. Call `netlens_network_graph` and `netlens_process_history` to inspect parent, user, executable, namespace, endpoint, port, and identity-change relationships.
7. Call `netlens_explain` for a plain-language evidence summary of one process, or `netlens_trace` to follow its parent chain across the window.
8. Call `netlens_report` for a shareable incident report, or `netlens_export` with redaction when a raw structured bundle is needed.

The principle stays the same: NetLens supplies evidence and limits. The agent
interprets the evidence. Every finding is a deviation from local history, not
proof of malicious activity.
