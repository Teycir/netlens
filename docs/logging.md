# Logging

NetLens has a small built-in logger for debugging. It needs no extra
dependencies and stays quiet unless enabled.

## Controls

All commands accept these global flags:

| Flag | Values | Default | Meaning |
|---|---|---|---|
| `--log-level` | `off`, `error`, `warn`, `info`, `debug` | `warn` | Lowest level to print |
| `--log-format` | `text`, `json` | `text` | One line per record |
| `--log-file` | path | stderr | Append logs to a file instead of stderr |

Environment variables work too. CLI flags take precedence:

- `NETLENS_LOG_LEVEL`
- `NETLENS_LOG_FORMAT`
- `NETLENS_LOG_FILE`

## Examples

```bash
# Debug one query; JSON result stays on stdout, logs go to stderr
netlens --log-level debug status --json > status.json

# Follow collector activity in a file (no terminal screen clutter for TUI)
netlens monitor --log-level debug --log-file /tmp/netlens-debug.log

# Structured logs for jq and log tools
NETLENS_LOG_FORMAT=json NETLENS_LOG_LEVEL=debug netlens events --since 5m 2>&1 >/dev/null | jq .
```

Text format:

```text
2026-12-26T18:30:00.123Z INFO  monitor: collector started interval_ms=2000 retention_s=3600
2026-12-26T18:30:02.456Z DEBUG monitor: tick complete duration_ms=4 sockets=42 processes=18 events=0 shed=false errors=0
```

JSON format is one flat object per line:

```json
{"ts":"2026-12-26T18:30:02.456Z","level":"debug","component":"monitor","message":"tick complete","duration_ms":"4","shed":"false"}
```

## What is logged

- `cli`: command start/stop, duration, full command options at `debug`, and failures.
- `monitor`: tick timing and counts, persistence errors, budget shedding, pause changes.
- `query`: state-directory reads, read failures, live fallback, events derivation, export sizes.
- `mcp`: server start/stop, protocol errors, tool call duration and failures.
- `tui`: initialization, reload failures, and redacted export results.

Logs do not include packet payloads or destination lists. Debug logs include
command arguments, which can contain process selectors and file paths. Protect
log files with owner-only permissions; NetLens creates `--log-file` with mode
`0600`.
