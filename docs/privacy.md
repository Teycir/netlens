# Privacy and data handling

## What NetLens reads

- `/proc/<pid>/net/{tcp,tcp6,udp,udp6}` for each distinct network namespace that contains a visible process (equivalent coverage to `/proc/net/*` for the collector's own namespace), `/proc/<pid>/fd` socket inode links, `/proc/net/dev`
- `/proc/<pid>` directory metadata (UID), `/proc/<pid>/comm`, `/proc/<pid>/stat` field 22 (start time) and `/proc/<pid>/fd/*` symlinks (to map socket inodes to PIDs)
- Optional deep attribution reads when permissions allow: `/proc/<pid>/stat` parent PID, `/proc/<pid>/status` UID, `/etc/passwd` login names, `/proc/<pid>/exe` path and bounded executable fingerprint, `/proc/<pid>/ns/net` namespace link, and `/proc/<pid>/cgroup` for a container ID parsed from cgroup paths (Docker, Podman/libpod, containerd, CRI-O)
- `/proc` process listing for PID names and existence checks

It does **not** read packet contents, does not capture traffic, does not query
DNS, and does not inspect TLS or application data.

## What NetLens stores (only when `monitor`/`tui` runs)

Under the state directory (`NETLENS_STATE_DIR` > `$XDG_STATE_HOME/netlens` >
`$HOME/.local/state/netlens`):

- `history.jsonl` — compact frames: timestamp, per-interface byte counters,
  interface rates, per-process connection counts and (bounded) remote endpoints,
  attribution quality counters. No payloads, no command lines, no full
  connection tables beyond bounded remotes (`MAX_REMOTES_PER_PROCESS = 32`)
  and bounded local listen/bind endpoints (`MAX_LISTENERS_PER_PROCESS = 16`).
  Ambiguous shared sockets keep at most `MAX_OWNER_CANDIDATES = 32` candidate
  owners and set `owner_candidates_truncated` when more existed.
- `events.jsonl` — derived heuristic events with their evidence (which may
  include remote endpoints).
- `latest.json` — latest compact snapshot for instant reads.
- `monitor.json` — collector heartbeat: pid, interval, retention, counts.
- `exports/` — redacted bundles written from the TUI (`e`).

History and events are each capped by size (`--max-bytes`, default 16 MiB) and
retention (`--retention-s`, default 3600s). The collector validates explicit
bounds: interval 250 ms-1 h, retention 1-86400 s, max bytes 1 KiB-1 GiB.
The cap is per file, not a combined total for all state files. An over-budget
trim cuts to about three quarters of the cap, so the file is not rewritten on
every sample. The collector
enforces it before every append by trimming older records to make room for the
serialized record, so successful collector operations under the single-writer
model do not exceed the cap. This assumes normal filesystem behavior and no
external edits to state files. Records that alone exceed the cap are skipped
(`limited` is reported when detail is omitted). Age trimming runs on the first
collector tick and at least every 30 seconds of wall time; after a failed
sweep, the next tick retries it. Persistence failures are counted and exposed in
the heartbeat and status; a frame counter increases only after a successful
history write.

## GNOME widget

The optional widget in `widget/` reads `/proc/net/dev` and `/sys/class/net` for
speeds, and gets everything else from read-only `netlens` queries.

On GNOME 46, `widget/gnome/alt_tap.py` detects the double tap of Alt through
XInput 2 raw events. **The process receives every key press and release, and
mouse button presses, whichever window has the focus, including while you type
passwords.** It uses key codes and timestamps only, stores and logs nothing, and
its only output is the word `toggle`. It runs while the extension is enabled,
also when the widget is stopped (it has to hear the next double tap), and is
ended when the screen locks. Remove it with `widget/install.sh --remove` and a
GNOME Shell restart.

Alerts run `netlens alerts`. The panel saves the keys of announced findings
(program name, protocol, port, and for events the remote endpoint) in
`widget-alerts.json` in the state directory, mode `0600`, keeping at most 2000.
Notifications show program names and listening addresses on screen.

`netlens expect add` writes `expected.json` (program name, executable path,
finding kind, time) in the state directory. It is the only query-side command
that writes, and the MCP server cannot call it. Anything running as your user
can edit that file, so check `netlens expect list` if a finding goes missing.

Destination owners come from an optional ip2asn file you place in
`~/.local/share/netlens/`. Lookups are local.

The report window's provider labels come from public prefix lists — Tor exit
addresses, AWS, GCP, DigitalOcean and Cloudflare ranges — downloaded once into
`~/.local/share/netlens/providers/` and refreshed weekly (Tor daily). Only the
list URLs are fetched; nothing about your destinations is sent. A missing or
damaged list simply names nothing.

The report window's optional enrichment is the one feature that contacts the
network per address: when enabled from the header toggle (remembered in
`~/.config/netlens/report.json`), each public destination is requested once
from the free ipctl.io API and the answer cached for a week in
`~/.local/share/netlens/lookups.json`. Only the address being looked up is
sent. It is off by default.

The report window (`widget/gnome/report.py`) runs an unredacted export plus the
connection and anomaly queries. The data stays in that process's memory and is
not written to disk, apart from the optional lookup cache above. Real addresses
are on screen, so take care when sharing your screen or a screenshot.

## Local file protection and single collector

Because history, events, latest snapshots, and export files can contain remote
endpoints, the state directory is created with mode `0700` and state and
export files are created with mode `0600` (owner-only). The default location is
tightened back to `0700`; an existing directory named by `NETLENS_STATE_DIR`
keeps its mode. The collector refuses a directory owned by another user, and
refuses symlinked, hard-linked or foreign-owned files inside it. Control and
bidirectional-override characters in process names, executable paths and other
stored text are replaced with `?`. `--out` export files
are also written `0600`.

`monitor` and `tui` take an advisory lock (`monitor.lock`) in the state
directory. A second collector exits with an error instead of interleaving
writes; read-only query commands remain usable alongside the running collector.
A heartbeat is considered stale immediately if its PID no longer exists, not
only after the timeout window. Heartbeats also carry the collector start time:
a recycled PID with another start time is stale, and future-dated heartbeat
timestamps after a clock rollback are rejected.

## Redaction

`export --redact` (and every TUI export) replaces endpoints with
`redacted:<class>` tokens such as `redacted:private` or `redacted:public` (classes: `loopback`, `unspecified`, `private`, `link_local`, `multicast`, `public`, `hostname_or_unknown`),
including destinations in event titles, explanations, and every evidence value.
Redaction scans endpoint-shaped tokens regardless of the evidence label, so new
event types and prose cannot bypass it. Bare IP addresses are also replaced.
URLs with a host (`scheme://host/path`, `scheme://host:port/path`, bracketed
IPv6, userinfo, query strings, and malformed ports) are replaced as a whole
with `redacted:<class>`. `redact_destinations: true` is recorded in the bundle.
Redaction is best-effort pattern matching, not a complete URL parser, and is
not a guarantee of destination anonymity. Review redacted exports before
sharing them outside your trust boundary.

The redactor classifies the address and drops the port and literal address. A
device's own interface addresses, PIDs, process names, and timestamps remain —
they are not endpoints.

Ambiguous sockets shared by multiple processes are kept out of per-process
statistics. Their connections list `owner_candidates` (bounded) and have no
exclusive `pid`/`process`; coverage reports them separately.

## Unredacted export

`netlens export` without `--redact` refuses unless `--yes` is passed. Intended
for an operator deliberately troubleshooting; treat the output as sensitive
(it contains remote IP addresses, ports, PIDs, and process names).

## Unattributed sockets

The collector records a PID's start time before reading its file descriptors
and checks it again after. If the PID exits or is reused during the scan, all
of that scan's owners are discarded instead of being attributed to the wrong
identity. When unprivileged, processes owned by other users are skipped before their
`/proc/<pid>/fd` is opened and counted in `pids_permission_denied`. Kernel sockets, closed owners,
and skipped sockets are counted as `unattributed` and
their endpoints may still appear in connection listings without a process.
Attribution quality is always reported alongside results (`full` / `partial` / `none`).
