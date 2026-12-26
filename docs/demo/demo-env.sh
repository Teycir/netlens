#!/usr/bin/env bash
# Throwaway environment for the README animation (docs/demo/demo.tape).
# New user, network and PID namespaces: netlens sees only the demo processes
# below, so no real host data ends up in the recording.
# Requires: cargo build --release, python3, iproute2, util-linux.
set -eu
if [ "${1:-}" != "--inside" ]; then
  exec unshare -Urnmpf --mount-proc --kill-child bash "$0" --inside "$@"
fi
shift

repo=$(cd "$(dirname "$0")/../.." && pwd)
demo=$(mktemp -d /tmp/netlens-demo.XXXXXX)
trap 'rm -rf "$demo"' EXIT

# Documentation-only address ranges (RFC 5737).
ip link set lo up
ip addr add 203.0.113.10/32 dev lo
ip addr add 203.0.113.20/32 dev lo
# A link that swallows packets, so connection attempts stay in SYN_SENT.
ip link add dummy0 type dummy
ip addr add 198.51.100.1/24 dev dummy0
ip link set dummy0 up

for name in api-server web-client sync-agent; do
  ln -s "$(command -v python3)" "$demo/$name"
done

"$demo/api-server" -c '
import socket, time
held = []
servers = [socket.create_server((h, p)) for h, p in
           [("203.0.113.10", 8443), ("203.0.113.20", 5432)]]
for s in servers:
    s.setblocking(False)
while True:
    for s in servers:
        try:
            held.append(s.accept()[0])
        except BlockingIOError:
            pass
    time.sleep(0.05)
' &
sleep 0.5

"$demo/web-client" -c '
import socket, time
held = [socket.create_connection(("203.0.113.10", 8443)) for _ in range(5)]
held += [socket.create_connection(("203.0.113.20", 5432)) for _ in range(2)]
time.sleep(600)
' &

"$demo/sync-agent" -c '
import socket, threading, time
def retry():
    while True:
        try:
            socket.create_connection(("198.51.100.7", 443), timeout=20)
        except OSError:
            time.sleep(0.2)
for _ in range(3):
    threading.Thread(target=retry, daemon=True).start()
time.sleep(600)
' &

export PATH="$repo/target/release:$PATH"
export NETLENS_STATE_DIR="$demo/state"
export PS1='\[\e[1;32m\]$\[\e[0m\] '
cd "$demo"

# Collect a short history first, so events and diagnose have evidence.
netlens monitor --interval-ms 500 >/dev/null 2>&1 &
collector=$!
sleep 6
kill "$collector"
wait "$collector" 2>/dev/null || true

if [ "$#" -gt 0 ]; then "$@"; else bash --norc --noprofile -i; fi
