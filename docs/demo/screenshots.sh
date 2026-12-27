#!/usr/bin/env bash
# README screenshots of the GNOME panel and report window, from demo data only.
# Everything runs in new user, network, mount and PID namespaces: a hidden X
# server and GNOME Shell, demo programs, and "remote" hosts in a second network
# namespace. Nothing leaves the machine and no host process is visible.
# Requires: cargo build --release, python3, iproute2, util-linux, Xvfb,
# gnome-shell 46, xdotool, ImageMagick.
# Usage: bash docs/demo/screenshots.sh [output-dir]   (default: docs/assets)
set -u
self="$(readlink -f "$0")"
repo="$(cd "$(dirname "$self")/../.." && pwd)"

case "${1:-}" in
--setup)
    shift
    ip link set lo up
    # Named like a real adapter so the panel and report count its traffic.
    iface=$(for d in /sys/class/net/*/device; do basename "$(dirname "$d")"; done | head -n 1)
    unshare -n sleep infinity & peer=$!
    sleep 0.5
    ip link add "$iface" type veth peer name peer0
    ip link set peer0 netns "$peer"
    ip addr add 192.168.50.2/24 dev "$iface"
    ip link set "$iface" up
    ip route add default via 192.168.50.1
    nsenter -t "$peer" -n sh -c 'ip link set lo up; ip addr add 192.168.50.1/24 dev peer0
        ip link set peer0 up
        for a in 1.1.1.1 8.8.8.8 140.82.112.3; do ip addr add $a/32 dev lo; done'
    # The "remote" side: each request line asks for that many bytes back.
    nsenter -t "$peer" -n python3 -c '
import socket, threading
def serve(c):
    try:
        for line in c.makefile("rb"):
            c.sendall(bytes(int(line)))
    except (OSError, ValueError):
        pass
s = socket.create_server(("0.0.0.0", 443), backlog=64)
while True:
    threading.Thread(target=serve, args=(s.accept()[0],), daemon=True).start()
' &
    sleep 0.5
    # An unprivileged identity for the demo, so dbus and GNOME behave normally.
    exec unshare -U --map-user=1000 --map-group=1000 bash "$self" --session "$@"
    ;;
--session) shift ;;
*)
    out="$(mkdir -p "${1:-$repo/docs/assets}" && cd "${1:-$repo/docs/assets}" && pwd)"
    exec unshare -Urnmpf --mount-proc --kill-child bash "$self" --setup "$out"
    ;;
esac

out="$1"
t=$(mktemp -d /tmp/netlens-shots.XXXXXX)
mkdir -p "$t/.local/bin" "$t/share/gnome-shell/extensions" "$t/share/netlens" "$t/config" "$t/state" "$t/run" "$t/bin"
chmod 700 "$t/run"
ln -s "$repo/target/release/netlens" "$t/.local/bin/netlens"
ln -s "$repo/widget/gnome" "$t/share/gnome-shell/extensions/netlens@teycir"
export HOME="$t" XDG_DATA_HOME="$t/share" XDG_CONFIG_HOME="$t/config" XDG_STATE_HOME="$t/xstate"
export XDG_RUNTIME_DIR="$t/run" NETLENS_STATE_DIR="$t/state" GSETTINGS_BACKEND=keyfile
export XDG_SESSION_TYPE=x11 GDK_BACKEND=x11 PYTHONDONTWRITEBYTECODE=1
# A private, empty system bus: GNOME needs one, and the host's network names
# must not reach the screenshots.
export DBUS_SYSTEM_BUS_ADDRESS="unix:path=$t/system-bus"
dbus-daemon --session --address="$DBUS_SYSTEM_BUS_ADDRESS" --fork
unset WAYLAND_DISPLAY DBUS_SESSION_BUS_ADDRESS
printf '%s\t%s\t%s\t%s\t%s\n' \
    1.1.1.0 1.1.1.255 13335 US CLOUDFLARENET \
    8.8.8.0 8.8.8.255 15169 US GOOGLE \
    9.9.9.0 9.9.9.255 19281 CH QUAD9 \
    140.82.112.0 140.82.127.255 36459 US GITHUB >"$t/share/netlens/ip2asn-combined.tsv"

for name in web-client api-server backup-job sync-agent dev-server; do
    ln -s "$(command -v python3)" "$t/bin/$name"
done
cat >"$t/client.py" <<'PY'
import math, os, random, socket, sys, time
host, count, size = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
def connect(h):
    return socket.create_connection((h, 443), timeout=10)
held = [connect(host) for _ in range(count)]
step = 0
while True:
    step += 1
    want = int(size * (1.2 + math.sin(step / 5)) * random.uniform(0.5, 1.5)) + 100
    held[0].sendall(f"{want}\n".encode())
    left = want
    while left > 0:
        left -= len(held[0].recv(min(left, 65536)))
    # web-client later opens more connections, including to a new host.
    if len(sys.argv) > 4 and os.path.exists(sys.argv[4]) and len(held) == count:
        held += [connect("140.82.112.3") for _ in range(9)]
    time.sleep(1)
PY
"$t/bin/web-client" "$t/client.py" 1.1.1.1 5 90000 "$t/burst" &
"$t/bin/backup-job" "$t/client.py" 8.8.8.8 2 30000 &
"$t/bin/api-server" -c 'import socket,time
s=[socket.create_server(a) for a in (("0.0.0.0",8443),("127.0.0.1",5432))]
time.sleep(900)' &
"$t/bin/sync-agent" -c 'import os,socket,sys,threading,time
def retry():
    while True:
        try: socket.create_connection(("9.9.9.9",853), timeout=60)
        except OSError: time.sleep(0.2)
while not os.path.exists(sys.argv[1]): time.sleep(0.5)
for _ in range(3): threading.Thread(target=retry, daemon=True).start()
time.sleep(900)' "$t/retry" &

"$t/.local/bin/netlens" monitor --log-level warn >"$t/mon.log" 2>&1 &
Xvfb -displayfd 3 -screen 0 1600x1200x24 -nolisten tcp 3>"$t/display" >"$t/xvfb.log" 2>&1 &
for _ in $(seq 50); do [ -s "$t/display" ] && break; sleep 0.2; done
[ -s "$t/display" ] || { echo "Xvfb did not start: $t/xvfb.log" >&2; exit 1; }
export DISPLAY=":$(cat "$t/display")"
sleep 40

cat >"$t/gui.sh" <<'EOF'
gsettings set org.gnome.shell disable-user-extensions false
gsettings set org.gnome.shell enabled-extensions "['netlens@teycir']"
gsettings set org.gnome.shell welcome-dialog-last-shown-version '999'
gsettings set org.gnome.desktop.background picture-options 'none'
gsettings set org.gnome.desktop.background primary-color '#1e2030'
gnome-shell --x11 >"$HOME/shell.log" 2>&1 & shell=$!
shot() { sleep "$3"; import -window root -crop "$2" +repage -strip "$OUT/$1.png"; }
click() { xdotool mousemove "$1" "$2" click 1; }
sleep 18; xdotool key Escape; sleep 12
"$HOME/bin/dev-server" -c 'import socket,time
s=socket.create_server(("0.0.0.0",8080)); time.sleep(900)' &
for _ in $(seq 30); do sleep 1; grep -q dev-server "$NETLENS_STATE_DIR/widget-alerts.json" && break; done
sleep 1.5; click 974 57; shot alert 512x160+544+32 1.5
click 1026 57; touch "$HOME/burst" "$HOME/retry"; sleep 22
# dismiss the alert that the unanswered attempts raise
click 1026 57; sleep 1
click 1390 16; shot widget 388x740+1200+40 3
xdotool key Escape; sleep 1
"$HOME/.local/bin/netlens" expect add api-server --kind new_listener
python3 "$REPO/widget/gnome/report.py" --all >"$HOME/report.log" 2>&1 &
sleep 8
win=$(xdotool search --name '^NetLens report$' | head -n 1)
xdotool windowsize "$win" 1100 1100 windowmove "$win" 250 60; sleep 3
# Tab positions come from the header of the resized window.
tab() { click "$1" "$TAB_Y"; }
eval "$(xdotool getwindowgeometry --shell "$win")"
# The geometry includes the invisible shadow border: trim it, and aim below it.
TAB_Y=$((Y + 78)); mid=$((X + WIDTH / 2))
crop="$((WIDTH - 100))x$((HEIGHT - 100))+$((X + 50))+$((Y + 44))"
echo "window $crop" >"$HOME/geometry"
shot report "$crop" 2
tab $((mid - 64)); shot programs "$crop" 3
tab $((mid + 62)); shot network "$crop" 3
tab $((mid + 182)); shot events "$crop" 3
cp "$NETLENS_STATE_DIR/widget-alerts.json" "$HOME/alerts-seen.json"
kill "$shell"; wait "$shell" 2>/dev/null
EOF
OUT="$out" REPO="$repo" timeout 150 dbus-run-session -- bash "$t/gui.sh" >"$t/gui.log" 2>&1
grep -E 'JS ERROR' "$t/shell.log" | head -n 5
for name in alert widget report programs network events; do
    [ -s "$out/$name.png" ] || { echo "missing $name.png; logs are in $t" >&2; exit 1; }
done
rm -rf "$t"
