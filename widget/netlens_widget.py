#!/usr/bin/env python3
"""NetLens top-bar widget: a read-only summary of recent network activity.

Needs python3-gi and gir1.2-ayatanaappindicator3-0.1.
`--print` writes the summary to the terminal without opening anything.
"""

import fcntl
import json
import os
import shutil
import signal
import subprocess
import sys
import time

BIN = shutil.which("netlens") or os.path.expanduser("~/.local/bin/netlens")
RATE_EVERY_S = 2
SUMMARY_EVERY_S = 10
TOP_PROCESSES = 5
TOP_ALERTS = 3
QUERY_ERRORS = (OSError, subprocess.SubprocessError, ValueError, KeyError)


def query(*args):
    """Run one read-only netlens query and return its `data` object."""
    done = subprocess.run(
        [BIN, "--log-level", "off", *args, "--json"],
        capture_output=True, text=True, timeout=5, check=True,
    )
    return json.loads(done.stdout)["data"]


def clean(text, limit=60):
    """Names come from other programs: keep them short and printable."""
    text = "".join(c for c in str(text) if c.isprintable())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def busiest(processes):
    """Open connections per program, counting only processes still running."""
    newest = max((p["last_seen"] for p in processes), default=None)
    open_by_name = {}
    for p in processes:
        if p["last_seen"] == newest and p["latest_established"]:
            name = clean(p["name"], 30)
            open_by_name[name] = open_by_name.get(name, 0) + p["latest_established"]
    ranked = sorted(open_by_name.items(), key=lambda item: -item[1])
    return [f"{name}: {count} open" for name, count in ranked[:TOP_PROCESSES]]


def summary():
    status = query("status")
    processes = query("processes", "--limit", "500")["processes"]
    alerts = query("events", "--min-severity", "notice", "--limit", str(TOP_ALERTS))
    urgent = query("events", "--min-severity", "attention", "--limit", "1")
    totals = status["totals"]
    running = status["monitor"]["running"]
    state = "paused" if status["paused"] else "on" if running else "off"
    return {
        "running": running,
        "attention": urgent["total_matching"] > 0,
        "headline": f"Monitoring is {state}",
        # With the collector off these figures come from old history, so hide them.
        "totals": f"{totals['established']} open connections, "
                  f"{totals['listening']} listening sockets"
                  if running else "Showing what was recorded before it stopped",
        "processes": busiest(processes) if running else [],
        "alert_head": f"Notices in the last 10 minutes: {alerts['total_matching']}",
        "alerts": [
            time.strftime("%H:%M  ", time.localtime(e["ts_ms"] / 1000)) + clean(e["title"], 46)
            for e in alerts["events"]
        ],
    }


def interface_bytes():
    """Bytes received and sent on physical interfaces (not loopback, VPN or bridges)."""
    rx = tx = 0
    with open("/proc/net/dev") as f:
        for line in f.readlines()[2:]:
            name, counters = line.split(":", 1)
            if os.path.exists(f"/sys/class/net/{name.strip()}/device"):
                fields = counters.split()
                rx += int(fields[0])
                tx += int(fields[8])
    return time.monotonic(), rx, tx


def rate(value):
    """A speed in MiB/s that always draws at the same width.

    One unit and three digits: the top bar ignores the indicator's width hint.
    """
    n = min(value / 1024 ** 2, 999)
    if n < 9.995:
        return f"{n:.2f}"
    if n < 99.95:
        return f"{n:.1f}"
    return f"\u2008{n:.0f}"  # punctuation space, as wide as the missing point


def speeds(before, after):
    seconds = max(after[0] - before[0], 0.001)
    return (rate(max(after[1] - before[1], 0) / seconds),
            rate(max(after[2] - before[2], 0) / seconds))


def print_summary():
    before = interface_bytes()
    time.sleep(1)
    down, up = speeds(before, interface_bytes())
    s = summary()
    print(s["headline"], f"Download {down} MiB/s, upload {up} MiB/s", s["totals"], sep="\n")
    print("\nBusiest programs", *s["processes"], sep="\n")
    print("\n" + s["alert_head"], *s["alerts"], sep="\n")


def open_report():
    script = '"$1" report --format markdown --since 10m --yes | less'
    subprocess.Popen(["gnome-terminal", "--", "bash", "-c", script, "report", BIN],
                     start_new_session=True)


def run_widget():
    runtime = os.environ.get("XDG_RUNTIME_DIR", "/tmp")
    lock = open(os.path.join(runtime, "netlens-widget.lock"), "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        sys.exit("netlens-widget is already running")

    import gi
    gi.require_version("Gtk", "3.0")
    gi.require_version("AyatanaAppIndicator3", "0.1")
    from gi.repository import AyatanaAppIndicator3 as AppIndicator, GLib, Gtk

    indicator = AppIndicator.Indicator.new(
        "netlens", "network-transmit-receive-symbolic",
        AppIndicator.IndicatorCategory.SYSTEM_SERVICES)
    indicator.set_status(AppIndicator.IndicatorStatus.ACTIVE)
    menu = Gtk.Menu()

    def add(text="", on_click=None):
        entry = Gtk.MenuItem(label=text)
        if on_click:
            entry.connect("activate", lambda _: on_click())
        menu.append(entry)
        return entry

    def line():
        menu.append(Gtk.SeparatorMenuItem())

    def fill(entry, text):
        if entry.get_label() != text:
            entry.set_label(text)

    def fill_rows(rows, texts):
        # Spare rows stay as dashes, so the menu keeps its height.
        for i, row in enumerate(rows):
            fill(row, texts[i] if i < len(texts) else "–")

    headline, speed, totals = add(), add(), add()
    line()
    add("Busiest programs").set_sensitive(False)
    process_rows = [add() for _ in range(TOP_PROCESSES)]
    line()
    alert_head = add()
    alert_head.set_sensitive(False)
    alert_rows = [add() for _ in range(TOP_ALERTS)]
    line()
    start = add("Start monitoring", lambda: subprocess.run(
        ["systemctl", "--user", "start", "netlens"], timeout=10, check=False))
    if shutil.which("gnome-terminal"):
        add("Open full report", open_report)
    add("Quit widget", Gtk.main_quit)
    menu.show_all()
    start.hide()
    indicator.set_menu(menu)

    def refresh_summary():
        try:
            s = summary()
        except QUERY_ERRORS as error:
            fill(headline, clean(f"Can't read NetLens: {error}", 80))
            indicator.set_icon_full("network-error-symbolic", "NetLens unreadable")
            return True
        # Em spaces make this the widest row, so the menu keeps its width.
        fill(headline, s["headline"] + "\u2003" * 20)
        fill(totals, s["totals"])
        fill(alert_head, s["alert_head"])
        fill_rows(process_rows, s["processes"])
        fill_rows(alert_rows, s["alerts"])
        start.set_visible(not s["running"])
        icon = ("network-offline-symbolic" if not s["running"]
                else "dialog-warning-symbolic" if s["attention"]
                else "network-transmit-receive-symbolic")
        indicator.set_icon_full(icon, s["headline"])
        return True

    last = [interface_bytes()]

    def refresh_speed():
        now = interface_bytes()
        down, up = speeds(last[0], now)
        last[0] = now
        label = f"↓ {down}  ↑ {up} MiB/s"
        indicator.set_label(label, label)
        fill(speed, f"Download {down} MiB/s, upload {up} MiB/s")
        return True

    refresh_summary()
    GLib.timeout_add_seconds(SUMMARY_EVERY_S, refresh_summary)
    GLib.timeout_add_seconds(RATE_EVERY_S, refresh_speed)
    for number in (signal.SIGINT, signal.SIGTERM):
        GLib.unix_signal_add(GLib.PRIORITY_DEFAULT, number, Gtk.main_quit)
    Gtk.main()


if __name__ == "__main__":
    print_summary() if "--print" in sys.argv[1:] else run_widget()
