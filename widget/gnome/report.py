#!/usr/bin/env python3
"""NetLens report window: the collector's stored history as charts. Read-only."""
import json, math, os, subprocess, sys, threading, time
from collections import Counter

import gi
gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gdk, GLib, Gtk

BIN = os.path.expanduser("~/.local/bin/netlens")
DOWN, UP = (.36, .86, .80), (.69, .58, .98)
AMBER, BLUE, PINK, GREY = (.96, .76, .47), (.45, .68, 1), (.98, .55, .75), (.55, .56, .63)
PALETTE = [DOWN, UP, AMBER, BLUE, PINK, GREY]
GAP_S = 10  # a longer pause between samples means the collector was off
esc = GLib.markup_escape_text


def query(*args):
    return json.loads(subprocess.check_output([BIN, "--log-level", "off", *args], timeout=60))


def size(n):
    for unit in ("B", "KiB", "MiB", "GiB"):
        if n < 1024 or unit == "GiB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


def load(minutes):
    since = f"{minutes}m"
    data = query("export", "--since", since, "--yes", "--format", "json")
    data["connections"] = query("connections", "--limit", "2000", "--json")["data"]["connections"]
    data["anomalies"] = query("anomalies", "--since", since, "--json")["data"]["anomalies"]
    return data


def area(height, draw, tip=None):
    widget = Gtk.DrawingArea(content_height=height, hexpand=True)
    widget.set_draw_func(lambda _a, cr, w, h: draw(cr, w, h))
    if tip:
        def on_tip(a, x, _y, _keyboard, tooltip):
            tooltip.set_text(tip(x / max(a.get_width(), 1)))
            return True
        widget.set_has_tooltip(True)
        widget.connect("query-tooltip", on_tip)
    return widget


def chart(series, fmt, height=200, marks=(), labels=True):
    """series: [(name, color, [(seconds, value)])]."""
    times = [t for _, _, points in series for t, _ in points] or [0, 1]
    t0, t1 = min(times), max(max(times), min(times) + 1)
    peak = max([v for _, _, points in series for _, v in points] + [1])

    def draw(cr, w, h):
        base = h - (16 if labels else 1)
        x = lambda t: (t - t0) / (t1 - t0) * w
        y = lambda v: base - v / peak * (base - 14)
        cr.set_font_size(10)
        if labels:
            for share in (0.5, 1):
                cr.set_source_rgba(1, 1, 1, .08)
                cr.rectangle(0, y(peak * share), w, 1)
                cr.fill()
                cr.set_source_rgb(*GREY)
                cr.move_to(2, y(peak * share) - 3)
                cr.show_text(fmt(peak * share))
            for at, pos in ((t0, 0), (t1, w - 28)):
                cr.move_to(pos, h - 3)
                cr.show_text(time.strftime("%H:%M", time.localtime(at)))
        for t in marks:
            if t0 <= t <= t1:
                cr.set_source_rgba(*AMBER, .45)
                cr.rectangle(x(t), 12, 1, base - 12)
                cr.fill()
        for _, color, points in series:
            runs = []
            for t, v in points:
                if not runs or t - runs[-1][-1][0] > GAP_S:
                    runs.append([])
                runs[-1].append((t, v))
            for run in runs:
                cr.move_to(x(run[0][0]), base)
                for t, v in run:
                    cr.line_to(x(t), y(v))
                cr.line_to(x(run[-1][0]), base)
                cr.set_source_rgba(*color, .14)
                cr.fill()
                for i, (t, v) in enumerate(run):
                    (cr.line_to if i else cr.move_to)(x(t), y(v))
                cr.set_source_rgb(*color)
                cr.set_line_width(1.6)
                cr.stroke()

    def tip(share):
        at = t0 + share * (t1 - t0)
        lines = [time.strftime("%H:%M:%S", time.localtime(at))]
        for name, _, points in series:
            near = min(points, key=lambda p: abs(p[0] - at), default=None)
            if near and abs(near[0] - at) <= GAP_S:
                lines.append(f"{name}: {fmt(near[1])}")
        return "\n".join(lines)

    return area(height, draw, tip)


def bars(rows, color):
    grid = Gtk.Grid(column_spacing=12, row_spacing=8)
    peak = max((v for _, v in rows), default=1)
    for i, (name, value) in enumerate(rows):
        def draw(cr, w, _h, share=value / peak):
            cr.set_source_rgba(1, 1, 1, .07)
            cr.rectangle(0, 4, w, 6)
            cr.fill()
            cr.set_source_rgb(*color)
            cr.rectangle(0, 4, max(w * share, 3), 6)
            cr.fill()
        grid.attach(Gtk.Label(label=name, xalign=0, width_chars=18, max_width_chars=24, ellipsize=3), 0, i, 1, 1)
        grid.attach(area(14, draw), 1, i, 1, 1)
        grid.attach(Gtk.Label(label=str(value), xalign=1), 2, i, 1, 1)
    return grid if rows else Gtk.Label(label="Nothing recorded")


def donut(parts):
    total = sum(n for _, n in parts) or 1

    def draw(cr, w, h):
        start = -math.pi / 2
        for (_, n), color in zip(parts, PALETTE):
            end = start + n / total * 2 * math.pi
            cr.set_source_rgb(*color)
            cr.arc(w / 2, h / 2, h / 2 - 4, start, end)
            cr.arc_negative(w / 2, h / 2, h / 2 - 24, end, start)
            cr.fill()
            start = end

    box = Gtk.Box(spacing=16)
    ring = area(150, draw)
    ring.set_content_width(150)
    ring.set_hexpand(False)
    box.append(ring)
    legend = Gtk.Box(orientation=1, spacing=4, valign=3)
    for (name, n), color in zip(parts, PALETTE):
        hexa = "#%02x%02x%02x" % tuple(int(c * 255) for c in color)
        legend.append(Gtk.Label(xalign=0, use_markup=True,
                                label=f"<span color='{hexa}'>●</span> {esc(name)}  <b>{n}</b>"))
    box.append(legend)
    return box


def card(title, child):
    box = Gtk.Box(orientation=1, spacing=10, hexpand=True, css_classes=["card", "pad"])
    box.append(Gtk.Label(label=title, xalign=0, css_classes=["heading"]))
    box.append(child)
    return box


def column(*children):
    box = Gtk.Box(orientation=1, spacing=14, margin_top=16, margin_bottom=16,
                  margin_start=16, margin_end=16)
    for child in children:
        box.append(child)
    return Gtk.ScrolledWindow(child=Adw.Clamp(child=box, maximum_size=1100), vexpand=True)


def row(title, subtitle="", suffix=None, expandable=False):
    widget = (Adw.ExpanderRow if expandable else Adw.ActionRow)(title=esc(title), subtitle=esc(subtitle))
    if suffix:
        widget.add_suffix(Gtk.Label(label=suffix[0], css_classes=[suffix[1]]))
    return widget


def group(title, rows, empty):
    box = Adw.PreferencesGroup(title=title)
    for item in rows or [row(empty)]:
        box.add(item)
    return box


def pages(data):
    frames = data["frames"]
    physical = {n for f in frames[-1:] for i in f["ifaces"] for n in [i["name"]]
                if os.path.exists(f"/sys/class/net/{n}/device")}
    down, up, total_down, total_up, last = [], [], 0, 0, None
    programs = {}
    for frame in frames:
        t = frame["ts_ms"] / 1000
        rx = sum(i["rx_bytes"] for i in frame["ifaces"] if i["name"] in physical)
        tx = sum(i["tx_bytes"] for i in frame["ifaces"] if i["name"] in physical)
        if last and 0 < t - last[0] <= GAP_S:
            got, sent = max(rx - last[1], 0), max(tx - last[2], 0)
            total_down, total_up = total_down + got, total_up + sent
            down.append((t, got / (t - last[0])))
            up.append((t, sent / (t - last[0])))
        last = (t, rx, tx)
        now = {}
        for p in frame["procs"]:
            now[p["name"]] = now.get(p["name"], 0) + p["established"]
            seen = programs.setdefault(p["name"], {"points": [], "remotes": set()})
            seen["remotes"].update(json.dumps(r) for r in p.get("remotes", []))
        for name, count in now.items():
            programs[name]["points"].append((t, count))
    ranked = sorted(programs.items(), key=lambda kv: -max(v for _, v in kv[1]["points"]))
    conns = data["connections"]
    listening = [c for c in conns if c["state"] in ("listen", "unconnected")]
    notices = [e for e in data["events"] if e["severity"] != "info"]
    sockets = [(f["ts_ms"] / 1000, f["sockets_total"]) for f in frames]

    tiles = Gtk.Box(spacing=12, homogeneous=True)
    for caption, value in (("Downloaded", size(total_down)), ("Uploaded", size(total_up)),
                           ("Sockets now", len(conns)), ("Listening", len(listening)),
                           ("Notices", len(notices))):
        tile = Gtk.Box(orientation=1, css_classes=["card", "pad"])
        tile.append(Gtk.Label(label=str(value), css_classes=["title-1"]))
        tile.append(Gtk.Label(label=caption, css_classes=["dim-label"]))
        tiles.append(tile)

    speed = chart([("Download", DOWN, down), ("Upload", UP, up)], lambda v: size(v) + "/s",
                  marks=[e["ts_ms"] / 1000 for e in notices])
    states = Counter(c["state"] for c in conns).most_common()
    if len(states) > 6:
        states = states[:5] + [("other", sum(n for _, n in states[5:]))]
    hosts = Counter(c["remote"].rsplit(":", 1)[0] for c in conns if c["remote"])
    pair = Gtk.Box(spacing=14, homogeneous=True)
    pair.append(card("Sockets by state", donut(states)))
    pair.append(card("Top destinations now", bars(hosts.most_common(8), UP)))
    yield "Overview", "view-grid-symbolic", column(
        tiles, card("Speed (download teal, upload violet, amber lines are notices)", speed),
        card("Sockets over time", chart([("Sockets", BLUE, sockets)], lambda v: f"{v:.0f}", 130)), pair)

    cards = []
    for i, (name, seen) in enumerate(ranked):
        points = seen["points"]
        title = (f"{name}: {points[-1][1]} open at last sighting, peak {max(v for _, v in points)}, "
                 f"{len(seen['remotes'])} destinations")
        cards.append(card(title, chart([(name, PALETTE[i % 5], points)], lambda v: f"{v:.0f}", 60, labels=False)))
    yield "Programs", "application-x-executable-symbolic", column(*cards)

    ports = []
    for c in sorted(listening, key=lambda c: c["local"].startswith(("127.", "[::1]"))):
        private = c["local"].startswith(("127.", "[::1]"))
        ports.append(row(c["process"] or "Unknown program", f"{c['protocol']}  {c['local']}",
                         ("This computer only", "success") if private else ("Open to the network", "warning")))
    every = [row(c["process"] or "Unknown program",
                 f"{c['protocol']}  {c['local']} → {c['remote'] or 'no remote'}", (c["state"], "dim-label"))
             for c in conns]
    search = Gtk.SearchEntry(placeholder_text="Filter by program, address or state")

    def on_search(entry):
        needle = entry.get_text().lower()
        for item, c in zip(every, conns):
            item.set_visible(needle in f"{c['process']} {c['local']} {c['remote']} {c['state']}".lower())
    search.connect("search-changed", on_search)
    yield "Network", "network-workgroup-symbolic", column(
        group("Listening ports", ports, "No listening ports"), search,
        group("All sockets", every, "No sockets"))

    def detail(item, when=""):
        widget = row(item["title"], when, (item["severity"], "dim-label" if item["severity"] == "info" else "warning"), True)
        widget.add_row(row(item["explanation"]))
        for e in item.get("evidence", []):
            widget.add_row(row(str(e["value"]), e["label"]))
        return widget
    yield "Events", "dialog-warning-symbolic", column(
        group("Anomalies", [detail(a) for a in data["anomalies"]], "No anomalies"),
        group("Events, newest first",
              [detail(e, time.strftime("%H:%M:%S", time.localtime(e["ts_ms"] / 1000)))
               for e in sorted(data["events"], key=lambda e: -e["ts_ms"])], "No events"))


class Window(Adw.ApplicationWindow):
    def __init__(self, app):
        super().__init__(application=app, title="NetLens report", default_width=1040, default_height=780)
        self.stack = Adw.ViewStack()
        header = Adw.HeaderBar(title_widget=Adw.ViewSwitcher(stack=self.stack, policy=1))
        self.range = Gtk.DropDown.new_from_strings(["Last 10 minutes", "Last hour"])
        self.range.connect("notify::selected", lambda *_: self.reload())
        header.pack_start(self.range)
        refresh = Gtk.Button(icon_name="view-refresh-symbolic", tooltip_text="Refresh")
        refresh.connect("clicked", lambda *_: self.reload())
        header.pack_end(refresh)
        view = Adw.ToolbarView(content=self.stack)
        view.add_top_bar(header)
        self.set_content(view)
        self.latest = 0
        self.reload()

    def reload(self):
        self.latest += 1
        ticket, minutes = self.latest, (10, 60)[self.range.get_selected()]

        def work():
            try:
                result = load(minutes)
            except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
                result = error
            GLib.idle_add(self.show_data, ticket, result)
        threading.Thread(target=work, daemon=True).start()

    def show_data(self, ticket, result):
        if ticket != self.latest:
            return
        current = self.stack.get_visible_child_name()
        while child := self.stack.get_first_child():
            self.stack.remove(child)
        if isinstance(result, Exception):
            self.stack.add_titled(Adw.StatusPage(title="Can’t read NetLens", description=esc(str(result))), "error", "Error")
            return
        for name, icon, page in pages(result):
            self.stack.add_titled_with_icon(page, name, name, icon)
        if current and self.stack.get_child_by_name(current):
            self.stack.set_visible_child_name(current)


def activate(app):
    if app.props.active_window:
        app.props.active_window.reload()
        app.props.active_window.present()
        return
    Adw.StyleManager.get_default().set_color_scheme(Adw.ColorScheme.FORCE_DARK)
    css = Gtk.CssProvider()
    css.load_from_data(b".pad { padding: 16px; }")
    Gtk.StyleContext.add_provider_for_display(Gdk.Display.get_default(), css, 600)
    Window(app).present()


if __name__ == "__main__":
    application = Adw.Application(application_id="io.github.teycir.NetLensReport")
    application.connect("activate", activate)
    sys.exit(application.run(sys.argv))
