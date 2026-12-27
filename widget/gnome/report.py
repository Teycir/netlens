#!/usr/bin/env python3
"""NetLens report window: the collector's stored history as charts.

The only thing it changes is the list of behaviour marked as expected.
"""
import hashlib, json, math, os, re, subprocess, sys, threading, time
from collections import Counter

import gi
gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gdk, Gio, GLib, Gtk

import lookup, owners, providers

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


def load(minutes, enrich=False):
    since = f"{minutes}m"
    data = query("export", "--since", since, "--yes", "--format", "json")
    sockets = query("connections", "--limit", "500", "--json")["data"]
    data["connections"], data["socket_count"] = sockets["connections"], sockets["total_matching"]
    if sockets["truncated"]:
        # The cut falls on the highest PIDs, so ask for the listeners by themselves.
        data["listeners"] = [c for state in ("listen", "unconnected") for c in
                             query("connections", "--state", state, "--limit", "500",
                                   "--json")["data"]["connections"]]
    data["anomalies"] = query("anomalies", "--since", since, "--json")["data"]["anomalies"]
    data["expected"] = query("expect", "list", "--json")
    hosts = [owners.host_of(c["remote"]) for c in data["connections"] if c["remote"]]
    data["owners"] = owners.lookup(hosts)
    data["providers"] = providers.lookup(hosts)
    data["enrich"] = lookup.enrich(hosts) if enrich else {}
    return data


def only(data, program):
    """The same data, narrowed to one program. Interface speeds stay whole."""
    frames = [{**f, "procs": [p for p in f["procs"] if p["name"] == program]} for f in data["frames"]]
    connections = [c for c in data["connections"] if c["process"] == program]
    narrowed = {"connections": connections, "socket_count": len(connections)}
    if "listeners" in data:
        narrowed["listeners"] = [c for c in data["listeners"] if c["process"] == program]
    for frame in frames:
        frame["sockets_total"] = sum(p["sockets"] for p in frame["procs"])
    return {**data, **narrowed, "frames": frames,
            "events": [e for e in data["events"] if e.get("process") == program],
            "anomalies": [a for a in data["anomalies"] if a["process"] == program]}


def expect_button(change, *args):
    button = Gtk.Button(label="Mark as expected", valign=Gtk.Align.CENTER,
                        tooltip_text="Stop flagging this. It can be undone on the Events tab.")
    button.connect("clicked", lambda *_: change("add", *args))
    return button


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


def open_uri(uri):
    Gio.AppInfo.launch_default_for_uri(uri, None)


def bgp_url(host):
    return f"https://bgp.he.net/ip/{host}" if owners.public(host) else None


def port_url(port):
    """IANA's service-names page for a well-known port, else None."""
    if 0 < port < 1024:
        return ("https://www.iana.org/assignments/service-names-port-numbers/"
                f"service-names-port-numbers.xhtml?search={port}")
    return None


IPV4_IN_TEXT = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
IPV6_IN_TEXT = re.compile(r"\[([0-9a-fA-F:]+)\]")


def evidence_host(text):
    """The first public IP in an evidence string, if there is one."""
    candidates = ([owners.host_of(text)] + IPV4_IN_TEXT.findall(text)
                  + IPV6_IN_TEXT.findall(text))
    for candidate in candidates:
        if owners.public(candidate):
            return candidate
    return None


def uri_button(uri, tooltip):
    button = Gtk.Button(icon_name="go-to-symbolic", valign=Gtk.Align.CENTER,
                        tooltip_text=tooltip, css_classes=["flat"])
    button.connect("clicked", lambda _b, u=uri: open_uri(u))
    return button


def link_label(text, markup=None):
    label = Gtk.Label(xalign=0, width_chars=18, max_width_chars=40, ellipsize=3,
                      tooltip_text=text, selectable=True)
    if markup is None:
        label.set_text(text)
    else:
        label.set_markup(markup)
        label.connect("activate-link", lambda _l, uri: (open_uri(uri), True)[1])
    return label


def bars(rows, color):
    """rows: (plain text, value, markup or None, on_pick or None)."""
    grid = Gtk.Grid(column_spacing=12, row_spacing=8)
    peak = max((row[1] for row in rows), default=1)
    for i, row in enumerate(rows):
        text, value = row[0], row[1]
        markup = row[2] if len(row) > 2 else None
        on_pick = row[3] if len(row) > 3 else None

        def draw(cr, w, _h, share=value / peak):
            cr.set_source_rgba(1, 1, 1, .07)
            cr.rectangle(0, 4, w, 6)
            cr.fill()
            cr.set_source_rgb(*color)
            cr.rectangle(0, 4, max(w * share, 3), 6)
            cr.fill()
        grid.attach(link_label(text, markup), 0, i, 1, 1)
        grid.attach(area(14, draw), 1, i, 1, 1)
        if on_pick:
            pick = Gtk.Button(label=str(value), valign=Gtk.Align.CENTER, css_classes=["flat"],
                              tooltip_text="Show the sockets behind this")
            pick.set_cursor(Gdk.Cursor.new_from_name("pointer"))
            pick.connect("clicked", lambda _b, f=on_pick: f())
            grid.attach(pick, 2, i, 1, 1)
        else:
            grid.attach(Gtk.Label(label=str(value), xalign=1), 2, i, 1, 1)
    return grid if rows else Gtk.Label(label="Nothing recorded")


def donut(parts, pick=None):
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
        dot = f"<span color='{hexa}'>●</span>"
        if pick and name != "other":
            item = Gtk.Label(
                xalign=0, use_markup=True, selectable=True,
                label=f"{dot} <a href=\"state:{esc(name)}\">{esc(name)}</a>  <b>{n}</b>",
                tooltip_text=f"Show {name} sockets")
            item.connect("activate-link", lambda _l, uri: (pick(uri[6:]), True)[1])
        else:
            item = Gtk.Label(xalign=0, use_markup=True,
                             label=f"{dot} {esc(name)}  <b>{n}</b>")
        legend.append(item)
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


def pages(data, change, navigate, explain):
    frames = data["frames"]
    known = data["owners"]
    clouds = data.get("providers") or {}
    enriched = data.get("enrich") or {}
    exes = {p["pid"]: p.get("exe", "") for f in frames for p in f["procs"]}
    controls = {}

    def pick_text(text):
        if entry := controls.get("search"):
            entry.set_text(text)
            on_search(entry)
        navigate("Network")

    def segments_for(host):
        """[(text, url)] owner and enrichment pieces for a host."""
        segs = [(known[host], None)] if host in known else []
        if host in clouds:
            segs.append((clouds[host], None))
        info = enriched.get(host) or {}
        if info.get("asn"):
            segs.append((f"AS{info['asn']}", f"https://bgp.he.net/AS{info['asn']}"))
        if info.get("name"):
            segs.append((info["name"], None))
        if info.get("prefix"):
            segs.append((info["prefix"], f"https://bgp.he.net/net/{info['prefix']}"))
        if info.get("rpki"):
            segs.append((f"RPKI {info['rpki']}", None))
        place = ", ".join(y for y in (info.get("city"), info.get("country")) if y)
        if place:
            segs.append((place, None))
        if info.get("ptr"):
            segs.append((info["ptr"], None))
        return segs

    def bits_for(host):
        return " · ".join(text for text, _ in segments_for(host))

    def named(host):
        bits = bits_for(host)
        return f"{host}  {bits}" if bits else host

    def named_markup(host):
        """Pango markup: the address, AS and prefix link out; the rest is text."""
        def cell(text, link):
            if link:
                return f'<a href="{link}">{esc(text)}</a>'
            if text in ("RPKI invalid", "Tor exit node"):
                return f'<span foreground="#f0a35e">{esc(text)}</span>'
            return esc(text)
        url = bgp_url(host)
        head = f'<a href="{url}">{esc(host)}</a>' if url else esc(host)
        body = " · ".join(cell(text, link) for text, link in segments_for(host))
        return f"{head}  {body}" if body else head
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
    listening = data.get("listeners") or [c for c in conns if c["state"] in ("listen", "unconnected")]
    notices = [e for e in data["events"] if e["severity"] != "info"]
    sockets = [(f["ts_ms"] / 1000, f["sockets_total"]) for f in frames]

    tiles = Gtk.Box(spacing=12, homogeneous=True)
    for caption, value, target in (
            ("Downloaded", size(total_down), None), ("Uploaded", size(total_up), None),
            ("Sockets now", data["socket_count"], "Network"),
            ("Listening", len(listening), "Network"), ("Notices", len(notices), "Events")):
        tile = Gtk.Box(orientation=1, css_classes=["card", "pad"])
        tile.append(Gtk.Label(label=str(value), css_classes=["title-1"]))
        tile.append(Gtk.Label(label=caption, css_classes=["dim-label"]))
        if target:
            gesture = Gtk.GestureClick()
            gesture.connect("pressed", lambda *_t, t=target: navigate(t))
            tile.add_controller(gesture)
            tile.set_cursor(Gdk.Cursor.new_from_name("pointer"))
            tile.set_tooltip_text(f"Open the {target} tab")
        tiles.append(tile)

    speed = chart([("Download", DOWN, down), ("Upload", UP, up)], lambda v: size(v) + "/s",
                  marks=[e["ts_ms"] / 1000 for e in notices])
    states = Counter(c["state"] for c in conns).most_common()
    if len(states) > 6:
        states = states[:5] + [("other", sum(n for _, n in states[5:]))]
    hosts = Counter(c["remote"].rsplit(":", 1)[0] for c in conns if c["remote"])
    pair = Gtk.Box(spacing=14, homogeneous=True)
    pair.append(card("Sockets by state", donut(states, pick_text)))
    top = []
    for host, count in hosts.most_common(8):
        address = owners.host_of(host)
        top.append((named(address), count, named_markup(address),
                    (lambda a=address: pick_text(a))))
    pair.append(card("Top destinations now", bars(top, UP)))
    yield "Overview", "view-grid-symbolic", column(
        tiles, card("Speed (download teal, upload violet, amber lines are notices)", speed),
        card("Sockets over time", chart([("Sockets", BLUE, sockets)], lambda v: f"{v:.0f}", 130)), pair)

    cards = []
    for i, (name, seen) in enumerate(ranked):
        points = seen["points"]
        title = (f"{name}: {points[-1][1]} open at last sighting, peak {max(v for _, v in points)}, "
                 f"{len(seen['remotes'])} destinations")
        program_card = card(title, chart([(name, PALETTE[i % 5], points)], lambda v: f"{v:.0f}", 60, labels=False))
        gesture = Gtk.GestureClick()
        gesture.connect("pressed", lambda *_g, _n, n=name: navigate(f"program:{n}"))
        program_card.add_controller(gesture)
        program_card.set_cursor(Gdk.Cursor.new_from_name("pointer"))
        program_card.set_tooltip_text("Click to show only this program")
        cards.append(program_card)
    yield "Programs", "application-x-executable-symbolic", column(*cards)

    def exe_of(pid):
        if pid in exes or pid is None:
            return exes.get(pid, "")
        try:
            return os.readlink(f"/proc/{pid}/exe")
        except OSError:
            return ""

    ports = []
    for c in sorted(listening, key=lambda c: c["local"].startswith(("127.", "[::1]"))):
        private = c["local"].startswith(("127.", "[::1]"))
        ports.append(row(c["process"] or "Unknown program", f"{c['protocol']}  {c['local']}",
                         ("This computer only", "success") if private else ("Open to the network", "warning")))
        marked_already = any(r["program"] == c["process"] and r["kind"] in (None, "new_listener")
                             and (r["exe"] or "") == exe_of(c["pid"]) for r in data["expected"])
        if marked_already:
            ports[-1].add_suffix(Gtk.Label(label="Expected", css_classes=["dim-label"]))
        elif c["process"] and not private:
            ports[-1].add_suffix(expect_button(change, c["process"], "--kind", "new_listener",
                                               "--exe", exe_of(c["pid"])))
        try:
            port = int(c["local"].rsplit(":", 1)[-1])
        except ValueError:
            port = 0
        if url := port_url(port):
            ports[-1].add_suffix(uri_button(url, f"Port {port} on IANA"))
    def named_remote(c):
        if not c["remote"]:
            return "no remote"
        bits = bits_for(owners.host_of(c["remote"]))
        return f"{c['remote']}  {bits}" if bits else c["remote"]

    cut = data["socket_count"] - len(conns)
    every = []
    for c in conns:
        item = row(c["process"] or "Unknown program",
                   f"{c['protocol']}  {c['local']} → {named_remote(c)}", (c["state"], "dim-label"))
        for endpoint in (c["remote"], c["local"]):
            if endpoint:
                address = owners.host_of(endpoint)
                if url := bgp_url(address):
                    item.add_suffix(uri_button(url, f"Open {address} on bgp.he.net"))
        every.append(item)
    search = Gtk.SearchEntry(placeholder_text="Filter by program, address or state")
    controls["search"] = search

    def on_search(entry):
        needle = entry.get_text().lower()
        for item, c in zip(every, conns):
            item.set_visible(needle in f"{c['process']} {c['local']} {c['remote']} {c['state']}".lower())
    search.connect("search-changed", on_search)
    yield "Network", "network-workgroup-symbolic", column(
        group("Listening ports", ports, "No listening ports"), search,
        group(f"All sockets (first {len(conns)}, {cut} more not shown)" if cut else "All sockets",
              every, "No sockets"))

    def detail(item, when=""):
        widget = row(item["title"], when, (item["severity"], "dim-label" if item["severity"] == "info" else "warning"), True)
        widget.add_row(row(item["explanation"]))
        for e in item.get("evidence", []):
            value = str(e["value"])
            evidence = row(value, e["label"])
            if host := evidence_host(value):
                if url := bgp_url(host):
                    evidence.add_suffix(uri_button(url, f"Open {host} on bgp.he.net"))
            widget.add_row(evidence)
        return widget
    anomalies = []
    for a in data["anomalies"]:
        anomalies.append(detail(a))
        anomalies[-1].add_suffix(expect_button(change, a["process"], "--kind", a["kind"],
                                               "--exe", exes.get(a["pid"], "")))
        if a.get("process"):
            info = Gtk.Button(icon_name="dialog-information-symbolic", valign=Gtk.Align.CENTER,
                              tooltip_text=f"Explain {a['process']}", css_classes=["flat"])
            info.connect("clicked", lambda _b, p=a["process"]: explain(p))
            anomalies[-1].add_suffix(info)
    marked = []
    for rule in data["expected"]:
        marked.append(row(rule["program"], f"{rule['kind'] or 'everything'}  {rule['exe'] or ''}"))
        undo = Gtk.Button(label="Undo", valign=Gtk.Align.CENTER)
        which = ["--kind", rule["kind"] or "all", "--exe", rule["exe"] or ""]
        undo.connect("clicked", lambda _b, p=rule["program"], w=which: change("remove", p, *w))
        marked[-1].add_suffix(undo)
    yield "Events", "dialog-warning-symbolic", column(
        group("Anomalies", anomalies, "No anomalies"),
        group("Marked as expected", marked, "Nothing is marked as expected"),
        group("Events, newest first",
              [detail(e, time.strftime("%H:%M:%S", time.localtime(e["ts_ms"] / 1000)))
               for e in sorted(data["events"], key=lambda e: -e["ts_ms"])], "No events"))


class Window(Adw.ApplicationWindow):
    def __init__(self, app, program=None):
        super().__init__(application=app, title="NetLens report", default_width=1040, default_height=780)
        self.program = program
        self.stack = Adw.ViewStack()
        header = Adw.HeaderBar(title_widget=Adw.ViewSwitcher(stack=self.stack, policy=1))
        self.range = Gtk.DropDown.new_from_strings(["Last 10 minutes", "Last hour"])
        self.range.connect("notify::selected", lambda *_: self.reload())
        header.pack_start(self.range)
        self.all = Gtk.Button(label="Show all programs")
        self.all.connect("clicked", lambda *_: self.show_program(None))
        header.pack_start(self.all)
        self.enrich = Gtk.ToggleButton(
            icon_name="network-server-symbolic",
            tooltip_text="Look up who is behind each destination "
                         "(ipctl.io, cached for a week)")
        self.enrich.set_active(lookup.enrich_enabled())
        self.enrich.connect("toggled", self.on_enrich)
        header.pack_end(self.enrich)
        self.auto = Gtk.ToggleButton(icon_name="media-playlist-repeat-symbolic",
                                     tooltip_text="Refresh every 30 seconds")
        self.auto.connect("toggled", self.on_auto)
        header.pack_end(self.auto)
        self._auto_id = 0
        refresh = Gtk.Button(icon_name="view-refresh-symbolic", tooltip_text="Refresh")
        refresh.connect("clicked", lambda *_: self.reload())
        header.pack_end(refresh)
        view = Adw.ToolbarView(content=self.stack)
        view.add_top_bar(header)
        self.set_content(view)
        self.latest = 0
        self.show_program(program)

    def show_program(self, program):
        self.program = program
        self.set_title(f"NetLens report: {program}" if program else "NetLens report")
        self.all.set_visible(bool(program))
        self.reload()

    def navigate(self, target):
        if target.startswith("program:"):
            self.show_program(target.split(":", 1)[1])
        elif self.stack.get_child_by_name(target):
            self.stack.set_visible_child_name(target)

    def on_enrich(self, button):
        lookup.set_enrich_enabled(button.get_active())
        self.reload()

    def on_auto(self, button):
        if button.get_active():
            self._auto_id = GLib.timeout_add_seconds(30, self._auto_tick)
        elif self._auto_id:
            GLib.source_remove(self._auto_id)
            self._auto_id = 0

    def _auto_tick(self):
        self.reload()
        return True

    def explain(self, process):
        def work():
            try:
                out = subprocess.check_output(
                    [BIN, "--log-level", "off", "explain", "--process", process, "--json"],
                    timeout=60)
                result = json.loads(out)["data"]
            except Exception as error:
                result = error
            GLib.idle_add(self.show_explain, process, result)
        threading.Thread(target=work, daemon=True).start()

    def show_explain(self, process, result):
        if isinstance(result, Exception):
            dialog = Adw.MessageDialog(transient_for=self, heading="NetLens could not explain",
                                       body=esc(str(result)))
        else:
            parts = [result.get("summary", "")]
            parts += [f"• {fact}" for fact in result.get("facts", [])[:8]]
            parts += [f.get("summary", "") for f in result.get("findings", [])[:5]]
            dialog = Adw.MessageDialog(transient_for=self, heading=f"Explain: {process}",
                                       body=esc("\n\n".join(p for p in parts if p)))
        dialog.add_response("ok", "OK")
        dialog.present()

    def change(self, action, program, *options):
        try:
            subprocess.run([BIN, "--log-level", "off", "expect", action, *options, "--", program],
                           check=True, capture_output=True, timeout=30)
        except (OSError, subprocess.SubprocessError) as error:
            detail = getattr(error, "stderr", None)
            self.failed(detail, error)
        self.reload()

    def failed(self, detail, error):
        message = detail.decode(errors="replace") if detail else str(error)
        dialog = Adw.MessageDialog(transient_for=self, heading="NetLens could not save that", body=message)
        dialog.add_response("ok", "OK")
        dialog.present()

    def reload(self):
        self.latest += 1
        ticket, minutes = self.latest, (10, 60)[self.range.get_selected()]

        def work():
            try:
                result = load(minutes, self.enrich.get_active())
            except Exception as error:  # anything else would leave the window blank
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
        if self.program:
            result = only(result, self.program)
        for name, icon, page in pages(result, self.change, self.navigate, self.explain):
            self.stack.add_titled_with_icon(page, name, name, icon)
        if current and self.stack.get_child_by_name(current):
            self.stack.set_visible_child_name(current)


def setup(_app):
    Adw.StyleManager.get_default().set_color_scheme(Adw.ColorScheme.FORCE_DARK)
    css = Gtk.CssProvider()
    css.load_from_data(b".pad { padding: 16px; }")
    Gtk.StyleContext.add_provider_for_display(Gdk.Display.get_default(), css, 600)


def app_id():
    """A new name whenever this code changes.

    A window left open across an update runs the old code and may refuse a newer
    launch, so it must not be the one that receives it.
    """
    build = hashlib.sha256()
    for path in (__file__, owners.__file__, lookup.__file__, providers.__file__):
        with open(path, "rb") as source:
            build.update(source.read())
    return f"io.github.teycir.NetLensReport.v{build.hexdigest()[:8]}"


def command_line(app, line):
    """One window per build: a later launch changes what it shows."""
    args = line.get_arguments()[1:]
    program = next((a.split("=", 1)[1] for a in args if a.startswith("--program=")), None)
    window = app.props.active_window
    if window:
        window.show_program(program)
    else:
        window = Window(app, program)
    window.present()
    return 0


if __name__ == "__main__":
    application = Adw.Application(application_id=app_id(),
                                  flags=Gio.ApplicationFlags.HANDLES_COMMAND_LINE)
    application.connect("startup", setup)
    application.connect("command-line", command_line)
    sys.exit(application.run(sys.argv))
