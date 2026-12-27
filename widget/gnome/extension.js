import Clutter from 'gi://Clutter';
import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import GObject from 'gi://GObject';
import St from 'gi://St';
import {Extension} from 'resource:///org/gnome/shell/extensions/extension.js';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import * as PanelMenu from 'resource:///org/gnome/shell/ui/panelMenu.js';
import {Alerts} from './alerts.js';

Gio._promisify(Gio.Subprocess.prototype, 'communicate_utf8_async');

const BIN = GLib.build_filenamev([GLib.get_home_dir(), '.local/bin/netlens']);
const DOWN = [0.36, 0.86, 0.80];
const UP = [0.69, 0.58, 0.98];
const SAMPLES = 60;
const QUERY_TIMEOUT_S = 8;

// Outlives disable()/enable(), so a stopped widget stays stopped after a screen lock.
let stopped = false;

const label = (text, style_class = '', props = {}) =>
    new St.Label({text, style_class, y_align: Clutter.ActorAlign.CENTER, ...props});

function box(style_class, children = [], props = {}) {
    const actor = new St.BoxLayout({style_class, ...props});
    children.forEach(child => actor.add_child(child));
    return actor;
}

const rate = v => v < 1000 * 1024
    ? `${(v / 1024).toFixed(v < 100 * 1024 ? 1 : 0)} KiB/s`
    : `${(v / 1048576).toFixed(1)} MiB/s`;

async function run(...args) {
    const proc = Gio.Subprocess.new([BIN, '--log-level', 'off', ...args, '--json'],
        Gio.SubprocessFlags.STDOUT_PIPE | Gio.SubprocessFlags.STDERR_SILENCE);
    // A hung netlens must not pile up processes.
    let timer = GLib.timeout_add_seconds(GLib.PRIORITY_DEFAULT, QUERY_TIMEOUT_S, () => {
        timer = 0;
        proc.force_exit();
        return GLib.SOURCE_REMOVE;
    });
    try {
        const [out] = await proc.communicate_utf8_async(null, null);
        if (!proc.get_successful())
            throw new Error(`netlens ${args[0]} failed`);
        return JSON.parse(out);
    } finally {
        if (timer)
            GLib.source_remove(timer);
    }
}

const query = async (...args) => (await run(...args)).data;

// Received and sent bytes on physical interfaces only.
function interfaceBytes() {
    const [, raw] = GLib.file_get_contents('/proc/net/dev');
    const total = [0, 0];
    for (const line of new TextDecoder().decode(raw).split('\n').slice(2)) {
        const [name, counters] = line.split(':');
        if (!counters || !GLib.file_test(`/sys/class/net/${name.trim()}/device`, GLib.FileTest.EXISTS))
            continue;
        const fields = counters.trim().split(/\s+/);
        total[0] += Number(fields[0]);
        total[1] += Number(fields[8]);
    }
    return total;
}

const Indicator = GObject.registerClass(class NetLensIndicator extends PanelMenu.Button {
    _init(path) {
        super._init(0.5, 'NetLens');
        this._path = path;
        this._timers = [];
        this._alerts = new Alerts({
            openReport: program => this._openReport(program),
            expect: alert => this._spawn([BIN, '--log-level', 'off', 'expect', 'add',
                '--kind', alert.kind, '--exe', alert.exe, '--', alert.program]),
        });
        this._panelDown = label('–', 'netlens-panel-rate');
        this._panelUp = label('–', 'netlens-panel-rate');
        this.add_child(box('netlens-panel', [
            label('↓', 'netlens-down'), this._panelDown,
            label('↑', 'netlens-up'), this._panelUp,
        ]));
        this._buildCard();

        this.menu.connect('open-state-changed', (_menu, open) => open && this._refresh());
        this.connect('destroy', () => {
            this._gone = true;
            this._pause();
        });
        this._resume();
    }

    clearAlerts() {
        this._alerts.destroy();
    }

    _resume() {
        this._pause();
        this._history = [];
        this._last = interfaceBytes();
        this._lastTime = GLib.get_monotonic_time();
        // Figures from before a stop are stale.
        this._panelDown.text = this._down.text = '–';
        this._panelUp.text = this._up.text = '–';
        this._graph.queue_repaint();
        this._timers = [
            GLib.timeout_add_seconds(GLib.PRIORITY_DEFAULT, 2, () => this._tick()),
            GLib.timeout_add_seconds(GLib.PRIORITY_DEFAULT, 10, () => {
                this._refresh();
                return GLib.SOURCE_CONTINUE;
            }),
        ];
        this._refresh();
    }

    _pause() {
        this._timers.forEach(id => GLib.source_remove(id));
        this._timers = [];
    }

    // Stopping hides the widget and ends its polling. The collector keeps recording.
    setStopped(value) {
        stopped = value;
        this.menu.close();
        this.container.visible = !value;
        if (value)
            this._pause();
        else
            this._resume();
    }

    // Without the Alt listener nothing could bring a stopped widget back.
    listenerLost() {
        this._stop.reactive = this._stop.can_focus = false;
        this._stop.opacity = 110;
        this._hint.text = 'Double-tapping Alt is unavailable, so Stop is off';
        if (stopped)
            this.setStopped(false);
    }

    _buildCard() {
        const card = box('netlens-card', [], {vertical: true});
        this._dot = label('●', 'netlens-off');
        this._state = label('Loading', 'netlens-muted');
        card.add_child(box('netlens-row', [this._dot, label('NetLens', 'netlens-title', {x_expand: true}), this._state]));

        const speed = (caption, color) => {
            const value = label('–', 'netlens-big');
            card_speeds.add_child(box('', [label(caption, color), value], {vertical: true, x_expand: true}));
            return value;
        };
        const card_speeds = box('netlens-row');
        this._down = speed('Download', 'netlens-down');
        this._up = speed('Upload', 'netlens-up');
        card.add_child(card_speeds);

        this._graph = new St.DrawingArea({style_class: 'netlens-graph', x_expand: true});
        this._graph.connect('repaint', area => this._draw(area));
        card.add_child(this._graph);

        const tiles = box('netlens-tiles');
        this._tiles = ['Connections', 'Listening', 'Notices'].map(caption => {
            const value = label('–', 'netlens-number');
            tiles.add_child(box('netlens-tile', [value, label(caption, 'netlens-muted')], {vertical: true, x_expand: true}));
            return value;
        });
        card.add_child(tiles);

        const programs = box('netlens-section', [label('Busiest programs', 'netlens-muted')], {vertical: true});
        this._programs = [0, 1, 2, 3, 4].map(() => {
            const name = label(' ', 'netlens-name');
            const bar = new St.Widget({style_class: 'netlens-bar', x_align: Clutter.ActorAlign.START});
            const track = box('netlens-track', [bar], {y_align: Clutter.ActorAlign.CENTER});
            const count = label(' ', 'netlens-count');
            const button = new St.Button({style_class: 'netlens-program', x_expand: true,
                can_focus: true, child: box('netlens-row', [name, track, count])});
            const row = {name, bar, track, count, button, program: null};
            button.connect('clicked', () => {
                if (row.program) {
                    this._openReport(row.program);
                    this.menu.close();
                }
            });
            programs.add_child(button);
            return row;
        });
        card.add_child(programs);

        const notices = box('netlens-section', [label('Last 10 minutes', 'netlens-muted')], {vertical: true});
        this._notices = [0, 1, 2].map(() => {
            const dot = label('●', 'netlens-off');
            const text = label(' ', '', {x_expand: true});
            notices.add_child(box('netlens-row', [dot, text]));
            return {dot, text};
        });
        card.add_child(notices);

        const button = (text, run) => {
            const actor = new St.Button({label: text, style_class: 'netlens-button', x_expand: true, can_focus: true});
            actor.connect('clicked', run);
            return actor;
        };
        this._start = button('Start monitoring', () => this._spawn(['systemctl', '--user', 'start', 'netlens']));
        this._start.hide();
        card.add_child(box('netlens-tiles', [this._start, button('Open full report', () => {
            this._openReport();
            this.menu.close();
        })]));
        this._stop = button('Stop widget', () => this.setStopped(true));
        this._stop.add_style_class_name('netlens-stop');
        card.add_child(box('netlens-tiles', [this._stop]));
        this._hint = label('Tap one Alt key twice quickly to stop or start', 'netlens-muted',
            {x_align: Clutter.ActorAlign.CENTER});
        card.add_child(this._hint);
        this.menu.box.add_style_class_name('netlens-menu');
        this.menu.box.add_child(card);
    }

    _spawn(argv) {
        try {
            Gio.Subprocess.new(argv, Gio.SubprocessFlags.NONE);
        } catch (e) {
            console.error(`NetLens: ${e.message}`);
        }
    }

    // A window that cannot start would otherwise fail without a word.
    async _openReport(program = null) {
        const filter = program ? [`--program=${program}`] : ['--all'];
        try {
            const proc = Gio.Subprocess.new(['python3', `${this._path}/report.py`, ...filter],
                Gio.SubprocessFlags.STDERR_PIPE);
            const [, errors] = await proc.communicate_utf8_async(null, null);
            if (proc.get_if_exited() && proc.get_exit_status() !== 0) {
                Main.notify('NetLens could not open the report',
                    errors?.trim().split('\n').pop() || 'No error message.');
            }
        } catch (e) {
            console.error(`NetLens: ${e.message}`);
        }
    }

    _tick() {
        const now = interfaceBytes();
        const time = GLib.get_monotonic_time();
        const seconds = Math.max((time - this._lastTime) / 1e6, 0.001);
        const speeds = now.map((v, i) => Math.max(v - this._last[i], 0) / seconds);
        this._last = now;
        this._lastTime = time;
        this._history.push(speeds);
        if (this._history.length > SAMPLES)
            this._history.shift();
        this._panelDown.text = this._down.text = rate(speeds[0]);
        this._panelUp.text = this._up.text = rate(speeds[1]);
        this._graph.queue_repaint();
        return GLib.SOURCE_CONTINUE;
    }

    _draw(area) {
        const cr = area.get_context();
        const [w, h] = area.get_surface_size();
        const peak = Math.max(10240, ...this._history.flat());
        [DOWN, UP].forEach(([r, g, b], i) => {
            const points = this._history.map((s, n) => [
                w - (this._history.length - 1 - n) * w / (SAMPLES - 1),
                h - 2 - s[i] / peak * (h - 6),
            ]);
            if (points.length < 2)
                return;
            cr.moveTo(points[0][0], h);
            points.forEach(([x, y]) => cr.lineTo(x, y));
            cr.lineTo(w, h);
            cr.setSourceRGBA(r, g, b, 0.14);
            cr.fill();
            points.forEach(([x, y], n) => n ? cr.lineTo(x, y) : cr.moveTo(x, y));
            cr.setSourceRGBA(r, g, b, 1);
            cr.setLineWidth(2);
            cr.stroke();
        });
        cr.$dispose();
    }

    async _refresh() {
        if (this._refreshing)
            return;
        this._refreshing = true;
        try {
            const [status, procs, notices, alerts] = await Promise.all([
                query('status'),
                query('processes', '--limit', '500'),
                query('events', '--min-severity', 'notice', '--limit', '3'),
                // An older netlens has no `alerts`; the panel still works without it.
                run('alerts').catch(() => null),
            ]);
            if (!this._gone)
                this._show(status, procs.processes, notices);
            // With the collector off, the findings are stale.
            if (!this._gone && !stopped && alerts && status.monitor.running)
                this._alerts.handle(alerts.alerts);
        } catch (e) {
            if (!this._gone) {
                this._state.text = "Can't read NetLens";
                this._dot.style_class = 'netlens-warn';
            }
        } finally {
            this._refreshing = false;
        }
    }

    _show(status, processes, notices) {
        const running = status.monitor.running;
        this._state.text = status.paused ? 'Paused' : running ? 'Monitoring' : 'Monitoring is off';
        this._dot.style_class = running ? 'netlens-down' : 'netlens-off';
        this._start.visible = !running;
        // With the collector off, counts come from old history, so hide them.
        const totals = status.totals;
        [totals.established, totals.listening].forEach((v, i) => {
            this._tiles[i].text = running ? `${v}` : '–';
        });
        this._tiles[2].text = `${notices.total_matching}`;

        const newest = processes.reduce((a, p) => p.last_seen > a ? p.last_seen : a, '');
        const byName = new Map();
        for (const p of running ? processes : []) {
            if (p.last_seen === newest && p.latest_established)
                byName.set(p.name, (byName.get(p.name) ?? 0) + p.latest_established);
        }
        const top = [...byName].sort((a, b) => b[1] - a[1]);
        this._programs.forEach((row, i) => {
            const {name, bar, track, count, button} = row;
            const [program, open] = top[i] ?? ['–', 0];
            row.program = open ? program : null;
            button.reactive = open > 0;
            name.text = program.slice(0, 18);
            count.text = open ? `${open}` : ' ';
            bar.visible = open > 0;
            track.opacity = open ? 255 : 90;
            bar.width = open ? Math.max(5, Math.round(150 * open / top[0][1]) * St.ThemeContext.get_for_stage(global.stage).scale_factor) : 0;
        });

        this._notices.forEach(({dot, text}, i) => {
            const e = notices.events[i];
            dot.style_class = e ? 'netlens-warn' : 'netlens-off';
            const at = e ? GLib.DateTime.new_from_unix_local(Math.floor(e.ts_ms / 1000)).format('%H:%M') : '';
            const line = e ? `${at}  ${e.title}` : 'Nothing else to report';
            text.text = line.length > 46 ? `${line.slice(0, 45)}…` : line;
        });
    }
});

export default class NetLensExtension extends Extension {
    enable() {
        this._indicator = new Indicator(this.path);
        Main.panel.addToStatusArea(this.uuid, this._indicator);
        // addToStatusArea() shows the button, so hide it again afterwards.
        if (stopped)
            this._indicator.setStopped(true);
        this._listen();
    }

    // alt_tap.py prints a line for each double tap of Alt.
    _listen() {
        const cancel = this._cancel = new Gio.Cancellable();
        try {
            this._tap = Gio.Subprocess.new(['python3', `${this.path}/alt_tap.py`],
                Gio.SubprocessFlags.STDOUT_PIPE);
        } catch (e) {
            console.error(`NetLens: ${e.message}`);
            this._indicator.listenerLost();
            return;
        }
        const lines = new Gio.DataInputStream({base_stream: this._tap.get_stdout_pipe()});
        const next = () => lines.read_line_async(GLib.PRIORITY_DEFAULT, cancel, (stream, result) => {
            let line;
            try {
                [line] = stream.read_line_finish_utf8(result);
            } catch (e) {
                if (!cancel.is_cancelled())
                    console.error(`NetLens: ${e.message}`);
            }
            if (cancel.is_cancelled())
                return;
            if (line === 'toggle') {
                this._indicator.setStopped(!stopped);
                next();
            } else {
                this._indicator.listenerLost();
            }
        });
        next();
    }

    disable() {
        this._cancel?.cancel();
        this._tap?.force_exit();
        this._tap = null;
        // Here rather than on the actor's destroy, which also runs while the
        // shell itself is shutting down and the message tray is half gone.
        this._indicator?.clearAlerts();
        this._indicator?.destroy();
        this._indicator = null;
    }
}
