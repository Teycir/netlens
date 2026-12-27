// Desktop notifications for findings `netlens alerts` has not announced before.
import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import * as MessageTray from 'resource:///org/gnome/shell/ui/messageTray.js';

const MAX_KEPT = 2000;
const MAX_AT_ONCE = 3;

function statePath() {
    const custom = GLib.getenv('NETLENS_STATE_DIR');
    const base = GLib.getenv('XDG_STATE_HOME') || `${GLib.get_home_dir()}/.local/state`;
    return `${custom || `${base}/netlens`}/widget-alerts.json`;
}

export class Alerts {
    // actions: {openReport(program), expect(alert)}
    constructor(actions) {
        this._actions = actions;
        this._source = null;
        this._seen = null;
        try {
            const [, raw] = GLib.file_get_contents(statePath());
            const keys = JSON.parse(new TextDecoder().decode(raw));
            if (Array.isArray(keys))
                this._seen = new Set(keys);
        } catch {
            // No file yet, or a damaged one: start again quietly.
        }
    }

    handle(alerts) {
        // The first look records what already exists, without announcing it.
        const first = this._seen === null;
        this._seen ??= new Set();
        const fresh = alerts.filter(a => !this._seen.has(a.key));
        if (!fresh.length && !first)
            return;
        fresh.forEach(a => this._seen.add(a.key));
        this._save();
        if (first)
            return;
        fresh.slice(0, MAX_AT_ONCE).forEach(a => this._notify(a.title, a.body, a));
        if (fresh.length > MAX_AT_ONCE) {
            this._notify(`${fresh.length - MAX_AT_ONCE} more NetLens alerts`,
                'The full report lists them all.');
        }
    }

    _save() {
        const keys = [...this._seen].slice(-MAX_KEPT);
        this._seen = new Set(keys);
        try {
            const path = statePath();
            GLib.mkdir_with_parents(GLib.path_get_dirname(path), 0o700);
            Gio.File.new_for_path(path).replace_contents(
                new TextEncoder().encode(JSON.stringify(keys)), null, false,
                Gio.FileCreateFlags.PRIVATE, null);
        } catch (e) {
            console.error(`NetLens: ${e.message}`);
        }
    }

    _notify(title, body, alert = null) {
        if (!this._source) {
            this._source = new MessageTray.Source({title: 'NetLens', iconName: 'network-workgroup-symbolic'});
            this._source.connect('destroy', () => (this._source = null));
            Main.messageTray.add(this._source);
        }
        const notification = new MessageTray.Notification({source: this._source, title, body});
        const program = alert && alert.program !== 'unknown' ? alert.program : null;
        notification.connect('activated', () => this._actions.openReport(program));
        notification.addAction('Open report', () => this._actions.openReport(program));
        // An unnamed program would cover every unidentified one, so it gets no button.
        if (program)
            notification.addAction('Mark as expected', () => this._actions.expect(alert));
        this._source.addNotification(notification);
    }

    destroy() {
        this._source?.destroy();
    }
}
