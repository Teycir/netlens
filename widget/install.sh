#!/usr/bin/env bash
# Start the NetLens collector and top-bar widget at login, for the current user.
# Usage: widget/install.sh            install
#        widget/install.sh --remove   stop both from starting at login
set -euo pipefail

here="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
repo="$(dirname "$here")"
config="${XDG_CONFIG_HOME:-$HOME/.config}"
bin="$HOME/.local/bin/netlens"
widget="$HOME/.local/bin/netlens-widget"
unit="$config/systemd/user/netlens.service"
entry="$config/autostart/netlens-widget.desktop"

if [[ "${1:-}" == "--remove" ]]; then
    systemctl --user disable --now netlens || true
    rm -f "$entry" "$widget" "${XDG_DATA_HOME:-$HOME/.local/share}/gnome-shell/extensions/netlens@teycir"
    echo "Removed. A widget already running stays until you quit it."
    exit 0
fi

python3 -c 'import gi; gi.require_version("Gtk", "3.0"); gi.require_version("AyatanaAppIndicator3", "0.1")' || {
    echo "Missing packages: sudo apt install python3-gi gir1.2-ayatanaappindicator3-0.1" >&2
    exit 1
}

mkdir -p "$HOME/.local/bin" "$(dirname "$unit")" "$(dirname "$entry")"
[[ -e "$bin" ]] || ln -sfn "$repo/target/release/netlens" "$bin"
[[ -x "$bin" ]] || { echo "Build first: cargo build --release" >&2; exit 1; }
ln -sfn "$here/netlens_widget.py" "$widget"

# An existing unit is kept, so local changes to it survive.
[[ -e "$unit" ]] || cp "$here/netlens.service" "$unit"
systemctl --user daemon-reload
systemctl --user enable --now netlens

cat > "$entry" <<EOF
[Desktop Entry]
Type=Application
Name=NetLens widget
Comment=Network activity summary in the top bar
Exec="$widget"
NoDisplay=true
X-GNOME-Autostart-enabled=true
EOF

echo "Installed. The collector is running and the widget starts at your next login."

# On GNOME 46 the styled panel replaces the indicator widget at login.
if gnome-shell --version 2>/dev/null | grep -q ' 46\.'; then
    ext="${XDG_DATA_HOME:-$HOME/.local/share}/gnome-shell/extensions/netlens@teycir"
    python3 -c 'import gi; gi.require_version("Gtk", "4.0"); gi.require_version("Adw", "1"); gi.require_foreign("cairo")' 2>/dev/null ||
        echo "\"Open full report\" also needs: sudo apt install gir1.2-gtk-4.0 gir1.2-adw-1 python3-gi-cairo" >&2
    mkdir -p "$(dirname "$ext")"
    ln -sfn "$here/gnome" "$ext"
    python3 - <<'PY'
from gi.repository import Gio
shell = Gio.Settings.new("org.gnome.shell")
shell.set_boolean("disable-user-extensions", False)
enabled = shell.get_strv("enabled-extensions")
if "netlens@teycir" not in enabled:
    shell.set_strv("enabled-extensions", enabled + ["netlens@teycir"])
Gio.Settings.sync()
PY
    rm -f "$entry"
    echo "Panel installed: restart GNOME Shell (X11: Alt+F2, r, Enter) or log in again."
fi
