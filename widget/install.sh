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
    rm -f "$entry" "$widget"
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
