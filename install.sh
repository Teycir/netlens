#!/usr/bin/env bash
# Install NetLens.
#
#   curl -fsSL https://raw.githubusercontent.com/Teycir/netlens/main/install.sh | sh
#
# Downloads the prebuilt binary from the latest GitHub release when one is
# available for this machine; otherwise falls back to `cargo install --git`
# (needs a Rust toolchain). --widget also sets up the GNOME widget, which
# needs the repository checked out, so it clones a shallow copy first.
set -euo pipefail

repo="https://github.com/Teycir/netlens"
repo_path="Teycir/netlens"
bin_dir="${NETLENS_BIN_DIR:-$HOME/.local/bin}"
with_widget=0

usage() {
    cat <<'EOF'
Usage: install.sh [--widget]

  (no flags)  install the netlens binary only
  --widget    also install and start the GNOME widget at login
  -h, --help  show this help
EOF
}

for arg in "$@"; do
    case "$arg" in
        --widget) with_widget=1 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $arg" >&2; usage >&2; exit 2 ;;
    esac
done

case "$(uname -s)" in
    Linux) ;;
    *) echo "NetLens supports Linux only." >&2; exit 1 ;;
esac

case "$(uname -m)" in
    x86_64|amd64) target="x86_64-unknown-linux-gnu" ;;
    aarch64|arm64) target="aarch64-unknown-linux-gnu" ;;
    *) target="" ;;
esac

installed=""

install_binary() {
    mkdir -p "$bin_dir"
    local tmp
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' RETURN
    install -m 0755 "$1" "$tmp/netlens"
    mv -f "$tmp/netlens" "$bin_dir/netlens"
    installed="$bin_dir/netlens"
}

try_release() {
    [[ -n "$target" ]] || return 1
    local tag version asset base tmp
    tag="$(curl -fsSL --max-time 15 "https://api.github.com/repos/$repo_path/releases/latest" \
        | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -1)"
    [[ "$tag" =~ ^v[0-9] ]] || return 1
    version="${tag#v}"
    base="netlens-${version}-${target}"
    asset="${base}.tar.gz"
    tmp="$(mktemp -d)"

    if curl -fsSL --max-time 60 -o "$tmp/$asset" \
        "$repo/releases/download/$tag/$asset" \
        && curl -fsSL --max-time 15 -o "$tmp/$asset.sha256" \
        "$repo/releases/download/$tag/$asset.sha256" \
        && (cd "$tmp" && sha256sum -c --quiet "$asset.sha256"); then
        tar -xzf "$tmp/$asset" -C "$tmp"
        install_binary "$tmp/$base/netlens"
        echo "Installed prebuilt $tag ($target) from the GitHub release."
        rm -rf "$tmp"
        return 0
    fi
    rm -rf "$tmp"
    return 1
}

try_cargo() {
    command -v cargo >/dev/null 2>&1 || return 1
    echo "No prebuilt binary for this machine; installing with cargo..."
    cargo install netlens || cargo install --git "$repo" --locked
    local cargo_bin
    cargo_bin="$(cargo install --list 2>/dev/null | sed -n 's/^netlens v.*(\(.*\))/\1/p' | head -1)"
    cargo_bin="${cargo_bin:-$HOME/.cargo/bin}"
    if [[ -x "$cargo_bin/netlens" && "$cargo_bin" != "$bin_dir" ]]; then
        mkdir -p "$bin_dir"
        ln -sfn "$cargo_bin/netlens" "$bin_dir/netlens"
    fi
    installed="$bin_dir/netlens"
    [[ -x "$installed" ]] || installed="$cargo_bin/netlens"
}

echo "Installing NetLens..."
if ! try_release && ! try_cargo; then
    cat >&2 <<EOF
Could not install automatically.

Manual options:
  git clone $repo && cd netlens && cargo build --release
  cargo install --git $repo --locked        # needs Rust 1.89+
EOF
    exit 1
fi

"$installed" --version || true

case ":$PATH:" in
    *":$bin_dir:"*) ;;
    *) echo "Note: $bin_dir is not on your PATH. Add it with:" >&2
       echo "  export PATH=\"$bin_dir:\$PATH\"" >&2 ;;
esac

if (( with_widget )); then
    src="${XDG_DATA_HOME:-$HOME/.local/share}/netlens/src"
    if [[ ! -f "$src/widget/install.sh" ]]; then
        mkdir -p "$(dirname "$src")"
        git clone --depth 1 "$repo" "$src"
    fi
    echo "Setting up the GNOME widget..."
    "$src/widget/install.sh"
fi

echo
echo "Done. Try: netlens status"
(( with_widget )) || cat <<EOF

For the GNOME top-bar widget and desktop alerts, re-run with --widget
(it clones the repo for the Python/GNOME parts), or:
  git clone $repo && cd netlens && widget/install.sh
EOF
