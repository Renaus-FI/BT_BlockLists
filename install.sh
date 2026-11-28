#!/usr/bin/env bash
set -euo pipefail

# Idempotent user-space installer for bt-blocklist-sync and bt-blocklist-ui.
# Uses XDG Base Directory paths with zero hardcoded usernames or home directories.

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PREFIX="${HOME}/.local"
XDG_CONFIG="${XDG_CONFIG_HOME:-${HOME}/.config}"
XDG_DATA="${XDG_DATA_HOME:-${HOME}/.local/share}"
ENABLE_TIMER=0
UNINSTALL=0

usage() {
    cat <<'EOF'
Usage: ./install.sh [OPTIONS]

Options:
  --prefix DIR     Installation prefix (default: "$HOME/.local")
  --with-timer     Install and enable the systemd --user service and timer
  --uninstall      Remove installed binaries, package files, desktop entry, and timer
  -h, --help       Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --prefix)
            if [[ $# -lt 2 ]]; then
                echo "Error: --prefix requires a directory argument" >&2
                exit 1
            fi
            PREFIX="$2"
            shift 2
            ;;
        --with-timer)
            ENABLE_TIMER=1
            shift
            ;;
        --uninstall)
            UNINSTALL=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Error: unknown option '$1'" >&2
            usage >&2
            exit 1
            ;;
    esac
done

BIN_DIR="${PREFIX}/bin"
LIB_DIR="${PREFIX}/lib/bt-blocklist-sync"
CFG_DIR="${XDG_CONFIG}/bt-blocklist-sync"
SYSTEMD_DIR="${XDG_CONFIG}/systemd/user"
DESKTOP_DIR="${XDG_DATA}/applications"

if [[ "${UNINSTALL}" -eq 1 ]]; then
    if command -v systemctl >/dev/null 2>&1; then
        systemctl --user disable --now bt-blocklist-sync.timer >/dev/null 2>&1 || true
    fi
    rm -f \
        "${BIN_DIR}/bt-blocklist-sync" \
        "${BIN_DIR}/bt-blocklist-ui" \
        "${SYSTEMD_DIR}/bt-blocklist-sync.service" \
        "${SYSTEMD_DIR}/bt-blocklist-sync.timer" \
        "${DESKTOP_DIR}/bt-blocklist-ui.desktop"
    rm -rf "${LIB_DIR}"
    if command -v systemctl >/dev/null 2>&1; then
        systemctl --user daemon-reload >/dev/null 2>&1 || true
    fi
    echo "Uninstalled bt-blocklist-sync from ${PREFIX} (user config in ${CFG_DIR} preserved)."
    exit 0
fi

mkdir -p "${BIN_DIR}" "${LIB_DIR}" "${CFG_DIR}" "${DESKTOP_DIR}"

rm -rf "${LIB_DIR}/bt_automation"
cp -R "${SCRIPT_DIR}/bt_automation" "${LIB_DIR}/bt_automation"
find "${LIB_DIR}/bt_automation" -name "__pycache__" -type d -exec rm -rf {} +

install -m 0755 "${SCRIPT_DIR}/bin/bt-blocklist-sync" "${BIN_DIR}/bt-blocklist-sync"
install -m 0755 "${SCRIPT_DIR}/bin/bt-blocklist-ui" "${BIN_DIR}/bt-blocklist-ui"

if [[ ! -f "${CFG_DIR}/config.env" ]]; then
    install -m 0600 "${SCRIPT_DIR}/config/bt-blocklist-sync.env.example" "${CFG_DIR}/config.env"
    echo "Created default config at ${CFG_DIR}/config.env"
else
    echo "Preserved existing config at ${CFG_DIR}/config.env"
fi

cat > "${DESKTOP_DIR}/bt-blocklist-ui.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=BitTorrent Blocklist Control Center
Comment=Manage automated BitTorrent IP blocklists, trackers, and client sync
Exec=${BIN_DIR}/bt-blocklist-ui
Icon=network-workgroup
Terminal=false
Categories=Network;P2P;Utility;
EOF

if [[ "${ENABLE_TIMER}" -eq 1 ]]; then
    mkdir -p "${SYSTEMD_DIR}"
    sed "s|%h/.local/bin/bt-blocklist-sync|${BIN_DIR}/bt-blocklist-sync|g" \
        "${SCRIPT_DIR}/systemd/bt-blocklist-sync.service.in" \
        > "${SYSTEMD_DIR}/bt-blocklist-sync.service"
    cp "${SCRIPT_DIR}/systemd/bt-blocklist-sync.timer.in" "${SYSTEMD_DIR}/bt-blocklist-sync.timer"

    if command -v systemctl >/dev/null 2>&1; then
        systemctl --user daemon-reload || true
        systemctl --user enable --now bt-blocklist-sync.timer || true
    fi
    echo "Installed systemd --user units in ${SYSTEMD_DIR}"
fi

echo "Installed bt-blocklist-sync and bt-blocklist-ui to ${BIN_DIR}"
