#!/usr/bin/env bash
set -euo pipefail

# Termux setup helper for Android (shared storage + remote WebUI + termux-job-scheduler).
# Zero hardcoded user paths; respects $HOME and $PREFIX.

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/../.." && pwd)"
INTERVAL="${1:-6h}"

if [[ -z "${TERMUX_VERSION:-}" ]] && [[ ! -d "/data/data/com.termux" ]]; then
    echo "Warning: Termux environment not detected. Proceeding in portable mode." >&2
fi

echo "Configuring bt-blocklist-sync for Android/Termux (interval=${INTERVAL})..."
bash "${REPO_ROOT}/install.sh"

CFG_FILE="${XDG_CONFIG_HOME:-${HOME}/.config}/bt-blocklist-sync/config.env"
if [[ -f "${CFG_FILE}" ]]; then
    echo "Configuration file: ${CFG_FILE}"
    echo "Tip: Set CLIENT=remote-webui and WEBUI_URL=http://<nas-or-desktop>:8080 to manage a remote BitTorrent client."
fi

if [[ -d "${HOME}/storage/shared" ]]; then
    echo "Android shared storage detected at ${HOME}/storage/shared"
else
    echo "Optional: run 'termux-setup-storage' to expose Android shared storage (~/storage/shared)."
fi

python3 "${REPO_ROOT}/bin/bt-blocklist-sync" --install-scheduler --timer-interval "${INTERVAL}" || true

cat <<'EOF'

Android Doze & Background Execution Notice:
  1. Install Termux:API (both the Android companion app and `pkg install termux-api`)
     so `termux-job-scheduler` and `termux-wake-lock` are available.
  2. Disable battery optimization for Termux in Android Settings:
     Settings -> Apps -> Termux -> Battery -> Unrestricted.
  3. Android Doze may still batch or delay periodic jobs when the screen is off;
     you can trigger an immediate sync anytime with `bt-blocklist-sync` or `bt-blocklist-ui`.
EOF
