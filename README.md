# BT_BlockLists — Cross-Platform BitTorrent Blocklist & Tracker Automation Suite

[![CI](https://github.com/Renaus-FI/BT_BlockLists/actions/workflows/ci.yml/badge.svg)](https://github.com/Renaus-FI/BT_BlockLists/actions/workflows/ci.yml)

This fork extends [`Naunter/BT_BlockLists`](https://github.com/Naunter/BT_BlockLists) with a **100% automated, zero-intervention blocklist, tracker, and BitTorrent client automation suite** supporting **Linux, Windows, macOS, and Android (Termux)** — featuring a modular CLI (`bt-blocklist-sync`), a unified **Qt6 GUI / `curses` TUI Control Center** (`bt-blocklist-ui`), pluggable multi-client adapters, and native background schedulers.

## Features

- **Automated Blocklist & Tracker Sync Engine (`bt-blocklist-sync`):**
  - Checks `ETag`, `Last-Modified`, and `Content-Length` via HTTP `HEAD` before downloading so unchanged lists skip redundant transfers and client reloads.
  - Verifies GitHub Releases SHA-256 asset digests when available.
  - Extracts `.gz`, `.zip`, `.p2p`, `.dat`, and plain-text IP/CIDR/range blocklists inside an isolated temporary staging directory.
  - Strictly validates IPv4/IPv6 rules with a configurable minimum rule floor (`MIN_RULES`) and HTML/binary corruption rejection.
  - Installs atomically on the target filesystem with a `.bak` rollback copy (`--rollback`).
  - Guards runs with cross-platform single-instance locking (`fcntl.flock` on Unix / `msvcrt.locking` on Windows).
  - Supports `--check` (dry-run), `--status`, `--force`, `--force-reload`, `--no-reload`, `--sync-trackers`, `--rollback`, and `--install-scheduler`.
- **Tracker List Aggregation & Deduplication:**
  - Optional multi-source BitTorrent tracker sync (`--sync-trackers` / `TRACKERS_ENABLED=true`) that validates schemes (`http`, `https`, `udp`, `ws`, `wss`), deduplicates preserving order, and installs atomically.
- **Multi-Client Adapters:**
  - **`qbittorrent` & `qbittorrent-nox`:** Safe byte-preserving `qBittorrent.conf`/`.ini` updates (`Session\IPFilteringEnabled`, `Session\IPFilter`, optional tracker URL) without altering `@ByteArray(...)` state, categories, or save paths. Reloads live via WebUI API v2 when enabled, or performs a safe graceful shutdown + relaunch (flushing resume data cleanly) when WebUI is disabled.
  - **`remote-webui`:** Remote qBittorrent WebUI controller for desktop/NAS/seedbox targets (default on Android/Termux).
  - **`transmission`:** Atomic `settings.json` update + Transmission JSON-RPC (`X-Transmission-Session-Id` handshake) `session-set` / `blocklist-update`.
  - **`deluge`:** Safe dual-JSON `blocklist.conf` updater.
  - **`rtorrent`:** Managed `.rtorrent.rc` include snippet generator (`try_import`).
  - **`aria2`:** Safe `aria2.conf` `bt-tracker=` updater + optional JSON-RPC `aria2.changeGlobalOption`.
  - **`custom`:** User-defined reload hook receiving `BT_BLOCKLIST_PATH`, `BT_TRACKERLIST_PATH`, and `BT_BLOCKLIST_CHANGED`.
- **Cross-Platform Paths & Native Background Schedulers:**
  - **Linux:** XDG Base Directories (`~/.config`, `~/.local/share`, `~/.local/state`) + `systemd --user` service & timer (`OnBootSec=3min`, `OnUnitActiveSec=6h`, `RandomizedDelaySec=10min`, `Persistent=true`).
  - **Windows:** `%APPDATA%` / `%LOCALAPPDATA%` + Windows Task Scheduler (`schedulers/windows/install-task.ps1` / `schtasks`) and safe graceful process handling.
  - **macOS:** `~/Library/Application Support` / `~/Library/Logs` + `launchd` `LaunchAgent` plist generator (`StartInterval` + `RunAtLoad`).
  - **Android (Termux):** Termux + optional Android shared storage, `remote-webui` desktop/NAS control, `termux-job-scheduler` setup helper (`schedulers/android/termux-setup.sh`), and explicit Android Doze guidance. See [`docs/PLATFORMS.md`](docs/PLATFORMS.md).
- **Unified Control Center (`bt-blocklist-ui`):**
  - Lightweight **Qt6 GUI** (`PySide6` or `PyQt6`) with automatic **`curses` TUI** fallback over SSH/TTY and headless `--check` mode for CI/servers.
  - Clean, immediate cancellation of background workers and `SIGINT` handling (exit code `0`, zero tracebacks or hanging threads on window close).

## Quick Start

### Linux / macOS / Termux
```bash
# Install binaries, Python package, desktop entry, and enable systemd --user timer (Linux)
./install.sh --with-timer

# Or install the native background scheduler on any platform (systemd / launchd / Task Scheduler / Termux)
python3 ./bin/bt-blocklist-sync --install-scheduler --timer-interval 6h

# Inspect current status (platform, client, blocklist file, rule counts, scheduler)
bt-blocklist-sync --status

# Dry-run check without modifying files or reloading your BitTorrent client
bt-blocklist-sync --check

# Run a manual sync now (add --sync-trackers to also sync tracker lists)
bt-blocklist-sync

# Launch the Qt6 GUI (or automatic curses TUI fallback; add --tui to force TUI)
bt-blocklist-ui
```

### Windows (PowerShell)
```powershell
powershell -ExecutionPolicy Bypass -File .\schedulers\windows\install-task.ps1 -IntervalHours 6
python .\bin\bt-blocklist-sync --status
python .\bin\bt-blocklist-sync --check
python .\bin\bt-blocklist-ui
```

### Configuration

See [`config/bt-blocklist-sync.env.example`](config/bt-blocklist-sync.env.example) and [`docs/PLATFORMS.md`](docs/PLATFORMS.md) for all options (`CLIENT`, `SOURCE_URL`, `TARGET_PATH`, `TRACKERS_ENABLED`, `RELOAD_MODE`, WebUI/RPC settings, and custom hooks) with zero hardcoded user paths.

### Monitoring & Rollback

```bash
# Check status and scheduler details (add --json for machine-readable output)
bt-blocklist-sync --status

# Linux systemd timer & journal logs
systemctl --user list-timers bt-blocklist-sync.timer
journalctl --user -u bt-blocklist-sync.service -n 50 --no-pager

# Restore the previous working blocklist (.bak) and re-apply
bt-blocklist-sync --rollback

# Uninstall cleanly on Linux/Unix (preserves user config.env)
./install.sh --uninstall
```

## Development & Quality Gate

```bash
# Lint all shell scripts dynamically by shebang
while IFS= read -r -d '' f; do
  if head -n 1 "$f" | grep -qE '^#!.*(bash|sh)'; then shellcheck "$f"; fi
done < <(find . -maxdepth 4 -type f \( -name "install.sh" -o -path "./bin/*" -o -path "./schedulers/*" \) -print0)

python3 -m py_compile bt_automation/*.py tests/*.py bin/bt-blocklist-sync bin/bt-blocklist-ui
python3 -m unittest discover -s tests -v
./bin/bt-blocklist-ui --check
```

---

## Upstream Project Notice (`Naunter/BT_BlockLists`)

> Original upstream repository: [`Naunter/BT_BlockLists`](https://github.com/Naunter/BT_BlockLists) (Public Domain / Unlicense).
>
> Upstream blocklist URLs:
> - `https://github.com/Naunter/BT_BlockLists/releases/latest/download/bt_blocklists.gz`
> - `https://github.com/Naunter/BT_BlockLists/raw/master/bt_blocklists.gz`
>
> Upstream references: [Transmission](https://transmissionbt.com/), [mirror.codebucket.de](https://mirror.codebucket.de/transmission/), [iblocklist](https://www.iblocklist.com/lists.php), [Wael Best blocklist](https://github.com/waelisa/Best-blocklist).
