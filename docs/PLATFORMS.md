# Cross-Platform Support Guide (Linux, Windows, macOS, Android)

`bt-blocklist-sync` and `bt-blocklist-ui` use pure Python standard-library primitives (plus optional `PySide6`/`PyQt6` for the desktop GUI) with zero hardcoded user paths.

## Platform Matrix

| Platform | Config Path | Data / State / Log Paths | Single-Instance Lock | Background Scheduler |
| :--- | :--- | :--- | :--- | :--- |
| **Linux** | `${XDG_CONFIG_HOME:-~/.config}/bt-blocklist-sync/config.env` | `${XDG_DATA_HOME:-~/.local/share}` & `${XDG_STATE_HOME:-~/.local/state}` | `fcntl.flock` in `$XDG_RUNTIME_DIR` | `systemd --user` service & timer (`systemd/*.in`) |
| **Windows** | `%APPDATA%\bt-blocklist-sync\config.env` | `%LOCALAPPDATA%\bt-blocklist-sync` (`logs\sync.log`) | `msvcrt.locking` in `%TEMP%` | Windows Task Scheduler (`schedulers/windows/install-task.ps1` / `schtasks`) |
| **macOS** | `~/Library/Application Support/bt-blocklist-sync/config.env` | `~/Library/Application Support/bt-blocklist-sync` & `~/Library/Logs/bt-blocklist-sync` | `fcntl.flock` in `$TMPDIR` | `launchd` `LaunchAgent` (`schedulers/macos/com.bt-blocklist-sync.agent.plist.in`) |
| **Android (Termux)** | `${XDG_CONFIG_HOME:-~/.config}/bt-blocklist-sync/config.env` | `${XDG_DATA_HOME:-~/.local/share}` (or `~/storage/shared/Download` when `BT_ANDROID_USE_SHARED_STORAGE=true`) | `fcntl.flock` in `$PREFIX/tmp` | `termux-job-scheduler` (`schedulers/android/termux-setup.sh`) |

---

## Linux

```bash
./install.sh --with-timer
bt-blocklist-sync --status
bt-blocklist-ui
```

- Uses `systemd --user` with `OnBootSec=3min`, `OnUnitActiveSec=6h`, `RandomizedDelaySec=10min`, and `Persistent=true`.
- If qBittorrent WebUI is disabled, stops qBittorrent gracefully with `SIGTERM` (never `SIGKILL` to protect the resume database) and relaunches cleanly via `systemctl --user` or `systemd-run --user`.

---

## Windows

```powershell
# Register a user-level Windows Scheduled Task (runs at logon + every 6 hours)
powershell -ExecutionPolicy Bypass -File .\schedulers\windows\install-task.ps1 -IntervalHours 6

# Or install via CLI
python .\bin\bt-blocklist-sync --install-scheduler --timer-interval 6h

# Check status or launch the Control Center
python .\bin\bt-blocklist-sync --status
python .\bin\bt-blocklist-ui
```

- Auto-detects `%APPDATA%\qBittorrent\qBittorrent.ini` and `%LOCALAPPDATA%\qBittorrent\logs\qbittorrent.log`.
- When WebUI is disabled, shuts down qBittorrent gracefully via `taskkill /PID <pid>` (without `/F`) so resume data flushes cleanly before relaunching detached.

---

## macOS

```bash
# Install and load the LaunchAgent (StartInterval=21600, RunAtLoad=true)
python3 ./bin/bt-blocklist-sync --install-scheduler --timer-interval 6h

# Inspect launchd status and logs
launchctl list com.bt-blocklist-sync.agent
tail -n 50 ~/Library/Logs/bt-blocklist-sync/sync.log
```

- Generates `~/Library/LaunchAgents/com.bt-blocklist-sync.agent.plist` via `plistlib`.
- Auto-detects `~/.config/qBittorrent/qBittorrent.conf` or `~/Library/Preferences/qBittorrent.ini`, and relaunches via `open -a qbittorrent` when WebUI is disabled.

---

## Android (Termux + Remote WebUI)

Android apps cannot directly bind or restart arbitrary desktop BitTorrent daemons, and Android enforces strict Doze / background execution limits. `bt-blocklist-sync` handles Android explicitly:

1. **Install in Termux:**
   ```bash
   pkg install python termux-api
   termux-setup-storage   # optional: exposes ~/storage/shared
   bash ./schedulers/android/termux-setup.sh 6h
   ```
2. **Remote WebUI Control for Desktop / NAS Clients:**
   On Android, the default client profile is `remote-webui`. Configure `config.env` with your desktop/NAS WebUI endpoint:
   ```ini
   CLIENT=remote-webui
   WEBUI_URL=http://192.168.1.50:8080
   WEBUI_USER=admin
   WEBUI_PASS=your-password
   ```
   (Remote `transmission` RPC and `aria2` JSON-RPC URLs are also supported over LAN/VPN.)
3. **Shared Storage Export:**
   Set `BT_ANDROID_USE_SHARED_STORAGE=true` (or set `TARGET_PATH=$HOME/storage/shared/Download/bt_blocklists.p2p`) to place the validated blocklist in Android shared storage for local Android BitTorrent apps.
4. **Android Doze & Background Execution Limits:**
   - Install both the **Termux:API** Android app and `pkg install termux-api` so `termux-job-scheduler` and `termux-wake-lock` are available.
   - Exempt Termux from battery optimization: **Android Settings -> Apps -> Termux -> Battery -> Unrestricted**.
   - Even with `termux-job-scheduler --persisted true`, Android Doze may batch or defer periodic runs when the screen is off. You can always trigger an immediate sync from Termux with `bt-blocklist-sync` or `bt-blocklist-ui --tui`.
