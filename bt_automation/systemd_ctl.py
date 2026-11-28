"""systemd --user unit generator, status inspector, and journal reader."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

from .config import xdg_config_home

SERVICE_NAME = "bt-blocklist-sync.service"
TIMER_NAME = "bt-blocklist-sync.timer"


def render_service_unit(exec_path: str = "%h/.local/bin/bt-blocklist-sync") -> str:
    return (
        "[Unit]\n"
        "Description=Sync and apply BitTorrent IP blocklist and trackers\n"
        "After=network-online.target\n"
        "Wants=network-online.target\n"
        "\n"
        "[Service]\n"
        "Type=oneshot\n"
        f"ExecStart={exec_path}\n"
        "Nice=10\n"
        "IOSchedulingClass=best-effort\n"
        "IOSchedulingPriority=6\n"
    )


def render_timer_unit(
    on_boot: str = "3min",
    interval: str = "6h",
    randomized_delay: str = "10min",
) -> str:
    return (
        "[Unit]\n"
        "Description=Periodically sync BitTorrent IP blocklists and trackers\n"
        "\n"
        "[Timer]\n"
        f"OnBootSec={on_boot}\n"
        f"OnUnitActiveSec={interval}\n"
        f"RandomizedDelaySec={randomized_delay}\n"
        "Persistent=true\n"
        "\n"
        "[Install]\n"
        "WantedBy=timers.target\n"
    )


def systemd_user_dir() -> Path:
    return xdg_config_home() / "systemd" / "user"


def install_systemd_units(
    *,
    exec_path: str = "%h/.local/bin/bt-blocklist-sync",
    interval: str = "6h",
    enable: bool = True,
) -> tuple[Path, Path, bool]:
    unit_dir = systemd_user_dir()
    unit_dir.mkdir(parents=True, exist_ok=True)
    service_path = unit_dir / SERVICE_NAME
    timer_path = unit_dir / TIMER_NAME
    service_path.write_text(render_service_unit(exec_path=exec_path), encoding="utf-8")
    timer_path.write_text(render_timer_unit(interval=interval), encoding="utf-8")

    enabled_ok = False
    if enable and shutil.which("systemctl"):
        subprocess.run(["systemctl", "--user", "daemon-reload"], capture_output=True, text=True, check=False)
        res = subprocess.run(
            ["systemctl", "--user", "enable", "--now", TIMER_NAME],
            capture_output=True,
            text=True,
            check=False,
        )
        enabled_ok = res.returncode == 0
    return service_path, timer_path, enabled_ok


def get_timer_status(timer_name: str = TIMER_NAME) -> str:
    if not shutil.which("systemctl"):
        return "systemctl not available"
    res = subprocess.run(
        ["systemctl", "--user", "list-timers", timer_name, "--all", "--no-pager"],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        return (res.stderr or res.stdout).strip() or "systemd --user bus unavailable"
    return res.stdout.strip()


def get_recent_journal(service_name: str = SERVICE_NAME, lines: int = 30) -> str:
    if not shutil.which("journalctl"):
        return "journalctl not available"
    res = subprocess.run(
        ["journalctl", "--user", "-u", service_name, "-n", str(lines), "--no-pager"],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        return (res.stderr or res.stdout).strip() or "No journal entries available"
    return res.stdout.strip() or "No journal entries yet."
