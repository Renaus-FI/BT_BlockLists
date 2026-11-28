"""Cross-platform background scheduler generators and managers (Linux, Windows, macOS, Android)."""

from __future__ import annotations

import plistlib
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from .config import detect_platform, platform_log_dir
from .systemd_ctl import (
    SERVICE_NAME,
    TIMER_NAME,
    get_recent_journal,
    get_timer_status,
    install_systemd_units,
)

LAUNCHD_LABEL = "com.bt-blocklist-sync.agent"
WINDOWS_TASK_NAME = "BTBlocklistSync"
TERMUX_JOB_ID = 4107

_INTERVAL_RE = re.compile(r"^\s*(\d+)\s*([smhd]?)\s*$", re.IGNORECASE)


def parse_interval_seconds(interval: str, default: int = 21600) -> int:
    """Parse human interval strings like '6h', '30m', '1d', or '3600s' into seconds."""
    match = _INTERVAL_RE.match(interval or "")
    if not match:
        return default
    amount = int(match.group(1))
    unit = match.group(2).lower()
    multiplier = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[unit]
    return max(60, amount * multiplier)


def render_launchd_plist(
    exec_args: list[str],
    *,
    interval: str = "6h",
    log_dir: Path | None = None,
    label: str = LAUNCHD_LABEL,
) -> str:
    """Render a macOS launchd LaunchAgent XML plist with StartInterval and RunAtLoad."""
    logs = log_dir or platform_log_dir("macos")
    payload: dict[str, Any] = {
        "Label": label,
        "ProgramArguments": list(exec_args),
        "RunAtLoad": True,
        "StartInterval": parse_interval_seconds(interval),
        "StandardOutPath": str(logs / "launchd.stdout.log"),
        "StandardErrorPath": str(logs / "launchd.stderr.log"),
        "ProcessType": "Background",
    }
    return plistlib.dumps(payload, fmt=plistlib.FMT_XML, sort_keys=True).decode("utf-8")


def launchd_agent_path(label: str = LAUNCHD_LABEL) -> Path:
    return Path.home() / "Library" / "LaunchAgents" / f"{label}.plist"


def install_launchd_agent(
    *,
    exec_args: list[str] | None = None,
    interval: str = "6h",
    enable: bool = True,
    label: str = LAUNCHD_LABEL,
) -> tuple[Path, bool]:
    args = exec_args or [sys.executable, "-m", "bt_automation.cli"]
    log_dir = platform_log_dir("macos")
    log_dir.mkdir(parents=True, exist_ok=True)
    plist_path = launchd_agent_path(label)
    plist_path.parent.mkdir(parents=True, exist_ok=True)
    plist_path.write_text(
        render_launchd_plist(args, interval=interval, log_dir=log_dir, label=label),
        encoding="utf-8",
    )

    loaded = False
    if enable and shutil.which("launchctl"):
        subprocess.run(["launchctl", "unload", str(plist_path)], capture_output=True, text=True, check=False)
        res = subprocess.run(["launchctl", "load", "-w", str(plist_path)], capture_output=True, text=True, check=False)
        loaded = res.returncode == 0
    return plist_path, loaded


def get_launchd_status(label: str = LAUNCHD_LABEL) -> str:
    plist_path = launchd_agent_path(label)
    if not shutil.which("launchctl"):
        return f"launchctl not available (plist exists={plist_path.is_file()})"
    res = subprocess.run(["launchctl", "list", label], capture_output=True, text=True, check=False)
    if res.returncode != 0:
        return f"LaunchAgent '{label}' not loaded (plist={plist_path}, exists={plist_path.is_file()})"
    return res.stdout.strip()


def build_windows_schtasks_args(
    exec_cmd: str,
    *,
    interval: str = "6h",
    task_name: str = WINDOWS_TASK_NAME,
) -> list[str]:
    """Build schtasks.exe command arguments to create/update a recurring Windows Scheduled Task."""
    minutes = max(1, parse_interval_seconds(interval) // 60)
    if minutes % 60 == 0 and minutes < 1440:
        schedule = "HOURLY"
        modifier = str(max(1, minutes // 60))
    else:
        schedule = "MINUTE"
        modifier = str(min(1439, minutes))
    return [
        "schtasks",
        "/Create",
        "/TN",
        task_name,
        "/SC",
        schedule,
        "/MO",
        modifier,
        "/TR",
        exec_cmd,
        "/F",
    ]


def render_windows_powershell_script(
    exec_cmd: str,
    *,
    interval: str = "6h",
    task_name: str = WINDOWS_TASK_NAME,
) -> str:
    """Render a Windows PowerShell Task Scheduler registration helper."""
    seconds = parse_interval_seconds(interval)
    hours = max(1, seconds // 3600)
    return (
        "# Auto-generated Windows Task Scheduler setup for bt-blocklist-sync\n"
        f'$TaskName = "{task_name}"\n'
        f'$Command = "{exec_cmd}"\n'
        "$Action = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument \"/c $Command\"\n"
        f"$TriggerBoot = New-ScheduledTaskTrigger -AtLogOn\n"
        f"$TriggerRepeat = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(3) "
        f"-RepetitionInterval (New-TimeSpan -Hours {hours})\n"
        "$Settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries "
        "-DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew\n"
        "Register-ScheduledTask -TaskName $TaskName -Action $Action "
        "-Trigger @($TriggerBoot, $TriggerRepeat) -Settings $Settings -Force\n"
    )


def install_windows_task(
    *,
    exec_cmd: str | None = None,
    interval: str = "6h",
    enable: bool = True,
    task_name: str = WINDOWS_TASK_NAME,
) -> tuple[list[str], bool]:
    cmd_str = exec_cmd or f'"{sys.executable}" -m bt_automation.cli'
    args = build_windows_schtasks_args(cmd_str, interval=interval, task_name=task_name)
    created = False
    if enable and shutil.which("schtasks"):
        res = subprocess.run(args, capture_output=True, text=True, check=False)
        created = res.returncode == 0
    return args, created


def get_windows_task_status(task_name: str = WINDOWS_TASK_NAME) -> str:
    if not shutil.which("schtasks"):
        return f"schtasks not available (task={task_name})"
    res = subprocess.run(
        ["schtasks", "/Query", "/TN", task_name, "/FO", "LIST", "/V"],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        return (res.stderr or res.stdout).strip() or f"Windows task '{task_name}' not installed"
    return res.stdout.strip()


def render_termux_job_script(exec_cmd: str) -> str:
    """Render a Termux job wrapper script with wake-lock support and Doze-safe exit."""
    return (
        "#!/data/data/com.termux/files/usr/bin/env bash\n"
        "set -euo pipefail\n"
        "if command -v termux-wake-lock >/dev/null 2>&1; then\n"
        "  termux-wake-lock || true\n"
        "  trap 'termux-wake-unlock || true' EXIT\n"
        "fi\n"
        f"{exec_cmd}\n"
    )


def build_termux_scheduler_command(
    script_path: Path,
    *,
    interval: str = "6h",
    job_id: int = TERMUX_JOB_ID,
) -> list[str]:
    period_ms = max(900_000, parse_interval_seconds(interval) * 1000)
    return [
        "termux-job-scheduler",
        "--script",
        str(script_path),
        "--job-id",
        str(job_id),
        "--period-ms",
        str(period_ms),
        "--network",
        "any",
        "--persisted",
        "true",
    ]


def install_termux_scheduler(
    *,
    exec_cmd: str | None = None,
    interval: str = "6h",
    enable: bool = True,
    job_id: int = TERMUX_JOB_ID,
) -> tuple[Path, bool, str]:
    script_dir = Path.home() / ".local" / "bin"
    script_dir.mkdir(parents=True, exist_ok=True)
    script_path = script_dir / "bt-blocklist-termux-job.sh"
    cmd = exec_cmd or f"{sys.executable} -m bt_automation.cli"
    script_path.write_text(render_termux_job_script(cmd), encoding="utf-8")
    script_path.chmod(0o755)

    scheduled = False
    if enable and shutil.which("termux-job-scheduler"):
        args = build_termux_scheduler_command(script_path, interval=interval, job_id=job_id)
        res = subprocess.run(args, capture_output=True, text=True, check=False)
        scheduled = res.returncode == 0
    note = (
        "Android Doze notice: exempt Termux from battery optimization in Android Settings "
        "(Apps -> Termux -> Battery -> Unrestricted) for reliable periodic background sync."
    )
    return script_path, scheduled, note


def get_termux_status(job_id: int = TERMUX_JOB_ID) -> str:
    if not shutil.which("termux-job-scheduler"):
        return (
            "termux-job-scheduler not found (install Termux:API package & app). "
            "Android Doze may defer background jobs unless Termux is battery-unrestricted."
        )
    res = subprocess.run(["termux-job-scheduler", "--pending"], capture_output=True, text=True, check=False)
    out = (res.stdout or res.stderr).strip() or f"No pending Termux jobs (expected job-id={job_id})"
    return f"{out}\nNote: Exempt Termux from Android Doze/battery optimization for reliable intervals."


def install_scheduler(
    *,
    interval: str = "6h",
    enable: bool = True,
    platform_name: str | None = None,
    exec_path: str | None = None,
) -> dict[str, Any]:
    """Install the native background scheduler for the active platform."""
    plat = platform_name or detect_platform()
    if plat == "linux":
        svc, tmr, enabled = install_systemd_units(
            exec_path=exec_path or "%h/.local/bin/bt-blocklist-sync",
            interval=interval,
            enable=enable,
        )
        return {
            "platform": plat,
            "backend": "systemd --user",
            "artifacts": [str(svc), str(tmr)],
            "enabled": enabled,
        }
    if plat == "macos":
        exec_args = [exec_path] if exec_path else [sys.executable, "-m", "bt_automation.cli"]
        plist_path, loaded = install_launchd_agent(exec_args=exec_args, interval=interval, enable=enable)
        return {
            "platform": plat,
            "backend": "launchd LaunchAgent",
            "artifacts": [str(plist_path)],
            "enabled": loaded,
        }
    if plat == "windows":
        args, created = install_windows_task(exec_cmd=exec_path, interval=interval, enable=enable)
        return {
            "platform": plat,
            "backend": "Windows Task Scheduler",
            "artifacts": [" ".join(args)],
            "enabled": created,
        }
    if plat == "android":
        script_path, scheduled, note = install_termux_scheduler(
            exec_cmd=exec_path, interval=interval, enable=enable
        )
        return {
            "platform": plat,
            "backend": "Termux JobScheduler",
            "artifacts": [str(script_path)],
            "enabled": scheduled,
            "note": note,
        }
    raise ValueError(f"Unsupported platform: {plat}")


def get_scheduler_status(platform_name: str | None = None) -> str:
    plat = platform_name or detect_platform()
    if plat == "linux":
        return get_timer_status(TIMER_NAME)
    if plat == "macos":
        return get_launchd_status(LAUNCHD_LABEL)
    if plat == "windows":
        return get_windows_task_status(WINDOWS_TASK_NAME)
    if plat == "android":
        return get_termux_status(TERMUX_JOB_ID)
    return f"Unsupported platform: {plat}"


def get_recent_logs(log_file: Path, lines: int = 30, platform_name: str | None = None) -> str:
    plat = platform_name or detect_platform()
    parts: list[str] = []
    if plat == "linux":
        journal = get_recent_journal(SERVICE_NAME, lines=lines)
        if journal:
            parts.append(f"--- journalctl ---\n{journal}")
    if log_file.is_file():
        tail = "\n".join(log_file.read_text(encoding="utf-8", errors="replace").splitlines()[-lines:])
        parts.append(f"--- {log_file.name} ---\n{tail}")
    if not parts:
        return "No log entries recorded yet."
    return "\n\n".join(parts)
