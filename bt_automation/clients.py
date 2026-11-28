"""Pluggable cross-platform BitTorrent client adapters for blocklist & tracker application."""

from __future__ import annotations

import base64
import contextlib
import csv
import http.cookiejar
import io
import json
import logging
import os
import re
import shlex
import shutil
import signal
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .config import SyncConfig, detect_platform, platform_config_home, read_ini_sections
from .sync_engine import USER_AGENT

QBT_APPLIED_RE = re.compile(
    r"(?:Всего применённых правил:\s*(\d+)|Successfully parsed the provided IP filter:\s*(\d+)\s*rules)",
    re.IGNORECASE,
)


@dataclass
class ApplyResult:
    ok: bool
    method: str
    status: str
    reported_rules: int | None = None
    message: str = ""


class BaseClientAdapter:
    name: str = "base"

    def __init__(self, cfg: SyncConfig, logger: logging.Logger):
        self.cfg = cfg
        self.logger = logger

    def detect_status(self) -> dict[str, Any]:
        return {"client": self.name, "running": False, "details": "not implemented"}

    def apply(
        self,
        *,
        blocklist_changed: bool,
        trackers: list[str] | None = None,
        dry_run: bool = False,
    ) -> ApplyResult:
        raise NotImplementedError


def _find_windows_processes(exe_names: tuple[str, ...]) -> list[dict[str, Any]]:
    wanted = {name.lower() if name.lower().endswith(".exe") else f"{name.lower()}.exe" for name in exe_names}
    res = subprocess.run(["tasklist", "/FO", "CSV", "/NH"], capture_output=True, text=True, check=False)
    if res.returncode != 0:
        return []
    procs: list[dict[str, Any]] = []
    for row in csv.reader(io.StringIO(res.stdout)):
        if len(row) < 2:
            continue
        image_name = row[0].strip()
        if image_name.lower() not in wanted:
            continue
        try:
            pid = int(row[1].strip())
        except ValueError:
            continue
        if pid == os.getpid():
            continue
        procs.append({"pid": pid, "exe": image_name, "args": [image_name], "unit": None})
    return procs


def _find_ps_processes(exe_names: tuple[str, ...]) -> list[dict[str, Any]]:
    res = subprocess.run(["ps", "-xo", "pid=,comm=,args="], capture_output=True, text=True, check=False)
    if res.returncode != 0:
        return []
    wanted = set(exe_names)
    procs: list[dict[str, Any]] = []
    for line in res.stdout.splitlines():
        parts = line.strip().split(None, 2)
        if len(parts) < 2:
            continue
        try:
            pid = int(parts[0])
        except ValueError:
            continue
        if pid == os.getpid():
            continue
        comm = Path(parts[1]).name
        raw_args = parts[2] if len(parts) > 2 else parts[1]
        args = shlex.split(raw_args) if raw_args else [comm]
        exe = args[0] if args else comm
        if comm not in wanted and Path(exe).name not in wanted:
            continue
        if any(flag in args[1:] for flag in ("-h", "--help", "-v", "--version")):
            continue
        procs.append({"pid": pid, "exe": exe, "args": args, "unit": None})
    return procs


def find_running_processes(exe_names: tuple[str, ...]) -> list[dict[str, Any]]:
    """Cross-platform discovery of running user BitTorrent processes (Linux, Windows, macOS, Android)."""
    if sys.platform == "win32":
        return _find_windows_processes(exe_names)

    proc_root = Path("/proc")
    if proc_root.is_dir() and hasattr(os, "getuid"):
        my_uid = os.getuid()
        procs: list[dict[str, Any]] = []
        try:
            entries = list(proc_root.iterdir())
        except OSError:
            entries = []
        for entry in entries:
            if not entry.name.isdigit():
                continue
            pid = int(entry.name)
            if pid == os.getpid():
                continue
            try:
                if entry.stat().st_uid != my_uid:
                    continue
                raw_cmd = (entry / "cmdline").read_bytes()
                if not raw_cmd:
                    continue
                args = [a.decode("utf-8", errors="replace") for a in raw_cmd.split(b"\x00") if a]
                if not args or Path(args[0]).name not in exe_names:
                    continue
                if any(flag in args[1:] for flag in ("-h", "--help", "-v", "--version")):
                    continue
                unit = None
                try:
                    cgroup = (entry / "cgroup").read_text(encoding="utf-8", errors="replace").strip()
                    match = re.search(r"/([^/\n]+\.service)\s*$", cgroup)
                    if match:
                        unit = match.group(1)
                except OSError:
                    pass
                procs.append({"pid": pid, "exe": args[0], "args": args, "unit": unit})
            except OSError:
                continue
        return procs

    return _find_ps_processes(exe_names)


def _pid_is_alive(pid: int) -> bool:
    if sys.platform == "win32":
        res = subprocess.run(
            ["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"],
            capture_output=True,
            text=True,
            check=False,
        )
        return f'"{pid}"' in res.stdout
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def ensure_qbt_conf_settings(
    conf_path: Path,
    target_path: Path,
    logger: logging.Logger,
    *,
    tracker_urls: list[str] | None = None,
    update_trackers: bool = False,
    dry_run: bool = False,
) -> bool:
    """
    Safely update [BitTorrent] IP filter (and optional tracker) keys in qBittorrent.conf/.ini
    without disturbing @ByteArray(...) values, categories, save paths, or unrelated settings.
    """
    if not conf_path.is_file():
        logger.warning("qBittorrent config not found at %s; skipping config edit.", conf_path)
        return False

    desired: dict[str, str] = {
        r"Session\IPFilteringEnabled": "true",
        r"Session\IPFilter": str(target_path),
    }
    if update_trackers and tracker_urls:
        desired[r"Session\AddTrackersFromURLEnabled"] = "true"
        desired[r"Session\AdditionalTrackersURL"] = tracker_urls[0]

    lines = conf_path.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)
    in_bt = False
    bt_found = False
    bt_end_idx = len(lines)
    found_idx: dict[str, int] = {}
    current_vals: dict[str, str] = {}

    for idx, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            sec = stripped[1:-1].strip()
            if in_bt:
                bt_end_idx = idx
                in_bt = False
            if sec == "BitTorrent":
                in_bt = True
                bt_found = True
            continue
        if in_bt and "=" in line:
            k, v = line.split("=", 1)
            key = k.strip()
            if key in desired:
                found_idx[key] = idx
                current_vals[key] = v.strip()

    changes = {k: v for k, v in desired.items() if current_vals.get(k) != v}
    if not changes:
        return False

    if dry_run:
        logger.info("[dry-run] Would update %s keys: %s", conf_path, ", ".join(changes))
        return True

    backup = conf_path.with_name(f"{conf_path.name}.bt-blocklist-sync.bak")
    if not backup.exists():
        shutil.copy2(conf_path, backup)

    new_lines = list(lines)
    insertions: list[str] = []
    for key, val in desired.items():
        if key in found_idx:
            new_lines[found_idx[key]] = f"{key}={val}\n"
        else:
            insertions.append(f"{key}={val}\n")

    if insertions:
        if bt_found:
            insert_at = bt_end_idx
            while insert_at > 0 and new_lines[insert_at - 1].strip() == "":
                insert_at -= 1
            for item in reversed(insertions):
                new_lines.insert(insert_at, item)
        else:
            if new_lines and not new_lines[-1].endswith("\n"):
                new_lines[-1] += "\n"
            new_lines.append("\n[BitTorrent]\n")
            new_lines.extend(insertions)

    tmp = conf_path.with_name(f".{conf_path.name}.tmp.{os.getpid()}")
    with tmp.open("w", encoding="utf-8") as handle:
        handle.writelines(new_lines)
        handle.flush()
        os.fsync(handle.fileno())
    with contextlib.suppress(OSError):
        shutil.copymode(conf_path, tmp)
    os.replace(tmp, conf_path)
    logger.info("Updated %s (%s)", conf_path, ", ".join(changes))
    return True


def wait_for_qbt_log_rules(log_path: Path, start_offset: int, timeout_sec: int = 20) -> int | None:
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        if log_path.is_file():
            try:
                size = log_path.stat().st_size
                offset = start_offset if size >= start_offset else 0
                with log_path.open("r", encoding="utf-8", errors="replace") as handle:
                    handle.seek(offset)
                    chunk = handle.read()
                matches = list(QBT_APPLIED_RE.finditer(chunk))
                if matches:
                    last = matches[-1]
                    count = last.group(1) or last.group(2)
                    if count:
                        return int(count)
            except OSError:
                pass
        time.sleep(0.5)
    return None


class QBittorrentAdapter(BaseClientAdapter):
    name = "qbittorrent"
    exe_names = ("qbittorrent", "qbittorrent-nox", "qbittorrent.exe", "qbittorrent-nox.exe")

    def _webui_info(self) -> dict[str, Any]:
        ini = read_ini_sections(self.cfg.qbt_conf)
        prefs = ini.get("Preferences", {})
        override_url = self.cfg.raw.get("WEBUI_URL", "").strip()
        if override_url:
            return {
                "enabled": True,
                "url": override_url.rstrip("/"),
                "username": self.cfg.raw.get("WEBUI_USER", prefs.get(r"WebUI\Username", "admin")),
                "password": self.cfg.raw.get("WEBUI_PASS", ""),
            }
        enabled = prefs.get(r"WebUI\Enabled", "false").lower() == "true"
        addr = prefs.get(r"WebUI\Address", "127.0.0.1").strip()
        if addr in ("*", "0.0.0.0", "::", ""):
            addr = "127.0.0.1"
        port = prefs.get(r"WebUI\Port", "8080").strip() or "8080"
        scheme = "https" if prefs.get(r"WebUI\HTTPS\Enabled", "false").lower() == "true" else "http"
        return {
            "enabled": enabled,
            "url": f"{scheme}://{addr}:{port}",
            "username": self.cfg.raw.get("WEBUI_USER", prefs.get(r"WebUI\Username", "admin")),
            "password": self.cfg.raw.get("WEBUI_PASS", ""),
        }

    def detect_status(self) -> dict[str, Any]:
        ini = read_ini_sections(self.cfg.qbt_conf)
        bt = ini.get("BitTorrent", {})
        procs = find_running_processes(self.exe_names)
        webui = self._webui_info()
        return {
            "client": self.name,
            "running": bool(procs),
            "pids": [p["pid"] for p in procs],
            "units": [p["unit"] for p in procs if p["unit"]],
            "webui_enabled": webui["enabled"],
            "webui_url": webui["url"],
            "ip_filter_enabled": bt.get(r"Session\IPFilteringEnabled", "<unset>"),
            "ip_filter_path": bt.get(r"Session\IPFilter", "<unset>"),
        }

    def _reload_via_webui(self, webui: dict[str, Any], trackers: list[str] | None) -> ApplyResult:
        base_url = webui["url"]
        jar = http.cookiejar.CookieJar()
        handlers: list[Any] = [urllib.request.HTTPCookieProcessor(jar)]
        if base_url.startswith("https://"):
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            handlers.append(urllib.request.HTTPSHandler(context=ctx))
        opener = urllib.request.build_opener(*handlers)

        def call(endpoint: str, data: dict[str, str] | None = None) -> tuple[int, str]:
            encoded = urllib.parse.urlencode(data).encode("utf-8") if data is not None else None
            req = urllib.request.Request(
                f"{base_url}{endpoint}",
                data=encoded,
                headers={"Referer": base_url, "Origin": base_url, "User-Agent": USER_AGENT},
            )
            with opener.open(req, timeout=10) as resp:
                return resp.status, resp.read().decode("utf-8", errors="replace")

        try:
            need_login = False
            try:
                call("/api/v2/app/version")
            except urllib.error.HTTPError as exc:
                if exc.code == 403:
                    need_login = True
                else:
                    raise

            if need_login:
                if not webui.get("password"):
                    return ApplyResult(False, "webui", "auth_required", message="WEBUI_PASS not set")
                _, body = call(
                    "/api/v2/auth/login",
                    {"username": webui["username"], "password": webui["password"]},
                )
                if body.strip() != "Ok.":
                    return ApplyResult(False, "webui", "auth_failed", message=body.strip())

            offset = self.cfg.qbt_log.stat().st_size if self.cfg.qbt_log.is_file() else 0
            call("/api/v2/app/setPreferences", {"json": json.dumps({"ip_filter_enabled": False})})
            time.sleep(0.5)
            payload: dict[str, Any] = {
                "ip_filter_enabled": True,
                "ip_filter_path": str(self.cfg.target_path),
            }
            if self.cfg.qbt_update_trackers and trackers:
                payload["add_trackers_enabled"] = True
                payload["add_trackers"] = "\n".join(trackers)
            call("/api/v2/app/setPreferences", {"json": json.dumps(payload)})
            rules = wait_for_qbt_log_rules(self.cfg.qbt_log, offset, timeout_sec=15) if self.cfg.qbt_log.is_file() else None
            self.logger.info("Reloaded qBittorrent IP filter live via WebUI (%s)", base_url)
            return ApplyResult(True, "webui", "applied", reported_rules=rules)
        except Exception as exc:
            self.logger.warning("qBittorrent WebUI reload unavailable (%s): %s", base_url, exc)
            return ApplyResult(False, "webui", "unreachable", message=str(exc))

    def _graceful_restart(self, procs: list[dict[str, Any]]) -> ApplyResult:
        primary = procs[0]
        unit = primary.get("unit")
        pids = [p["pid"] for p in procs]
        plat = detect_platform()
        self.logger.info(
            "Gracefully stopping qBittorrent (PIDs=%s%s) (timeout=%ds)...",
            pids,
            f", unit={unit}" if unit else "",
            self.cfg.stop_timeout,
        )
        for pid in pids:
            if plat == "windows":
                # Graceful WM_CLOSE without /F to let qBittorrent flush resume data cleanly
                subprocess.run(["taskkill", "/PID", str(pid)], capture_output=True, text=True, check=False)
            else:
                try:
                    os.kill(pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                except PermissionError as exc:
                    return ApplyResult(False, "restart", "permission_denied", message=str(exc))

        deadline = time.monotonic() + self.cfg.stop_timeout
        while time.monotonic() < deadline:
            alive = [pid for pid in pids if _pid_is_alive(pid)]
            if not alive:
                break
            time.sleep(0.5)
        else:
            self.logger.warning(
                "qBittorrent did not exit within %ds; refusing forced kill to protect resume DB.",
                self.cfg.stop_timeout,
            )
            return ApplyResult(False, "restart", "stop_timeout_deferred")

        time.sleep(0.5)
        ensure_qbt_conf_settings(
            self.cfg.qbt_conf,
            self.cfg.target_path,
            self.logger,
            tracker_urls=self.cfg.tracker_urls,
            update_trackers=self.cfg.qbt_update_trackers,
            dry_run=False,
        )

        offset = self.cfg.qbt_log.stat().st_size if self.cfg.qbt_log.is_file() else 0
        exe = primary.get("exe") or "qbittorrent"
        method = "detached-relaunch"

        if plat == "windows":
            method = "windows-detached"
            creationflags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            subprocess.Popen([exe], creationflags=creationflags)
        elif plat == "macos":
            method = "macos-open"
            if shutil.which("open") and Path("/Applications/qbittorrent.app").is_dir():
                subprocess.run(["open", "-a", "qbittorrent"], capture_output=True, text=True, check=False)
            else:
                subprocess.Popen([exe], start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        else:
            if unit and shutil.which("systemctl"):
                method = "systemd-user-unit"
                res = subprocess.run(["systemctl", "--user", "start", unit], capture_output=True, text=True, check=False)
                if res.returncode != 0:
                    unit = None
            if not unit:
                if shutil.which("systemd-run"):
                    method = "systemd-run-transient"
                    cmd = [
                        "systemd-run",
                        "--user",
                        "--quiet",
                        f"--unit=bt-blocklist-relaunch-{int(time.time())}",
                        "--collect",
                        "--slice=app.slice",
                        exe,
                    ]
                    if Path(exe).name == "qbittorrent":
                        cmd.append("--no-splash")
                    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
                    if res.returncode != 0:
                        return ApplyResult(False, method, "relaunch_failed", message=res.stderr.strip())
                else:
                    cmd = [exe]
                    if Path(exe).name == "qbittorrent":
                        cmd.append("--no-splash")
                    subprocess.Popen(cmd, start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        rules = wait_for_qbt_log_rules(self.cfg.qbt_log, offset, timeout_sec=25)
        new_procs = find_running_processes(self.exe_names)
        if not new_procs:
            return ApplyResult(False, method, "relaunch_not_running", reported_rules=rules)
        self.logger.info("qBittorrent restarted cleanly (%s, PIDs=%s)", method, [p["pid"] for p in new_procs])
        return ApplyResult(True, method, "applied", reported_rules=rules)

    def apply(
        self,
        *,
        blocklist_changed: bool,
        trackers: list[str] | None = None,
        dry_run: bool = False,
    ) -> ApplyResult:
        mode = self.cfg.reload_mode
        if mode == "none":
            if not find_running_processes(self.exe_names):
                ensure_qbt_conf_settings(
                    self.cfg.qbt_conf,
                    self.cfg.target_path,
                    self.logger,
                    tracker_urls=self.cfg.tracker_urls,
                    update_trackers=self.cfg.qbt_update_trackers,
                    dry_run=dry_run,
                )
            return ApplyResult(True, "none", "skipped_by_config")

        procs = find_running_processes(self.exe_names)
        if dry_run:
            ensure_qbt_conf_settings(
                self.cfg.qbt_conf,
                self.cfg.target_path,
                self.logger,
                tracker_urls=self.cfg.tracker_urls,
                update_trackers=self.cfg.qbt_update_trackers,
                dry_run=True,
            )
            webui = self._webui_info()
            if not procs:
                return ApplyResult(True, "offline", "dry_run")
            if webui["enabled"] and mode in ("auto", "webui"):
                return ApplyResult(True, "webui", "dry_run")
            return ApplyResult(True, "restart", "dry_run")

        if not procs:
            ensure_qbt_conf_settings(
                self.cfg.qbt_conf,
                self.cfg.target_path,
                self.logger,
                tracker_urls=self.cfg.tracker_urls,
                update_trackers=self.cfg.qbt_update_trackers,
                dry_run=False,
            )
            return ApplyResult(True, "offline", "ready_on_next_start")

        webui = self._webui_info()
        if mode in ("auto", "webui") and webui["enabled"]:
            res = self._reload_via_webui(webui, trackers)
            if res.ok or mode == "webui":
                return res
            self.logger.info("Falling back to graceful qBittorrent restart...")

        if mode in ("auto", "restart"):
            return self._graceful_restart(procs)

        return ApplyResult(False, mode, "unsupported_reload_mode")


class QBittorrentNoxAdapter(QBittorrentAdapter):
    name = "qbittorrent-nox"
    exe_names = ("qbittorrent-nox", "qbittorrent-nox.exe")


class RemoteWebUIAdapter(QBittorrentAdapter):
    """Remote WebUI target adapter for NAS/desktop clients (ideal for Android/Termux or headless nodes)."""

    name = "remote-webui"
    exe_names = ()

    def _remote_webui_info(self) -> dict[str, Any]:
        url = self.cfg.raw.get("WEBUI_URL", "").strip().rstrip("/")
        return {
            "enabled": bool(url),
            "url": url or "http://127.0.0.1:8080",
            "username": self.cfg.raw.get("WEBUI_USER", "admin"),
            "password": self.cfg.raw.get("WEBUI_PASS", ""),
        }

    def detect_status(self) -> dict[str, Any]:
        webui = self._remote_webui_info()
        return {
            "client": self.name,
            "running": webui["enabled"],
            "webui_enabled": webui["enabled"],
            "webui_url": webui["url"],
            "remote_only": True,
        }

    def apply(
        self,
        *,
        blocklist_changed: bool,
        trackers: list[str] | None = None,
        dry_run: bool = False,
    ) -> ApplyResult:
        webui = self._remote_webui_info()
        if self.cfg.reload_mode == "none":
            return ApplyResult(True, "remote-webui", "skipped_by_config")
        if not webui["enabled"]:
            return ApplyResult(
                False,
                "remote-webui",
                "missing_webui_url",
                message="Set WEBUI_URL (e.g., http://192.168.1.10:8080) to target a remote client.",
            )
        if dry_run:
            self.logger.info("[dry-run] Would reload remote WebUI target at %s", webui["url"])
            return ApplyResult(True, "remote-webui", "dry_run")
        return self._reload_via_webui(webui, trackers)


class TransmissionAdapter(BaseClientAdapter):
    """Transmission desktop/daemon adapter (settings.json + JSON-RPC blocklist-update)."""

    name = "transmission"

    def _settings_path(self) -> Path:
        raw = self.cfg.raw.get("TRANSMISSION_SETTINGS", "").strip()
        if raw:
            return Path(raw)
        cfg_home = platform_config_home(self.cfg.platform)
        for candidate in (
            cfg_home / "transmission-daemon" / "settings.json",
            cfg_home / "transmission" / "settings.json",
        ):
            if candidate.is_file():
                return candidate
        return cfg_home / "transmission-daemon" / "settings.json"

    def _rpc_url(self) -> str:
        return self.cfg.raw.get("TRANSMISSION_RPC_URL", "http://127.0.0.1:9091/transmission/rpc").strip()

    def detect_status(self) -> dict[str, Any]:
        procs = find_running_processes(
            ("transmission-daemon", "transmission-gtk", "transmission-qt", "transmission-qt.exe")
        )
        settings = self._settings_path()
        return {
            "client": self.name,
            "running": bool(procs),
            "pids": [p["pid"] for p in procs],
            "settings_path": str(settings),
            "settings_exists": settings.is_file(),
            "rpc_url": self._rpc_url(),
        }

    def update_settings_json(self, settings_path: Path, dry_run: bool = False) -> bool:
        if not settings_path.is_file():
            return False
        data = json.loads(settings_path.read_text(encoding="utf-8"))
        desired_url = self.cfg.source_url
        if data.get("blocklist-enabled") is True and data.get("blocklist-url") == desired_url:
            return False
        if dry_run:
            self.logger.info("[dry-run] Would update Transmission settings.json at %s", settings_path)
            return True
        data["blocklist-enabled"] = True
        data["blocklist-url"] = desired_url
        tmp = settings_path.with_name(f".{settings_path.name}.tmp.{os.getpid()}")
        with tmp.open("w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=4, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, settings_path)
        return True

    def rpc_blocklist_update(self) -> ApplyResult:
        rpc_url = self._rpc_url()
        headers = {"Content-Type": "application/json", "User-Agent": USER_AGENT}
        user = self.cfg.raw.get("TRANSMISSION_USER", "")
        pwd = self.cfg.raw.get("TRANSMISSION_PASS", "")
        if user:
            token = base64.b64encode(f"{user}:{pwd}".encode("utf-8")).decode("ascii")
            headers["Authorization"] = f"Basic {token}"

        def post_rpc(payload: dict[str, Any], session_id: str = "") -> tuple[dict[str, Any], str]:
            req_headers = dict(headers)
            if session_id:
                req_headers["X-Transmission-Session-Id"] = session_id
            req = urllib.request.Request(
                rpc_url,
                data=json.dumps(payload).encode("utf-8"),
                headers=req_headers,
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=15) as resp:
                    return json.loads(resp.read().decode("utf-8")), session_id
            except urllib.error.HTTPError as exc:
                if exc.code == 409:
                    new_sid = exc.headers.get("X-Transmission-Session-Id", "")
                    if new_sid and not session_id:
                        return post_rpc(payload, new_sid)
                raise

        try:
            _, sid = post_rpc(
                {
                    "method": "session-set",
                    "arguments": {
                        "blocklist-enabled": True,
                        "blocklist-url": self.cfg.source_url,
                    },
                }
            )
            result, _ = post_rpc({"method": "blocklist-update"}, sid)
            size = result.get("arguments", {}).get("blocklist-size")
            return ApplyResult(True, "transmission-rpc", "applied", reported_rules=size)
        except Exception as exc:
            return ApplyResult(False, "transmission-rpc", "unreachable", message=str(exc))

    def apply(
        self,
        *,
        blocklist_changed: bool,
        trackers: list[str] | None = None,
        dry_run: bool = False,
    ) -> ApplyResult:
        settings_path = self._settings_path()
        if dry_run:
            self.update_settings_json(settings_path, dry_run=True)
            return ApplyResult(True, "transmission-rpc", "dry_run")
        if self.cfg.reload_mode != "none":
            rpc_res = self.rpc_blocklist_update()
            if rpc_res.ok:
                return rpc_res
        self.update_settings_json(settings_path, dry_run=False)
        return ApplyResult(True, "transmission-settings", "updated_on_disk")


class DelugeAdapter(BaseClientAdapter):
    """Deluge blocklist plugin config adapter."""

    name = "deluge"

    def _blocklist_conf(self) -> Path:
        base = Path(self.cfg.raw.get("DELUGE_CONFIG_DIR") or str(platform_config_home(self.cfg.platform) / "deluge"))
        return base / "blocklist.conf"

    def detect_status(self) -> dict[str, Any]:
        procs = find_running_processes(("deluged", "deluge", "deluge-gtk", "deluge.exe"))
        conf = self._blocklist_conf()
        return {"client": self.name, "running": bool(procs), "blocklist_conf": str(conf), "exists": conf.is_file()}

    def update_blocklist_conf(self, conf_path: Path, dry_run: bool = False) -> bool:
        header = {"file": 1, "format": 1}
        body: dict[str, Any] = {}
        if conf_path.is_file():
            raw = conf_path.read_text(encoding="utf-8", errors="replace").strip()
            decoder = json.JSONDecoder()
            idx = 0
            objs: list[dict[str, Any]] = []
            while idx < len(raw):
                while idx < len(raw) and raw[idx].isspace():
                    idx += 1
                if idx >= len(raw):
                    break
                obj, end = decoder.raw_decode(raw, idx)
                if isinstance(obj, dict):
                    objs.append(obj)
                idx = end
            if len(objs) >= 2:
                header, body = objs[0], objs[1]
            elif len(objs) == 1:
                body = objs[0]

        if body.get("url") == str(self.cfg.target_path) and body.get("load_on_start") is True:
            return False
        if dry_run:
            return True

        body.update({"url": str(self.cfg.target_path), "list_type": "PeerGuardian", "load_on_start": True})
        conf_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = conf_path.with_name(f".{conf_path.name}.tmp.{os.getpid()}")
        with tmp.open("w", encoding="utf-8") as handle:
            handle.write(json.dumps(header, indent=2) + json.dumps(body, indent=2) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, conf_path)
        return True

    def apply(self, *, blocklist_changed: bool, trackers: list[str] | None = None, dry_run: bool = False) -> ApplyResult:
        self.update_blocklist_conf(self._blocklist_conf(), dry_run=dry_run)
        if dry_run:
            return ApplyResult(True, "deluge-conf", "dry_run")
        return ApplyResult(True, "deluge-conf", "updated_on_disk")


class RTorrentAdapter(BaseClientAdapter):
    """rTorrent managed rc snippet adapter (never clobbers user's primary .rtorrent.rc)."""

    name = "rtorrent"

    def _snippet_path(self) -> Path:
        raw = self.cfg.raw.get("RTORRENT_RC_SNIPPET", "").strip()
        if raw:
            return Path(raw)
        return platform_config_home(self.cfg.platform) / "bt-blocklist-sync" / "rtorrent-blocklist.rc"

    def detect_status(self) -> dict[str, Any]:
        procs = find_running_processes(("rtorrent",))
        snippet = self._snippet_path()
        return {"client": self.name, "running": bool(procs), "snippet_path": str(snippet), "exists": snippet.is_file()}

    def apply(self, *, blocklist_changed: bool, trackers: list[str] | None = None, dry_run: bool = False) -> ApplyResult:
        snippet = self._snippet_path()
        content = (
            "# Auto-generated by bt-blocklist-sync — include from ~/.rtorrent.rc via:\n"
            f"#   try_import = {snippet}\n"
            f'method.set_key = event.download.inserted_new, bt_blocklist_path, "print = {self.cfg.target_path}"\n'
        )
        if dry_run:
            return ApplyResult(True, "rtorrent-snippet", "dry_run")
        snippet.parent.mkdir(parents=True, exist_ok=True)
        snippet.write_text(content, encoding="utf-8")
        return ApplyResult(True, "rtorrent-snippet", "updated_on_disk")


class Aria2Adapter(BaseClientAdapter):
    """aria2c adapter: updates bt-tracker in aria2.conf + optional JSON-RPC live update."""

    name = "aria2"

    def _conf_path(self) -> Path:
        raw = self.cfg.raw.get("ARIA2_CONF", "").strip()
        if raw:
            return Path(raw)
        return platform_config_home(self.cfg.platform) / "aria2" / "aria2.conf"

    def detect_status(self) -> dict[str, Any]:
        procs = find_running_processes(("aria2c", "aria2c.exe"))
        conf = self._conf_path()
        return {"client": self.name, "running": bool(procs), "aria2_conf": str(conf), "exists": conf.is_file()}

    def update_aria2_conf(self, conf_path: Path, trackers: list[str], dry_run: bool = False) -> bool:
        if not trackers:
            return False
        joined = ",".join(trackers)
        desired_line = f"bt-tracker={joined}\n"
        lines = conf_path.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True) if conf_path.is_file() else []
        replaced = False
        for idx, line in enumerate(lines):
            if line.strip().startswith("bt-tracker="):
                if line.strip() == desired_line.strip():
                    return False
                lines[idx] = desired_line
                replaced = True
                break
        if not replaced:
            if lines and not lines[-1].endswith("\n"):
                lines[-1] += "\n"
            lines.append(desired_line)
        if dry_run:
            return True
        conf_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = conf_path.with_name(f".{conf_path.name}.tmp.{os.getpid()}")
        with tmp.open("w", encoding="utf-8") as handle:
            handle.writelines(lines)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, conf_path)
        return True

    def apply(self, *, blocklist_changed: bool, trackers: list[str] | None = None, dry_run: bool = False) -> ApplyResult:
        tracker_list = trackers or []
        if not tracker_list and self.cfg.tracker_target_path.is_file():
            tracker_list = [
                line.strip()
                for line in self.cfg.tracker_target_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
        self.update_aria2_conf(self._conf_path(), tracker_list, dry_run=dry_run)
        if dry_run:
            return ApplyResult(True, "aria2-conf", "dry_run")

        rpc_url = self.cfg.raw.get("ARIA2_RPC_URL", "").strip()
        if rpc_url and tracker_list and self.cfg.reload_mode != "none":
            params: list[Any] = []
            secret = self.cfg.raw.get("ARIA2_RPC_SECRET", "").strip()
            if secret:
                params.append(f"token:{secret}")
            params.append({"bt-tracker": ",".join(tracker_list)})
            payload = {"jsonrpc": "2.0", "id": "bt-blocklist-sync", "method": "aria2.changeGlobalOption", "params": params}
            try:
                req = urllib.request.Request(
                    rpc_url,
                    data=json.dumps(payload).encode("utf-8"),
                    headers={"Content-Type": "application/json", "User-Agent": USER_AGENT},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=10):
                    return ApplyResult(True, "aria2-rpc", "applied")
            except Exception as exc:
                self.logger.warning("aria2 RPC live update failed: %s", exc)
        return ApplyResult(True, "aria2-conf", "updated_on_disk")


class CustomHookAdapter(BaseClientAdapter):
    """Generic user-configurable hook adapter."""

    name = "custom"

    def detect_status(self) -> dict[str, Any]:
        return {"client": self.name, "running": False, "hook_cmd": self.cfg.raw.get("CUSTOM_RELOAD_CMD", "")}

    def apply(self, *, blocklist_changed: bool, trackers: list[str] | None = None, dry_run: bool = False) -> ApplyResult:
        cmd_str = self.cfg.raw.get("CUSTOM_RELOAD_CMD", "").strip()
        if not cmd_str:
            return ApplyResult(True, "custom", "no_hook_configured")
        if dry_run:
            self.logger.info("[dry-run] Would execute custom reload command: %s", cmd_str)
            return ApplyResult(True, "custom", "dry_run")
        env = dict(os.environ)
        env["BT_BLOCKLIST_PATH"] = str(self.cfg.target_path)
        env["BT_TRACKERLIST_PATH"] = str(self.cfg.tracker_target_path)
        env["BT_BLOCKLIST_CHANGED"] = "1" if blocklist_changed else "0"
        res = subprocess.run(shlex.split(cmd_str), env=env, capture_output=True, text=True, check=False)
        if res.returncode != 0:
            return ApplyResult(False, "custom", "hook_failed", message=res.stderr.strip())
        return ApplyResult(True, "custom", "applied")


CLIENT_ADAPTERS: dict[str, type[BaseClientAdapter]] = {
    "qbittorrent": QBittorrentAdapter,
    "qbittorrent-nox": QBittorrentNoxAdapter,
    "remote-webui": RemoteWebUIAdapter,
    "transmission": TransmissionAdapter,
    "deluge": DelugeAdapter,
    "rtorrent": RTorrentAdapter,
    "aria2": Aria2Adapter,
    "custom": CustomHookAdapter,
}


def get_client_adapter(cfg: SyncConfig, logger: logging.Logger) -> BaseClientAdapter:
    cls = CLIENT_ADAPTERS.get(cfg.client)
    if cls is None:
        raise ValueError(f"Unsupported client profile '{cfg.client}'. Supported: {', '.join(sorted(CLIENT_ADAPTERS))}")
    return cls(cfg, logger)
