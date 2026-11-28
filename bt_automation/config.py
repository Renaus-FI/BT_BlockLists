"""Cross-platform configuration management for bt-blocklist-sync (Linux, Windows, macOS, Android)."""

from __future__ import annotations

import contextlib
import os
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


def detect_platform() -> str:
    """Return normalized platform identifier: 'linux', 'windows', 'macos', or 'android'."""
    override = os.environ.get("BT_BLOCKLIST_PLATFORM", "").strip().lower()
    if override in ("linux", "windows", "macos", "android"):
        return override
    if sys.platform == "win32":
        return "windows"
    if sys.platform == "darwin":
        return "macos"
    if (
        os.environ.get("ANDROID_ROOT")
        or os.environ.get("TERMUX_VERSION")
        or Path("/data/data/com.termux").is_dir()
    ):
        return "android"
    return "linux"


def xdg_config_home() -> Path:
    return Path(os.environ.get("XDG_CONFIG_HOME") or (Path.home() / ".config"))


def xdg_data_home() -> Path:
    return Path(os.environ.get("XDG_DATA_HOME") or (Path.home() / ".local" / "share"))


def xdg_state_home() -> Path:
    return Path(os.environ.get("XDG_STATE_HOME") or (Path.home() / ".local" / "state"))


def xdg_runtime_dir() -> Path:
    return Path(os.environ.get("XDG_RUNTIME_DIR") or tempfile.gettempdir())


def android_shared_storage_dir() -> Path | None:
    """Return Android shared storage directory when running under Termux, if available."""
    for candidate in (Path.home() / "storage" / "shared", Path("/sdcard")):
        if candidate.is_dir():
            return candidate
    return None


def platform_config_home(platform_name: str | None = None) -> Path:
    plat = platform_name or detect_platform()
    if plat == "windows":
        return Path(os.environ.get("APPDATA") or (Path.home() / "AppData" / "Roaming"))
    if plat == "macos":
        return Path.home() / "Library" / "Application Support"
    return xdg_config_home()


def platform_data_home(platform_name: str | None = None) -> Path:
    plat = platform_name or detect_platform()
    if plat == "windows":
        return Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local"))
    if plat == "macos":
        return Path.home() / "Library" / "Application Support"
    if plat == "android":
        shared_flag = os.environ.get("BT_ANDROID_USE_SHARED_STORAGE", "").strip().lower()
        if shared_flag in ("1", "true", "yes", "on"):
            shared = android_shared_storage_dir()
            if shared is not None:
                return shared / "Download"
    return xdg_data_home()


def platform_state_home(platform_name: str | None = None) -> Path:
    plat = platform_name or detect_platform()
    if plat == "windows":
        return Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local"))
    if plat == "macos":
        return Path.home() / "Library" / "Application Support"
    return xdg_state_home()


def platform_log_dir(platform_name: str | None = None) -> Path:
    plat = platform_name or detect_platform()
    if plat == "macos":
        return Path.home() / "Library" / "Logs" / DEFAULT_APP_NAME
    if plat == "windows":
        return platform_state_home("windows") / DEFAULT_APP_NAME / "logs"
    return platform_state_home(plat) / DEFAULT_APP_NAME


def platform_runtime_dir(platform_name: str | None = None) -> Path:
    plat = platform_name or detect_platform()
    if plat == "windows":
        return Path(os.environ.get("TEMP") or os.environ.get("TMP") or tempfile.gettempdir())
    if plat == "macos":
        return Path(os.environ.get("TMPDIR") or tempfile.gettempdir())
    if plat == "android":
        prefix_tmp = Path(os.environ.get("PREFIX", "/data/data/com.termux/files/usr")) / "tmp"
        if prefix_tmp.is_dir():
            return prefix_tmp
        return Path(tempfile.gettempdir())
    return xdg_runtime_dir()


def default_qbt_paths(platform_name: str | None = None) -> tuple[Path, Path]:
    plat = platform_name or detect_platform()
    if plat == "windows":
        conf = platform_config_home("windows") / "qBittorrent" / "qBittorrent.ini"
        log = platform_data_home("windows") / "qBittorrent" / "logs" / "qbittorrent.log"
        return conf, log
    if plat == "macos":
        qt_conf = Path.home() / ".config" / "qBittorrent" / "qBittorrent.conf"
        pref_conf = Path.home() / "Library" / "Preferences" / "qBittorrent.ini"
        conf = qt_conf if qt_conf.is_file() or not pref_conf.is_file() else pref_conf
        log = Path.home() / "Library" / "Application Support" / "qBittorrent" / "logs" / "qbittorrent.log"
        return conf, log
    return (
        xdg_config_home() / "qBittorrent" / "qBittorrent.conf",
        xdg_data_home() / "qBittorrent" / "logs" / "qbittorrent.log",
    )


DEFAULT_APP_NAME = "bt-blocklist-sync"


def default_config_path(platform_name: str | None = None) -> Path:
    return platform_config_home(platform_name) / DEFAULT_APP_NAME / "config.env"


def default_state_dir(platform_name: str | None = None) -> Path:
    return platform_state_home(platform_name) / DEFAULT_APP_NAME


def default_state_file(platform_name: str | None = None) -> Path:
    return default_state_dir(platform_name) / "state.json"


def default_log_file(platform_name: str | None = None) -> Path:
    return platform_log_dir(platform_name) / "sync.log"


DEFAULT_CONFIG_PATH = default_config_path()
DEFAULT_STATE_DIR = default_state_dir()
DEFAULT_STATE_FILE = default_state_file()
DEFAULT_LOG_FILE = default_log_file()
DEFAULT_BLOCKLIST_URL = (
    "https://github.com/Naunter/BT_BlockLists/releases/latest/download/bt_blocklists.gz"
)
DEFAULT_GITHUB_API_URL = (
    "https://api.github.com/repos/Naunter/BT_BlockLists/releases/latest"
)
DEFAULT_TRACKER_URLS = "https://cf.trackerslist.com/best.txt"

ENV_KEYS = (
    "CLIENT",
    "SOURCE_URL",
    "GITHUB_API_URL",
    "TARGET_PATH",
    "MIN_RULES",
    "TRACKERS_ENABLED",
    "TRACKER_URLS",
    "TRACKER_TARGET_PATH",
    "QBT_CONF",
    "QBT_LOG",
    "QBT_UPDATE_TRACKERS",
    "RELOAD_MODE",
    "GRACEFUL_STOP_TIMEOUT",
    "WEBUI_URL",
    "WEBUI_USER",
    "WEBUI_PASS",
    "TRANSMISSION_SETTINGS",
    "TRANSMISSION_RPC_URL",
    "TRANSMISSION_USER",
    "TRANSMISSION_PASS",
    "DELUGE_CONFIG_DIR",
    "RTORRENT_RC_SNIPPET",
    "ARIA2_CONF",
    "ARIA2_RPC_URL",
    "ARIA2_RPC_SECRET",
    "CUSTOM_RELOAD_CMD",
    "STATE_FILE",
    "LOG_FILE",
)


def parse_bool(value: str, default: bool = False) -> bool:
    if not value:
        return default
    return value.strip().lower() in ("1", "true", "yes", "on")


def expand_path_str(raw: str) -> str:
    return os.path.expandvars(os.path.expanduser(raw))


def parse_env_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        values[key] = expand_path_str(val)
    return values


def save_env_file(path: Path, values: dict[str, str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "# bt-blocklist-sync configuration",
        "# Managed by bt-blocklist-sync / bt-blocklist-ui",
        "",
    ]
    for key in ENV_KEYS:
        if key in values and values[key] != "":
            val = values[key]
            if any(ch in val for ch in (" ", "#", "'", '"')):
                val = '"' + val.replace('"', '\\"') + '"'
            lines.append(f"{key}={val}")
    for key in sorted(k for k in values if k not in ENV_KEYS and values[k] != ""):
        lines.append(f"{key}={values[key]}")
    content = "\n".join(lines) + "\n"
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    with tmp.open("w", encoding="utf-8") as handle:
        handle.write(content)
        handle.flush()
        os.fsync(handle.fileno())
    with contextlib.suppress(OSError):
        os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def read_ini_sections(path: Path) -> dict[str, dict[str, str]]:
    """Read Qt/INI config files preserving raw values without escaping distortion."""
    sections: dict[str, dict[str, str]] = {}
    if not path.is_file():
        return sections
    current = ""
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith(";"):
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            current = stripped[1:-1].strip()
            sections.setdefault(current, {})
            continue
        if "=" in line:
            k, v = line.split("=", 1)
            sections.setdefault(current, {})[k.strip()] = v.strip()
    return sections


@dataclass
class SyncConfig:
    config_path: Path
    client: str
    source_url: str
    github_api_url: str
    target_path: Path
    min_rules: int
    trackers_enabled: bool
    tracker_urls: list[str]
    tracker_target_path: Path
    qbt_conf: Path
    qbt_log: Path
    qbt_update_trackers: bool
    reload_mode: str
    stop_timeout: int
    state_file: Path
    log_file: Path
    platform: str = "linux"
    raw: dict[str, str] = field(default_factory=dict)

    def to_env_dict(self) -> dict[str, str]:
        data = dict(self.raw)
        data.update(
            {
                "CLIENT": self.client,
                "SOURCE_URL": self.source_url,
                "GITHUB_API_URL": self.github_api_url,
                "TARGET_PATH": str(self.target_path),
                "MIN_RULES": str(self.min_rules),
                "TRACKERS_ENABLED": "true" if self.trackers_enabled else "false",
                "TRACKER_URLS": ",".join(self.tracker_urls),
                "TRACKER_TARGET_PATH": str(self.tracker_target_path),
                "QBT_CONF": str(self.qbt_conf),
                "QBT_LOG": str(self.qbt_log),
                "QBT_UPDATE_TRACKERS": "true" if self.qbt_update_trackers else "false",
                "RELOAD_MODE": self.reload_mode,
                "GRACEFUL_STOP_TIMEOUT": str(self.stop_timeout),
                "STATE_FILE": str(self.state_file),
                "LOG_FILE": str(self.log_file),
            }
        )
        return data


def load_config(config_path: Path | None = None, overrides: dict[str, Any] | None = None) -> SyncConfig:
    plat = detect_platform()
    cfg_file = config_path or default_config_path(plat)
    merged = parse_env_file(cfg_file)
    for key in ENV_KEYS:
        if key in os.environ:
            merged[key] = expand_path_str(os.environ[key])
    if overrides:
        for k, v in overrides.items():
            if v is not None:
                merged[k] = expand_path_str(str(v))

    default_qbt_conf, default_qbt_log = default_qbt_paths(plat)
    qbt_conf = Path(merged.get("QBT_CONF") or str(default_qbt_conf))
    qbt_log = Path(merged.get("QBT_LOG") or str(default_qbt_log))

    # Auto-detect existing qBittorrent Session\IPFilter if TARGET_PATH not explicitly configured
    default_target = platform_data_home(plat) / DEFAULT_APP_NAME / "bt_blocklists.p2p"
    if not merged.get("TARGET_PATH") and qbt_conf.is_file():
        ini = read_ini_sections(qbt_conf)
        configured = ini.get("BitTorrent", {}).get(r"Session\IPFilter", "").strip()
        if configured:
            default_target = Path(configured)

    target_path = Path(merged.get("TARGET_PATH") or str(default_target))
    tracker_target = Path(
        merged.get("TRACKER_TARGET_PATH")
        or str(target_path.parent / "trackers_merged.txt")
    )
    tracker_urls_raw = merged.get("TRACKER_URLS", DEFAULT_TRACKER_URLS)
    tracker_urls = [u.strip() for u in tracker_urls_raw.split(",") if u.strip()]

    default_client = "remote-webui" if plat == "android" else "qbittorrent"
    return SyncConfig(
        config_path=cfg_file,
        client=merged.get("CLIENT", default_client).strip().lower(),
        source_url=merged.get("SOURCE_URL", DEFAULT_BLOCKLIST_URL).strip(),
        github_api_url=merged.get("GITHUB_API_URL", DEFAULT_GITHUB_API_URL).strip(),
        target_path=target_path,
        min_rules=int(merged.get("MIN_RULES", "10000")),
        trackers_enabled=parse_bool(merged.get("TRACKERS_ENABLED", "false"), default=False),
        tracker_urls=tracker_urls,
        tracker_target_path=tracker_target,
        qbt_conf=qbt_conf,
        qbt_log=qbt_log,
        qbt_update_trackers=parse_bool(merged.get("QBT_UPDATE_TRACKERS", "false"), default=False),
        reload_mode=merged.get("RELOAD_MODE", "auto").strip().lower(),
        stop_timeout=int(merged.get("GRACEFUL_STOP_TIMEOUT", "30")),
        state_file=Path(merged.get("STATE_FILE") or str(default_state_file(plat))),
        log_file=Path(merged.get("LOG_FILE") or str(default_log_file(plat))),
        platform=plat,
        raw=merged,
    )
