"""Core sync engine: conditional HTTP fetch, validation, tracker merge, atomic install & rollback."""

from __future__ import annotations

import contextlib
import datetime as dt
import gzip
import hashlib
import ipaddress
import json
import logging
import logging.handlers
import os
import re
import shutil
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path
from typing import Any, Iterator

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None  # type: ignore[assignment]

try:
    import msvcrt
except ImportError:
    msvcrt = None  # type: ignore[assignment]

from . import __version__
from .config import SyncConfig, platform_runtime_dir

USER_AGENT = f"bt-blocklist-sync/{__version__} (+https://github.com/Naunter/BT_BlockLists)"

# PeerGuardian .p2p: Description:startIP-endIP
P2P_LINE_RE = re.compile(r"^.*:([0-9a-fA-F:.]+)-([0-9a-fA-F:.]+)\s*$")
# eMule .dat: startIP - endIP , level , Description
DAT_LINE_RE = re.compile(r"^\s*([0-9a-fA-F:.]+)\s*-\s*([0-9a-fA-F:.]+)\s*,\s*\d+\s*,.*$")
# Plain-text IP range: startIP-endIP
PLAIN_RANGE_RE = re.compile(r"^\s*([0-9a-fA-F:.]+)\s*-\s*([0-9a-fA-F:.]+)\s*$")
# Valid BitTorrent tracker URL schemes
TRACKER_URL_RE = re.compile(r"^(?:https?|udp|wss?)://[^\s]+$", re.IGNORECASE)


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def setup_logging(log_file: Path, verbose: bool = False) -> logging.Logger:
    logger = logging.getLogger("bt-blocklist-sync")
    logger.setLevel(logging.DEBUG if verbose else logging.INFO)
    logger.handlers.clear()

    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", datefmt="%Y-%m-%d %H:%M:%S")
    stream_handler = logging.StreamHandler(sys.stdout)
    stream_handler.setLevel(logging.DEBUG if verbose else logging.INFO)
    stream_handler.setFormatter(fmt)
    logger.addHandler(stream_handler)

    try:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.handlers.RotatingFileHandler(
            log_file, maxBytes=1_048_576, backupCount=3, encoding="utf-8"
        )
        file_handler.setLevel(logging.DEBUG)
        file_handler.setFormatter(fmt)
        logger.addHandler(file_handler)
    except OSError as exc:
        logger.warning("Could not open log file %s: %s", log_file, exc)

    return logger


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_state(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


def save_state(path: Path, state: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    with tmp.open("w", encoding="utf-8") as handle:
        json.dump(state, handle, indent=2, sort_keys=True)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, path)


@contextlib.contextmanager
def single_instance_lock(
    lock_name: str = "bt-blocklist-sync.lock",
    lock_dir: Path | None = None,
) -> Iterator[bool]:
    """Cross-platform single-instance lock (fcntl.flock on Unix, msvcrt/lockfile on Windows)."""
    target_dir = lock_dir or platform_runtime_dir()
    target_dir.mkdir(parents=True, exist_ok=True)
    lock_path = target_dir / lock_name

    if fcntl is not None:
        handle = lock_path.open("a+", encoding="utf-8")
        acquired = False
        try:
            try:
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                acquired = True
            except BlockingIOError:
                acquired = False
            yield acquired
        finally:
            if acquired:
                with contextlib.suppress(OSError):
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
            with contextlib.suppress(OSError):
                handle.close()
        return

    if msvcrt is not None:  # pragma: no cover - Windows runtime
        handle = lock_path.open("a+b")
        acquired = False
        try:
            if lock_path.stat().st_size == 0:
                handle.write(b"0")
                handle.flush()
            handle.seek(0)
            try:
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                acquired = True
            except OSError:
                acquired = False
            yield acquired
        finally:
            if acquired:
                with contextlib.suppress(OSError):
                    handle.seek(0)
                    msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            with contextlib.suppress(OSError):
                handle.close()
        return

    # Pure POSIX/generic atomic lockfile fallback
    fd: int | None = None
    try:
        fd = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        os.write(fd, str(os.getpid()).encode("ascii"))
        yield True
    except FileExistsError:
        yield False
    finally:
        if fd is not None:
            with contextlib.suppress(OSError):
                os.close(fd)
            with contextlib.suppress(OSError):
                lock_path.unlink()


def http_request_with_retry(
    url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    timeout: int = 30,
    retries: int = 3,
    logger: logging.Logger | None = None,
):
    req_headers = {"User-Agent": USER_AGENT}
    if headers:
        req_headers.update(headers)

    last_err: Exception | None = None
    for attempt in range(1, retries + 1):
        try:
            req = urllib.request.Request(url, method=method, headers=req_headers)
            return urllib.request.urlopen(req, timeout=timeout)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_err = exc
            if isinstance(exc, urllib.error.HTTPError) and exc.code in (304, 400, 401, 403, 404):
                raise
            if attempt < retries:
                delay = 3 * attempt
                if logger:
                    logger.warning(
                        "HTTP %s %s failed (attempt %d/%d): %s; retrying in %ds",
                        method,
                        url,
                        attempt,
                        retries,
                        exc,
                        delay,
                    )
                time.sleep(delay)
    assert last_err is not None
    raise last_err


def fetch_upstream_head(url: str, logger: logging.Logger | None = None) -> dict[str, Any]:
    with http_request_with_retry(url, method="HEAD", timeout=25, retries=3, logger=logger) as resp:
        hdrs = resp.headers
        return {
            "status": resp.status,
            "final_url": resp.geturl(),
            "etag": (hdrs.get("ETag") or "").strip(),
            "last_modified": (hdrs.get("Last-Modified") or "").strip(),
            "content_length": (hdrs.get("Content-Length") or "").strip(),
            "content_type": (hdrs.get("Content-Type") or "").strip(),
        }


def fetch_github_asset_digest(
    api_url: str, source_url: str, logger: logging.Logger | None = None
) -> str | None:
    if not api_url:
        return None
    asset_name = Path(urllib.parse.urlparse(source_url).path).name
    try:
        with http_request_with_retry(
            api_url,
            method="GET",
            headers={"Accept": "application/vnd.github+json"},
            timeout=15,
            retries=1,
            logger=logger,
        ) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        for asset in data.get("assets", []):
            if asset.get("name") == asset_name:
                digest = asset.get("digest") or ""
                if digest.startswith("sha256:"):
                    return digest.split(":", 1)[1].strip().lower()
    except Exception as exc:
        if logger:
            logger.debug("Optional GitHub API digest check skipped: %s", exc)
    return None


def download_file(url: str, dest: Path, logger: logging.Logger | None = None) -> dict[str, Any]:
    with http_request_with_retry(url, method="GET", timeout=120, retries=3, logger=logger) as resp:
        hdrs = resp.headers
        digest = hashlib.sha256()
        total = 0
        with dest.open("wb") as out:
            while True:
                chunk = resp.read(256 * 1024)
                if not chunk:
                    break
                out.write(chunk)
                digest.update(chunk)
                total += len(chunk)
            out.flush()
            os.fsync(out.fileno())
        return {
            "bytes": total,
            "sha256": digest.hexdigest(),
            "etag": (hdrs.get("ETag") or "").strip(),
            "last_modified": (hdrs.get("Last-Modified") or "").strip(),
            "content_length": (hdrs.get("Content-Length") or "").strip(),
        }


def extract_blocklist(downloaded: Path, extracted: Path, logger: logging.Logger | None = None) -> str:
    """Detect archive format by magic bytes and extract to `extracted`."""
    with downloaded.open("rb") as handle:
        magic = handle.read(4)

    if magic[:2] == b"\x1f\x8b":
        if logger:
            logger.debug("Detected gzip archive; decompressing...")
        with gzip.open(downloaded, "rb") as gz_in, extracted.open("wb") as out:
            shutil.copyfileobj(gz_in, out, length=1024 * 1024)
            out.flush()
            os.fsync(out.fileno())
        return "gzip"

    if magic[:4] == b"PK\x03\x04":
        if logger:
            logger.debug("Detected zip archive; extracting blocklist member...")
        with zipfile.ZipFile(downloaded, "r") as zf:
            candidates = [i for i in zf.infolist() if not i.is_dir() and i.file_size > 0]
            if not candidates:
                raise ValueError("ZIP archive contains no non-empty files")
            preferred = [
                i for i in candidates if i.filename.lower().endswith((".p2p", ".dat", ".txt"))
            ]
            chosen = max(preferred or candidates, key=lambda i: i.file_size)
            with zf.open(chosen, "r") as z_in, extracted.open("wb") as out:
                shutil.copyfileobj(z_in, out, length=1024 * 1024)
                out.flush()
                os.fsync(out.fileno())
        return "zip"

    shutil.copy2(downloaded, extracted)
    return "plain"


def _classify_ip_rule(line: str) -> str | None:
    """Classify and validate a single blocklist line as 'p2p', 'dat', or 'plain'."""
    match = P2P_LINE_RE.match(line)
    kind = "p2p"
    if not match:
        match = DAT_LINE_RE.match(line)
        kind = "dat"
    if not match:
        match = PLAIN_RANGE_RE.match(line)
        kind = "plain"

    if match:
        try:
            start_ip = ipaddress.ip_address(match.group(1))
            end_ip = ipaddress.ip_address(match.group(2))
            if start_ip.version == end_ip.version and int(start_ip) <= int(end_ip):
                return kind
        except ValueError:
            return None
        return None

    # Plain-text single IP or CIDR blocklist line (e.g. 203.0.113.5 or 203.0.113.0/24)
    token = line.split()[0]
    try:
        if "/" in token:
            ipaddress.ip_network(token, strict=False)
        else:
            ipaddress.ip_address(token)
        return "plain"
    except ValueError:
        return None


def validate_blocklist(path: Path, min_rules: int = 10000, min_valid_ratio: float = 0.90) -> dict[str, Any]:
    """Validate that `path` is a non-empty PeerGuardian (.p2p), eMule (.dat), or plain-text IP filter."""
    size = path.stat().st_size
    if size == 0:
        raise ValueError("Extracted blocklist file is empty")

    with path.open("rb") as handle:
        sample = handle.read(4096)
    if b"\x00" in sample:
        raise ValueError("Extracted blocklist contains NUL bytes (binary/corrupt file)")
    head_lower = sample.lstrip()[:256].lower()
    if head_lower.startswith((b"<!doctype html", b"<html", b"<?xml")):
        raise ValueError("Extracted blocklist appears to be HTML/XML rather than an IP blocklist")

    total_lines = 0
    non_comment_lines = 0
    valid_rules = 0
    invalid_lines = 0
    fmt_counts = {"p2p": 0, "dat": 0, "plain": 0}

    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for raw_line in handle:
            total_lines += 1
            line = raw_line.strip()
            if not line or line.startswith("#") or line.startswith("//") or line.startswith(";"):
                continue
            non_comment_lines += 1

            kind = _classify_ip_rule(line)
            if kind is None:
                invalid_lines += 1
                continue

            valid_rules += 1
            fmt_counts[kind] += 1

    if valid_rules < min_rules:
        raise ValueError(
            f"Validation failed: only {valid_rules} valid IP rules found (minimum required: {min_rules})"
        )

    valid_ratio = valid_rules / max(non_comment_lines, 1)
    if valid_ratio < min_valid_ratio:
        raise ValueError(
            f"Validation failed: valid rule ratio {valid_ratio:.2%} below {min_valid_ratio:.0%} "
            f"({valid_rules} valid / {invalid_lines} invalid)"
        )

    detected_format = max(fmt_counts, key=lambda k: fmt_counts[k])
    return {
        "size_bytes": size,
        "total_lines": total_lines,
        "valid_rules": valid_rules,
        "invalid_lines": invalid_lines,
        "valid_ratio": round(valid_ratio, 6),
        "format": detected_format,
    }


def merge_and_deduplicate_trackers(raw_lists: list[str]) -> list[str]:
    """Extract, validate, and deduplicate BitTorrent tracker URLs while preserving order."""
    seen: set[str] = set()
    merged: list[str] = []
    for raw in raw_lists:
        for line in raw.splitlines():
            candidate = line.strip()
            if not candidate or candidate.startswith("#"):
                continue
            if not TRACKER_URL_RE.match(candidate):
                continue
            key = candidate.lower()
            if key not in seen:
                seen.add(key)
                merged.append(candidate)
    return merged


def atomic_install_with_backup(staged_src: Path, target_path: Path, logger: logging.Logger | None = None) -> None:
    """Atomically install `staged_src` to `target_path`, keeping an atomic `.bak` rollback copy."""
    target_path.parent.mkdir(parents=True, exist_ok=True)
    bak_path = target_path.with_name(f"{target_path.name}.bak")
    local_tmp = target_path.with_name(f".{target_path.name}.tmp.{os.getpid()}")

    try:
        shutil.copyfile(staged_src, local_tmp)
        with contextlib.suppress(OSError):
            os.chmod(local_tmp, 0o644)
        with local_tmp.open("rb") as handle:
            os.fsync(handle.fileno())

        if target_path.is_file():
            bak_tmp = target_path.with_name(f".{target_path.name}.bak.tmp.{os.getpid()}")
            shutil.copy2(target_path, bak_tmp)
            with bak_tmp.open("rb") as handle:
                os.fsync(handle.fileno())
            os.replace(bak_tmp, bak_path)
            if logger:
                logger.debug("Saved rollback backup to %s", bak_path)

        os.replace(local_tmp, target_path)
    finally:
        if local_tmp.exists():
            with contextlib.suppress(OSError):
                local_tmp.unlink()


def rollback_from_backup(target_path: Path, logger: logging.Logger | None = None) -> bool:
    """Restore `target_path` atomically from `<target_path>.bak`."""
    bak_path = target_path.with_name(f"{target_path.name}.bak")
    if not bak_path.is_file():
        if logger:
            logger.error("No backup file found at %s", bak_path)
        return False
    tmp = target_path.with_name(f".{target_path.name}.rollback.{os.getpid()}")
    try:
        shutil.copy2(bak_path, tmp)
        with tmp.open("rb") as handle:
            os.fsync(handle.fileno())
        os.replace(tmp, target_path)
        if logger:
            logger.info("Restored %s from backup %s", target_path, bak_path)
        return True
    finally:
        if tmp.exists():
            with contextlib.suppress(OSError):
                tmp.unlink()


def sync_blocklist(
    cfg: SyncConfig,
    state: dict[str, Any],
    logger: logging.Logger,
    *,
    dry_run: bool = False,
    force: bool = False,
) -> dict[str, Any]:
    """Run conditional upstream blocklist sync. Returns a structured result dict."""
    now_iso = utc_now_iso()
    logger.info("Checking upstream blocklist: %s", cfg.source_url)
    head = fetch_upstream_head(cfg.source_url, logger=logger)

    target_exists = cfg.target_path.is_file() and cfg.target_path.stat().st_size > 0
    current_target_sha = sha256_file(cfg.target_path) if target_exists else ""

    same_source = state.get("source_url") == cfg.source_url
    same_etag = bool(head["etag"]) and state.get("etag") == head["etag"]
    same_mtime = bool(head["last_modified"]) and state.get("last_modified") == head["last_modified"]
    same_len = bool(head["content_length"]) and state.get("content_length") == head["content_length"]
    target_matches = target_exists and bool(state.get("target_sha256")) and current_target_sha == state.get("target_sha256")
    up_to_date = same_source and target_matches and (same_etag or (same_mtime and same_len))

    if up_to_date and not force:
        logger.info(
            "Blocklist is already up to date (ETag=%s, Last-Modified=%s, rules=%s). Skipping download.",
            head["etag"] or "<none>",
            head["last_modified"] or "<none>",
            state.get("valid_rules", "unknown"),
        )
        state["last_check_utc"] = now_iso
        return {"changed": False, "up_to_date": True, "head": head}

    if dry_run:
        logger.info(
            "[dry-run] Update available: upstream ETag=%s (local=%s), Last-Modified=%s (local=%s), size=%s bytes",
            head["etag"] or "<none>",
            state.get("etag") or "<none>",
            head["last_modified"] or "<none>",
            state.get("last_modified") or "<none>",
            head["content_length"] or "unknown",
        )
        return {"changed": True, "up_to_date": False, "dry_run": True, "head": head}

    expected_sha = fetch_github_asset_digest(cfg.github_api_url, cfg.source_url, logger=logger)
    with tempfile.TemporaryDirectory(prefix="bt-blocklist-sync-") as tmp_dir:
        tmp_path = Path(tmp_dir)
        downloaded = tmp_path / "downloaded.bin"
        extracted = tmp_path / "extracted.p2p"

        logger.info("Downloading upstream blocklist (%s bytes)...", head["content_length"] or "unknown")
        dl_info = download_file(cfg.source_url, downloaded, logger=logger)

        if expected_sha:
            if dl_info["sha256"].lower() != expected_sha:
                raise ValueError(
                    f"Archive SHA-256 mismatch: expected {expected_sha}, got {dl_info['sha256']}"
                )
            logger.info("Verified upstream SHA-256 digest: %s", expected_sha)

        archive_kind = extract_blocklist(downloaded, extracted, logger=logger)
        stats = validate_blocklist(extracted, min_rules=cfg.min_rules)
        new_target_sha = sha256_file(extracted)

        logger.info(
            "Validated blocklist (%s -> %s): %d valid rules, %d invalid skipped, %d bytes (sha256=%s)",
            archive_kind,
            stats["format"],
            stats["valid_rules"],
            stats["invalid_lines"],
            stats["size_bytes"],
            new_target_sha[:12],
        )

        content_changed = (not target_exists) or (new_target_sha != current_target_sha)
        if content_changed:
            atomic_install_with_backup(extracted, cfg.target_path, logger=logger)
            logger.info("Atomically installed updated blocklist to %s", cfg.target_path)
            state["last_update_utc"] = now_iso
        else:
            logger.info("Extracted blocklist is byte-identical to %s; skipping replacement.", cfg.target_path)

    state.update(
        {
            "source_url": cfg.source_url,
            "target_path": str(cfg.target_path),
            "etag": dl_info["etag"] or head["etag"],
            "last_modified": dl_info["last_modified"] or head["last_modified"],
            "content_length": dl_info["content_length"] or head["content_length"],
            "archive_sha256": dl_info["sha256"],
            "target_sha256": new_target_sha,
            "valid_rules": stats["valid_rules"],
            "invalid_lines": stats["invalid_lines"],
            "format": stats["format"],
            "last_check_utc": now_iso,
        }
    )
    return {"changed": content_changed, "up_to_date": not content_changed, "stats": stats}


def sync_trackers(
    cfg: SyncConfig,
    state: dict[str, Any],
    logger: logging.Logger,
    *,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Fetch, validate, merge, deduplicate, and atomically install upstream BitTorrent tracker lists."""
    if not cfg.tracker_urls:
        return {"changed": False, "count": 0, "trackers": []}

    logger.info("Checking %d upstream tracker list(s)...", len(cfg.tracker_urls))
    if dry_run:
        logger.info("[dry-run] Would fetch and merge tracker lists from: %s", ", ".join(cfg.tracker_urls))
        return {"changed": False, "dry_run": True, "count": 0, "trackers": []}

    raw_lists: list[str] = []
    for url in cfg.tracker_urls:
        try:
            with http_request_with_retry(url, method="GET", timeout=25, retries=2, logger=logger) as resp:
                raw_lists.append(resp.read().decode("utf-8", errors="replace"))
        except Exception as exc:
            logger.warning("Failed to fetch tracker list %s: %s", url, exc)

    trackers = merge_and_deduplicate_trackers(raw_lists)
    if not trackers:
        raise ValueError("No valid tracker URLs found across configured tracker sources")

    rendered = "\n".join(trackers) + "\n"
    new_sha = hashlib.sha256(rendered.encode("utf-8")).hexdigest()
    current_sha = sha256_file(cfg.tracker_target_path) if cfg.tracker_target_path.is_file() else ""
    changed = new_sha != current_sha

    if changed:
        with tempfile.TemporaryDirectory(prefix="bt-trackers-") as tmp_dir:
            staged = Path(tmp_dir) / "trackers.txt"
            staged.write_text(rendered, encoding="utf-8")
            atomic_install_with_backup(staged, cfg.tracker_target_path, logger=logger)
        logger.info("Installed %d deduplicated trackers to %s", len(trackers), cfg.tracker_target_path)
        state["trackers_last_update_utc"] = utc_now_iso()
    else:
        logger.info("Tracker list unchanged (%d trackers).", len(trackers))

    state.update(
        {
            "tracker_urls": cfg.tracker_urls,
            "tracker_target_path": str(cfg.tracker_target_path),
            "tracker_sha256": new_sha,
            "tracker_count": len(trackers),
        }
    )
    return {"changed": changed, "count": len(trackers), "trackers": trackers}
