"""Command-line interface for bt-blocklist-sync."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import logging
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .clients import CLIENT_ADAPTERS, get_client_adapter
from .config import SyncConfig, default_config_path, load_config
from .schedulers import get_scheduler_status, install_scheduler
from .sync_engine import (
    load_state,
    rollback_from_backup,
    save_state,
    setup_logging,
    single_instance_lock,
    sync_blocklist,
    sync_trackers,
)


def build_status_report(cfg: SyncConfig) -> dict[str, Any]:
    state = load_state(cfg.state_file)
    logger = logging.getLogger("bt-blocklist-sync.status")
    if not logger.handlers:
        logger.addHandler(logging.NullHandler())
    adapter = get_client_adapter(cfg, logger)
    client_status = adapter.detect_status()

    target_info: dict[str, Any] = {"path": str(cfg.target_path), "exists": False}
    if cfg.target_path.is_file():
        st = cfg.target_path.stat()
        target_info.update(
            {
                "exists": True,
                "size_bytes": st.st_size,
                "mtime": dt.datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
            }
        )
    bak_path = cfg.target_path.with_name(f"{cfg.target_path.name}.bak")
    scheduler_status = get_scheduler_status(cfg.platform)
    return {
        "version": __version__,
        "platform": cfg.platform,
        "config_path": str(cfg.config_path),
        "client": cfg.client,
        "reload_mode": cfg.reload_mode,
        "source_url": cfg.source_url,
        "target": target_info,
        "backup_exists": bak_path.is_file(),
        "trackers_enabled": cfg.trackers_enabled,
        "tracker_urls": cfg.tracker_urls,
        "tracker_target_path": str(cfg.tracker_target_path),
        "client_status": client_status,
        "state": state,
        "scheduler_status": scheduler_status,
        "timer_status": scheduler_status,
    }


def format_status_text(report: dict[str, Any]) -> str:
    target = report["target"]
    state = report["state"]
    cs = report["client_status"]

    lines = [
        f"=== bt-blocklist-sync v{report['version']} status ({report.get('platform', 'linux')}) ===",
        f"Client profile:    {report['client']} (reload_mode={report['reload_mode']})",
        f"Source URL:        {report['source_url']}",
        f"Target filter:     {target['path']}",
    ]
    if target["exists"]:
        lines.append(f"Target file:       EXISTS ({target['size_bytes']:,} bytes, mtime={target['mtime']})")
    else:
        lines.append("Target file:       MISSING")
    lines.append(f"Backup (.bak):     {'EXISTS' if report['backup_exists'] else 'none'}")
    lines.append(f"Trackers sync:     {'enabled' if report['trackers_enabled'] else 'disabled'} ({len(report['tracker_urls'])} source(s))")
    lines.append(f"Client running:    {'YES' if cs.get('running') else 'no'}")
    if cs.get("pids"):
        lines.append(f"Client PIDs:       {cs['pids']}")
    if "webui_enabled" in cs:
        lines.append(
            f"WebUI API:         {'ENABLED (' + cs['webui_url'] + ')' if cs['webui_enabled'] else 'disabled'}"
        )
    if "ip_filter_enabled" in cs:
        lines.append(
            f"Client config:     IPFilteringEnabled={cs['ip_filter_enabled']}, IPFilter={cs['ip_filter_path']}"
        )
    if state:
        lines.extend(
            [
                f"Last check (UTC):  {state.get('last_check_utc', 'never')}",
                f"Last update (UTC): {state.get('last_update_utc', 'never')}",
                f"Upstream ETag:     {state.get('etag') or '<none>'}",
                f"Upstream Modified: {state.get('last_modified') or '<none>'}",
                f"Validated rules:   {state.get('valid_rules', 'unknown')} (skipped: {state.get('invalid_lines', 'unknown')})",
                f"Last apply:        method={state.get('last_apply_method', 'n/a')}, status={state.get('last_apply_status', 'n/a')}, rules={state.get('qbt_reported_rules', 'n/a')}",
            ]
        )
    else:
        lines.append("Sync state:        no runs recorded yet")

    lines.append(f"\n=== Background Scheduler ({report.get('platform', 'linux')}) ===")
    lines.append(report.get("scheduler_status", report.get("timer_status", "")))
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bt-blocklist-sync",
        description="Automated cross-platform BitTorrent IP blocklist & tracker sync engine.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--config", type=Path, default=None, help="Path to config.env")
    parser.add_argument(
        "--client",
        choices=sorted(CLIENT_ADAPTERS.keys()),
        help="Override configured BitTorrent client adapter",
    )
    parser.add_argument(
        "--check",
        "--dry-run",
        dest="dry_run",
        action="store_true",
        help="Check upstream metadata and preview actions without making changes",
    )
    parser.add_argument("--force", action="store_true", help="Bypass ETag/Last-Modified cache and force download")
    parser.add_argument("--force-reload", action="store_true", help="Reload/apply to client even if content unchanged")
    parser.add_argument("--no-reload", action="store_true", help="Update files on disk without reloading the client")
    parser.add_argument("--sync-trackers", action="store_true", help="Also sync & deduplicate upstream tracker lists")
    parser.add_argument("--rollback", action="store_true", help="Restore blocklist from .bak backup and re-apply")
    parser.add_argument("--status", action="store_true", help="Print current sync, client, and scheduler status")
    parser.add_argument("--json", action="store_true", help="Format --status output as JSON")
    parser.add_argument(
        "--install-timer",
        "--install-scheduler",
        dest="install_timer",
        action="store_true",
        help="Generate and enable the native background scheduler (systemd/Task Scheduler/launchd/Termux)",
    )
    parser.add_argument("--timer-interval", default="6h", help="Scheduler interval (default: 6h)")
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable debug logging")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    overrides: dict[str, Any] = {}
    if args.client:
        overrides["CLIENT"] = args.client
    if args.no_reload:
        overrides["RELOAD_MODE"] = "none"
    if args.sync_trackers:
        overrides["TRACKERS_ENABLED"] = "true"

    cfg_path = args.config or default_config_path()
    cfg = load_config(cfg_path, overrides=overrides)

    if args.status:
        report = build_status_report(cfg)
        if args.json:
            print(json.dumps(report, indent=2, sort_keys=True))
        else:
            print(format_status_text(report))
        return 0

    if args.install_timer:
        res = install_scheduler(interval=args.timer_interval, enable=True, platform_name=cfg.platform)
        print(f"Installed {res['backend']} ({res['platform']}):")
        for artifact in res["artifacts"]:
            print(f"  {artifact}")
        print(f"Enabled & started: {res['enabled']}")
        if res.get("note"):
            print(res["note"])
        return 0

    logger = setup_logging(cfg.log_file, verbose=args.verbose)

    with single_instance_lock() as acquired:
        if not acquired:
            logger.warning("Another bt-blocklist-sync instance is currently running; exiting.")
            return 0

        adapter = get_client_adapter(cfg, logger)
        state = load_state(cfg.state_file)

        if args.rollback:
            if args.dry_run:
                logger.info("[dry-run] Would restore %s from .bak and re-apply to %s", cfg.target_path, cfg.client)
                return 0
            if not rollback_from_backup(cfg.target_path, logger=logger):
                return 1
            res = adapter.apply(blocklist_changed=True, dry_run=False)
            state["last_apply_method"] = res.method
            state["last_apply_status"] = f"rollback:{res.status}"
            if res.reported_rules is not None:
                state["qbt_reported_rules"] = res.reported_rules
            save_state(cfg.state_file, state)
            return 0 if res.ok else 1

        try:
            bl_res = sync_blocklist(cfg, state, logger, dry_run=args.dry_run, force=args.force)
        except Exception as exc:
            logger.error("Blocklist sync failed: %s", exc)
            return 1

        trackers: list[str] = []
        trackers_changed = False
        if cfg.trackers_enabled:
            try:
                tr_res = sync_trackers(cfg, state, logger, dry_run=args.dry_run)
                trackers = tr_res.get("trackers", [])
                trackers_changed = bool(tr_res.get("changed"))
            except Exception as exc:
                logger.error("Tracker sync failed: %s", exc)
                return 1

        should_apply = bl_res.get("changed") or trackers_changed or args.force_reload
        if should_apply:
            apply_res = adapter.apply(
                blocklist_changed=bool(bl_res.get("changed")),
                trackers=trackers or None,
                dry_run=args.dry_run,
            )
            if not args.dry_run:
                state["last_apply_method"] = apply_res.method
                state["last_apply_status"] = apply_res.status
                if apply_res.reported_rules is not None:
                    state["qbt_reported_rules"] = apply_res.reported_rules

        if not args.dry_run:
            save_state(cfg.state_file, state)
        return 0


if __name__ == "__main__":
    sys.exit(main())
