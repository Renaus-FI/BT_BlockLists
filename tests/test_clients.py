"""Unit tests for multi-client adapters in bt_automation.clients."""

from __future__ import annotations

import json
import logging
import sys
import tempfile
import unittest
from pathlib import Path

from bt_automation.clients import (
    Aria2Adapter,
    CustomHookAdapter,
    DelugeAdapter,
    RemoteWebUIAdapter,
    RTorrentAdapter,
    TransmissionAdapter,
    ensure_qbt_conf_settings,
)
from bt_automation.config import load_config


class TestClientAdapters(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.logger = logging.getLogger("test-clients")
        self.logger.handlers.clear()
        self.logger.addHandler(logging.NullHandler())

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_qbt_conf_preserves_bytearray_and_unrelated_settings(self) -> None:
        conf = self.root / "qBittorrent.conf"
        bytearray_line = r"Qt6\TransferList\HeaderState=@ByteArray(\0\0\0\xff\0\0\x1)"
        conf.write_text(
            "[BitTorrent]\n"
            "Session\\DefaultSavePath=/srv/torrents\n"
            "Session\\IPFilteringEnabled=false\n"
            "\n"
            "[GUI]\n"
            f"{bytearray_line}\n",
            encoding="utf-8",
        )
        target = self.root / "bt_blocklists.p2p"

        changed = ensure_qbt_conf_settings(
            conf,
            target,
            self.logger,
            tracker_urls=["https://cf.trackerslist.com/best.txt"],
            update_trackers=True,
        )
        self.assertTrue(changed)
        updated = conf.read_text(encoding="utf-8")
        self.assertIn("Session\\DefaultSavePath=/srv/torrents", updated)
        self.assertIn(bytearray_line, updated)
        self.assertIn("Session\\IPFilteringEnabled=true", updated)
        self.assertIn(f"Session\\IPFilter={target}", updated)
        self.assertIn("Session\\AdditionalTrackersURL=https://cf.trackerslist.com/best.txt", updated)

        # Idempotent second run makes no changes
        self.assertFalse(
            ensure_qbt_conf_settings(
                conf,
                target,
                self.logger,
                tracker_urls=["https://cf.trackerslist.com/best.txt"],
                update_trackers=True,
            )
        )

    def test_transmission_settings_json_preserves_fields(self) -> None:
        settings = self.root / "settings.json"
        settings.write_text(
            json.dumps({"download-dir": "/data/downloads", "blocklist-enabled": False, "rpc-port": 9091}),
            encoding="utf-8",
        )
        cfg = load_config(
            self.root / "missing.env",
            overrides={"CLIENT": "transmission", "TRANSMISSION_SETTINGS": str(settings), "RELOAD_MODE": "none"},
        )
        adapter = TransmissionAdapter(cfg, self.logger)
        self.assertTrue(adapter.update_settings_json(settings))
        data = json.loads(settings.read_text(encoding="utf-8"))
        self.assertTrue(data["blocklist-enabled"])
        self.assertEqual(data["blocklist-url"], cfg.source_url)
        self.assertEqual(data["download-dir"], "/data/downloads")
        self.assertEqual(data["rpc-port"], 9091)

    def test_deluge_blocklist_conf_dual_json(self) -> None:
        deluge_dir = self.root / "deluge"
        deluge_dir.mkdir()
        conf = deluge_dir / "blocklist.conf"
        conf.write_text('{"file": 1, "format": 1}{"check_after_days": 4}\n', encoding="utf-8")
        target = self.root / "bt_blocklists.p2p"
        cfg = load_config(
            self.root / "missing.env",
            overrides={"CLIENT": "deluge", "DELUGE_CONFIG_DIR": str(deluge_dir), "TARGET_PATH": str(target)},
        )
        adapter = DelugeAdapter(cfg, self.logger)
        res = adapter.apply(blocklist_changed=True)
        self.assertTrue(res.ok)
        raw = conf.read_text(encoding="utf-8")
        self.assertIn(str(target), raw)
        self.assertIn('"check_after_days": 4', raw)

    def test_rtorrent_snippet_generation(self) -> None:
        snippet = self.root / "rtorrent-blocklist.rc"
        target = self.root / "bt_blocklists.p2p"
        cfg = load_config(
            self.root / "missing.env",
            overrides={"CLIENT": "rtorrent", "RTORRENT_RC_SNIPPET": str(snippet), "TARGET_PATH": str(target)},
        )
        res = RTorrentAdapter(cfg, self.logger).apply(blocklist_changed=True)
        self.assertTrue(res.ok)
        self.assertTrue(snippet.is_file())
        self.assertIn(str(target), snippet.read_text(encoding="utf-8"))

    def test_aria2_conf_bt_tracker_update(self) -> None:
        aria_conf = self.root / "aria2.conf"
        aria_conf.write_text("dir=/srv/aria2\nmax-concurrent-downloads=5\n", encoding="utf-8")
        cfg = load_config(
            self.root / "missing.env",
            overrides={"CLIENT": "aria2", "ARIA2_CONF": str(aria_conf), "RELOAD_MODE": "none"},
        )
        adapter = Aria2Adapter(cfg, self.logger)
        res = adapter.apply(
            blocklist_changed=False,
            trackers=["udp://t1.example:6969/announce", "https://t2.example/announce"],
        )
        self.assertTrue(res.ok)
        text = aria_conf.read_text(encoding="utf-8")
        self.assertIn("dir=/srv/aria2", text)
        self.assertIn("bt-tracker=udp://t1.example:6969/announce,https://t2.example/announce", text)

    def test_custom_hook_adapter_receives_env(self) -> None:
        marker = self.root / "hook.out"
        target = self.root / "bt_blocklists.p2p"
        cmd = f"{sys.executable} -c \"import os, pathlib; pathlib.Path('{marker}').write_text(os.environ['BT_BLOCKLIST_PATH'] + ':' + os.environ['BT_BLOCKLIST_CHANGED'])\""
        cfg = load_config(
            self.root / "missing.env",
            overrides={"CLIENT": "custom", "TARGET_PATH": str(target), "CUSTOM_RELOAD_CMD": cmd},
        )
        res = CustomHookAdapter(cfg, self.logger).apply(blocklist_changed=True)
        self.assertTrue(res.ok)
        self.assertEqual(marker.read_text(encoding="utf-8"), f"{target}:1")

    def test_remote_webui_adapter_requires_url_and_supports_dry_run(self) -> None:
        cfg_missing = load_config(
            self.root / "missing.env",
            overrides={"CLIENT": "remote-webui", "WEBUI_URL": ""},
        )
        res_missing = RemoteWebUIAdapter(cfg_missing, self.logger).apply(blocklist_changed=True)
        self.assertFalse(res_missing.ok)
        self.assertEqual(res_missing.status, "missing_webui_url")

        cfg_ok = load_config(
            self.root / "missing.env",
            overrides={"CLIENT": "remote-webui", "WEBUI_URL": "http://192.0.2.10:8080"},
        )
        adapter = RemoteWebUIAdapter(cfg_ok, self.logger)
        status = adapter.detect_status()
        self.assertTrue(status["remote_only"])
        self.assertEqual(status["webui_url"], "http://192.0.2.10:8080")
        res_dry = adapter.apply(blocklist_changed=True, dry_run=True)
        self.assertTrue(res_dry.ok)
        self.assertEqual(res_dry.status, "dry_run")


if __name__ == "__main__":
    unittest.main()
