"""Unit tests for cross-platform paths, schedulers (Linux/Windows/macOS/Android), and UI clean shutdown."""

from __future__ import annotations

import os
import plistlib
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from bt_automation.config import (
    default_qbt_paths,
    load_config,
    platform_config_home,
    platform_data_home,
    platform_log_dir,
)
from bt_automation.schedulers import (
    build_termux_scheduler_command,
    build_windows_schtasks_args,
    parse_interval_seconds,
    render_launchd_plist,
    render_termux_job_script,
    render_windows_powershell_script,
)
from bt_automation.ui import CancellableSubprocess


class TestCrossPlatformPathsAndSchedulers(unittest.TestCase):
    def test_windows_paths(self) -> None:
        env = {
            "BT_BLOCKLIST_PLATFORM": "windows",
            "APPDATA": "/tmp/fake-roaming",
            "LOCALAPPDATA": "/tmp/fake-local",
        }
        with mock.patch.dict(os.environ, env, clear=False):
            self.assertEqual(platform_config_home(), Path("/tmp/fake-roaming"))
            self.assertEqual(platform_data_home(), Path("/tmp/fake-local"))
            self.assertEqual(platform_log_dir(), Path("/tmp/fake-local/bt-blocklist-sync/logs"))
            qbt_conf, qbt_log = default_qbt_paths()
            self.assertTrue(str(qbt_conf).endswith("qBittorrent/qBittorrent.ini"))
            self.assertTrue(str(qbt_log).endswith("qBittorrent/logs/qbittorrent.log"))

    def test_macos_paths_and_launchd_plist(self) -> None:
        with mock.patch.dict(os.environ, {"BT_BLOCKLIST_PLATFORM": "macos"}, clear=False):
            self.assertTrue(str(platform_config_home()).endswith("Library/Application Support"))
            self.assertTrue(str(platform_log_dir()).endswith("Library/Logs/bt-blocklist-sync"))

        plist_xml = render_launchd_plist(
            ["/usr/bin/python3", "-m", "bt_automation.cli"],
            interval="6h",
            log_dir=Path("/tmp/logs"),
        )
        parsed = plistlib.loads(plist_xml.encode("utf-8"))
        self.assertEqual(parsed["Label"], "com.bt-blocklist-sync.agent")
        self.assertTrue(parsed["RunAtLoad"])
        self.assertEqual(parsed["StartInterval"], 21600)
        self.assertEqual(parsed["ProgramArguments"], ["/usr/bin/python3", "-m", "bt_automation.cli"])
        self.assertEqual(parsed["StandardOutPath"], "/tmp/logs/launchd.stdout.log")

    def test_windows_scheduler_generation(self) -> None:
        self.assertEqual(parse_interval_seconds("6h"), 21600)
        self.assertEqual(parse_interval_seconds("30m"), 1800)
        self.assertEqual(parse_interval_seconds("1d"), 86400)

        args = build_windows_schtasks_args('python -m bt_automation.cli', interval="6h")
        self.assertIn("schtasks", args)
        self.assertIn("HOURLY", args)
        self.assertIn("6", args)

        ps = render_windows_powershell_script('python -m bt_automation.cli', interval="6h")
        self.assertIn("Register-ScheduledTask", ps)
        self.assertIn("New-TimeSpan -Hours 6", ps)

    def test_android_defaults_and_termux_scheduler(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env = {
                "BT_BLOCKLIST_PLATFORM": "android",
                "XDG_CONFIG_HOME": f"{tmp}/cfg",
                "XDG_DATA_HOME": f"{tmp}/data",
                "XDG_STATE_HOME": f"{tmp}/state",
            }
            with mock.patch.dict(os.environ, env, clear=False):
                cfg = load_config(Path(tmp) / "missing.env")
                self.assertEqual(cfg.platform, "android")
                self.assertEqual(cfg.client, "remote-webui")

        script = render_termux_job_script("python3 -m bt_automation.cli")
        self.assertIn("termux-wake-lock", script)
        self.assertIn("termux-wake-unlock", script)

        cmd = build_termux_scheduler_command(Path("/tmp/job.sh"), interval="6h")
        self.assertIn("termux-job-scheduler", cmd)
        self.assertIn("21600000", cmd)
        self.assertIn("--persisted", cmd)

    def test_cancellable_subprocess_shuts_down_immediately(self) -> None:
        runner = CancellableSubprocess([sys.executable, "-c", "import time; time.sleep(30)"])
        result_holder: list[tuple[int, str]] = []

        def _target() -> None:
            result_holder.append(runner.run())

        worker = threading.Thread(target=_target, daemon=True)
        start = time.monotonic()
        worker.start()
        time.sleep(0.2)
        runner.cancel()
        worker.join(timeout=3.0)
        elapsed = time.monotonic() - start

        self.assertFalse(worker.is_alive(), "Worker thread hung after cancel()")
        self.assertTrue(runner.cancelled)
        self.assertLess(elapsed, 3.0)
        self.assertEqual(len(result_holder), 1)


if __name__ == "__main__":
    unittest.main()
