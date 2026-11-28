"""Integration tests for CLI, UI --check, systemd templates, and install.sh."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from bt_automation.systemd_ctl import render_service_unit, render_timer_unit

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestCliUiAndInstaller(unittest.TestCase):
    def test_systemd_templates(self) -> None:
        svc = render_service_unit()
        tmr = render_timer_unit(on_boot="3min", interval="6h", randomized_delay="10min")
        self.assertIn("ExecStart=%h/.local/bin/bt-blocklist-sync", svc)
        self.assertIn("Type=oneshot", svc)
        self.assertIn("OnBootSec=3min", tmr)
        self.assertIn("OnUnitActiveSec=6h", tmr)
        self.assertIn("RandomizedDelaySec=10min", tmr)
        self.assertIn("Persistent=true", tmr)

    def test_ui_headless_check_without_display(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ)
            env.pop("DISPLAY", None)
            env.pop("WAYLAND_DISPLAY", None)
            env["XDG_CONFIG_HOME"] = f"{tmp}/config"
            env["XDG_DATA_HOME"] = f"{tmp}/data"
            env["XDG_STATE_HOME"] = f"{tmp}/state"

            proc = subprocess.run(
                [sys.executable, str(REPO_ROOT / "bin" / "bt-blocklist-ui"), "--check"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertIn("--check OK", proc.stdout)

    def test_cli_status_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ)
            env["XDG_CONFIG_HOME"] = f"{tmp}/config"
            env["XDG_DATA_HOME"] = f"{tmp}/data"
            env["XDG_STATE_HOME"] = f"{tmp}/state"

            proc = subprocess.run(
                [sys.executable, str(REPO_ROOT / "bin" / "bt-blocklist-sync"), "--status", "--json"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["client"], "qbittorrent")
            self.assertIn("target", payload)

    def test_install_and_uninstall_script(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            prefix = Path(tmp) / "prefix"
            env = dict(os.environ)
            env["XDG_CONFIG_HOME"] = f"{tmp}/config"
            env["XDG_DATA_HOME"] = f"{tmp}/data"
            env["XDG_STATE_HOME"] = f"{tmp}/state"

            inst = subprocess.run(
                ["bash", str(REPO_ROOT / "install.sh"), "--prefix", str(prefix)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(inst.returncode, 0, msg=inst.stderr)
            self.assertTrue((prefix / "bin" / "bt-blocklist-sync").is_file())
            self.assertTrue((prefix / "bin" / "bt-blocklist-ui").is_file())
            self.assertTrue((prefix / "lib" / "bt-blocklist-sync" / "bt_automation" / "__init__.py").is_file())

            # Run installed UI binary in --check mode
            chk = subprocess.run(
                [str(prefix / "bin" / "bt-blocklist-ui"), "--check"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(chk.returncode, 0, msg=chk.stderr)
            self.assertIn("--check OK", chk.stdout)

            # Uninstall cleanly
            uninst = subprocess.run(
                ["bash", str(REPO_ROOT / "install.sh"), "--prefix", str(prefix), "--uninstall"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(uninst.returncode, 0, msg=uninst.stderr)
            self.assertFalse((prefix / "bin" / "bt-blocklist-sync").exists())
            self.assertFalse((prefix / "bin" / "bt-blocklist-ui").exists())


if __name__ == "__main__":
    unittest.main()
