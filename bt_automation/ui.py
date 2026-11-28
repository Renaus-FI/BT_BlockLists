"""Unified Control Center: Qt6 GUI (PySide6/PyQt6) with automatic curses TUI fallback & --check CI mode."""

from __future__ import annotations

import argparse
import contextlib
import os
import signal
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

from . import __version__
from .cli import build_status_report, format_status_text
from .clients import CLIENT_ADAPTERS
from .config import default_config_path, detect_platform, load_config, save_env_file
from .schedulers import get_recent_logs, get_scheduler_status, install_scheduler


def detect_qt_binding() -> str | None:
    for mod in ("PySide6", "PyQt6"):
        try:
            __import__(f"{mod}.QtWidgets")
            return mod
        except Exception:
            continue
    return None


def has_graphical_display() -> bool:
    plat = detect_platform()
    if plat == "windows":
        return True
    if plat == "macos":
        return not bool(os.environ.get("SSH_CONNECTION") and not os.environ.get("DISPLAY"))
    return bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))


class CancellableSubprocess:
    """Runs a CLI subprocess with immediate, traceback-free cancellation on close or SIGINT."""

    def __init__(self, cmd: list[str]):
        self.cmd = cmd
        self._lock = threading.Lock()
        self._proc: subprocess.Popen[str] | None = None
        self._cancelled = False

    @property
    def cancelled(self) -> bool:
        with self._lock:
            return self._cancelled

    def run(self) -> tuple[int, str]:
        with self._lock:
            if self._cancelled:
                return 0, "Cancelled"
            pkg_root = str(Path(__file__).resolve().parent.parent)
            env = dict(os.environ)
            existing_pp = env.get("PYTHONPATH", "")
            env["PYTHONPATH"] = f"{pkg_root}{os.pathsep}{existing_pp}" if existing_pp else pkg_root
            self._proc = subprocess.Popen(
                self.cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env,
            )
            proc = self._proc

        try:
            stdout, stderr = proc.communicate()
            output = (stdout or "") + (("\n" + stderr) if stderr else "")
            return int(proc.returncode or 0), output.strip()
        except Exception as exc:
            return 1, str(exc)
        finally:
            with self._lock:
                self._proc = None

    def cancel(self) -> None:
        with self._lock:
            self._cancelled = True
            proc = self._proc
        if proc is not None and proc.poll() is None:
            with contextlib.suppress(OSError):
                proc.terminate()
            try:
                proc.wait(timeout=1.5)
            except subprocess.TimeoutExpired:
                with contextlib.suppress(OSError):
                    proc.kill()
                with contextlib.suppress(Exception):
                    proc.wait(timeout=1.0)


def run_cli_action(config_path: Path, extra_args: list[str]) -> tuple[int, str]:
    """Execute bt_automation.cli in a clean subprocess so GUI/TUI captures stdout/stderr cleanly."""
    cmd = [sys.executable, "-m", "bt_automation.cli", "--config", str(config_path), *extra_args]
    return CancellableSubprocess(cmd).run()


def run_headless_check(config_path: Path) -> int:
    cfg = load_config(config_path)
    qt_binding = detect_qt_binding()
    try:
        import curses  # noqa: F401
        curses_ok = True
    except Exception:
        curses_ok = False

    print(f"bt-blocklist-ui v{__version__} --check OK")
    print(f"  Platform:        {cfg.platform}")
    print(f"  Qt6 binding:     {qt_binding or 'none (will use curses TUI fallback)'}")
    print(f"  Curses TUI:      {'available' if curses_ok else 'unavailable'}")
    print(f"  Display present: {has_graphical_display()}")
    print(f"  Active client:   {cfg.client} (supported: {', '.join(sorted(CLIENT_ADAPTERS))})")
    print(f"  Config path:     {cfg.config_path}")
    print(f"  Target path:     {cfg.target_path}")
    return 0


def run_tui(config_path: Path) -> int:
    import curses

    stop_requested = threading.Event()
    active_runner: list[CancellableSubprocess] = []

    def _on_signal(_signum: int, _frame: Any) -> None:
        stop_requested.set()
        for runner in list(active_runner):
            runner.cancel()

    prev_sigint = signal.getsignal(signal.SIGINT)
    prev_sigterm = signal.getsignal(signal.SIGTERM) if hasattr(signal, "SIGTERM") else None
    signal.signal(signal.SIGINT, _on_signal)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _on_signal)

    def _run_cancellable(extra_args: list[str]) -> tuple[int, str]:
        cmd = [sys.executable, "-m", "bt_automation.cli", "--config", str(config_path), *extra_args]
        runner = CancellableSubprocess(cmd)
        active_runner.append(runner)
        try:
            return runner.run()
        finally:
            if runner in active_runner:
                active_runner.remove(runner)

    def _draw(stdscr: Any) -> None:
        with contextlib.suppress(curses.error):
            curses.curs_set(0)
        stdscr.timeout(250)
        message = (
            "Ready. [s] Sync  [d] Dry-Run  [r] Rollback  [t] Toggle Trackers  "
            "[c] Cycle Client  [i] Scheduler  [l] Logs  [q] Quit"
        )
        clients_list = sorted(CLIENT_ADAPTERS.keys())
        show_logs = False

        while not stop_requested.is_set():
            cfg = load_config(config_path)
            report = build_status_report(cfg)
            stdscr.erase()
            max_y, max_x = stdscr.getmaxyx()

            header = (
                f" bt-blocklist-ui v{__version__} (TUI/{cfg.platform}) — "
                f"Client: {cfg.client} | Mode: {cfg.reload_mode} "
            )
            with contextlib.suppress(curses.error):
                stdscr.addstr(0, 0, header[: max_x - 1], curses.A_REVERSE)

            if show_logs:
                body = get_recent_logs(cfg.log_file, lines=max(10, max_y - 6), platform_name=cfg.platform)
            else:
                body = format_status_text(report)

            row = 2
            for line in body.splitlines():
                if row >= max_y - 3:
                    break
                with contextlib.suppress(curses.error):
                    stdscr.addstr(row, 1, line[: max_x - 2])
                row += 1

            footer = "[s] Sync  [d] Dry-Run  [r] Rollback  [c] Client  [t] Trackers  [i] Scheduler  [l] Logs  [q] Quit"
            with contextlib.suppress(curses.error):
                stdscr.addstr(max_y - 2, 0, footer[: max_x - 1], curses.A_REVERSE)
                stdscr.addstr(max_y - 1, 0, message[: max_x - 1])
            stdscr.refresh()

            ch = stdscr.getch()
            if ch == -1 or stop_requested.is_set():
                continue
            if ch in (ord("q"), ord("Q"), 27):
                break
            elif ch in (ord("s"), ord("S")):
                with contextlib.suppress(curses.error):
                    stdscr.addstr(max_y - 1, 0, "Running sync...".ljust(max_x - 1))
                stdscr.refresh()
                rc, out = _run_cancellable([])
                last_line = out.splitlines()[-1] if out else f"exit {rc}"
                message = f"Sync (rc={rc}): {last_line}"
            elif ch in (ord("d"), ord("D")):
                rc, out = _run_cancellable(["--check"])
                last_line = out.splitlines()[-1] if out else f"exit {rc}"
                message = f"Dry-run (rc={rc}): {last_line}"
            elif ch in (ord("r"), ord("R")):
                rc, out = _run_cancellable(["--rollback"])
                last_line = out.splitlines()[-1] if out else f"exit {rc}"
                message = f"Rollback (rc={rc}): {last_line}"
            elif ch in (ord("c"), ord("C")):
                idx = (clients_list.index(cfg.client) + 1) % len(clients_list)
                env_dict = cfg.to_env_dict()
                env_dict["CLIENT"] = clients_list[idx]
                save_env_file(config_path, env_dict)
                message = f"Switched client profile to: {clients_list[idx]}"
            elif ch in (ord("t"), ord("T")):
                env_dict = cfg.to_env_dict()
                new_val = "false" if cfg.trackers_enabled else "true"
                env_dict["TRACKERS_ENABLED"] = new_val
                save_env_file(config_path, env_dict)
                message = f"TRACKERS_ENABLED set to {new_val}"
            elif ch in (ord("i"), ord("I")):
                res = install_scheduler(enable=True, platform_name=cfg.platform)
                message = f"{res['backend']} installed (enabled={res['enabled']})"
            elif ch in (ord("l"), ord("L")):
                show_logs = not show_logs
                message = "Showing logs" if show_logs else "Showing status"

    try:
        curses.wrapper(_draw)
    except KeyboardInterrupt:
        pass
    finally:
        signal.signal(signal.SIGINT, prev_sigint)
        if prev_sigterm is not None and hasattr(signal, "SIGTERM"):
            signal.signal(signal.SIGTERM, prev_sigterm)
    return 0


def run_qt_gui(config_path: Path, binding: str) -> int:
    if binding == "PySide6":
        from PySide6 import QtCore, QtWidgets  # type: ignore[import-not-found]
        Signal = QtCore.Signal
    else:
        from PyQt6 import QtCore, QtWidgets  # type: ignore[import-not-found]
        Signal = QtCore.pyqtSignal

    class ActionWorker(QtCore.QThread):
        finished_signal = Signal(int, str)

        def __init__(self, extra_args: list[str]):
            super().__init__()
            cmd = [sys.executable, "-m", "bt_automation.cli", "--config", str(config_path), *extra_args]
            self.runner = CancellableSubprocess(cmd)

        def cancel(self) -> None:
            self.requestInterruption()
            self.runner.cancel()

        def run(self) -> None:
            rc, output = self.runner.run()
            if not self.isInterruptionRequested() and not self.runner.cancelled:
                self.finished_signal.emit(rc, output)

    class ControlCenterWindow(QtWidgets.QMainWindow):
        def __init__(self) -> None:
            super().__init__()
            self.setWindowTitle(f"BitTorrent Blocklist & Tracker Control Center v{__version__}")
            self.resize(900, 640)
            self.worker: ActionWorker | None = None
            self._closing = False

            tabs = QtWidgets.QTabWidget()
            self.setCentralWidget(tabs)

            # Tab 1: Overview & Actions
            overview_tab = QtWidgets.QWidget()
            ov_layout = QtWidgets.QVBoxLayout(overview_tab)

            btn_row = QtWidgets.QHBoxLayout()
            self.btn_sync = QtWidgets.QPushButton("Sync Now")
            self.btn_check = QtWidgets.QPushButton("Dry-Run Check")
            self.btn_rollback = QtWidgets.QPushButton("Rollback (.bak)")
            self.btn_timer = QtWidgets.QPushButton("Install/Enable Scheduler")
            self.btn_refresh = QtWidgets.QPushButton("Refresh Status")
            for b in (self.btn_sync, self.btn_check, self.btn_rollback, self.btn_timer, self.btn_refresh):
                btn_row.addWidget(b)
            ov_layout.addLayout(btn_row)

            self.status_view = QtWidgets.QPlainTextEdit()
            self.status_view.setReadOnly(True)
            ov_layout.addWidget(self.status_view, stretch=2)

            ov_layout.addWidget(QtWidgets.QLabel("Action Output:"))
            self.output_view = QtWidgets.QPlainTextEdit()
            self.output_view.setReadOnly(True)
            ov_layout.addWidget(self.output_view, stretch=1)
            tabs.addTab(overview_tab, "Status & Actions")

            # Tab 2: Configuration
            cfg_tab = QtWidgets.QWidget()
            form = QtWidgets.QFormLayout(cfg_tab)
            self.client_combo = QtWidgets.QComboBox()
            self.client_combo.addItems(sorted(CLIENT_ADAPTERS.keys()))
            self.reload_combo = QtWidgets.QComboBox()
            self.reload_combo.addItems(["auto", "webui", "restart", "none"])
            self.source_edit = QtWidgets.QLineEdit()
            self.target_edit = QtWidgets.QLineEdit()
            self.webui_url_edit = QtWidgets.QLineEdit()
            self.webui_url_edit.setPlaceholderText("Optional, e.g. http://127.0.0.1:8080")
            self.min_rules_spin = QtWidgets.QSpinBox()
            self.min_rules_spin.setRange(1, 5_000_000)
            self.trackers_check = QtWidgets.QCheckBox("Enable Tracker List Sync & Deduplication")
            self.tracker_urls_edit = QtWidgets.QLineEdit()
            self.qbt_trackers_check = QtWidgets.QCheckBox("Sync Tracker URL into qBittorrent Config")
            self.btn_save = QtWidgets.QPushButton("Save Configuration")

            form.addRow("BitTorrent Client:", self.client_combo)
            form.addRow("Reload Mode:", self.reload_combo)
            form.addRow("Blocklist Source URL:", self.source_edit)
            form.addRow("Target Filter Path:", self.target_edit)
            form.addRow("WebUI / Remote URL:", self.webui_url_edit)
            form.addRow("Min Valid Rules Floor:", self.min_rules_spin)
            form.addRow("", self.trackers_check)
            form.addRow("Tracker URLs (comma-sep):", self.tracker_urls_edit)
            form.addRow("", self.qbt_trackers_check)
            form.addRow("", self.btn_save)
            tabs.addTab(cfg_tab, "Client & Sources")

            # Tab 3: Scheduler & Logs
            logs_tab = QtWidgets.QWidget()
            logs_layout = QtWidgets.QVBoxLayout(logs_tab)
            self.timer_view = QtWidgets.QPlainTextEdit()
            self.timer_view.setReadOnly(True)
            self.timer_view.setMaximumHeight(150)
            self.journal_view = QtWidgets.QPlainTextEdit()
            self.journal_view.setReadOnly(True)
            self.btn_refresh_logs = QtWidgets.QPushButton("Refresh Scheduler & Logs")
            logs_layout.addWidget(QtWidgets.QLabel("Background Scheduler Status:"))
            logs_layout.addWidget(self.timer_view)
            logs_layout.addWidget(QtWidgets.QLabel("Recent Logs:"))
            logs_layout.addWidget(self.journal_view, stretch=1)
            logs_layout.addWidget(self.btn_refresh_logs)
            tabs.addTab(logs_tab, "Scheduler & Logs")

            # Signals
            self.btn_sync.clicked.connect(lambda: self._run_action([]))
            self.btn_check.clicked.connect(lambda: self._run_action(["--check"]))
            self.btn_rollback.clicked.connect(lambda: self._run_action(["--rollback"]))
            self.btn_timer.clicked.connect(lambda: self._run_action(["--install-scheduler"]))
            self.btn_refresh.clicked.connect(self.refresh_all)
            self.btn_refresh_logs.clicked.connect(self.refresh_logs)
            self.btn_save.clicked.connect(self.save_config_from_form)

            self.refresh_all()

        def _set_busy(self, busy: bool) -> None:
            for b in (self.btn_sync, self.btn_check, self.btn_rollback, self.btn_timer):
                b.setEnabled(not busy)

        def _stop_worker_cleanly(self) -> None:
            worker = self.worker
            if worker is None:
                return
            with contextlib.suppress(RuntimeError, TypeError):
                worker.finished_signal.disconnect(self._on_action_done)
            if worker.isRunning():
                worker.cancel()
                worker.wait(2500)
            self.worker = None

        def _run_action(self, extra_args: list[str]) -> None:
            if self._closing:
                return
            self._stop_worker_cleanly()
            self._set_busy(True)
            self.output_view.setPlainText(f"Running bt-blocklist-sync {' '.join(extra_args)} ...")
            worker = ActionWorker(extra_args)
            self.worker = worker
            worker.finished_signal.connect(self._on_action_done)
            worker.start()

        def _on_action_done(self, rc: int, output: str) -> None:
            if self._closing:
                return
            self._set_busy(False)
            self.output_view.setPlainText(f"[exit={rc}]\n{output}")
            self.refresh_all()

        def closeEvent(self, event: Any) -> None:  # noqa: N802
            self._closing = True
            self._stop_worker_cleanly()
            event.accept()

        def refresh_all(self) -> None:
            cfg = load_config(config_path)
            report = build_status_report(cfg)
            self.status_view.setPlainText(format_status_text(report))

            self.client_combo.setCurrentText(cfg.client)
            self.reload_combo.setCurrentText(cfg.reload_mode)
            self.source_edit.setText(cfg.source_url)
            self.target_edit.setText(str(cfg.target_path))
            self.webui_url_edit.setText(cfg.raw.get("WEBUI_URL", ""))
            self.min_rules_spin.setValue(cfg.min_rules)
            self.trackers_check.setChecked(cfg.trackers_enabled)
            self.tracker_urls_edit.setText(",".join(cfg.tracker_urls))
            self.qbt_trackers_check.setChecked(cfg.qbt_update_trackers)
            self.refresh_logs()

        def refresh_logs(self) -> None:
            cfg = load_config(config_path)
            self.timer_view.setPlainText(get_scheduler_status(cfg.platform))
            self.journal_view.setPlainText(get_recent_logs(cfg.log_file, lines=50, platform_name=cfg.platform))

        def save_config_from_form(self) -> None:
            cfg = load_config(config_path)
            env_dict = cfg.to_env_dict()
            env_dict.update(
                {
                    "CLIENT": self.client_combo.currentText(),
                    "RELOAD_MODE": self.reload_combo.currentText(),
                    "SOURCE_URL": self.source_edit.text().strip(),
                    "TARGET_PATH": self.target_edit.text().strip(),
                    "WEBUI_URL": self.webui_url_edit.text().strip(),
                    "MIN_RULES": str(self.min_rules_spin.value()),
                    "TRACKERS_ENABLED": "true" if self.trackers_check.isChecked() else "false",
                    "TRACKER_URLS": self.tracker_urls_edit.text().strip(),
                    "QBT_UPDATE_TRACKERS": "true" if self.qbt_trackers_check.isChecked() else "false",
                }
            )
            save_env_file(config_path, env_dict)
            self.output_view.setPlainText(f"Saved configuration to {config_path}")
            self.refresh_all()

    app = QtWidgets.QApplication(sys.argv)
    win = ControlCenterWindow()

    # Ensure SIGINT/SIGTERM shuts down the Qt event loop and workers immediately with exit code 0
    sig_received = False

    def _handle_exit_signal(_signum: int, _frame: Any) -> None:
        nonlocal sig_received
        sig_received = True
        win.close()
        app.quit()

    prev_sigint = signal.getsignal(signal.SIGINT)
    prev_sigterm = signal.getsignal(signal.SIGTERM) if hasattr(signal, "SIGTERM") else None
    signal.signal(signal.SIGINT, _handle_exit_signal)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_exit_signal)

    heartbeat = QtCore.QTimer()
    heartbeat.setInterval(200)
    heartbeat.timeout.connect(lambda: None)
    heartbeat.start()

    app.aboutToQuit.connect(win._stop_worker_cleanly)
    win.show()
    try:
        rc = int(app.exec())
        return 0 if sig_received else rc
    finally:
        heartbeat.stop()
        win._stop_worker_cleanly()
        signal.signal(signal.SIGINT, prev_sigint)
        if prev_sigterm is not None and hasattr(signal, "SIGTERM"):
            signal.signal(signal.SIGTERM, prev_sigterm)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="bt-blocklist-ui",
        description="Unified Qt6 GUI / curses TUI Control Center for bt-blocklist-sync.",
    )
    parser.add_argument("--config", type=Path, default=None, help="Path to config.env")
    parser.add_argument("--check", action="store_true", help="Headless self-check for CI without a display")
    parser.add_argument("--tui", action="store_true", help="Force curses TUI mode")
    args = parser.parse_args(argv)

    cfg_path = args.config or default_config_path()

    if args.check:
        return run_headless_check(cfg_path)

    binding = detect_qt_binding()
    if not args.tui and binding and has_graphical_display():
        return run_qt_gui(cfg_path, binding)

    if sys.stdin.isatty() and sys.stdout.isatty():
        return run_tui(cfg_path)

    # Non-interactive fallback prints status cleanly
    cfg = load_config(cfg_path)
    print(format_status_text(build_status_report(cfg)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
