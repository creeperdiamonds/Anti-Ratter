#!/usr/bin/env python3
"""
ANTRATTER — Self-Healing Watchdog
Ensures the protection daemon runs 24/7 no matter what:

  - Monitors the main antiratter process
  - Auto-restarts it if it dies, is killed, or crashes
  - Detects if a RAT has killed or tampered with ANTRATTER itself
  - Runs as a separate process so it can't be stopped by killing the main daemon
  - Verifies the integrity of core ANTRATTER files on each restart
  - Sends an alert if the main process is killed suspiciously fast

Usage:
  python watchdog.py          — start the watchdog (spawns/monitors antiratter)
  python watchdog.py --status — print current protection status
"""

import sys
import os
import time
import hashlib
import subprocess
import platform
import signal
import json
import threading
from datetime import datetime

_OS        = platform.system()
_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
_PYTHON    = sys.executable
_MAIN      = os.path.join(_SCRIPT_DIR, "antiratter.py")
_STATE_DIR = os.path.join(os.path.expanduser("~"), ".antratter")
_PID_FILE  = os.path.join(_STATE_DIR, "watchdog.pid")
_LOG_FILE  = os.path.join(_STATE_DIR, "logs", "watchdog.log")

# Files to integrity-check on every restart
_PROTECTED_FILES = [
    "antiratter.py",
    "config.py",
    "scanner/process_scanner.py",
    "scanner/network_scanner.py",
    "scanner/startup_scanner.py",
    "scanner/file_scanner.py",
    "scanner/behavior_scanner.py",
    "scanner/evasion_scanner.py",
    "scanner/memory_scanner.py",
    "protection/quarantine.py",
    "watchdog.py",
]

_HASH_STORE = os.path.join(_STATE_DIR, "integrity.json")

# How quickly a crash is "suspicious" (likely killed by RAT)
_SUSPICIOUS_CRASH_SECONDS = 10


class Watchdog:
    def __init__(self):
        os.makedirs(_STATE_DIR, exist_ok=True)
        os.makedirs(os.path.dirname(_LOG_FILE), exist_ok=True)
        self._child: subprocess.Popen | None = None
        self._start_time: float = 0
        self._restart_count: int = 0
        self._running = True
        self._integrity_hashes: dict = {}
        self._lock = threading.Lock()

    # ── Main loop ─────────────────────────────────────────────────────────

    def run(self):
        self._write_pid()
        self._log("Watchdog started — PID " + str(os.getpid()))
        self._baseline_integrity()

        # Ignore SIGTERM so we survive accidental kill signals
        signal.signal(signal.SIGTERM, self._handle_sigterm)

        while self._running:
            try:
                if self._child is None or self._child.poll() is not None:
                    self._maybe_alert_killed()
                    self._check_integrity()
                    self._start_protection()

                time.sleep(3)

                # Confirm it's actually responding (not frozen)
                if self._child and self._child.poll() is None:
                    # Just a liveness check — process is alive
                    pass

            except KeyboardInterrupt:
                self._log("Watchdog stopping (keyboard interrupt).")
                self._running = False
                if self._child:
                    self._child.terminate()
                break
            except Exception as e:
                self._log(f"Watchdog error: {e}")
                time.sleep(5)

        self._remove_pid()

    # ── Child process management ──────────────────────────────────────────

    def _start_protection(self):
        self._log(f"Starting ANTRATTER protection (restart #{self._restart_count})...")
        try:
            self._child = subprocess.Popen(
                [_PYTHON, _MAIN, "protect", "--auto-quarantine"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                cwd=_SCRIPT_DIR,
            )
            self._start_time = time.time()
            self._restart_count += 1
            self._log(f"ANTRATTER started — PID {self._child.pid}")
            self._notify_os("ANTRATTER Active", "Real-time protection is running.")
        except Exception as e:
            self._log(f"Failed to start protection: {e}")
            time.sleep(10)

    def _maybe_alert_killed(self):
        if self._child is None:
            return
        uptime = time.time() - self._start_time
        exit_code = self._child.poll()
        if exit_code is not None and uptime < _SUSPICIOUS_CRASH_SECONDS:
            msg = (
                f"ANTRATTER was killed within {uptime:.1f}s "
                f"(exit={exit_code}) — possible RAT termination attempt!"
            )
            self._log("ALERT: " + msg)
            self._notify_os("ANTRATTER KILLED", msg, urgent=True)

    # ── Integrity verification ────────────────────────────────────────────

    def _baseline_integrity(self):
        """Compute and store SHA-256 of all protected files on first run."""
        if os.path.isfile(_HASH_STORE):
            try:
                with open(_HASH_STORE) as f:
                    self._integrity_hashes = json.load(f)
                self._log(f"Loaded integrity baseline ({len(self._integrity_hashes)} files)")
                return
            except Exception:
                pass

        self._log("Computing integrity baseline...")
        hashes = {}
        for rel_path in _PROTECTED_FILES:
            full = os.path.join(_SCRIPT_DIR, rel_path)
            if os.path.isfile(full):
                hashes[rel_path] = self._sha256(full)
        self._integrity_hashes = hashes
        with open(_HASH_STORE, "w") as f:
            json.dump(hashes, f, indent=2)
        self._log(f"Baseline saved for {len(hashes)} files.")

    def _check_integrity(self):
        """Verify no ANTRATTER file was tampered with."""
        if not self._integrity_hashes:
            return
        for rel_path, expected in self._integrity_hashes.items():
            full = os.path.join(_SCRIPT_DIR, rel_path)
            if not os.path.isfile(full):
                msg = f"ANTRATTER file MISSING: {rel_path}"
                self._log("INTEGRITY VIOLATION: " + msg)
                self._notify_os("File Tampered", msg, urgent=True)
                continue
            actual = self._sha256(full)
            if actual != expected:
                msg = f"ANTRATTER file MODIFIED: {rel_path}"
                self._log("INTEGRITY VIOLATION: " + msg)
                self._notify_os("File Tampered", msg, urgent=True)

    # ── Helpers ───────────────────────────────────────────────────────────

    def _write_pid(self):
        os.makedirs(_STATE_DIR, exist_ok=True)
        with open(_PID_FILE, "w") as f:
            f.write(str(os.getpid()))

    def _remove_pid(self):
        try:
            os.remove(_PID_FILE)
        except FileNotFoundError:
            pass

    def _log(self, msg: str):
        ts  = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        line = f"[{ts}] [WATCHDOG] {msg}"
        print(line, flush=True)
        try:
            with open(_LOG_FILE, "a") as f:
                f.write(line + "\n")
        except Exception:
            pass

    def _handle_sigterm(self, signum, frame):
        self._log("Received SIGTERM — watchdog persisting (use SIGKILL to force stop).")

    @staticmethod
    def _sha256(path: str) -> str:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()

    @staticmethod
    def _notify_os(title: str, message: str, urgent: bool = False):
        """Send a desktop notification cross-platform."""
        try:
            if _OS == "Darwin":
                script = (
                    f'display notification "{message}" '
                    f'with title "ANTRATTER WATCHDOG" subtitle "{title}"'
                )
                subprocess.run(["osascript", "-e", script],
                               capture_output=True, timeout=5)
            elif _OS == "Linux":
                urgency = "critical" if urgent else "normal"
                subprocess.run(
                    ["notify-send", "-u", urgency, f"ANTRATTER: {title}", message],
                    capture_output=True, timeout=5,
                )
            elif _OS == "Windows":
                try:
                    from win10toast import ToastNotifier
                    ToastNotifier().show_toast(
                        f"ANTRATTER: {title}", message, duration=5, threaded=True,
                    )
                except ImportError:
                    pass
        except Exception:
            pass


# ── Status check ──────────────────────────────────────────────────────────────

def show_status():
    if not os.path.isfile(_PID_FILE):
        print("ANTRATTER Watchdog: NOT RUNNING")
        return

    with open(_PID_FILE) as f:
        wd_pid = int(f.read().strip())

    try:
        import psutil
        wd_proc = psutil.Process(wd_pid)
        print(f"ANTRATTER Watchdog: RUNNING (PID {wd_pid})")
        print(f"  Status:   {wd_proc.status()}")
        print(f"  CPU:      {wd_proc.cpu_percent(interval=1):.1f}%")
        print(f"  Memory:   {wd_proc.memory_info().rss // 1024} KB")
    except Exception:
        print(f"ANTRATTER Watchdog: PID file exists ({wd_pid}) but process not found")


# ── Entry point ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--status":
        show_status()
    else:
        Watchdog().run()
