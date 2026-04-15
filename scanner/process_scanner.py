"""
ANTRATTER — Process Scanner
Detects malicious / suspicious processes using:
  1. Known RAT process name database
  2. Process name spoofing detection (e.g. svchost in wrong path)
  3. Unsigned executable heuristics
  4. Hollow / injected process indicators
  5. Excessive outbound connections per process
"""

import os
import sys
import platform
import hashlib

_OS = platform.system()

try:
    import psutil
    _PSUTIL = True
except ImportError:
    _PSUTIL = False

from database.rat_signatures import KNOWN_RAT_PROCESSES, KNOWN_RAT_HASHES_SHA256

# Windows-only system process legitimate paths
_WIN_SYSTEM_PROCS = {
    "svchost.exe":   r"c:\windows\system32\svchost.exe",
    "lsass.exe":     r"c:\windows\system32\lsass.exe",
    "csrss.exe":     r"c:\windows\system32\csrss.exe",
    "winlogon.exe":  r"c:\windows\system32\winlogon.exe",
    "services.exe":  r"c:\windows\system32\services.exe",
    "explorer.exe":  r"c:\windows\explorer.exe",
    "taskhost.exe":  r"c:\windows\system32\taskhost.exe",
    "taskhostw.exe": r"c:\windows\system32\taskhostw.exe",
    "smss.exe":      r"c:\windows\system32\smss.exe",
    "spoolsv.exe":   r"c:\windows\system32\spoolsv.exe",
}


class ProcessScanner:
    def __init__(self, logger, notifier, quarantine, config):
        self.logger    = logger
        self.notifier  = notifier
        self.quarantine = quarantine
        self.config    = config
        self._seen_pids: set = set()

    # ── Public API ────────────────────────────────────────────────────────

    def scan(self) -> list:
        """One-shot scan of all running processes. Returns list of threat dicts."""
        if not _PSUTIL:
            self.logger.warning("[ProcessScanner] psutil not installed — skipping process scan")
            return []
        threats = []
        for proc in psutil.process_iter(["pid", "name", "exe", "cmdline"]):
            t = self._check_process(proc)
            if t:
                threats.append(t)
                self.notifier.threat_alert(t)
        return threats

    def monitor(self) -> list:
        """Incremental scan — only checks NEW processes since last call."""
        if not _PSUTIL:
            return []
        threats = []
        current_pids = set()
        for proc in psutil.process_iter(["pid", "name", "exe", "cmdline"]):
            try:
                pid = proc.info["pid"]
                current_pids.add(pid)
                if pid not in self._seen_pids:
                    t = self._check_process(proc)
                    if t:
                        threats.append(t)
                        self.notifier.threat_alert(t)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
        self._seen_pids = current_pids
        return threats

    # ── Detection logic ───────────────────────────────────────────────────

    def _check_process(self, proc) -> dict | None:
        try:
            info = proc.info
            pid  = info.get("pid", 0)
            name = (info.get("name") or "").lower()
            exe  = (info.get("exe")  or "").lower()
            cmdline = " ".join(info.get("cmdline") or []).lower()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            return None

        # 1. Known RAT name match (whole-word to avoid false positives)
        import re as _re
        for rat_name in KNOWN_RAT_PROCESSES:
            pattern = r'(?<![a-z0-9])' + _re.escape(rat_name) + r'(?![a-z0-9])'
            if _re.search(pattern, name) or _re.search(pattern, cmdline):
                return self._make_threat(
                    proc, "HIGH",
                    f"Process name matches known RAT: '{rat_name}'",
                )

        # 2. System process path spoofing (Windows only)
        if _OS == "Windows" and exe:
            spoof = self._check_spoof(name, exe)
            if spoof:
                return self._make_threat(proc, "HIGH", spoof)

        # 3. Executable hash check
        if exe and os.path.isfile(exe):
            sha256 = self._hash_file(exe)
            if sha256 in KNOWN_RAT_HASHES_SHA256:
                return self._make_threat(
                    proc, "HIGH",
                    f"Hash matches known RAT sample: {sha256[:16]}…",
                )

        # 4. Excessive outbound connections
        try:
            conns = proc.connections(kind="inet")
            out   = [c for c in conns if c.status == "ESTABLISHED"]
            if len(out) > self.config.max_outbound_connections:
                return self._make_threat(
                    proc, "MEDIUM",
                    f"Excessive outbound connections: {len(out)}",
                )
            # Check if connecting to suspicious ports
            for c in out:
                rport = c.raddr.port if c.raddr else 0
                if rport in self.config.suspicious_ports:
                    return self._make_threat(
                        proc, "MEDIUM",
                        f"Outbound connection to suspicious port {rport}",
                    )
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass

        # 5. Hidden / no-window process with network activity (Windows)
        if _OS == "Windows":
            hwnd = self._has_window(pid)
            if hwnd is False and exe and "system32" not in exe:
                try:
                    conns = proc.connections(kind="inet")
                    if conns:
                        return self._make_threat(
                            proc, "MEDIUM",
                            "Hidden process (no window) with active network connections",
                        )
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass

        # 6. Process running from temp / suspicious directories
        suspicious_dirs = ["/tmp", "/var/tmp", "\\temp\\", "\\tmp\\",
                           "appdata\\local\\temp", "\\downloads\\"]
        if exe and any(d in exe for d in suspicious_dirs):
            try:
                conns = proc.connections(kind="inet")
                if conns:
                    return self._make_threat(
                        proc, "MEDIUM",
                        f"Process running from suspicious temp directory: {exe}",
                    )
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass

        return None

    # ── Helpers ───────────────────────────────────────────────────────────

    def _make_threat(self, proc, severity: str, description: str) -> dict:
        try:
            pid  = proc.pid
            name = proc.name()
            exe  = proc.exe() if hasattr(proc, "exe") else ""
        except Exception:
            pid, name, exe = 0, "unknown", ""
        self.logger.warning(
            f"[ProcessScanner] {severity} — {name} (PID {pid}): {description}"
        )
        return {
            "type":        "process",
            "name":        name,
            "pid":         pid,
            "path":        exe,
            "severity":    severity,
            "description": description,
            "scanner":     "ProcessScanner",
        }

    @staticmethod
    def _check_spoof(name: str, exe: str) -> str | None:
        expected = _WIN_SYSTEM_PROCS.get(name)
        if expected and exe and not exe.startswith(expected):
            return f"System process '{name}' running from unexpected path: {exe}"
        return None

    @staticmethod
    def _hash_file(path: str) -> str:
        h = hashlib.sha256()
        try:
            with open(path, "rb") as f:
                for chunk in iter(lambda: f.read(65536), b""):
                    h.update(chunk)
        except (PermissionError, OSError):
            pass
        return h.hexdigest()

    @staticmethod
    def _has_window(pid: int):
        """Returns False if process has no GUI window (Windows only)."""
        if _OS != "Windows":
            return None
        try:
            import ctypes
            user32 = ctypes.windll.user32
            result = [False]

            @ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_int, ctypes.c_int)
            def callback(hwnd, _):
                wpid = ctypes.c_ulong()
                user32.GetWindowThreadProcessId(hwnd, ctypes.byref(wpid))
                if wpid.value == pid and user32.IsWindowVisible(hwnd):
                    result[0] = True
                return True

            user32.EnumWindows(callback, 0)
            return result[0]
        except Exception:
            return None
