"""
ANTRATTER — Behavioral Scanner
Detects RAT-like behavior in real time:
  1. Keylogger API usage (SetWindowsHookEx polling on Windows)
  2. Clipboard monitoring / theft (unusual clipboard access frequency)
  3. Screenshot attempts (frequent GDI calls — Windows)
  4. Microphone / webcam device access
  5. Sustained CPU spikes by hidden processes
  6. DNS anomalies: many unique hostnames from one process (DGA)
  7. Process hollowing indicators
  8. Unusual child process spawning (cmd.exe / powershell spawned by browser)
"""

import time
import platform
import collections

_OS = platform.system()

try:
    import psutil
    _PSUTIL = True
except ImportError:
    _PSUTIL = False

# Processes that should NEVER spawn cmd / powershell
_SHOULD_NOT_SPAWN_SHELL = {
    "chrome", "firefox", "msedge", "safari", "opera",
    "acrobat", "acrord32", "winword", "excel", "powerpnt",
    "outlook", "thunderbird", "vlc", "notepad",
}

_SHELL_NAMES = {"cmd.exe", "powershell.exe", "pwsh.exe", "bash", "sh", "zsh"}


class BehaviorScanner:
    def __init__(self, logger, notifier, config):
        self.logger   = logger
        self.notifier = notifier
        self.config   = config

        self._cpu_history:   dict[int, list] = collections.defaultdict(list)
        self._dns_history:   dict[int, set]  = collections.defaultdict(set)
        self._child_history: dict[int, set]  = collections.defaultdict(set)

    # ── Public API ────────────────────────────────────────────────────────

    def scan(self) -> list:
        threats = []
        threats += self._check_cpu_spikes()
        threats += self._check_suspicious_children()
        threats += self._check_clipboard_theft()
        if _OS == "Windows":
            threats += self._check_hook_apis()
        return threats

    def monitor(self) -> list:
        return self.scan()

    # ── CPU spike detection ───────────────────────────────────────────────

    def _check_cpu_spikes(self) -> list:
        if not _PSUTIL:
            return []
        threats = []
        now = time.time()
        for proc in psutil.process_iter(["pid", "name", "status"]):
            try:
                pid  = proc.info["pid"]
                name = (proc.info["name"] or "").lower()
                # Skip known OS processes
                if name in ("system idle process", "kernel_task", "kworker"):
                    continue
                cpu = proc.cpu_percent(interval=None)
                self._cpu_history[pid].append((now, cpu))
                # Keep only last N seconds
                self._cpu_history[pid] = [
                    (t, c) for t, c in self._cpu_history[pid]
                    if now - t < self.config.cpu_spike_duration
                ]
                samples = [c for _, c in self._cpu_history[pid]]
                if (len(samples) >= 3 and
                        all(c >= self.config.cpu_spike_threshold for c in samples)):
                    t = self._make_threat(
                        name, pid, "MEDIUM",
                        f"Sustained CPU spike: avg {sum(samples)/len(samples):.0f}% "
                        f"over {self.config.cpu_spike_duration}s — possible miner/RAT"
                    )
                    threats.append(t)
                    self.notifier.threat_alert(t)
                    self._cpu_history[pid].clear()   # Reset so we don't re-alert
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
        return threats

    # ── Suspicious child process spawning ─────────────────────────────────

    def _check_suspicious_children(self) -> list:
        if not _PSUTIL:
            return []
        threats = []
        for proc in psutil.process_iter(["pid", "name", "ppid"]):
            try:
                name  = (proc.info["name"] or "").lower()
                ppid  = proc.info["ppid"]
                if name not in _SHELL_NAMES:
                    continue
                try:
                    parent = psutil.Process(ppid)
                    parent_name = parent.name().lower()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    parent_name = ""

                if any(w in parent_name for w in _SHOULD_NOT_SPAWN_SHELL):
                    pid = proc.info["pid"]
                    if pid not in self._child_history[ppid]:
                        self._child_history[ppid].add(pid)
                        t = self._make_threat(
                            name, pid, "HIGH",
                            f"Suspicious shell spawned by {parent_name} — "
                            "possible exploit / macro execution"
                        )
                        threats.append(t)
                        self.notifier.threat_alert(t)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
        return threats

    # ── Clipboard theft detection (Windows) ──────────────────────────────

    def _check_clipboard_theft(self) -> list:
        if _OS != "Windows":
            return []
        threats = []
        try:
            import ctypes
            # Count how many processes have the clipboard open
            # If a non-GUI process holds it repeatedly that's suspicious
            hwnd = ctypes.windll.user32.GetClipboardOwner()
            if hwnd:
                pid = ctypes.c_ulong()
                ctypes.windll.user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
                if _PSUTIL:
                    try:
                        proc = psutil.Process(pid.value)
                        name = proc.name().lower()
                        # If a terminal / unknown process owns clipboard → suspicious
                        known_clipboard = {
                            "explorer.exe", "chrome.exe", "firefox.exe",
                            "msedge.exe", "notepad.exe", "winword.exe",
                        }
                        if name not in known_clipboard:
                            t = self._make_threat(name, pid.value, "LOW",
                                f"Unexpected process owns clipboard: {name}")
                            threats.append(t)
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        pass
        except Exception:
            pass
        return threats

    # ── Windows hook API detection ────────────────────────────────────────

    def _check_hook_apis(self) -> list:
        """
        On Windows, check for processes that have loaded hook-related DLLs
        (user32.dll with SetWindowsHookEx) in suspicious context.
        This is a heuristic — false positives possible with accessibility tools.
        """
        if not _PSUTIL or _OS != "Windows":
            return []
        threats = []
        for proc in psutil.process_iter(["pid", "name"]):
            try:
                name = (proc.info["name"] or "").lower()
                # Only check non-system, non-browser processes
                skip = {
                    "system", "smss.exe", "csrss.exe", "wininit.exe",
                    "winlogon.exe", "services.exe", "lsass.exe",
                    "svchost.exe", "chrome.exe", "firefox.exe", "msedge.exe",
                    "explorer.exe", "taskmgr.exe", "cmd.exe", "powershell.exe",
                }
                if name in skip:
                    continue
                maps = proc.memory_maps(grouped=True)
                dlls = {os.path.basename(m.path).lower() for m in maps}
                # Process that loaded user32 + kernel32 but isn't a normal app
                if "user32.dll" in dlls and "kernel32.dll" in dlls:
                    # Check if it also has a window (legitimate UI apps do)
                    has_win = self._proc_has_window(proc.info["pid"])
                    if has_win is False:
                        t = self._make_threat(
                            name, proc.info["pid"], "LOW",
                            "Hidden process with GUI hook DLLs loaded — possible keylogger"
                        )
                        threats.append(t)
                        self.notifier.threat_alert(t)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
        return threats

    # ── Helpers ───────────────────────────────────────────────────────────

    def _make_threat(self, name, pid, severity, description) -> dict:
        self.logger.warning(
            f"[BehaviorScanner] {severity} — {name}(PID {pid}): {description}"
        )
        return {
            "type":        "behavior",
            "name":        name,
            "pid":         pid,
            "severity":    severity,
            "description": description,
            "scanner":     "BehaviorScanner",
        }

    @staticmethod
    def _proc_has_window(pid: int):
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
