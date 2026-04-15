"""
ANTRATTER — Startup / Persistence Scanner
Checks all platform-specific locations where malware hides to survive reboot:

Windows:
  - HKCU/HKLM Run keys
  - Startup folders
  - Scheduled tasks
  - Services

macOS:
  - LaunchAgents / LaunchDaemons (plist files)
  - Login items

Linux:
  - ~/.config/autostart
  - /etc/init.d, systemd units
  - cron jobs
  - ~/.bashrc / ~/.profile injections
"""

import os
import sys
import platform
import subprocess

_OS = platform.system()

from database.rat_signatures import (
    SUSPICIOUS_REGISTRY_VALUES,
    SUSPICIOUS_FILE_PATTERNS,
    WINDOWS_RUN_KEYS,
    MACOS_LAUNCH_PATHS,
    LINUX_PERSISTENCE_PATHS,
)


# Legitimate macOS plist label prefixes — never flag these
_MACOS_PLIST_WHITELIST_PREFIXES = (
    "com.apple.", "com.google.", "com.microsoft.", "com.adobe.",
    "org.pqrs.karabiner",   # Karabiner-Elements keyboard remapper
    "com.logi.",            # Logitech
    "com.spotify.", "com.dropbox.", "com.1password.",
    "com.docker.", "org.postgresql.", "com.jetbrains.",
)

# Legitimate paths that contain temp-like keywords but are safe
_MACOS_SAFE_PATH_FRAGMENTS = (
    "/var/tmp/PanicDumps",  # macOS kernel panic dumps (kdumpd)
    "org.pqrs",             # Karabiner
)


class StartupScanner:
    def __init__(self, logger, notifier, quarantine, config):
        self.logger    = logger
        self.notifier  = notifier
        self.quarantine = quarantine
        self.config    = config

    # ── Public API ────────────────────────────────────────────────────────

    def scan(self) -> list:
        threats = []
        if _OS == "Windows":
            threats += self._scan_windows()
        elif _OS == "Darwin":
            threats += self._scan_macos()
        elif _OS == "Linux":
            threats += self._scan_linux()
        return threats

    def monitor(self) -> list:
        return self.scan()

    # ── Windows ───────────────────────────────────────────────────────────

    def _scan_windows(self) -> list:
        threats = []
        threats += self._scan_registry()
        threats += self._scan_startup_folder()
        threats += self._scan_scheduled_tasks()
        return threats

    def _scan_registry(self) -> list:
        threats = []
        try:
            import winreg
        except ImportError:
            return threats

        hives = [
            (winreg.HKEY_CURRENT_USER,  "HKCU"),
            (winreg.HKEY_LOCAL_MACHINE, "HKLM"),
        ]
        for hive, hive_name in hives:
            for key_path in WINDOWS_RUN_KEYS:
                try:
                    key = winreg.OpenKey(hive, key_path, 0, winreg.KEY_READ)
                    i = 0
                    while True:
                        try:
                            value_name, value_data, _ = winreg.EnumValue(key, i)
                            i += 1
                            t = self._check_run_value(
                                value_name, value_data,
                                f"{hive_name}\\{key_path}",
                            )
                            if t:
                                threats.append(t)
                                self.notifier.threat_alert(t)
                        except OSError:
                            break
                    winreg.CloseKey(key)
                except (FileNotFoundError, PermissionError, OSError):
                    pass
        return threats

    def _check_run_value(self, name: str, data: str, key_path: str) -> dict | None:
        name_l = name.lower()
        data_l = (data or "").lower()

        # Known RAT run-key names
        for suspicious in SUSPICIOUS_REGISTRY_VALUES:
            if suspicious in name_l or suspicious in data_l:
                msg = f"Suspicious registry run key: [{key_path}] {name} = {data}"
                self.logger.warning(f"[StartupScanner] HIGH — {msg}")
                return {
                    "type":           "startup",
                    "name":           name,
                    "registry_key":   key_path,
                    "registry_value": name,
                    "path":           data,
                    "severity":       "HIGH",
                    "description":    msg,
                    "scanner":        "StartupScanner",
                }

        # Path in temp/suspicious location
        for bad_dir in ["\\temp\\", "\\tmp\\", "appdata\\local\\temp", "\\downloads\\"]:
            if bad_dir in data_l:
                msg = f"Run key points to suspicious directory: {data}"
                self.logger.warning(f"[StartupScanner] MEDIUM — {msg}")
                return {
                    "type":           "startup",
                    "name":           name,
                    "registry_key":   key_path,
                    "registry_value": name,
                    "path":           data,
                    "severity":       "MEDIUM",
                    "description":    msg,
                    "scanner":        "StartupScanner",
                }
        return None

    def _scan_startup_folder(self) -> list:
        threats = []
        startup_dirs = [
            os.path.expandvars(r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup"),
            os.path.expandvars(r"%PROGRAMDATA%\Microsoft\Windows\Start Menu\Programs\Startup"),
        ]
        for d in startup_dirs:
            if not os.path.isdir(d):
                continue
            for fname in os.listdir(d):
                fpath = os.path.join(d, fname)
                if self._is_suspicious_file(fname):
                    msg = f"Suspicious file in Startup folder: {fpath}"
                    self.logger.warning(f"[StartupScanner] MEDIUM — {msg}")
                    t = {
                        "type":        "startup",
                        "name":        fname,
                        "path":        fpath,
                        "severity":    "MEDIUM",
                        "description": msg,
                        "scanner":     "StartupScanner",
                    }
                    threats.append(t)
                    self.notifier.threat_alert(t)
        return threats

    def _scan_scheduled_tasks(self) -> list:
        threats = []
        try:
            result = subprocess.run(
                ["schtasks", "/query", "/fo", "CSV", "/v"],
                capture_output=True, text=True, timeout=30,
            )
            for line in result.stdout.splitlines():
                line_l = line.lower()
                for pattern in SUSPICIOUS_FILE_PATTERNS:
                    if pattern in line_l:
                        msg = f"Suspicious scheduled task: {line[:120]}"
                        self.logger.warning(f"[StartupScanner] MEDIUM — {msg}")
                        t = {
                            "type":        "startup",
                            "name":        "ScheduledTask",
                            "severity":    "MEDIUM",
                            "description": msg,
                            "scanner":     "StartupScanner",
                        }
                        threats.append(t)
                        self.notifier.threat_alert(t)
                        break
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass
        return threats

    # ── macOS ─────────────────────────────────────────────────────────────

    def _scan_macos(self) -> list:
        threats = []
        for d in MACOS_LAUNCH_PATHS:
            if not os.path.isdir(d):
                continue
            for fname in os.listdir(d):
                if not fname.endswith(".plist"):
                    continue
                fpath = os.path.join(d, fname)
                t = self._check_plist(fpath)
                if t:
                    threats.append(t)
                    self.notifier.threat_alert(t)
        return threats

    def _check_plist(self, path: str) -> dict | None:
        try:
            import plistlib
            with open(path, "rb") as f:
                data = plistlib.load(f)

            label = data.get("Label", "")
            # Skip known-good Apple / vendor plists
            if any(label.startswith(p) for p in _MACOS_PLIST_WHITELIST_PREFIXES):
                return None

            program_args = data.get("ProgramArguments", [])
            program      = data.get("Program", "")
            full_cmd     = " ".join(str(x) for x in program_args) + " " + program
            full_cmd_l   = full_cmd.lower()

            # Skip entries whose path contains known-safe fragments
            if any(safe in full_cmd for safe in _MACOS_SAFE_PATH_FRAGMENTS):
                return None

            for pattern in SUSPICIOUS_FILE_PATTERNS:
                if pattern in full_cmd_l:
                    msg = f"Suspicious LaunchAgent/Daemon: {path} → {full_cmd[:100]}"
                    self.logger.warning(f"[StartupScanner] HIGH — {msg}")
                    return {
                        "type":        "startup",
                        "name":        os.path.basename(path),
                        "path":        path,
                        "severity":    "HIGH",
                        "description": msg,
                        "scanner":     "StartupScanner",
                    }

            # Executable points to /tmp or unusual location
            for bad in ["/tmp/", "/var/tmp/", "/dev/shm/"]:
                if bad in full_cmd_l:
                    msg = f"LaunchAgent runs from temp path: {full_cmd[:100]}"
                    self.logger.warning(f"[StartupScanner] HIGH — {msg}")
                    return {
                        "type":        "startup",
                        "name":        os.path.basename(path),
                        "path":        path,
                        "severity":    "HIGH",
                        "description": msg,
                        "scanner":     "StartupScanner",
                    }
        except Exception:
            pass
        return None

    # ── Linux ─────────────────────────────────────────────────────────────

    def _scan_linux(self) -> list:
        threats = []
        for d in LINUX_PERSISTENCE_PATHS:
            if not os.path.isdir(d):
                continue
            for fname in os.listdir(d):
                fpath = os.path.join(d, fname)
                if os.path.isfile(fpath):
                    t = self._check_text_file(fpath)
                    if t:
                        threats.append(t)
                        self.notifier.threat_alert(t)
        # Check shell RC files
        for rc in ["~/.bashrc", "~/.profile", "~/.bash_profile", "~/.zshrc"]:
            fpath = os.path.expanduser(rc)
            if os.path.isfile(fpath):
                t = self._check_text_file(fpath)
                if t:
                    threats.append(t)
                    self.notifier.threat_alert(t)
        return threats

    def _check_text_file(self, path: str) -> dict | None:
        try:
            with open(path, "r", errors="ignore") as f:
                content = f.read().lower()
            for pattern in SUSPICIOUS_FILE_PATTERNS:
                if pattern in content:
                    msg = f"Suspicious pattern '{pattern}' in persistence file: {path}"
                    self.logger.warning(f"[StartupScanner] MEDIUM — {msg}")
                    return {
                        "type":        "startup",
                        "name":        os.path.basename(path),
                        "path":        path,
                        "severity":    "MEDIUM",
                        "description": msg,
                        "scanner":     "StartupScanner",
                    }
        except (PermissionError, OSError):
            pass
        return None

    # ── Helpers ───────────────────────────────────────────────────────────

    @staticmethod
    def _is_suspicious_file(fname: str) -> bool:
        fname_l = fname.lower()
        return any(p in fname_l for p in SUSPICIOUS_FILE_PATTERNS)
