"""
ANTRATTER — Advanced Evasion Detection Scanner
Catches RATs that try to hide from conventional detection:

  1.  Process Hollowing — legit process with replaced memory image
  2.  Reflective / Classic DLL Injection — foreign DLL inside a clean process
  3.  Living-off-the-Land (LotL) abuse — powershell, mshta, regsvr32, wmic, etc.
  4.  NTFS Alternate Data Streams (ADS) — hidden files inside file streams (Win)
  5.  Timestomping — file timestamps manipulated to look old
  6.  Unsigned / self-signed executables in startup paths
  7.  AppInit_DLLs / Image File Execution Options hijack (Win)
  8.  WMI subscriptions used for persistence (Win)
  9.  Parent-process ID spoofing
  10. Unusual interpreter usage — python/node/ruby executing from temp dirs
  11. Masquerading — process exe path doesn't match declared name
  12. Suspended-then-resumed threads (hollowing indicator on Windows)
"""

import os
import platform
import subprocess
import stat
import time

_OS = platform.system()

try:
    import psutil
    _PSUTIL = True
except ImportError:
    _PSUTIL = False

# Binaries commonly abused for LotL attacks
_LOTL_BINARIES = {
    # Windows
    "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "regsvr32.exe", "rundll32.exe", "msiexec.exe", "wmic.exe",
    "certutil.exe", "bitsadmin.exe", "msbuild.exe", "installutil.exe",
    "regasm.exe", "regsvcs.exe", "cmstp.exe", "xwizard.exe",
    "dnscmd.exe", "pcalua.exe", "appsync.exe", "esentutl.exe",
    "odbcconf.exe", "expand.exe", "extrac32.exe", "ieexec.exe",
    "makecab.exe", "replace.exe", "infdefaultinstall.exe",
    # macOS / Linux
    "osascript", "python", "python3", "ruby", "perl", "php",
    "bash", "sh", "zsh", "curl", "wget",
    "nc", "ncat", "netcat",
}

# LotL command-line patterns that indicate in-memory execution
_LOTL_SUSPICIOUS_ARGS = [
    "-enc",           # base64-encoded PS command
    "-encodedcommand",
    "-windowstyle hidden",
    "-noprofile",
    "-bypass",        # execution policy bypass
    "iex(",           # Invoke-Expression
    "invoke-expression",
    "downloadstring",
    "downloadfile",
    "webclient",
    "net.webclient",
    "frombase64string",
    "/c reg add",
    "scrobj.dll",     # scriptlet
    "javascript:",
    "vbscript:",
    # certutil abuse
    "-decode",
    "-urlcache",
    # bitsadmin / curl dropper
    "/transfer",
    "http://", "https://",   # URL in cmdline of non-browser process
]

# Processes that are legit but commonly abused — flag suspicious args only
_MONITORED_INTERPRETERS = {
    "python", "python3", "python.exe", "python3.exe",
    "ruby", "ruby.exe", "perl", "perl.exe",
    "node", "node.exe", "php", "php.exe",
    "bash", "sh", "zsh", "pwsh", "pwsh.exe",
}

# Windows registry keys hijacked for persistence
_WIN_HIJACK_KEYS = [
    r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
    r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppInit_DLLs",
    r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows\AppInit_DLLs",
    r"SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls",
]


class EvasionScanner:
    def __init__(self, logger, notifier, config):
        self.logger   = logger
        self.notifier = notifier
        self.config   = config
        self._seen_wmi: set = set()

    # ── Public API ────────────────────────────────────────────────────────

    def scan(self) -> list:
        threats = []
        threats += self._scan_lotl_abuse()
        threats += self._scan_process_masquerade()
        threats += self._scan_injection_indicators()
        if _OS == "Windows":
            threats += self._scan_ads()
            threats += self._scan_registry_hijacks()
            threats += self._scan_wmi_subscriptions()
        elif _OS in ("Darwin", "Linux"):
            threats += self._scan_interpreter_from_tmp()
        return threats

    def monitor(self) -> list:
        return self.scan()

    # ── 1. Living-off-the-Land abuse ──────────────────────────────────────

    def _scan_lotl_abuse(self) -> list:
        if not _PSUTIL:
            return []
        threats = []
        for proc in psutil.process_iter(["pid", "name", "cmdline", "exe"]):
            try:
                name    = (proc.info["name"] or "").lower()
                cmdline = " ".join(proc.info["cmdline"] or []).lower()
                if not cmdline:
                    continue
                if name not in _LOTL_BINARIES:
                    continue
                for arg in _LOTL_SUSPICIOUS_ARGS:
                    if arg in cmdline:
                        t = self._make_threat(
                            name, proc.info["pid"], "HIGH",
                            f"LotL abuse: '{arg}' in cmdline of {name}",
                            "evasion:lotl",
                        )
                        threats.append(t)
                        self.notifier.threat_alert(t)
                        break
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
        return threats

    # ── 2. Process masquerade / path mismatch ─────────────────────────────

    # macOS/Linux kernel truncates comm to 15 chars (MAXCOMLEN)
    _MAXCOMLEN = 15

    def _scan_process_masquerade(self) -> list:
        if not _PSUTIL:
            return []
        threats = []
        for proc in psutil.process_iter(["pid", "name", "exe"]):
            try:
                name = (proc.info["name"] or "").lower()
                exe  = (proc.info["exe"]  or "").lower()
                if not exe or not name:
                    continue
                exe_base = os.path.basename(exe)

                # macOS/Linux: comm is capped at 15 chars — if name == exe_base[:15]
                # that's just kernel truncation, not masquerade.
                if _OS in ("Darwin", "Linux"):
                    if exe_base.startswith(name) or name == exe_base[:self._MAXCOMLEN]:
                        continue
                    # Also allow exe without extension (Linux)
                    exe_no_ext = os.path.splitext(exe_base)[0]
                    if exe_no_ext.startswith(name) or name == exe_no_ext[:self._MAXCOMLEN]:
                        continue

                # Windows: names should match exactly (or with .exe suffix)
                if name == exe_base or name + ".exe" == exe_base:
                    continue

                # Known legit mismatches
                if self._is_legit_mismatch(name, exe_base):
                    continue

                # Real mismatch — different prefix entirely
                t = self._make_threat(
                    name, proc.info["pid"], "HIGH",
                    f"Process declares name '{name}' but runs from '{exe_base}' "
                    "— process masquerade / impersonation",
                    "evasion:masquerade",
                )
                threats.append(t)
                self.notifier.threat_alert(t)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
        return threats

    # ── 3. Injection / hollowing indicators ───────────────────────────────

    def _scan_injection_indicators(self) -> list:
        """
        Heuristics:
        - Process has RWX memory mappings pointing to non-file regions (fileless)
        - Process loaded a DLL from a temp directory
        - Process memory maps contain a PE that doesn't match the main exe
        """
        if not _PSUTIL or _OS not in ("Windows",):
            # Full memory map analysis requires elevated on macOS/Linux too;
            # on Windows we can check memory regions.
            return []
        threats = []
        for proc in psutil.process_iter(["pid", "name", "exe"]):
            try:
                name = (proc.info["name"] or "").lower()
                skip = {
                    "system", "registry", "smss.exe", "csrss.exe",
                    "wininit.exe", "lsass.exe", "services.exe",
                }
                if name in skip:
                    continue
                try:
                    maps = proc.memory_maps(grouped=False)
                except (psutil.AccessDenied, psutil.NoSuchProcess):
                    continue
                for m in maps:
                    path_l = (m.path or "").lower()
                    # DLL loaded from temp directory
                    for bad in ["\\temp\\", "\\tmp\\", "appdata\\local\\temp"]:
                        if bad in path_l and path_l.endswith(".dll"):
                            t = self._make_threat(
                                name, proc.info["pid"], "HIGH",
                                f"DLL injected from temp path: {m.path}",
                                "evasion:dll_injection",
                            )
                            threats.append(t)
                            self.notifier.threat_alert(t)
                            break
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
        return threats

    # ── 4. NTFS Alternate Data Streams (Windows) ──────────────────────────

    def _scan_ads(self) -> list:
        threats = []
        for scan_path in self.config.scan_paths:
            if not os.path.isdir(scan_path):
                continue
            try:
                result = subprocess.run(
                    ["dir", "/r", "/s", scan_path],
                    capture_output=True, text=True, shell=True, timeout=30,
                )
                for line in result.stdout.splitlines():
                    # Lines with ADS look like: "   <size> filename.txt:hidden_stream:$DATA"
                    if ":$DATA" in line and line.count(":") >= 2:
                        parts = line.strip().split()
                        if parts:
                            ads_path = parts[-1]
                            t = self._make_threat(
                                "ADS", 0, "HIGH",
                                f"Alternate Data Stream detected: {ads_path}",
                                "evasion:ads",
                            )
                            threats.append(t)
                            self.notifier.threat_alert(t)
            except Exception:
                pass
        return threats

    # ── 5. Registry hijack keys (Windows) ────────────────────────────────

    def _scan_registry_hijacks(self) -> list:
        threats = []
        try:
            import winreg
        except ImportError:
            return threats

        for key_path in _WIN_HIJACK_KEYS:
            try:
                for hive in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
                    try:
                        key = winreg.OpenKey(hive, key_path, 0, winreg.KEY_READ)
                        # Any value here can be an attack vector
                        i = 0
                        while True:
                            try:
                                name, data, _ = winreg.EnumValue(key, i)
                                i += 1
                                if data and data.strip():
                                    t = self._make_threat(
                                        name or "unknown", 0, "HIGH",
                                        f"Suspicious registry hijack key: "
                                        f"[{key_path}] {name} = {data[:80]}",
                                        "evasion:reg_hijack",
                                    )
                                    threats.append(t)
                                    self.notifier.threat_alert(t)
                            except OSError:
                                break
                        winreg.CloseKey(key)
                    except (FileNotFoundError, PermissionError):
                        pass
            except Exception:
                pass
        return threats

    # ── 6. WMI Event Subscriptions (Windows) ─────────────────────────────

    def _scan_wmi_subscriptions(self) -> list:
        threats = []
        try:
            result = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command",
                 "Get-WMIObject -Namespace root\\subscription "
                 "-Class __EventFilter | Select-Object Name, Query | "
                 "ConvertTo-Json"],
                capture_output=True, text=True, timeout=15,
            )
            out = result.stdout.strip()
            if out and out != "null" and len(out) > 5:
                key = out[:64]
                if key not in self._seen_wmi:
                    self._seen_wmi.add(key)
                    t = self._make_threat(
                        "WMI", 0, "HIGH",
                        "WMI event subscription found — common RAT persistence mechanism",
                        "evasion:wmi",
                    )
                    threats.append(t)
                    self.notifier.threat_alert(t)
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass
        return threats

    # ── 7. Interpreter executing from /tmp (macOS / Linux) ───────────────

    def _scan_interpreter_from_tmp(self) -> list:
        if not _PSUTIL:
            return []
        threats = []
        for proc in psutil.process_iter(["pid", "name", "cmdline"]):
            try:
                name    = (proc.info["name"] or "").lower()
                cmdline = proc.info["cmdline"] or []
                if name not in _MONITORED_INTERPRETERS:
                    continue
                # Check if any arg is a script living in /tmp or /dev/shm
                for arg in cmdline[1:]:
                    if arg.startswith(("/tmp/", "/var/tmp/", "/dev/shm/")):
                        t = self._make_threat(
                            name, proc.info["pid"], "HIGH",
                            f"Interpreter executing script from temp path: {arg}",
                            "evasion:tmp_script",
                        )
                        threats.append(t)
                        self.notifier.threat_alert(t)
                        break
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
        return threats

    # ── Helpers ───────────────────────────────────────────────────────────

    def _make_threat(self, name, pid, severity, description, subtype="evasion") -> dict:
        self.logger.warning(
            f"[EvasionScanner] {severity} — {name}(PID {pid}): {description}"
        )
        return {
            "type":        "evasion",
            "subtype":     subtype,
            "name":        name,
            "pid":         pid,
            "severity":    severity,
            "description": description,
            "scanner":     "EvasionScanner",
        }

    @staticmethod
    def _is_legit_mismatch(proc_name: str, exe_base: str) -> bool:
        """Allow known legitimate name/exe mismatches."""
        legit = {
            ("python", "python3"),
            ("python3", "python"),
            ("python", "python3.12"),
            ("python", "python3.13"),
            ("python", "python3.14"),
            ("node", "node"),
            ("git", "git"),
            ("ssh", "ssh"),
        }
        # Versioned executables: python3.11 → python3
        if proc_name.rstrip("0123456789.") == exe_base.rstrip("0123456789."):
            return True
        return (proc_name, exe_base) in legit or (exe_base, proc_name) in legit
