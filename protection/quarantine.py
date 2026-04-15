"""
ANTRATTER — Quarantine & remediation engine
- Kill malicious processes
- Move suspicious files to encrypted quarantine vault
- Disable suspicious startup entries
"""

import os
import sys
import shutil
import json
import hashlib
import platform
import datetime
import base64

_OS = platform.system()

try:
    import psutil
    _PSUTIL = True
except ImportError:
    _PSUTIL = False


class Quarantine:
    MANIFEST = "manifest.json"

    def __init__(self, path: str, logger):
        self.path   = path
        self.logger = logger
        os.makedirs(path, exist_ok=True)
        self._manifest_path = os.path.join(path, self.MANIFEST)
        self._manifest = self._load_manifest()

    # ── Public API ────────────────────────────────────────────────────────

    def handle(self, threat: dict):
        """Route a threat to the appropriate remediation action."""
        kind = threat.get("type", "file")
        if kind == "process":
            self._kill_process(threat)
        elif kind == "file":
            self._quarantine_file(threat)
        elif kind == "startup":
            self._disable_startup(threat)
        elif kind == "network":
            self._block_connection(threat)
        else:
            self.logger.warning(f"[Quarantine] Unknown threat type: {kind}")

    def list_items(self):
        """Print all quarantined items."""
        if not self._manifest:
            print("Quarantine vault is empty.")
            return
        print(f"\n{'─'*60}")
        print(f"  Quarantine Vault — {len(self._manifest)} item(s)")
        print(f"{'─'*60}")
        for item in self._manifest:
            ts   = item.get("timestamp", "?")
            name = item.get("original_path", item.get("name", "?"))
            sev  = item.get("severity", "?")
            print(f"  [{ts}] {sev:6s} — {name}")
        print(f"{'─'*60}\n")

    # ── Internal actions ──────────────────────────────────────────────────

    def _kill_process(self, threat: dict):
        pid = threat.get("pid")
        name = threat.get("name", "unknown")
        if not _PSUTIL or not pid:
            self.logger.warning(f"[Quarantine] Cannot kill {name}: psutil unavailable or no PID")
            return
        try:
            proc = psutil.Process(int(pid))
            exe  = proc.exe() if hasattr(proc, "exe") else None
            proc.kill()
            self.logger.success(f"[Quarantine] Killed process: {name} (PID {pid})")
            if exe and os.path.isfile(exe):
                threat["path"] = exe
                self._quarantine_file(threat)
        except (psutil.NoSuchProcess, psutil.AccessDenied) as e:
            self.logger.error(f"[Quarantine] Could not kill {name} (PID {pid}): {e}")

    def _quarantine_file(self, threat: dict):
        src = threat.get("path")
        if not src or not os.path.isfile(src):
            return
        sha256 = self._hash_file(src)
        dest_name = sha256[:16] + ".quar"
        dest = os.path.join(self.path, dest_name)
        try:
            # XOR-obfuscate so the file is inert while quarantined
            self._xor_copy(src, dest)
            os.remove(src)
            record = {
                "timestamp":     datetime.datetime.utcnow().isoformat(),
                "original_path": src,
                "quarantine_file": dest_name,
                "sha256":        sha256,
                "threat_name":   threat.get("name", "unknown"),
                "severity":      threat.get("severity", "MEDIUM"),
            }
            self._manifest.append(record)
            self._save_manifest()
            self.logger.success(f"[Quarantine] File quarantined: {src} → {dest_name}")
        except PermissionError as e:
            self.logger.error(f"[Quarantine] Permission denied quarantining {src}: {e}")
        except Exception as e:
            self.logger.error(f"[Quarantine] Failed to quarantine {src}: {e}")

    def _disable_startup(self, threat: dict):
        """Disable startup persistence entry (platform-specific)."""
        if _OS == "Windows":
            self._disable_startup_windows(threat)
        elif _OS == "Darwin":
            self._disable_startup_macos(threat)
        elif _OS == "Linux":
            self._disable_startup_linux(threat)

    def _disable_startup_windows(self, threat: dict):
        key_path = threat.get("registry_key")
        value    = threat.get("registry_value")
        if not key_path or not value:
            return
        try:
            import winreg
            root, sub = self._split_hive(key_path)
            with winreg.OpenKey(root, sub, 0, winreg.KEY_SET_VALUE) as k:
                winreg.DeleteValue(k, value)
            self.logger.success(f"[Quarantine] Removed registry run key: {value}")
        except Exception as e:
            self.logger.error(f"[Quarantine] Could not remove registry key: {e}")

    def _disable_startup_macos(self, threat: dict):
        plist = threat.get("path")
        if plist and os.path.isfile(plist):
            try:
                import subprocess
                subprocess.run(["launchctl", "unload", plist],
                               capture_output=True, timeout=10)
                os.remove(plist)
                self.logger.success(f"[Quarantine] Removed LaunchAgent: {plist}")
            except Exception as e:
                self.logger.error(f"[Quarantine] Could not remove LaunchAgent: {e}")

    def _disable_startup_linux(self, threat: dict):
        path = threat.get("path")
        if path and os.path.isfile(path):
            try:
                os.remove(path)
                self.logger.success(f"[Quarantine] Removed persistence file: {path}")
            except Exception as e:
                self.logger.error(f"[Quarantine] Could not remove: {e}")

    def _block_connection(self, threat: dict):
        """Log network threat — actual firewall rules require root/admin."""
        ip   = threat.get("remote_ip", "")
        port = threat.get("remote_port", "")
        self.logger.warning(
            f"[Quarantine] Network threat detected: {ip}:{port} — "
            "Add firewall rule manually or run as administrator."
        )

    # ── Helpers ───────────────────────────────────────────────────────────

    @staticmethod
    def _hash_file(path: str) -> str:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()

    @staticmethod
    def _xor_copy(src: str, dst: str, key: int = 0xAB):
        with open(src, "rb") as f_in, open(dst, "wb") as f_out:
            while True:
                chunk = f_in.read(65536)
                if not chunk:
                    break
                f_out.write(bytes(b ^ key for b in chunk))

    def _load_manifest(self) -> list:
        if os.path.isfile(self._manifest_path):
            try:
                with open(self._manifest_path) as f:
                    return json.load(f)
            except Exception:
                pass
        return []

    def _save_manifest(self):
        with open(self._manifest_path, "w") as f:
            json.dump(self._manifest, f, indent=2)

    @staticmethod
    def _split_hive(key_path: str):
        import winreg
        hives = {
            "HKEY_LOCAL_MACHINE": winreg.HKEY_LOCAL_MACHINE,
            "HKLM":               winreg.HKEY_LOCAL_MACHINE,
            "HKEY_CURRENT_USER":  winreg.HKEY_CURRENT_USER,
            "HKCU":               winreg.HKEY_CURRENT_USER,
        }
        parts = key_path.split("\\", 1)
        root = hives.get(parts[0].upper(), winreg.HKEY_LOCAL_MACHINE)
        sub  = parts[1] if len(parts) > 1 else ""
        return root, sub
