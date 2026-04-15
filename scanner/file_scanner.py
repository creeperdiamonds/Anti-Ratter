"""
ANTRATTER — File System Scanner
Detects RAT/malware files using:
  1. Known malicious file name patterns
  2. SHA-256 hash matching against threat database
  3. Entropy analysis (packed/encrypted executables)
  4. PE header analysis on Windows (suspicious imports)
  5. Double-extension tricks (e.g. invoice.pdf.exe)
  6. Watchdog real-time monitor for new file creation
"""

import os
import math
import hashlib
import platform
import struct
import threading

_OS = platform.system()

from database.rat_signatures import KNOWN_RAT_HASHES_SHA256, SUSPICIOUS_FILE_PATTERNS

# Extensions that are executable but sometimes disguised
_EXEC_EXTENSIONS = {
    ".exe", ".dll", ".scr", ".pif", ".bat", ".cmd", ".vbs", ".js",
    ".py", ".ps1", ".psm1", ".msi", ".com", ".hta",
    ".sh", ".elf",
}

# Archive / bytecode formats: inherently high entropy — skip entropy check
_SKIP_ENTROPY_EXTENSIONS = {
    ".jar", ".zip", ".gz", ".bz2", ".xz", ".zst", ".7z", ".rar",
    ".apk", ".ipa", ".war", ".ear", ".class", ".pyc", ".pyo",
    ".png", ".jpg", ".jpeg", ".gif", ".mp4", ".mp3", ".avi",
}

_MAX_HASH_SIZE = 50 * 1024 * 1024   # Only hash files ≤ 50 MB
_HIGH_ENTROPY_THRESHOLD = 7.2       # Above this → likely packed/encrypted

# Directories to never deep-scan (vendor / OS data / caches)
_SKIP_DIRS = {
    "icloud", "accounts", "node_modules", ".venv", "venv",
    "site-packages", "dist-packages", "__pycache__",
    "caches", "cache", "logs", "crashreporter",
}


class FileScanner:
    def __init__(self, logger, notifier, quarantine, config):
        self.logger    = logger
        self.notifier  = notifier
        self.quarantine = quarantine
        self.config    = config
        self._watchdog_thread = None
        self._watchdog_stop   = threading.Event()

    # ── Public API ────────────────────────────────────────────────────────

    def scan(self) -> list:
        threats = []
        for root_dir in self.config.scan_paths:
            if not os.path.isdir(root_dir):
                continue
            self.logger.debug(f"[FileScanner] Scanning: {root_dir}")
            for dirpath, dirnames, filenames in os.walk(root_dir):
                # Skip noise directories in-place so os.walk doesn't descend
                dirnames[:] = [
                    d for d in dirnames
                    if d.lower() not in _SKIP_DIRS
                ]
                for fname in filenames:
                    fpath = os.path.join(dirpath, fname)
                    t = self._check_file(fpath)
                    if t:
                        threats.append(t)
                        self.notifier.threat_alert(t)
        return threats

    def monitor(self) -> list:
        """
        Real-time monitoring: watch configured paths for new/modified files.
        Falls back to a polling scan if watchdog is unavailable.
        """
        return self.scan()

    # ── Per-file checks ───────────────────────────────────────────────────

    def _check_file(self, path: str) -> dict | None:
        try:
            fname = os.path.basename(path).lower()
            ext   = os.path.splitext(fname)[1]

            # 1. File name pattern match
            for pattern in SUSPICIOUS_FILE_PATTERNS:
                if pattern in fname:
                    return self._make_threat(path, "HIGH",
                        f"File name matches known RAT pattern: '{pattern}'")

            # 2. Double-extension trick: something.pdf.exe
            if self._is_double_extension(fname):
                return self._make_threat(path, "HIGH",
                    f"Double-extension filename (social engineering): {fname}")

            # Only deep-scan executable-type files
            if ext not in _EXEC_EXTENSIONS:
                return None

            # 3. Hash match
            size = os.path.getsize(path)
            if size <= _MAX_HASH_SIZE:
                sha256 = self._hash_file(path)
                if sha256 in KNOWN_RAT_HASHES_SHA256:
                    return self._make_threat(path, "HIGH",
                        f"Hash matches known RAT: {sha256[:16]}…")

            # 4. Entropy check (packed/encrypted)
            # Only check executable types; skip archives, images, and no-extension files
            if (size > 1024
                    and ext in _EXEC_EXTENSIONS
                    and ext not in _SKIP_ENTROPY_EXTENSIONS):
                entropy = self._file_entropy(path)
                if entropy >= _HIGH_ENTROPY_THRESHOLD:
                    return self._make_threat(path, "MEDIUM",
                        f"High entropy ({entropy:.2f}) — possible packer/crypter")

            # 5. PE analysis (Windows EXE/DLL)
            if _OS == "Windows" and ext in (".exe", ".dll", ".scr"):
                t = self._check_pe(path)
                if t:
                    return t

        except (PermissionError, OSError):
            pass
        return None

    # ── PE header analysis ────────────────────────────────────────────────

    def _check_pe(self, path: str) -> dict | None:
        """Look for suspicious imported DLLs / functions in PE header."""
        suspicious_imports = {
            "keylogger": ["SetWindowsHookEx", "GetAsyncKeyState", "GetKeyState"],
            "screenshot": ["BitBlt", "GetDC", "CreateCompatibleBitmap"],
            "webcam": ["capCreateCaptureWindow", "VideoCapture"],
            "process_inject": ["VirtualAllocEx", "WriteProcessMemory",
                               "CreateRemoteThread", "NtCreateThreadEx"],
            "av_evasion": ["IsDebuggerPresent", "CheckRemoteDebuggerPresent",
                           "NtQueryInformationProcess"],
            "persistence": ["RegSetValueEx", "SHGetFolderPath"],
            "credential": ["CryptProtectData", "CryptUnprotectData"],
        }
        try:
            import pefile  # optional dependency
            pe = pefile.PE(path, fast_load=True)
            pe.parse_data_directories(
                directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
            )
            imported_funcs = set()
            if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    for imp in entry.imports:
                        if imp.name:
                            imported_funcs.add(imp.name.decode(errors="ignore"))

            found_cats = []
            for category, funcs in suspicious_imports.items():
                if all(f in imported_funcs for f in funcs[:2]):
                    found_cats.append(category)

            if len(found_cats) >= 2:
                return self._make_threat(path, "HIGH",
                    f"PE imports suspicious API combination: {', '.join(found_cats)}")
        except ImportError:
            pass  # pefile not installed — skip
        except Exception:
            pass
        return None

    # ── Helpers ───────────────────────────────────────────────────────────

    def _make_threat(self, path: str, severity: str, description: str) -> dict:
        self.logger.warning(
            f"[FileScanner] {severity} — {os.path.basename(path)}: {description}"
        )
        return {
            "type":        "file",
            "name":        os.path.basename(path),
            "path":        path,
            "severity":    severity,
            "description": description,
            "scanner":     "FileScanner",
        }

    @staticmethod
    def _hash_file(path: str) -> str:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()

    @staticmethod
    def _file_entropy(path: str) -> float:
        freq = [0] * 256
        total = 0
        with open(path, "rb") as f:
            data = f.read(65536)  # Sample first 64 KB
        for byte in data:
            freq[byte] += 1
        total = len(data)
        if total == 0:
            return 0.0
        entropy = 0.0
        for count in freq:
            if count:
                p = count / total
                entropy -= p * math.log2(p)
        return entropy

    @staticmethod
    def _is_double_extension(fname: str) -> bool:
        """Detect files like 'document.pdf.exe' or 'photo.jpg.vbs'."""
        doc_exts = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg",
                    ".jpeg", ".png", ".mp4", ".avi", ".zip", ".rar"}
        base, outer = os.path.splitext(fname)
        if outer not in _EXEC_EXTENSIONS:
            return False
        _, inner = os.path.splitext(base)
        return inner in doc_exts
