"""
ANTRATTER — Memory Scanner
Detects fileless / in-memory RATs by scanning process memory for:

  1.  Known shellcode byte patterns (msfvenom, CobaltStrike, etc.)
  2.  Embedded PE headers inside processes that shouldn't have them
  3.  Reflective loader signatures (common in Meterpreter, CS beacons)
  4.  Suspicious strings in heap: C2 URLs, credential strings, RAT mutexes
  5.  Executable anonymous memory regions (no backing file — fileless)
  6.  RWX (Read-Write-Execute) memory pages — standard injection landing pad
"""

import os
import re
import platform
import struct

_OS = platform.system()

try:
    import psutil
    _PSUTIL = True
except ImportError:
    _PSUTIL = False

# ── Shellcode / loader signatures ────────────────────────────────────────────
# Raw byte patterns found in common stagers/payloads.
# Each entry: (name, bytes_pattern_hex)
_SHELLCODE_SIGS = [
    # Metasploit reverse_tcp x64 stub prefix
    ("Metasploit/msfvenom stub",   b"\xfc\x48\x83\xe4\xf0\xe8\xc8\x00\x00\x00"),
    # Metasploit reverse_tcp x86
    ("Metasploit/msfvenom x86",    b"\xfc\xe8\x8f\x00\x00\x00"),
    # CobaltStrike default beacon MZ + reloc hint
    ("CobaltStrike beacon header", b"\x4d\x5a\x41\x52\x55\x48\x89\xe5"),
    # Meterpreter reflective loader magic
    ("Meterpreter reflective DLL", b"\x52\x45\x46\x4c\x44\x4c\x4c"),   # "REFLDLL"
    # AsyncRAT / QuasarRAT .NET magic bytes after decryption
    ("AsyncRAT/QuasarRAT .NET",    b"\x4d\x5a\x90\x00\x03\x00\x00\x00\x04\x00"),
    # njRAT VB6 P-code marker
    ("njRAT VB6 pcode",            b"\x4d\x5a\x00\x00\x00\x00\x00\x00\x00\x00"
                                   b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
                                   b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
                                   b"\x00\x00\xf0\x00"),
    # XOR shellcode loop common pattern
    ("XOR shellcode loop",         b"\x31\xc9\xb1"),
    # Donut shellcode stub
    ("Donut shellcode",            b"\xe8\x00\x00\x00\x00\x58\x48\x05"),
    # Sliver C2 beacon magic
    ("Sliver C2 beacon",           b"\x53\x4c\x49\x56\x45\x52"),    # "SLIVER"
    # Empire stager prefix
    ("Empire stager",              b"\x60\x89\xe5\x31\xd2\x64\x8b"),
]

# ── Suspicious string patterns in memory ─────────────────────────────────────
_SUSPICIOUS_STRINGS = [
    re.compile(rb"(https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(:\d+)?/[^\x00]{4,64})"),
    re.compile(rb"cmd\.exe\s+/[cCkK]"),
    re.compile(rb"powershell.*-[Ee]nc"),
    re.compile(rb"IEX\s*\("),
    re.compile(rb"Invoke-Expression"),
    re.compile(rb"Net\.WebClient"),
    re.compile(rb"DownloadString"),
    re.compile(rb"SetWindowsHookEx"),
    re.compile(rb"CreateRemoteThread"),
    re.compile(rb"VirtualAllocEx"),
    re.compile(rb"WriteProcessMemory"),
    re.compile(rb"GetAsyncKeyState"),
    re.compile(rb"(njq8|AsyncMutex_6SI8OkPnk|DC_MUTEX|QuasarServerMutex)"),
]

# Max bytes to read from each memory region
_MAX_REGION_READ = 4 * 1024 * 1024   # 4 MB

# Processes whose memory we never scan (would crash / permission denied)
_SKIP_PROCS = {
    "system", "registry", "smss.exe", "csrss.exe",
    "wininit.exe", "lsass.exe", "services.exe",
    "kernel_task", "launchd", "kworker",
}


class MemoryScanner:
    def __init__(self, logger, notifier, config):
        self.logger   = logger
        self.notifier = notifier
        self.config   = config

    # ── Public API ────────────────────────────────────────────────────────

    def scan(self) -> list:
        if not _PSUTIL:
            return []
        threats = []
        for proc in psutil.process_iter(["pid", "name"]):
            try:
                name = (proc.info["name"] or "").lower()
                if name in _SKIP_PROCS:
                    continue
                t_list = self._scan_process(proc)
                threats.extend(t_list)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
        return threats

    def monitor(self) -> list:
        return self.scan()

    # ── Per-process scan ──────────────────────────────────────────────────

    def _scan_process(self, proc) -> list:
        threats = []
        pid  = proc.info["pid"]
        name = (proc.info["name"] or "unknown").lower()

        try:
            maps = proc.memory_maps(grouped=False)
        except (psutil.AccessDenied, psutil.NoSuchProcess, AttributeError):
            return []

        for region in maps:
            # 1. Executable anonymous region (no backing file) — fileless indicator
            if not region.path or region.path.strip() == "[anon]":
                perms = getattr(region, "perms", "") or ""
                if "x" in perms:
                    t = self._make_threat(
                        name, pid, "HIGH",
                        "Executable anonymous memory region (fileless malware indicator)",
                        "memory:anon_exec",
                    )
                    threats.append(t)
                    self.notifier.threat_alert(t)
                    # Don't duplicate per-process
                    return threats

            # 2. RWX page (read+write+execute) in non-JIT process
            perms = getattr(region, "perms", "") or ""
            if perms in ("rwxp", "rwx", "rwxs"):
                if not self._is_jit_process(name):
                    t = self._make_threat(
                        name, pid, "MEDIUM",
                        f"RWX memory region — injection landing pad: {region.path or '[anon]'}",
                        "memory:rwx",
                    )
                    threats.append(t)
                    self.notifier.threat_alert(t)

        # 3. Read memory and scan for shellcode / suspicious strings
        # (Linux /proc/<pid>/mem, macOS vm_read, Windows ReadProcessMemory)
        data = self._read_process_memory(pid)
        if data:
            threats += self._scan_bytes(name, pid, data)

        return threats

    # ── Byte-level scanning ───────────────────────────────────────────────

    def _scan_bytes(self, name: str, pid: int, data: bytes) -> list:
        threats = []

        # Shellcode signatures
        for sig_name, pattern in _SHELLCODE_SIGS:
            if pattern in data:
                t = self._make_threat(
                    name, pid, "HIGH",
                    f"Shellcode signature in memory: {sig_name}",
                    "memory:shellcode",
                )
                threats.append(t)
                self.notifier.threat_alert(t)
                # One shellcode hit is enough per process
                return threats

        # Embedded PE (MZ header inside process that isn't the main exe)
        mz_positions = [i for i in range(len(data) - 2) if data[i:i+2] == b"MZ"]
        if len(mz_positions) > 1:
            # Main exe has 1 MZ; multiple = injected PE
            t = self._make_threat(
                name, pid, "HIGH",
                f"Multiple PE (MZ) headers in memory ({len(mz_positions)}) "
                "— possible process injection",
                "memory:injected_pe",
            )
            threats.append(t)
            self.notifier.threat_alert(t)
            return threats

        # Suspicious strings
        for pattern in _SUSPICIOUS_STRINGS:
            m = pattern.search(data)
            if m:
                snippet = m.group(0)[:80].decode(errors="replace")
                t = self._make_threat(
                    name, pid, "MEDIUM",
                    f"Suspicious string in process memory: {snippet!r}",
                    "memory:suspicious_string",
                )
                threats.append(t)
                self.notifier.threat_alert(t)
                break   # One string hit per process

        return threats

    # ── Platform memory reading ───────────────────────────────────────────

    def _read_process_memory(self, pid: int) -> bytes | None:
        """Try to read a sample of process memory for pattern matching."""
        if _OS == "Linux":
            return self._read_linux(pid)
        elif _OS == "Windows":
            return self._read_windows(pid)
        # macOS: vm_read requires entitlement — skip silently
        return None

    @staticmethod
    def _read_linux(pid: int) -> bytes | None:
        mem_path  = f"/proc/{pid}/mem"
        maps_path = f"/proc/{pid}/maps"
        data = bytearray()
        try:
            with open(maps_path) as mf:
                for line in mf:
                    parts = line.split()
                    if len(parts) < 2:
                        continue
                    perms = parts[1]
                    if "r" not in perms:
                        continue
                    addrs = parts[0].split("-")
                    if len(addrs) != 2:
                        continue
                    start = int(addrs[0], 16)
                    end   = int(addrs[1], 16)
                    size  = min(end - start, 65536)   # sample 64 KB per region
                    try:
                        with open(mem_path, "rb") as mf2:
                            mf2.seek(start)
                            chunk = mf2.read(size)
                            data.extend(chunk)
                            if len(data) >= _MAX_REGION_READ:
                                break
                    except (OSError, OverflowError):
                        pass
        except (PermissionError, FileNotFoundError):
            pass
        return bytes(data) if data else None

    @staticmethod
    def _read_windows(pid: int) -> bytes | None:
        try:
            import ctypes
            import ctypes.wintypes
            PROCESS_VM_READ = 0x0010
            PROCESS_QUERY_INFORMATION = 0x0400
            kernel32 = ctypes.windll.kernel32

            handle = kernel32.OpenProcess(
                PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid
            )
            if not handle:
                return None

            data = bytearray()
            addr = ctypes.c_size_t(0)
            buf  = ctypes.create_string_buffer(65536)
            read = ctypes.c_size_t(0)

            while len(data) < _MAX_REGION_READ:
                ok = kernel32.ReadProcessMemory(
                    handle, ctypes.c_void_p(addr.value),
                    buf, ctypes.sizeof(buf), ctypes.byref(read),
                )
                if not ok:
                    addr.value += 65536
                    if addr.value > 0x7FFFFFFFFFFF:
                        break
                    continue
                data.extend(buf.raw[:read.value])
                addr.value += read.value

            kernel32.CloseHandle(handle)
            return bytes(data) if data else None
        except Exception:
            return None

    # ── Helpers ───────────────────────────────────────────────────────────

    def _make_threat(self, name, pid, severity, description, subtype) -> dict:
        self.logger.warning(
            f"[MemoryScanner] {severity} — {name}(PID {pid}): {description}"
        )
        return {
            "type":        "memory",
            "subtype":     subtype,
            "name":        name,
            "pid":         pid,
            "severity":    severity,
            "description": description,
            "scanner":     "MemoryScanner",
        }

    @staticmethod
    def _is_jit_process(name: str) -> bool:
        """JIT-compiled processes legitimately use RWX pages."""
        jit_procs = {
            "java", "javaw", "node", "chrome", "firefox", "msedge",
            "opera", "brave", "safari", "webkit", "mono", "dotnet",
            "python", "python3", "ruby", "php", "perl",
        }
        return any(j in name for j in jit_procs)
