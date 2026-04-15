"""
ANTRATTER — Central configuration
All tuneable knobs in one place.
"""

import os
import platform

_HOME = os.path.expanduser("~")
_BASE = os.path.join(_HOME, ".antratter")
_OS   = platform.system()   # "Windows" | "Darwin" | "Linux"


class Config:
    # ── Paths ─────────────────────────────────────────────────────────
    base_path        = _BASE
    log_path         = os.path.join(_BASE, "logs", "antratter.log")
    quarantine_path  = os.path.join(_BASE, "quarantine")

    # ── Scan intervals (seconds) ──────────────────────────────────────
    process_scan_interval  = 5
    network_scan_interval  = 10
    startup_scan_interval  = 60
    file_scan_interval     = 30
    behavior_scan_interval = 15
    evasion_scan_interval  = 20   # LotL, masquerade, injection, WMI
    memory_scan_interval   = 45   # fileless / in-memory shellcode
    activity_scan_interval = 5    # user activity, recon cmds, remote sessions

    # ── Options ───────────────────────────────────────────────────────
    log_level              = "INFO"
    notifications_enabled  = True
    auto_quarantine        = False   # set True to auto-kill/quarantine

    # ── File scan targets per OS ──────────────────────────────────────
    if _OS == "Windows":
        scan_paths = [
            os.path.join(_HOME, "AppData", "Roaming"),
            os.path.join(_HOME, "AppData", "Local", "Temp"),
            os.path.join(_HOME, "Downloads"),
            os.path.join(_HOME, "Desktop"),
            "C:\\Windows\\Temp",
            "C:\\ProgramData",
        ]
    elif _OS == "Darwin":
        scan_paths = [
            os.path.join(_HOME, "Downloads"),
            os.path.join(_HOME, "Desktop"),
            "/tmp",
            "/var/tmp",
            os.path.join(_HOME, "Library", "Application Support"),
            os.path.join(_HOME, "Library", "LaunchAgents"),
        ]
    else:  # Linux
        scan_paths = [
            os.path.join(_HOME, "Downloads"),
            os.path.join(_HOME, ".config"),
            "/tmp",
            "/var/tmp",
            "/dev/shm",
        ]

    # ── Network ───────────────────────────────────────────────────────
    # Ports commonly used by RATs / reverse shells
    suspicious_ports = {
        1604, 1177, 3460, 4444, 5555, 6666, 6667, 6697, 7777,
        8888, 9999, 1234, 31337, 1337, 12345, 54321, 65535,
        2222, 3333, 4433, 8080, 8443, 9090, 5900, 5901,
        4899, 1080, 1090, 6060, 7070, 8000, 9000, 10000,
        20000, 30000, 40000, 50000, 55555, 60000,
    }

    # Known C2 hosting ASNs / IP ranges (high false-positive risk — used heuristically)
    suspicious_asns = {"AS209588", "AS47583", "AS202425"}

    # ── Heuristic thresholds ──────────────────────────────────────────
    max_outbound_connections = 20   # per process — above this is suspicious
    max_child_processes      = 50
    cpu_spike_threshold      = 80   # % sustained for > N seconds
    cpu_spike_duration       = 30   # seconds

    def __init__(self):
        os.makedirs(self.base_path, exist_ok=True)
        os.makedirs(os.path.dirname(self.log_path), exist_ok=True)
        os.makedirs(self.quarantine_path, exist_ok=True)
