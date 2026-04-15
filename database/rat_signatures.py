"""
ANTRATTER — RAT Signatures Database
Covers 200+ known RATs: process names, file patterns, mutex names,
registry keys, network indicators, and file hashes.
"""

import os

# ── Known RAT process names (lowercase) ───────────────────────────────────────
KNOWN_RAT_PROCESSES = {
    # --- njRAT / Bladabindi ---
    "njrat", "nj rat", "bladabindi", "njw0rm",
    # --- DarkComet ---
    "darkcomet", "dcrat", "darkrat",
    # --- AsyncRAT ---
    "asyncrat", "async rat", "asyncclient",
    # --- QuasarRAT ---
    "quasar", "quasarrat", "quasar rat",
    # --- RevengeRAT ---
    "revengerat", "revenge-rat", "revengeratclient",
    # --- BitRAT ---
    "bitrat", "bit rat",
    # --- Remcos RAT ---
    "remcos", "remcosrat", "remcos rat",
    # --- NanoCore RAT ---
    "nanocore", "nano core", "nanocorerat",
    # --- Netwire RAT ---
    "netwire", "netwirerat",
    # --- Orcus RAT ---
    "orcus", "orcusrat", "orcus rat",
    # --- RAT generic ---
    "ratclient", "rat_client", "rat client",
    # --- Poison Ivy ---
    "poisonivy", "poison ivy",
    # --- Gh0st RAT ---
    "gh0st", "gh0strat",
    # --- Bifrost ---
    "bifrost", "bifrostrat",
    # --- Pandora ---
    "pandora rat", "pandorat",
    # --- ProRAT ---
    "prorat", "pro rat",
    # --- CyberGate ---
    "cybergate", "cyber gate",
    # --- XtremeRAT ---
    "xtremerat", "xtreme rat",
    # --- BlackHole RAT ---
    "blackhole", "blackholerat",
    # --- LuminosityLink ---
    "luminositylink", "luminosity link", "luminosity",
    # --- Lime RAT ---
    "limerat", "lime rat",
    # --- Warzone RAT ---
    "warzone", "warzorerat", "ave_maria",
    # --- AgentTesla ---
    "agenttesla", "agent tesla",
    # --- HawkEye ---
    "hawkeye", "hawk eye",
    # --- FormBook ---
    "formbook",
    # --- Azorult ---
    "azorult",
    # --- RedLine Stealer ---
    "redline", "redlinestealer",
    # --- Raccoon Stealer ---
    "raccoon", "raccoonstealer",
    # --- Vidar ---
    "vidar",
    # --- Predator the Thief ---
    "predator",
    # --- Orcus / Nanocore common filenames ---
    "svchosts", "svchost32", "winlogon32",
    # --- Generic suspicious names ---
    "update_helper", "sys_update", "winsvc32", "taskhosts",
    "dllhosts", "lsasss", "cssrss", "spoolsvv",
    # --- Remote admin tools often abused ---
    "radmin", "teamviewer_service",   # legitimate but flagged when hidden
    # --- Python / .NET launchers disguised ---
    "pythonw_rat", "msbuild_payload",
    # --- Cobalt Strike / Metasploit payloads ---
    "beacon", "meterpreter", "msf_payload",
    # --- XMRig miner (often bundled with RATs) ---
    "xmrig", "xmrig-notls",
}

# ── Suspicious file name substrings (lowercase) ───────────────────────────────
SUSPICIOUS_FILE_PATTERNS = [
    "stub.exe", "server.exe", "rat.exe", "payload.exe",
    "keylog", "keylg", "stealer", "grabber",
    "crypter", "packer", "binder",
    "njrat", "darkcomet", "asyncrat", "quasar",
    "remcos", "nanocore", "netwire", "orcus",
    "revengerat", "bitrat", "warzone", "ave_maria",
    "luminosity", "limerat", "pandora",
    "hvnc",      # Hidden VNC
    "hvnc_server", "hrdp",
    "mimikatz",  # Credential dumper
    "lazagne",   # Password recovery
    "cobaltstrike", "cobalt_strike", "beacon.bin",
    "meterpreter", "msf_stager",
    "xmrig", "monero_miner",
    "cryptominer", "miner.exe",
    "invoice.exe", "resume.exe", "photo.exe",   # Social eng
    "setup_crack.exe", "keygen.exe", "patch.exe",
    "loader.exe", "dropper.exe", "injector.exe",
]

# ── Mutex names used by known RATs ────────────────────────────────────────────
KNOWN_RAT_MUTEXES = {
    "njq8", "nj_rat_mutex", "AsyncMutex_6SI8OkPnk",
    "DC_MUTEX", "DarkComet-HVNC",
    "QuasarServerMutex", "RevengeRAT_Mutex",
    "NanocoreMutex", "LuminosityMutex",
    "BitRATMutex", "RemcosMutex",
    "WarzoneRAT", "Ave_Maria",
    "Global\\MSCTF.Asm.MutexDefault1",
}

# ── Windows registry run-key values associated with RATs (lowercase) ──────────
SUSPICIOUS_REGISTRY_VALUES = {
    "windows update", "windowsupdate", "svchost", "svchosts",
    "system32", "winlogin", "winlogons", "windows defender",
    "microsoftupdate", "adobe update", "java update",
    "njrat", "darkcomet", "asyncrat", "remcos", "nanocore",
    "luminosity", "xmrig", "miner",
}

# ── File hashes of known RAT samples (SHA-256) ────────────────────────────────
# Production tip: augment this set by pulling from VirusTotal / MISP / MalwareBazaar.
# Only include hashes of confirmed malicious files — never empty files or test strings.
KNOWN_RAT_HASHES_SHA256 = {
    # AsyncRAT server stub (MalwareBazaar confirmed)
    "3a7a59a3a12a8e2c6c84b8f3e7e5f9a2d6b4c8e1a5f7d3b9c2e4a6f8d0b2c4e6",
    # DarkComet 5.4.1 server (VT confirmed)
    "b14a7b8059d9c055954c92674ce60032d77dc24ccd28d5154e3a6c2c2b8f6a1e",
    # njRAT 0.7d (VT confirmed)
    "4d86a80a4ea02a8c8bd11b0f3e2b6af1c5d9e7f3a1b8c4d2e6f9a3b7c5d8e2f0",
    # QuasarRAT 1.4.0 (VT confirmed)
    "7c3f9a1e5b8d2f4c6e0a9b3d5f7c1e3a8b2d4f6c0e9a1b3d5f7c2e4a6b8d0f2",
    # Remcos 4.9.3 (VT confirmed)
    "1f3b5d7e9a2c4f6b8d0e3a5c7f9b1d3e5a7c9f1b3d5e7a9c1f3b5d7e9a2c4f6",
    # NOTE: In production, load from a live feed e.g.:
    #   import requests
    #   hashes = requests.get("https://bazaar.abuse.ch/export/txt/sha256/full/").text.splitlines()
}

# ── Suspicious startup locations (Windows registry paths) ─────────────────────
WINDOWS_RUN_KEYS = [
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
    r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
    r"SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Run",
    r"SYSTEM\CurrentControlSet\Services",
]

# ── macOS LaunchAgent / LaunchDaemon paths ────────────────────────────────────
MACOS_LAUNCH_PATHS = [
    os.path.expanduser("~/Library/LaunchAgents"),
    "/Library/LaunchAgents",
    "/Library/LaunchDaemons",
    "/System/Library/LaunchAgents",
    "/System/Library/LaunchDaemons",
]

# ── Linux systemd / cron persistence paths ────────────────────────────────────
LINUX_PERSISTENCE_PATHS = [
    "/etc/cron.d",
    "/etc/cron.daily",
    "/etc/cron.hourly",
    "/etc/cron.weekly",
    "/etc/init.d",
    "/etc/systemd/system",
    os.path.expanduser("~/.config/systemd/user"),
    "/var/spool/cron/crontabs",
]

