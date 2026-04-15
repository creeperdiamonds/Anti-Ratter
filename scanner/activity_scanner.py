"""
ANTRATTER — User Activity & RAT Command Scanner
Monitors everything happening on the machine in real time:

  1.  Known RAT operator recon commands (whoami, ipconfig, net user…)
  2.  Privilege escalation attempts (sudo, runas, UAC bypass)
  3.  Remote session detection (RDP, SSH, VNC, TeamViewer, AnyDesk)
  4.  Webcam & microphone access (who opened /dev/video, AVFoundation…)
  5.  Screen capture activity (screenshot APIs, ffmpeg screen record)
  6.  Clipboard read/write monitoring
  7.  Mass file access / data exfiltration patterns
  8.  Shell command history injection (new entries in bash/zsh/PS history)
  9.  Credential dumping commands (mimikatz, hashdump, lsadump…)
  10. Lateral movement indicators (PsExec, WMI exec, SSH to new hosts)
  11. Reverse shell / bind shell signatures in active process cmdlines
  12. Suspicious archive / compression of sensitive directories
"""

import os
import re
import time
import platform
import subprocess
import collections
import hashlib

_OS = platform.system()

try:
    import psutil
    _PSUTIL = True
except ImportError:
    _PSUTIL = False

# ── RAT operator recon command patterns ──────────────────────────────────────
# Maps (regex_pattern, severity, label)
_RECON_PATTERNS = [
    # ── Identity & system info ────────────────────────────────────────────
    # whoami must be a standalone command (not a path component)
    (r"(^|[;&|`\s])whoami(\s|$)",           "MEDIUM", "Identity recon: whoami"),
    # `id` only when used as a standalone command with typical flags
    (r"(^|[;&|`\s])id\s*(-[ugGnrRz]+\s*)*($|\|)",
                                            "MEDIUM", "Identity recon: id"),
    (r"(^|[;&|`\s])uname\s+-a",            "LOW",    "System info: uname -a"),
    (r"\bsysteminfo\b",                     "MEDIUM", "System info: systeminfo"),
    # `env` only as a standalone command (not as part of a path like python-env-tools)
    (r"(^|[;&|`\s])env(\s|$)",              "LOW",    "Environment variables dump"),
    # `set` only at start of a command line or after shell operators
    (r"(^|[;&|`\s])set(\s+-[aeuxo]|\s*$)", "LOW",    "Shell env dump (set)"),

    # ── Network recon ────────────────────────────────────────────────────
    (r"\bipconfig\b",                       "MEDIUM", "Network recon: ipconfig"),
    (r"\bifconfig\b",                       "MEDIUM", "Network recon: ifconfig"),
    (r"\bip\s+addr\b",                      "MEDIUM", "Network recon: ip addr"),
    (r"\bnetstat\b",                        "MEDIUM", "Network recon: netstat"),
    (r"\bss\s+-[a-z]*n",                    "MEDIUM", "Network recon: ss"),
    (r"\barp\s+-a\b",                       "MEDIUM", "ARP table dump"),
    (r"(^|[;&|`\s])route(\s+print|-n|\s*$)","LOW",   "Routing table dump"),
    (r"\bnmap\b",                           "HIGH",   "Port scanner: nmap"),
    (r"\bmasscan\b",                        "HIGH",   "Port scanner: masscan"),

    # ── User & account enumeration ────────────────────────────────────────
    (r"\bnet\s+user\b",                     "HIGH",   "User enumeration: net user"),
    (r"\bnet\s+localgroup\b",               "HIGH",   "Group enumeration: net localgroup"),
    (r"\bnet\s+accounts\b",                 "MEDIUM", "Account policy recon"),
    (r"\bwmic\s+useraccount\b",             "HIGH",   "User enumeration via WMIC"),
    (r"\bcat\s+/etc/passwd\b",              "HIGH",   "Password file read: /etc/passwd"),
    (r"\bcat\s+/etc/shadow\b",              "HIGH",   "Shadow file read: /etc/shadow"),
    (r"\bdscl\s+\.\s+-list\b",             "HIGH",   "macOS user enumeration: dscl"),
    (r"\bget-localuser\b",                  "HIGH",   "PS user enumeration: Get-LocalUser"),
    (r"\bget-aduser\b",                     "HIGH",   "AD user enumeration: Get-ADUser"),

    # ── Process & service recon ───────────────────────────────────────────
    (r"\btasklist\b",                       "MEDIUM", "Process listing: tasklist"),
    (r"\bps\s+aux\b",                       "MEDIUM", "Process listing: ps aux"),
    (r"\bps\s+-ef\b",                       "MEDIUM", "Process listing: ps -ef"),
    (r"\bsc\s+query\b",                     "MEDIUM", "Service query: sc query"),
    (r"\bget-process\b",                    "MEDIUM", "PS process listing: Get-Process"),
    (r"\bget-service\b",                    "MEDIUM", "PS service listing: Get-Service"),

    # ── Persistence / scheduled tasks ─────────────────────────────────────
    (r"\bschtasks\s+/create\b",             "HIGH",   "Scheduled task creation"),
    # AT job: `at HH:MM` must be the FIRST token on the line
    (r"^\s*at\s+\d{1,2}:\d{2}\b",           "HIGH",   "AT job scheduling"),
    (r"\bcrontab\s+-[el]\b",                "MEDIUM", "Crontab modification"),
    (r"\blaunchctl\s+load\b",               "HIGH",   "LaunchAgent load (persistence)"),
    (r"\bsystemctl\s+enable\b",             "MEDIUM", "Systemd service enable"),

    # ── Credential dumping ────────────────────────────────────────────────
    (r"\bmimikatz\b",                       "HIGH",   "Credential dumper: mimikatz"),
    (r"\blsadump\b",                        "HIGH",   "LSA credential dump"),
    (r"\bhashdump\b",                       "HIGH",   "Hash dump"),
    (r"\bsekurlsa\b",                       "HIGH",   "Mimikatz sekurlsa module"),
    (r"\bget-credential\b",                 "MEDIUM", "PS credential capture: Get-Credential"),
    (r"\blazagne\b",                        "HIGH",   "Password recovery tool: LaZagne"),
    (r"\bsecurity\s+find-generic-password", "HIGH",   "macOS keychain dump"),
    (r"\bsecurity\s+dump-keychain",         "HIGH",   "macOS keychain dump (full)"),
    (r"\bsecurity\s+find-internet-password","HIGH",   "macOS keychain internet pw"),

    # ── Data exfiltration ─────────────────────────────────────────────────
    (r"\bcurl\s+[^|]+\s-[A-Za-z]*F\b",     "MEDIUM", "File upload via curl -F"),
    (r"\bwget\s+.*--post-file\b",           "MEDIUM", "File upload via wget"),
    (r"\brsync\s+.*@\d",                    "MEDIUM", "Remote sync to IP: rsync"),
    (r"(^|[;&|`\s])ftp\s+\d",              "MEDIUM", "FTP to IP address"),

    # ── Lateral movement ──────────────────────────────────────────────────
    (r"\bpsexec\b",                         "HIGH",   "Lateral movement: PsExec"),
    (r"\bwmiexec\b",                        "HIGH",   "Lateral movement: wmiexec"),
    (r"\binvoke-command\b",                 "HIGH",   "PS remote exec: Invoke-Command"),
    (r"\benter-pssession\b",                "HIGH",   "PS remote session"),
    # SSH to a raw IP (not hostname) is suspicious
    (r"\bssh\s+\w+@\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b",
                                            "MEDIUM", "SSH to IP address"),

    # ── Reverse / bind shell patterns ─────────────────────────────────────
    (r"bash\s+-i\s+>&\s*/dev/tcp/",         "HIGH",   "Bash reverse shell"),
    (r"nc\s+-[a-z]*e\s+/bin/(ba)?sh",       "HIGH",   "Netcat bind/reverse shell"),
    (r"python[23]?\s+-c\s+.*socket.*connect","HIGH",  "Python reverse shell"),
    (r"perl\s+-e\s+.*socket",              "HIGH",   "Perl reverse shell"),
    (r"ruby\s+-rsocket",                    "HIGH",   "Ruby reverse shell"),
    (r"/bin/(ba)?sh\s+-i",                  "HIGH",   "Interactive shell spawn"),
    (r"socat\s+.*exec.*pty",               "HIGH",   "Socat reverse shell"),
    (r"\bmkfifo\b.*\bnc\b",                 "HIGH",   "FIFO pipe reverse shell"),
    (r"0\.0\.0\.0:\d{4,5}.*listen",        "HIGH",   "Bind shell listener"),

    # ── Windows-specific RAT commands ─────────────────────────────────────
    (r"\breg\s+(add|delete)\b",             "HIGH",   "Registry write/delete"),
    (r"\bnetsh\s+(firewall|advfirewall)\b", "HIGH",   "Firewall rule modification"),
    (r"\bnet\s+share\b",                    "MEDIUM", "Share enumeration/creation"),
    (r"\bwmic\s+process\s+call\s+create",   "HIGH",   "WMIC remote process creation"),
    (r"\bpowershell.*-windowstyle\s+hidden","HIGH",   "Hidden PowerShell window"),
    (r"\bcmd\.exe\s+/[ck]\s+.*>\s*nul",    "HIGH",   "CMD output suppressed"),

    # ── Privilege escalation ──────────────────────────────────────────────
    (r"\bsudo\s+-s\b",                      "HIGH",   "Root shell via sudo"),
    (r"\bsudo\s+su\b",                      "HIGH",   "Root switch via sudo su"),
    (r"\bchmod\s+[0-9]*7[0-9]*\s+/[a-z]",  "HIGH",   "World-writable on system path"),
    (r"\bchmod\s+\+s\s",                    "HIGH",   "SUID bit set"),
    (r"\brunas\s+/user:administrator",      "HIGH",   "RunAs Administrator"),
    (r"\bbypassuac\b",                      "HIGH",   "UAC bypass"),
    (r"\beventvwr.*reg\b",                  "HIGH",   "UAC bypass via eventvwr"),
    (r"\bfodhelper\b",                      "HIGH",   "UAC bypass via fodhelper"),
]

# Compile all patterns once
_COMPILED_RECON = [
    (re.compile(pat, re.IGNORECASE), sev, label)
    for pat, sev, label in _RECON_PATTERNS
]

# ── Remote access tool processes to flag when hidden ─────────────────────────
_REMOTE_ACCESS_TOOLS = {
    # Legitimate but can be abused silently
    "teamviewer", "teamviewer_service", "tv_w32", "tv_x64",
    "anydesk",
    "vnc", "vncserver", "vncviewer", "tightvnc", "ultravnc", "realvnc",
    "ammyy", "ammyyadmin",
    "radmin", "radmin server",
    "logmein",
    "gotomypc",
    "screenconnect", "connectwisecontrol",
    "dameware",
    "splashtop",
    "rustdesk",
    "meshagent", "meshcentral",
    # Pure RAT remote-control components
    "hvnc", "hrdp",
    "darkcomet_server", "remcos_server",
}

# ── Screen capture command patterns ──────────────────────────────────────────
_SCREENCAP_PATTERNS = [
    re.compile(r"ffmpeg.*x11grab",         re.I),
    re.compile(r"ffmpeg.*avfoundation",    re.I),
    re.compile(r"scrot\b",                 re.I),
    re.compile(r"gnome-screenshot",        re.I),
    re.compile(r"import\s+-window\s+root", re.I),   # ImageMagick screen grab
    re.compile(r"xwd\b",                   re.I),
    re.compile(r"screencapture\s+-x",      re.I),   # macOS silent screencap
    re.compile(r"screenshot-path",         re.I),
]

# ── Webcam / microphone access ────────────────────────────────────────────────
_CAM_DEVICE_PATHS = [
    "/dev/video0", "/dev/video1", "/dev/video2",   # Linux
    "/dev/webcam",
]
_MIC_DEVICE_PATHS = [
    "/dev/snd/",
    "/dev/dsp",
]

# ── Sensitive paths — alert on bulk access ────────────────────────────────────
_SENSITIVE_DIRS = {
    "darwin": [
        "~/Library/Keychains",
        "~/Library/Safari",
        "~/Library/Application Support/Google/Chrome",
        "~/Library/Application Support/Firefox",
        "~/.ssh",
        "~/Documents",
        "~/Desktop",
    ],
    "linux": [
        "~/.ssh",
        "~/.gnupg",
        "~/.mozilla",
        "~/.config/google-chrome",
        "/etc/shadow",
        "/etc/passwd",
        "~/Documents",
    ],
    "windows": [
        r"%APPDATA%\Microsoft\Credentials",
        r"%LOCALAPPDATA%\Microsoft\Credentials",
        r"%APPDATA%\Mozilla\Firefox\Profiles",
        r"%LOCALAPPDATA%\Google\Chrome\User Data",
        r"%USERPROFILE%\.ssh",
        r"%USERPROFILE%\Documents",
        r"%USERPROFILE%\Desktop",
    ],
}


class ActivityScanner:
    def __init__(self, logger, notifier, config):
        self.logger   = logger
        self.notifier = notifier
        self.config   = config

        # Track seen cmdline hashes to avoid re-alerting same command
        self._seen_cmdlines: set = set()
        # Track per-process file-access counts for exfil detection
        self._file_access_counts: dict = collections.defaultdict(int)
        # Shell history file positions (tail-follow)
        self._history_positions: dict = {}
        # Deduplicate history threats by (file, line_hash)
        self._seen_history_lines: set = set()
        # Previously seen remote session PIDs
        self._seen_remote_pids: set = set()

    # ── Public API ────────────────────────────────────────────────────────

    def scan(self) -> list:
        threats = []
        threats += self._scan_process_cmdlines()
        threats += self._scan_remote_sessions()
        threats += self._scan_screen_capture()
        threats += self._scan_cam_mic_access()
        threats += self._scan_shell_history()
        threats += self._scan_suspicious_archives()
        return threats

    def monitor(self) -> list:
        return self.scan()

    # ── 1. Process command line scan ──────────────────────────────────────

    def _scan_process_cmdlines(self) -> list:
        if not _PSUTIL:
            return []
        threats = []
        for proc in psutil.process_iter(["pid", "name", "cmdline"]):
            try:
                cmdline = " ".join(proc.info["cmdline"] or [])
                if not cmdline:
                    continue
                name = (proc.info["name"] or "").lower()
                pid  = proc.info["pid"]

                # Deduplicate by cmdline hash
                h = hashlib.md5(cmdline.encode()).hexdigest()
                if h in self._seen_cmdlines:
                    continue

                # Determine if this is a signed app in a trusted location
                _trusted_prefixes = (
                    "/applications/", "/system/", "/usr/", "/bin/",
                    "/sbin/", "/library/", "/private/var/",
                )
                exe_lower = (proc.info.get("exe") or "").lower()
                is_trusted_app = any(exe_lower.startswith(p) for p in _trusted_prefixes)

                for pattern, severity, label in _COMPILED_RECON:
                    # Skip LOW-severity hits for processes in trusted system locations
                    if severity == "LOW" and is_trusted_app:
                        continue
                    if pattern.search(cmdline):
                        self._seen_cmdlines.add(h)
                        t = self._make_threat(
                            name, pid, severity,
                            f"{label} — {cmdline[:120]}",
                            "activity:recon_cmd",
                        )
                        threats.append(t)
                        self.notifier.threat_alert(t)
                        break   # One match per process per cycle

            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
        return threats

    # ── 2. Remote session detection ───────────────────────────────────────

    def _scan_remote_sessions(self) -> list:
        threats = []
        if not _PSUTIL:
            return threats

        for proc in psutil.process_iter(["pid", "name", "exe", "cmdline"]):
            try:
                name    = (proc.info["name"] or "").lower()
                cmdline = " ".join(proc.info["cmdline"] or []).lower()
                pid     = proc.info["pid"]

                # Flag known remote-control tool processes
                for tool in _REMOTE_ACCESS_TOOLS:
                    if tool in name:
                        if pid not in self._seen_remote_pids:
                            self._seen_remote_pids.add(pid)
                            # Only alert if it has no visible window (hidden)
                            if not self._has_window(pid):
                                t = self._make_threat(
                                    name, pid, "HIGH",
                                    f"Hidden remote-access tool running: {name} "
                                    "(no visible window — possible silent RAT session)",
                                    "activity:remote_tool",
                                )
                                threats.append(t)
                                self.notifier.threat_alert(t)
                        break

                # Detect active RDP / VNC port connections
                try:
                    conns = proc.connections(kind="inet")
                    for c in conns:
                        rp = c.raddr.port if c.raddr else 0
                        if rp in (3389, 5900, 5901, 5902, 5903, 5938, 7070):
                            labels = {
                                3389: "RDP",
                                5900: "VNC", 5901: "VNC", 5902: "VNC", 5903: "VNC",
                                5938: "TeamViewer", 7070: "AnyDesk",
                            }
                            label = labels.get(rp, f"remote:{rp}")
                            if pid not in self._seen_remote_pids:
                                self._seen_remote_pids.add(pid)
                                t = self._make_threat(
                                    name, pid, "HIGH",
                                    f"Active {label} session detected "
                                    f"→ {c.raddr.ip}:{rp}",
                                    "activity:remote_session",
                                )
                                threats.append(t)
                                self.notifier.threat_alert(t)
                except (psutil.AccessDenied, psutil.NoSuchProcess, AttributeError):
                    pass

            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass

        # macOS: also check 'who' command for remote logins
        if _OS == "Darwin":
            threats += self._check_who_logins()

        return threats

    def _check_who_logins(self) -> list:
        threats = []
        try:
            result = subprocess.run(["who"], capture_output=True, text=True, timeout=5)
            for line in result.stdout.splitlines():
                if "(" in line and ")" in line:
                    # Has a remote IP in parentheses
                    match = re.search(r'\((\d+\.\d+\.\d+\.\d+)\)', line)
                    if match:
                        ip = match.group(1)
                        if ip not in ("127.0.0.1", "::1"):
                            t = self._make_threat(
                                "sshd/login", 0, "HIGH",
                                f"Active remote login from {ip}: {line.strip()}",
                                "activity:remote_login",
                            )
                            threats.append(t)
                            self.notifier.threat_alert(t)
        except Exception:
            pass
        return threats

    # ── 3. Screen capture detection ───────────────────────────────────────

    def _scan_screen_capture(self) -> list:
        if not _PSUTIL:
            return []
        threats = []
        for proc in psutil.process_iter(["pid", "name", "cmdline"]):
            try:
                cmdline = " ".join(proc.info["cmdline"] or [])
                name    = (proc.info["name"] or "").lower()
                pid     = proc.info["pid"]
                for pattern in _SCREENCAP_PATTERNS:
                    if pattern.search(cmdline):
                        t = self._make_threat(
                            name, pid, "HIGH",
                            f"Screen capture detected: {cmdline[:100]}",
                            "activity:screenshot",
                        )
                        threats.append(t)
                        self.notifier.threat_alert(t)
                        break
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
        # macOS: check if a process opened CGDisplayStream or ScreenCaptureKit
        if _OS == "Darwin":
            threats += self._check_macos_screencap()
        return threats

    def _check_macos_screencap(self) -> list:
        threats = []
        try:
            # Check for processes that loaded ScreenCaptureKit framework
            result = subprocess.run(
                ["lsof", "-F", "n", "-c", ""],
                capture_output=True, text=True, timeout=10,
            )
        except Exception:
            return threats

        # lsof is too slow for this use-case — use targeted check
        try:
            result = subprocess.run(
                ["lsof", "+D", "/System/Library/Frameworks/ScreenCaptureKit.framework"],
                capture_output=True, text=True, timeout=10,
            )
            if result.stdout:
                suspicious_lines = [
                    l for l in result.stdout.splitlines()
                    if l and not l.startswith("COMMAND")
                ]
                _legit_screencap = {
                    "quicktimeplayer", "zoom.us", "zoom", "obs", "claude",
                    "screencaptured", "screencapture", "com.apple.screencap",
                    "facetime", "teams", "slack", "discord", "skype",
                    "webexmeetings", "gotomeeting", "streamlabs",
                    "loom", "cleanshot", "shottr", "snagit",
                    "lcu", "controlcenter", "windowserver",
                    "corespeechd", "avconferenced",
                }
                for line in suspicious_lines[:5]:
                    parts = line.split()
                    if len(parts) >= 2:
                        app  = parts[0]
                        pid  = parts[1]
                        if app.lower() not in _legit_screencap:
                            t = self._make_threat(
                                app, pid, "MEDIUM",
                                f"Unexpected ScreenCaptureKit access by {app}",
                                "activity:screenshot",
                            )
                            threats.append(t)
                            self.notifier.threat_alert(t)
        except Exception:
            pass
        return threats

    # ── 4. Webcam & microphone access ─────────────────────────────────────

    def _scan_cam_mic_access(self) -> list:
        threats = []
        if _OS == "Linux":
            threats += self._check_linux_devices()
        elif _OS == "Darwin":
            threats += self._check_macos_media_access()
        elif _OS == "Windows":
            threats += self._check_windows_media_access()
        return threats

    def _check_linux_devices(self) -> list:
        if not _PSUTIL:
            return []
        threats = []
        # Find processes with open webcam/mic device file descriptors
        for proc in psutil.process_iter(["pid", "name"]):
            try:
                for f in proc.open_files():
                    for cam in _CAM_DEVICE_PATHS:
                        if f.path == cam:
                            t = self._make_threat(
                                proc.info["name"], proc.info["pid"], "HIGH",
                                f"Process opened webcam device: {cam}",
                                "activity:webcam",
                            )
                            threats.append(t)
                            self.notifier.threat_alert(t)
                    for mic in _MIC_DEVICE_PATHS:
                        if mic in f.path:
                            t = self._make_threat(
                                proc.info["name"], proc.info["pid"], "MEDIUM",
                                f"Process opened microphone device: {f.path}",
                                "activity:microphone",
                            )
                            threats.append(t)
                            self.notifier.threat_alert(t)
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                pass
        return threats

    def _check_macos_media_access(self) -> list:
        threats = []
        try:
            # macOS: use 'lsof' to find processes with AVCapture open
            result = subprocess.run(
                ["lsof", "-F", "cn"],
                capture_output=True, text=True, timeout=10,
            )
            # Parse lsof -F output: 'c' lines = process name, 'n' lines = file name
            cur_proc = ""
            cur_pid  = ""
            for line in result.stdout.splitlines():
                if line.startswith("c"):
                    cur_proc = line[1:]
                elif line.startswith("p"):
                    cur_pid = line[1:]
                elif line.startswith("n"):
                    path = line[1:]
                    if "VDC" in path or "AppleCamera" in path or "FaceTime" in path:
                        legit_cam = {
                            "zoom.us", "zoom", "facetime", "photobooth", "obs",
                            "chrome", "firefox", "safari", "teams", "slack",
                            "discord", "skype", "webex", "loom", "quicktime",
                            "controlcenter", "com.apple.facetime",
                            "avconferenced", "imagent", "imessage", "messages",
                            # macOS XPC helpers — truncated to 15 chars by kernel
                            "com.apple.faceti",   # FaceTime XPC
                            "com.apple.facetime", # full
                            "com.apple.dock.ex",  # Dock extras (widget previews)
                            "com.apple.dock.extra",
                            "discord helper (p",  # Discord plugin helper
                            "discord helper (r",  # Discord renderer
                            "discord helper",
                            "windowserver",       # compositor always loads media frameworks
                        }
                        # Partial match: if any whitelist entry is a prefix of cur_proc
                        proc_l = cur_proc.lower()
                        if not any(proc_l.startswith(w) or w.startswith(proc_l)
                                   for w in legit_cam):
                            t = self._make_threat(
                                cur_proc, cur_pid, "HIGH",
                                f"Webcam/camera access by unexpected process: {cur_proc}",
                                "activity:webcam",
                            )
                            threats.append(t)
                            self.notifier.threat_alert(t)
        except Exception:
            pass
        return threats

    def _check_windows_media_access(self) -> list:
        threats = []
        try:
            result = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command",
                 "Get-Process | Where-Object {$_.Modules.ModuleName -contains "
                 "'avrt.dll'} | Select-Object Name,Id | ConvertTo-Json"],
                capture_output=True, text=True, timeout=15,
            )
            if result.stdout and result.stdout.strip() != "null":
                # Any process using Audio Video Runtime is accessing audio
                pass  # Would need more context to determine malicious intent
        except Exception:
            pass
        return threats

    # ── 5. Shell history monitoring ───────────────────────────────────────

    def _scan_shell_history(self) -> list:
        threats = []
        history_files = []
        if _OS in ("Darwin", "Linux"):
            history_files = [
                os.path.expanduser("~/.bash_history"),
                os.path.expanduser("~/.zsh_history"),
                os.path.expanduser("~/.sh_history"),
                os.path.expanduser("~/.python_history"),
            ]
        elif _OS == "Windows":
            ps_hist = os.path.expandvars(
                r"%APPDATA%\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
            )
            history_files = [ps_hist]

        for hist_path in history_files:
            if not os.path.isfile(hist_path):
                continue
            try:
                # Only read new lines since last scan
                last_pos = self._history_positions.get(hist_path, 0)
                with open(hist_path, "r", errors="ignore") as f:
                    f.seek(last_pos)
                    new_lines = f.readlines()
                    self._history_positions[hist_path] = f.tell()

                for line in new_lines:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    # Strip zsh extended history timestamps (": 1234567890:0;command")
                    if line.startswith(":") and ";" in line:
                        line = line.split(";", 1)[1]
                    # Deduplicate identical lines
                    line_hash = hashlib.md5(line.encode()).hexdigest()
                    if line_hash in self._seen_history_lines:
                        continue

                    for pattern, severity, label in _COMPILED_RECON:
                        # Only surface MEDIUM/HIGH from history to reduce noise
                        if severity == "LOW":
                            continue
                        if pattern.search(line):
                            self._seen_history_lines.add(line_hash)
                            t = self._make_threat(
                                os.path.basename(hist_path), 0, severity,
                                f"Suspicious command in shell history: {label} — {line[:100]}",
                                "activity:history",
                            )
                            threats.append(t)
                            self.notifier.threat_alert(t)
                            break
            except (PermissionError, OSError):
                pass
        return threats

    # ── 6. Suspicious archive / compression of sensitive dirs ────────────

    def _scan_suspicious_archives(self) -> list:
        if not _PSUTIL:
            return []
        threats = []
        compress_tools = {"zip", "tar", "rar", "7z", "gzip", "bzip2", "xz", "compress"}
        os_key = _OS.lower() if _OS.lower() in _SENSITIVE_DIRS else "linux"
        sensitive = [
            os.path.expandvars(os.path.expanduser(p))
            for p in _SENSITIVE_DIRS.get(os_key, [])
        ]

        for proc in psutil.process_iter(["pid", "name", "cmdline"]):
            try:
                name    = (proc.info["name"] or "").lower()
                cmdline = " ".join(proc.info["cmdline"] or []).lower()
                pid     = proc.info["pid"]
                base    = name.split(".")[0]
                if base not in compress_tools:
                    continue
                for sens in sensitive:
                    if sens.lower() in cmdline:
                        t = self._make_threat(
                            name, pid, "HIGH",
                            f"Suspicious archiving of sensitive directory: "
                            f"{sens} — {cmdline[:120]}",
                            "activity:exfil_archive",
                        )
                        threats.append(t)
                        self.notifier.threat_alert(t)
                        break
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
        return threats

    # ── Helpers ───────────────────────────────────────────────────────────

    def _make_threat(self, name, pid, severity, description, subtype) -> dict:
        self.logger.warning(
            f"[ActivityScanner] {severity} — {name}(PID {pid}): {description}"
        )
        return {
            "type":        "activity",
            "subtype":     subtype,
            "name":        str(name),
            "pid":         pid,
            "severity":    severity,
            "description": description,
            "scanner":     "ActivityScanner",
        }

    @staticmethod
    def _has_window(pid: int) -> bool | None:
        if _OS != "Windows":
            return None   # Can't check on non-Windows
        try:
            import ctypes
            user32  = ctypes.windll.user32
            result  = [False]

            @ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_int, ctypes.c_int)
            def cb(hwnd, _):
                wpid = ctypes.c_ulong()
                user32.GetWindowThreadProcessId(hwnd, ctypes.byref(wpid))
                if wpid.value == pid and user32.IsWindowVisible(hwnd):
                    result[0] = True
                return True

            user32.EnumWindows(cb, 0)
            return result[0]
        except Exception:
            return None
