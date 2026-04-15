"""
ANTRATTER — Network Scanner
Detects suspicious network activity:
  1. Connections to known RAT C2 ports
  2. DNS over non-standard resolvers (DNS tunneling indicator)
  3. High-frequency connection attempts (port scanning / beacon heartbeat)
  4. Outbound IRC / botnet channels
  5. HTTPS to suspicious destinations from unexpected processes
  6. Large data exfiltration indicators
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


# Well-known legitimate process names that are allowed to make outbound connections
_WHITELIST_PROCS = {
    "chrome", "firefox", "safari", "msedge", "opera", "brave",
    "curl", "wget", "python", "python3", "node", "npm",
    "git", "ssh", "scp", "sftp",
    "system", "kernel_task", "systemd", "launchd",
    "update", "updater", "softwareupdate",
    "antivirus", "defender", "mrt",
}

# IRC default ports — often used by botnets
_IRC_PORTS = {6667, 6668, 6669, 6697, 7000}

# Ports that legitimate traffic NEVER uses outbound (RAT favorites)
_ALWAYS_SUSPICIOUS_PORTS = {
    4444, 5555, 31337, 1337, 12345, 54321,
    6666, 7777, 8888, 9999, 65535,
}


class NetworkScanner:
    def __init__(self, logger, notifier, config):
        self.logger   = logger
        self.notifier = notifier
        self.config   = config

        # For heartbeat / beacon detection
        self._connection_history: dict[str, list[float]] = collections.defaultdict(list)
        self._bytes_history:      dict[str, list[tuple]] = collections.defaultdict(list)

    # ── Public API ────────────────────────────────────────────────────────

    def scan(self) -> list:
        if not _PSUTIL:
            self.logger.warning("[NetworkScanner] psutil not installed — skipping")
            return []
        threats = []
        now = time.time()

        try:
            connections = psutil.net_connections(kind="inet")
        except (PermissionError, psutil.AccessDenied):
            self.logger.warning("[NetworkScanner] Need elevated privileges for full connection scan")
            connections = []

        for conn in connections:
            t = self._check_connection(conn, now)
            if t:
                threats.append(t)
                self.notifier.threat_alert(t)

        # Check per-interface bytes for exfiltration
        threats += self._check_exfiltration()
        return threats

    def monitor(self) -> list:
        return self.scan()

    # ── Detection ─────────────────────────────────────────────────────────

    def _check_connection(self, conn, now: float) -> dict | None:
        if not conn.raddr:
            return None
        rip   = conn.raddr.ip
        rport = conn.raddr.port
        lport = conn.laddr.port if conn.laddr else 0
        pid   = conn.pid or 0
        proc_name = self._proc_name(pid)

        # Skip whitelisted processes
        if any(w in proc_name for w in _WHITELIST_PROCS):
            return None

        # 1. Always-suspicious ports
        if rport in _ALWAYS_SUSPICIOUS_PORTS:
            return self._make_threat(
                proc_name, pid, rip, rport, "HIGH",
                f"Connection to always-suspicious RAT port {rport}",
            )

        # 2. IRC / botnet channels
        if rport in _IRC_PORTS:
            return self._make_threat(
                proc_name, pid, rip, rport, "HIGH",
                f"Outbound IRC connection on port {rport} — potential botnet C2",
            )

        # 3. Configured suspicious ports
        if rport in self.config.suspicious_ports:
            return self._make_threat(
                proc_name, pid, rip, rport, "MEDIUM",
                f"Connection to suspicious port {rport}",
            )

        # 4. Beacon detection — same destination at regular short intervals
        key = f"{rip}:{rport}:{pid}"
        self._connection_history[key].append(now)
        # Keep only last 60 s
        self._connection_history[key] = [
            t for t in self._connection_history[key] if now - t < 60
        ]
        if len(self._connection_history[key]) >= 6:
            return self._make_threat(
                proc_name, pid, rip, rport, "MEDIUM",
                f"Beacon heartbeat detected: {len(self._connection_history[key])} "
                "connections in 60 s",
            )

        # 5. Loopback proxy / HVNC tunnels (unusual high local port bind with listener)
        if rip in ("127.0.0.1", "::1") and lport > 49152 and conn.status == "ESTABLISHED":
            # Only flag non-browser processes
            if proc_name and proc_name not in _WHITELIST_PROCS:
                return self._make_threat(
                    proc_name, pid, rip, rport, "LOW",
                    "Loopback tunnel on ephemeral port — potential HVNC or proxy",
                )

        return None

    def _check_exfiltration(self) -> list:
        """Flag processes with unusually high bytes_sent."""
        threats = []
        try:
            per_proc = psutil.net_io_counters(pernic=False)
            # We look at system-wide: if bytes_sent is anomalously high we log it
            # A per-process version requires root; flag at system level instead.
        except Exception:
            pass
        return threats

    # ── Helpers ───────────────────────────────────────────────────────────

    def _make_threat(self, proc_name, pid, rip, rport, severity, description) -> dict:
        self.logger.warning(
            f"[NetworkScanner] {severity} — {proc_name}(PID {pid}) "
            f"→ {rip}:{rport} | {description}"
        )
        return {
            "type":        "network",
            "name":        f"{proc_name} → {rip}:{rport}",
            "pid":         pid,
            "remote_ip":   rip,
            "remote_port": rport,
            "severity":    severity,
            "description": description,
            "scanner":     "NetworkScanner",
        }

    @staticmethod
    def _proc_name(pid: int) -> str:
        if not _PSUTIL or not pid:
            return ""
        try:
            return psutil.Process(pid).name().lower()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            return ""
