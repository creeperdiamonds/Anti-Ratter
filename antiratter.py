#!/usr/bin/env python3
"""
ANTRATTER - Advanced Anti-RAT Protection System
Cross-platform 24/7 real-time protection against Remote Access Trojans(rats)
"""

import sys
import os
import time
import threading
import argparse
import signal
import platform

# Ensure project root is in path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from utils.logger import Logger
from utils.notifier import Notifier
from scanner.process_scanner import ProcessScanner
from scanner.network_scanner import NetworkScanner
from scanner.startup_scanner import StartupScanner
from scanner.file_scanner import FileScanner
from scanner.behavior_scanner import BehaviorScanner
from scanner.evasion_scanner import EvasionScanner
from scanner.memory_scanner import MemoryScanner
from scanner.activity_scanner import ActivityScanner
from protection.quarantine import Quarantine
from config import Config

BANNER = """
╔═══════════════════════════════════════════════════════════╗
║          ANTRATTER - Advanced Anti-RAT System             ║
║    Cross-Platform 24/7 Protection · Evasion-Aware         ║
║          v2.0.0 | Anti-RAT · Anti-Fileless · Anti-LotL    ║
╚═══════════════════════════════════════════════════════════╝
"""

class AntiRatter:
    def __init__(self, config: Config):
        self.config = config
        self.logger = Logger(config.log_path, config.log_level)
        self.notifier = Notifier(config.notifications_enabled)
        self.quarantine = Quarantine(config.quarantine_path, self.logger)
        self.running = False
        self._threads = []

        self.process_scanner  = ProcessScanner(self.logger, self.notifier, self.quarantine, config)
        self.network_scanner  = NetworkScanner(self.logger, self.notifier, config)
        self.startup_scanner  = StartupScanner(self.logger, self.notifier, self.quarantine, config)
        self.file_scanner     = FileScanner(self.logger, self.notifier, self.quarantine, config)
        self.behavior_scanner = BehaviorScanner(self.logger, self.notifier, config)
        self.evasion_scanner   = EvasionScanner(self.logger, self.notifier, config)
        self.memory_scanner    = MemoryScanner(self.logger, self.notifier, config)
        self.activity_scanner  = ActivityScanner(self.logger, self.notifier, config)

    # ------------------------------------------------------------------
    # Manual full scan
    # ------------------------------------------------------------------
    def full_scan(self):
        self.logger.info("Starting full system scan...")
        threats = []

        self.logger.info("[1/7] Scanning running processes...")
        threats += self.process_scanner.scan()

        self.logger.info("[2/7] Scanning network connections...")
        threats += self.network_scanner.scan()

        self.logger.info("[3/7] Scanning startup persistence...")
        threats += self.startup_scanner.scan()

        self.logger.info("[4/7] Scanning file system...")
        threats += self.file_scanner.scan()

        self.logger.info("[5/7] Analyzing behavior indicators...")
        threats += self.behavior_scanner.scan()

        self.logger.info("[6/7] Scanning for evasion techniques (LotL, injection, masquerade)...")
        threats += self.evasion_scanner.scan()

        self.logger.info("[7/8] Scanning process memory (fileless / shellcode)...")
        threats += self.memory_scanner.scan()

        self.logger.info("[8/8] Monitoring user activity & RAT operator commands...")
        threats += self.activity_scanner.scan()

        self._report(threats)
        return threats

    def _report(self, threats):
        if not threats:
            self.logger.success("CLEAN — no threats found.")
            return
        self.logger.warning(f"Found {len(threats)} threat(s):")
        for t in threats:
            self.logger.threat(t)
        if self.config.auto_quarantine:
            for t in threats:
                self.quarantine.handle(t)

    # ------------------------------------------------------------------
    # 24/7 real-time protection daemon
    # ------------------------------------------------------------------
    def start_protection(self):
        self.running = True
        self.logger.success("Real-time protection STARTED (press Ctrl+C to stop)")

        workers = [
            ("ProcessMonitor",  self.process_scanner.monitor,  self.config.process_scan_interval),
            ("NetworkMonitor",  self.network_scanner.monitor,  self.config.network_scan_interval),
            ("StartupMonitor",  self.startup_scanner.monitor,  self.config.startup_scan_interval),
            ("FileMonitor",     self.file_scanner.monitor,     self.config.file_scan_interval),
            ("BehaviorMonitor", self.behavior_scanner.monitor, self.config.behavior_scan_interval),
            ("EvasionMonitor",   self.evasion_scanner.monitor,   self.config.evasion_scan_interval),
            ("MemoryMonitor",    self.memory_scanner.monitor,    self.config.memory_scan_interval),
            ("ActivityMonitor",  self.activity_scanner.monitor,  self.config.activity_scan_interval),
        ]

        for name, target, interval in workers:
            t = threading.Thread(
                target=self._monitor_loop,
                args=(name, target, interval),
                daemon=True,
                name=name,
            )
            t.start()
            self._threads.append(t)
            self.logger.info(f"  + {name} running (every {interval}s)")

        # Keep main thread alive
        try:
            while self.running:
                time.sleep(1)
        except KeyboardInterrupt:
            self.stop_protection()

    def _monitor_loop(self, name: str, fn, interval: float):
        while self.running:
            try:
                threats = fn()
                if threats:
                    self._report(threats)
            except Exception as exc:
                self.logger.error(f"[{name}] error: {exc}")
            time.sleep(interval)

    def stop_protection(self):
        self.running = False
        self.logger.info("Real-time protection stopped.")


# ------------------------------------------------------------------
# CLI entry-point
# ------------------------------------------------------------------
def main():
    print(BANNER)

    parser = argparse.ArgumentParser(
        prog="antiratter",
        description="Advanced Anti-RAT Protection System",
    )
    sub = parser.add_subparsers(dest="cmd")

    sub.add_parser("scan",       help="Run a full one-time scan (all 7 engines)")
    sub.add_parser("protect",   help="Start 24/7 real-time protection (daemon)")
    sub.add_parser("watchdog",  help="Start self-healing watchdog (restarts daemon if killed)")
    sub.add_parser("startup",   help="Scan startup/persistence locations only")
    sub.add_parser("network",   help="Scan active network connections only")
    sub.add_parser("process",   help="Scan running processes only")
    sub.add_parser("evasion",   help="Scan for evasion techniques (LotL, injection…)")
    sub.add_parser("memory",    help="Scan process memory for fileless malware")
    sub.add_parser("activity",  help="Scan user activity & RAT operator commands")
    sub.add_parser("quarantine", help="List quarantined items")

    parser.add_argument("--auto-quarantine", action="store_true",
                        help="Automatically quarantine detected threats")
    parser.add_argument("--no-notify",       action="store_true",
                        help="Disable desktop notifications")
    parser.add_argument("--log-level",       default="INFO",
                        choices=["DEBUG", "INFO", "WARNING", "ERROR"])
    parser.add_argument("--scan-path",       default=None,
                        help="Custom path to scan (file scan only)")

    args = parser.parse_args()

    config = Config()
    if args.auto_quarantine:
        config.auto_quarantine = True
    if args.no_notify:
        config.notifications_enabled = False
    config.log_level = args.log_level
    if args.scan_path:
        config.scan_paths = [args.scan_path]

    ar = AntiRatter(config)

    if args.cmd == "scan":
        ar.full_scan()
    elif args.cmd == "protect":
        ar.start_protection()
    elif args.cmd == "watchdog":
        import subprocess
        wd = os.path.join(os.path.dirname(os.path.abspath(__file__)), "watchdog.py")
        print("Starting self-healing watchdog...")
        subprocess.Popen([sys.executable, wd])
        print("Watchdog launched. It will auto-restart protection if it ever dies.")
    elif args.cmd == "startup":
        threats = ar.startup_scanner.scan()
        ar._report(threats)
    elif args.cmd == "network":
        threats = ar.network_scanner.scan()
        ar._report(threats)
    elif args.cmd == "process":
        threats = ar.process_scanner.scan()
        ar._report(threats)
    elif args.cmd == "evasion":
        threats = ar.evasion_scanner.scan()
        ar._report(threats)
    elif args.cmd == "memory":
        threats = ar.memory_scanner.scan()
        ar._report(threats)
    elif args.cmd == "activity":
        threats = ar.activity_scanner.scan()
        ar._report(threats)
    elif args.cmd == "quarantine":
        ar.quarantine.list_items()
    else:
        # Default: start full protection
        ar.start_protection()


if __name__ == "__main__":
    main()
