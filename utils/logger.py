"""
ANTRATTER — Logging utility
Color-coded console + rotating file log.
"""

import logging
import os
import sys
from logging.handlers import RotatingFileHandler
from datetime import datetime

# ANSI colours (disabled on Windows unless ANSI is enabled)
_WIN = sys.platform == "win32"


def _c(code: str, text: str) -> str:
    if _WIN:
        return text
    return f"\033[{code}m{text}\033[0m"


RED    = lambda t: _c("91", t)
YELLOW = lambda t: _c("93", t)
GREEN  = lambda t: _c("92", t)
CYAN   = lambda t: _c("96", t)
BOLD   = lambda t: _c("1",  t)
GREY   = lambda t: _c("90", t)


class Logger:
    LEVEL_MAP = {
        "DEBUG":   logging.DEBUG,
        "INFO":    logging.INFO,
        "WARNING": logging.WARNING,
        "ERROR":   logging.ERROR,
    }

    def __init__(self, log_path: str, level: str = "INFO"):
        self._log_path = log_path
        numeric_level  = self.LEVEL_MAP.get(level.upper(), logging.INFO)

        # File handler (plain text, no colour)
        os.makedirs(os.path.dirname(log_path), exist_ok=True)
        fh = RotatingFileHandler(log_path, maxBytes=5 * 1024 * 1024, backupCount=3)
        fh.setLevel(logging.DEBUG)
        fh.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))

        # Console handler
        ch = logging.StreamHandler(sys.stdout)
        ch.setLevel(numeric_level)
        ch.setFormatter(logging.Formatter("%(message)s"))

        self._logger = logging.getLogger("antratter")
        self._logger.setLevel(logging.DEBUG)
        if not self._logger.handlers:
            self._logger.addHandler(fh)
            self._logger.addHandler(ch)

    def _ts(self) -> str:
        return GREY(datetime.now().strftime("%H:%M:%S"))

    def debug(self, msg: str):
        self._logger.debug(f"{self._ts()} {GREY('[DBG]')} {msg}")

    def info(self, msg: str):
        self._logger.info(f"{self._ts()} {CYAN('[INF]')} {msg}")

    def warning(self, msg: str):
        self._logger.warning(f"{self._ts()} {YELLOW('[WRN]')} {msg}")

    def error(self, msg: str):
        self._logger.error(f"{self._ts()} {RED('[ERR]')} {msg}")

    def success(self, msg: str):
        self._logger.info(f"{self._ts()} {GREEN('[OK ]')} {msg}")

    def threat(self, threat: dict):
        sev  = threat.get("severity", "MEDIUM")
        name = threat.get("name", "Unknown")
        desc = threat.get("description", "")
        pid  = threat.get("pid", "")
        path = threat.get("path", "")
        pid_str  = f" PID={pid}"  if pid  else ""
        path_str = f" PATH={path}" if path else ""
        colour = RED if sev == "HIGH" else YELLOW
        self._logger.warning(
            f"{self._ts()} {colour(f'[THREAT:{sev}]')} "
            f"{BOLD(name)}{pid_str}{path_str} — {desc}"
        )
