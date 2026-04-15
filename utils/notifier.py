"""
ANTRATTER — Desktop notification utility
Cross-platform: macOS (osascript), Linux (notify-send), Windows (win10toast / plyer).
"""

import platform
import subprocess
import sys

_OS = platform.system()


class Notifier:
    def __init__(self, enabled: bool = True):
        self.enabled = enabled
        self._backend = self._detect_backend()

    def _detect_backend(self) -> str:
        if _OS == "Darwin":
            return "osascript"
        elif _OS == "Linux":
            try:
                subprocess.run(["notify-send", "--version"],
                               capture_output=True, check=True)
                return "notify-send"
            except (FileNotFoundError, subprocess.CalledProcessError):
                return "none"
        elif _OS == "Windows":
            try:
                import win10toast  # noqa: F401
                return "win10toast"
            except ImportError:
                try:
                    import plyer  # noqa: F401
                    return "plyer"
                except ImportError:
                    return "none"
        return "none"

    def alert(self, title: str, message: str, urgent: bool = False):
        if not self.enabled or self._backend == "none":
            return
        try:
            if self._backend == "osascript":
                script = (
                    f'display notification "{message}" '
                    f'with title "ANTRATTER" subtitle "{title}"'
                )
                subprocess.run(["osascript", "-e", script],
                               capture_output=True, timeout=5)

            elif self._backend == "notify-send":
                urgency = "critical" if urgent else "normal"
                subprocess.run(
                    ["notify-send", "-u", urgency, f"ANTRATTER: {title}", message],
                    capture_output=True, timeout=5,
                )

            elif self._backend == "win10toast":
                from win10toast import ToastNotifier
                ToastNotifier().show_toast(
                    f"ANTRATTER: {title}", message,
                    duration=5, threaded=True,
                )

            elif self._backend == "plyer":
                from plyer import notification
                notification.notify(
                    title=f"ANTRATTER: {title}",
                    message=message,
                    app_name="ANTRATTER",
                    timeout=5,
                )
        except Exception:
            pass  # Never crash the main loop over a notification failure

    def threat_alert(self, threat: dict):
        name = threat.get("name", "Unknown threat")
        sev  = threat.get("severity", "MEDIUM")
        desc = threat.get("description", "")
        self.alert(f"THREAT DETECTED [{sev}]", f"{name}: {desc}", urgent=(sev == "HIGH"))
