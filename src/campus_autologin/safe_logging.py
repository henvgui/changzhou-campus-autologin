"""Only fixed event names and bounded numeric fields may reach disk.

Do not pass URLs, credentials, exception text or HTTP objects to a logger. All HTTP
library logs are disabled in the CLI because their normal INFO output includes URLs.
"""

import json
import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path

from .campus_login import CampusLoginStatus

EVENTS = frozenset({
    "doctor_complete", "har_complete", "operation_failed", "credentials_updated", "login_complete",
}) | frozenset(f"auto_login_{status.value}" for status in CampusLoginStatus)
COUNTERS = frozenset({"entries", "candidates", "exit_code"})


class EventLog:
    def __init__(self, directory: Path):
        directory.mkdir(parents=True, exist_ok=True)
        self.logger = logging.Logger("campus_autologin.events", logging.INFO)
        self.logger.propagate = False
        for filename, level in (("app.log", logging.INFO), ("error.log", logging.ERROR)):
            handler = RotatingFileHandler(
                directory / filename, maxBytes=512 * 1024, backupCount=3, encoding="utf-8"
            )
            handler.setLevel(level)
            handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
            self.logger.addHandler(handler)
        for name in ("httpx", "httpcore"):
            logging.getLogger(name).disabled = True

    def emit(self, event: str, *, error: bool = False, **counts: int) -> None:
        if event not in EVENTS or set(counts) - COUNTERS:
            raise ValueError("Unsupported log event")
        if not all(type(v) is int and 0 <= v <= 1_000_000 for v in counts.values()):
            raise ValueError("Unsupported log field")
        self.logger.log(logging.ERROR if error else logging.INFO, json.dumps({"event": event, **counts}))

    def close(self) -> None:
        for handler in self.logger.handlers[:]:
            handler.close()
            self.logger.removeHandler(handler)
