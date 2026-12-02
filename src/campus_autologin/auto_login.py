"""Wake on a Windows WLAN event and make at most one guarded login attempt."""

import asyncio
from collections.abc import Iterator
from contextlib import closing, contextmanager
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import time

from .campus_login import CampusLoginStatus, login_campus
from .config import Config
from .credentials import CredentialStore
from .models import Credentials

CAMPUS_SSIDS = ("常州工学院", "常州工学院 2", "eduroam", "CZUST")
STATE_FILE = "automatic-login.sqlite3"
SSID_LINE = re.compile(r"^[^\S\r\n]*SSID[^\S\r\n]*:[^\S\r\n]*([^\r\n]+)", re.MULTILINE)


def on_campus_wifi() -> bool:
    if sys.platform != "win32":
        return False
    netsh = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "netsh.exe"
    try:
        result = subprocess.run(
            [str(netsh), "wlan", "show", "interfaces"], stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, timeout=4, creationflags=subprocess.CREATE_NO_WINDOW,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    if result.returncode != 0:
        return False
    for encoding in ("oem", "utf-8"):
        if any(
            name.strip() in CAMPUS_SSIDS
            for name in SSID_LINE.findall(result.stdout.decode(encoding, errors="replace"))
        ):
            return True
    return False


@contextmanager
def _state(path: Path) -> Iterator[sqlite3.Connection]:
    with closing(sqlite3.connect(path, timeout=3)) as connection, connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS consecutive_login (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                resume_after_ns INTEGER NOT NULL,
                needs_browser INTEGER NOT NULL
            )
        """)
        yield connection


class _StopAutomaticLogin(RuntimeError):
    def __init__(self, status: CampusLoginStatus):
        self.status = status


def _reserve_submission(path: Path, cooldown_seconds: float) -> tuple[Credentials, int]:
    with _state(path) as connection:
        connection.execute("BEGIN IMMEDIATE")
        entry = connection.execute(
            "SELECT resume_after_ns, needs_browser FROM consecutive_login WHERE id = 1"
        ).fetchone()
        now = time.time_ns()
        if entry is not None:
            resume_after, needs_browser = entry
            if needs_browser:
                raise _StopAutomaticLogin(CampusLoginStatus.AUTOMATIC_PAUSED)
            if now < resume_after:
                raise _StopAutomaticLogin(CampusLoginStatus.COOLDOWN)
        credentials = CredentialStore().load()
        if credentials is None:
            raise _StopAutomaticLogin(CampusLoginStatus.CREDENTIALS_REQUIRED)
        reservation = now + int(cooldown_seconds * 1_000_000_000)
        connection.execute(
            "INSERT OR REPLACE INTO consecutive_login VALUES (1, ?, 0)", (reservation,)
        )
    return credentials, reservation


def reset_authentication_pause(directory: Path) -> None:
    path = directory / STATE_FILE
    if path.is_file():
        with _state(path) as connection:
            connection.execute("DELETE FROM consecutive_login WHERE id = 1")


async def login_automatically(config: Config, directory: Path) -> CampusLoginStatus:
    state_path = directory / STATE_FILE
    reservation: int | None = None

    def credentials_for_current_wifi() -> Credentials:
        nonlocal reservation
        if not on_campus_wifi():
            raise _StopAutomaticLogin(CampusLoginStatus.OTHER_WIFI)
        credentials, reservation = _reserve_submission(state_path, config.retry.cooldown_seconds)
        return credentials

    status = CampusLoginStatus.NO_SESSION
    for delay in (0, 3, 7):
        if delay:
            await asyncio.sleep(delay)
        if not on_campus_wifi():
            return CampusLoginStatus.OTHER_WIFI
        try:
            status = await login_campus(config, credentials_for_current_wifi)
        except _StopAutomaticLogin as error:
            return error.status
        if reservation is not None:
            if status == CampusLoginStatus.AUTHENTICATED:
                with _state(state_path) as connection:
                    connection.execute(
                        "DELETE FROM consecutive_login WHERE resume_after_ns = ?", (reservation,)
                    )
            elif status == CampusLoginStatus.NEEDS_BROWSER:
                with _state(state_path) as connection:
                    connection.execute(
                        "UPDATE consecutive_login SET needs_browser = 1 WHERE resume_after_ns = ?",
                        (reservation,),
                    )
            return status
        if status not in (CampusLoginStatus.NO_SESSION, CampusLoginStatus.REQUEST_ERROR):
            return status
    return status
