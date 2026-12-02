"""Run at most one password submission and separately verify internet connectivity."""

import asyncio
from collections.abc import Callable
from dataclasses import replace
from enum import StrEnum

import httpx

from .config import Config
from .models import Credentials, NetworkState
from .network import diagnose
from .portal.base import AuthOutcome
from .portal.changzhou import PORTAL_HOSTS, CampusPortal


class CampusLoginStatus(StrEnum):
    ALREADY_ONLINE = "already_online"
    ALREADY_AUTHENTICATED = "already_authenticated"
    NO_SESSION = "no_session"
    UNRECOGNIZED_PROFILE = "unrecognized_profile"
    REQUEST_ERROR = "request_error"
    NEEDS_BROWSER = "needs_browser"
    AUTHENTICATED = "authenticated"
    INTERNET_UNVERIFIED = "internet_unverified"
    OTHER_WIFI = "other_wifi"
    CREDENTIALS_REQUIRED = "credentials_required"
    COOLDOWN = "cooldown"
    AUTOMATIC_PAUSED = "automatic_paused"


async def login_campus(
    config: Config, get_credentials: Callable[[], Credentials],
    *, transport: httpx.AsyncBaseTransport | None = None,
) -> CampusLoginStatus:
    config = replace(config, portal_hosts=PORTAL_HOSTS)
    diagnosis = await diagnose(config, transport=transport)
    if diagnosis.state == NetworkState.ONLINE:
        return CampusLoginStatus.ALREADY_ONLINE

    locations = tuple(probe.portal_url for probe in diagnosis.probes if probe.portal_url)
    try:
        async with httpx.AsyncClient(
            timeout=config.timeout_seconds, follow_redirects=False, trust_env=False, transport=transport
        ) as client:
            portal = CampusPortal(client, config.timeout_seconds)
            session = await portal.find_session(locations)
            if session is None:
                return CampusLoginStatus.NO_SESSION
            authenticated = await portal.status()
            if authenticated is True:
                return CampusLoginStatus.ALREADY_AUTHENTICATED
            if authenticated is None or not await portal.password_profile(session):
                return CampusLoginStatus.UNRECOGNIZED_PROFILE
            outcome = await portal.authenticate(session, get_credentials())
    except (httpx.HTTPError, OSError, TimeoutError, ValueError):
        return CampusLoginStatus.REQUEST_ERROR

    if outcome == AuthOutcome.INTERACTIVE_REQUIRED:
        return CampusLoginStatus.NEEDS_BROWSER
    if outcome != AuthOutcome.SUCCESS:
        return CampusLoginStatus.REQUEST_ERROR
    for delay in (0, 1, 2):
        if delay:
            await asyncio.sleep(delay)
        if (await diagnose(config, transport=transport)).state == NetworkState.ONLINE:
            return CampusLoginStatus.AUTHENTICATED
    return CampusLoginStatus.INTERNET_UNVERIFIED
