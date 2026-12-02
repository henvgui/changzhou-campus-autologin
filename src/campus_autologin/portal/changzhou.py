"""Observed password flow for the ordinary Changzhou Institute of Technology portal."""

import asyncio
import json
import re
from dataclasses import dataclass
from ipaddress import IPv4Address
from secrets import randbelow
from urllib.parse import parse_qs, urljoin, urlsplit

import httpx

from ..models import Credentials
from .base import AuthOutcome

ENTRY = "http://172.19.0.1/"
WEB = "http://192.168.255.4"
API = "http://192.168.255.4:801"
PORTAL_HOSTS = ("172.19.0.1", "192.168.255.4")
NO_MAC = "000000000000"
MAX_RESPONSE = 64 * 1024
ROOTS = {
    "172.19.0.1": ENTRY,
    "172.19.0.1:80": ENTRY,
    "192.168.255.4": f"{WEB}/",
    "192.168.255.4:80": f"{WEB}/",
}
PASSWORD_PROFILE = {
    "login_method": "1",
    "account_prefix": "1",
    "account_suffix": "",
    "enable_r3": "0",
    "password_cut": "0",
    "en_md5": "0",
    "ep_http_port": "801",
}


@dataclass(frozen=True)
class CampusSession:
    user_ip: IPv4Address
    ac_ip: IPv4Address
    ac_name: str


def _landing(url: str) -> tuple[CampusSession | None, str | None]:
    if len(url) > 4096 or any(ord(character) <= 32 for character in url):
        return None, None
    try:
        parsed = urlsplit(url)
        root = ROOTS.get(parsed.netloc)
        if parsed.scheme != "http" or root is None or parsed.fragment:
            return None, None
        if parsed.path in ("", "/"):
            return None, root
        if root != f"{WEB}/" or parsed.path != "/a79.htm":
            return None, None

        query = parse_qs(parsed.query, keep_blank_values=True, max_num_fields=32)
        user_ip, ac_ip, ac_name = (query[name] for name in ("wlanuserip", "wlanacip", "wlanacname"))
        if any(len(values) != 1 for values in (user_ip, ac_ip, ac_name)):
            return None, None
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", ac_name[0]):
            return None, None
        return CampusSession(IPv4Address(user_ip[0]), IPv4Address(ac_ip[0]), ac_name[0]), None
    except (ValueError, KeyError):
        return None, None


class CampusPortal:
    def __init__(self, client: httpx.AsyncClient, timeout: float):
        self._client = client
        self._timeout = timeout

    async def _get(
        self, url: str, *, params: list[tuple[str, str]] | None = None
    ) -> tuple[int, str, bytes]:
        headers = {"Accept-Encoding": "identity", "Cache-Control": "no-cache"}
        if params is not None:
            headers["Referer"] = f"{WEB}/"
        async with asyncio.timeout(self._timeout):
            async with self._client.stream(
                "GET", url, params=params, headers=headers, follow_redirects=False
            ) as response:
                location = response.headers.get("location", "")
                if response.status_code != 200:
                    return response.status_code, location, b""
                if response.headers.get("content-encoding", "identity").lower() != "identity":
                    return response.status_code, location, b""
                body = bytearray()
                async for chunk in response.aiter_bytes(chunk_size=4096):
                    body.extend(chunk)
                    if len(body) > MAX_RESPONSE:
                        return response.status_code, location, b""
                return response.status_code, location, bytes(body)

    async def find_session(self, locations: tuple[str, ...]) -> CampusSession | None:
        visited: set[str] = set()
        for location in (*locations, ENTRY):
            for _ in range(len(ROOTS)):
                session, root = _landing(location)
                if session is not None:
                    return session
                if root is None or root in visited:
                    break
                visited.add(root)
                try:
                    status, redirect, _ = await self._get(root)
                    if not 300 <= status < 400 or not redirect or len(redirect) > 4096:
                        break
                    location = urljoin(root, redirect)
                except (httpx.HTTPError, TimeoutError, ValueError):
                    break
        return None

    async def _jsonp(
        self, url: str, params: list[tuple[str, str]], *, version: str = "4.X"
    ) -> dict | None:
        callback = f"dr{1000 + randbelow(9000)}"
        status, _, body = await self._get(
            url,
            params=[
                ("callback", callback), *params, ("jsVersion", version),
                ("v", str(1000 + randbelow(9000))), ("lang", "zh"),
            ],
        )
        if status != 200:
            return None
        match = re.fullmatch(
            rb"\s*(?:/\*.*?\*/\s*)?" + callback.encode("ascii") + rb"\(\s*(\{.*\})\s*\)\s*;?\s*",
            body, re.DOTALL,
        )
        if not match:
            return None
        try:
            try:
                text = match[1].decode("utf-8")
            except UnicodeDecodeError:
                text = match[1].decode("gb18030")
            payload = json.loads(text)
        except (ValueError, RecursionError):
            return None
        return payload if isinstance(payload, dict) else None

    async def status(self) -> bool | None:
        payload = await self._jsonp(f"{WEB}/drcom/chkstatus", [])
        result = payload.get("result") if payload is not None else None
        if type(result) is int and result in (0, 1):
            return result == 1
        return None

    async def password_profile(self, session: CampusSession) -> bool:
        payload = await self._jsonp(f"{API}/eportal/portal/page/loadConfig", [
            ("program_index", ""), ("wlan_vlan_id", "0"), ("wlan_user_ip", str(session.user_ip)),
            ("wlan_user_ipv6", ""), ("wlan_user_ssid", ""), ("wlan_user_areaid", ""),
            ("wlan_ac_ip", str(session.ac_ip)), ("wlan_ap_mac", NO_MAC), ("gw_id", NO_MAC),
        ])
        options = payload.get("data") if payload is not None and payload.get("code") == 1 else None
        return isinstance(options, dict) and all(
            options.get(name) == value for name, value in PASSWORD_PROFILE.items()
        )

    async def authenticate(self, session: CampusSession, credentials: Credentials) -> AuthOutcome:
        payload = await self._jsonp(f"{API}/eportal/portal/login", [
            ("login_method", "1"), ("user_account", f",0,{credentials.username}"),
            ("user_password", credentials.password), ("wlan_user_ip", str(session.user_ip)),
            ("wlan_user_ipv6", ""), ("wlan_user_mac", NO_MAC), ("wlan_ac_ip", str(session.ac_ip)),
            ("wlan_ac_name", session.ac_name), ("terminal_type", "1"), ("lang", "zh-cn"),
        ], version="4.2.1")
        if payload is None:
            return AuthOutcome.TRANSIENT_ERROR
        if type(payload.get("result")) is int and payload["result"] == 1:
            return AuthOutcome.SUCCESS
        return AuthOutcome.INTERACTIVE_REQUIRED
