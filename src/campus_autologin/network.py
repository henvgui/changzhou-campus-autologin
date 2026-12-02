"""Bounded, credential-free probes. Redirect targets are never followed."""

import asyncio
from dataclasses import asdict, dataclass, field
from urllib.parse import urljoin, urlsplit

import httpx

from .config import Config
from .models import NetworkState


@dataclass(frozen=True)
class Probe:
    name: str
    url: str
    status: int
    body: bytes


DEFAULT_PROBES = (
    Probe("microsoft_http", "http://www.msftconnecttest.com/connecttest.txt", 200,
          b"Microsoft Connect Test"),
    Probe("cloudflare_https", "https://cp.cloudflare.com/generate_204", 204, b""),
)


@dataclass(frozen=True)
class ProbeResult:
    probe: str
    outcome: str
    status: int | None = None
    trusted_portal: bool = False
    secure: bool = False
    portal_url: str | None = field(default=None, repr=False, compare=False)


@dataclass(frozen=True)
class Diagnosis:
    state: NetworkState
    probes: tuple[ProbeResult, ...]

    def report(self) -> dict:
        return {
            "schema_version": 1,
            "state": self.state.value,
            "authentication_attempted": False,
            "probes": [
                {key: value for key, value in asdict(probe).items() if key != "portal_url"}
                for probe in self.probes
            ],
            "note": "探测仅反映这些站点的可达性；VPN、代理或白名单可能影响结果。",
        }


def _trusted_portal_url(source: str, location: str, hosts: tuple[str, ...]) -> str | None:
    if not location:
        return None
    try:
        url = urljoin(source, location)
        parsed = urlsplit(url)
        if parsed.scheme not in {"http", "https"} or parsed.username is not None:
            return None
        host = (parsed.hostname or "").rstrip(".").encode("idna").decode("ascii").lower()
        return url if host and host in hosts else None
    except (ValueError, UnicodeError):
        return None


def trusted_redirect(source: str, location: str, hosts: tuple[str, ...]) -> bool:
    return _trusted_portal_url(source, location, hosts) is not None


async def _probe(client: httpx.AsyncClient, probe: Probe, config: Config) -> ProbeResult:
    secure = probe.url.startswith("https://")
    try:
        # wait_for adds a total deadline to HTTPX's per-operation timeouts.
        async with client.stream("GET", probe.url, headers={"Cache-Control": "no-cache"}) as response:
            status = response.status_code
            if 300 <= status < 400:
                portal_url = _trusted_portal_url(
                    probe.url, response.headers.get("location", ""), config.portal_hosts
                )
                return ProbeResult(
                    probe.name, "redirect", status, bool(portal_url), secure, portal_url
                )
            if status == 511:
                return ProbeResult(probe.name, "authentication_required", status, secure=secure)
            if response.headers.get("content-encoding", "identity").lower() != "identity":
                return ProbeResult(probe.name, "unexpected_content", status, secure=secure)
            content = bytearray()
            async for chunk in response.aiter_bytes(chunk_size=1024):
                content.extend(chunk)
                if len(content) > 4096:
                    return ProbeResult(probe.name, "unexpected_content", status, secure=secure)
            if status == probe.status and bytes(content) == probe.body:
                return ProbeResult(probe.name, "expected", status, secure=secure)
            return ProbeResult(probe.name, "unexpected_content", status, secure=secure)
    except (httpx.HTTPError, OSError, ValueError):
        # Exception messages often contain URLs, query strings or proxy credentials.
        return ProbeResult(probe.name, "network_error", secure=secure)


async def _timed_probe(client: httpx.AsyncClient, probe: Probe, config: Config) -> ProbeResult:
    try:
        return await asyncio.wait_for(_probe(client, probe, config), config.timeout_seconds)
    except TimeoutError:
        return ProbeResult(probe.name, "timeout", secure=probe.url.startswith("https://"))


def classify(results: tuple[ProbeResult, ...]) -> NetworkState:
    # Authenticated HTTPS success overrides HTTP redirection: never re-login an online host.
    if any(p.outcome == "expected" and p.secure for p in results):
        return NetworkState.ONLINE
    if any(p.trusted_portal for p in results):
        return NetworkState.PORTAL
    if any(p.outcome in {"redirect", "authentication_required"} for p in results):
        return NetworkState.SUSPECTED_PORTAL
    if any(p.outcome == "expected" for p in results):
        return NetworkState.LIMITED
    # A failed probe or HTTP 200 login page alone cannot identify the school.
    return NetworkState.UNKNOWN


async def diagnose(
    config: Config, *, transport: httpx.AsyncBaseTransport | None = None
) -> Diagnosis:
    async with httpx.AsyncClient(
        timeout=config.timeout_seconds, follow_redirects=False, trust_env=False,
        verify=True, transport=transport,
        headers={"User-Agent": "CampusAutoLogin/0.1 diagnostics", "Accept-Encoding": "identity"},
    ) as client:
        results = tuple(await asyncio.gather(*(
            _timed_probe(client, probe, config) for probe in DEFAULT_PROBES
        )))
    return Diagnosis(classify(results), results)
