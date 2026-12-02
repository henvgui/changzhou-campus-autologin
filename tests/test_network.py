import asyncio
import json

import httpx
import pytest

from campus_autologin.config import Config
from campus_autologin.models import NetworkState
from campus_autologin.network import diagnose, trusted_redirect


def run(handler, config=None):
    return asyncio.run(diagnose(config or Config(), transport=httpx.MockTransport(handler)))


def test_https_success_means_no_auth_even_with_http_redirect():
    calls = []

    def handler(request):
        calls.append(request)
        if request.url.scheme == "https":
            return httpx.Response(204)
        return httpx.Response(302, headers={"Location": "http://portal.invalid/login?token=SECRET"})

    result = run(handler, Config(portal_hosts=("portal.invalid",)))
    assert result.state == NetworkState.ONLINE
    assert len(calls) == 2  # A portal redirect must never be followed.
    assert all(request.method == "GET" for request in calls)
    assert all("authorization" not in request.headers and "cookie" not in request.headers for request in calls)
    assert not result.report()["authentication_attempted"]
    assert "SECRET" not in json.dumps(result.report())


def test_known_portal_redirect():
    def handler(request):
        if request.url.scheme == "https":
            raise httpx.ConnectError("SECRET URL", request=request)
        return httpx.Response(302, headers={"Location": "http://portal.invalid/login?password=SECRET"})

    result = run(handler, Config(portal_hosts=("portal.invalid",)))
    assert result.state == NetworkState.PORTAL
    assert result.probes[0].portal_url == "http://portal.invalid/login?password=SECRET"
    assert "portal_url" not in result.report()["probes"][0]
    assert "SECRET" not in repr(result)
    assert "SECRET" not in json.dumps(result.report())


@pytest.mark.parametrize("location", [
    "http://portal.invalid.evil.invalid/login", "http://evil.invalid/?portal.invalid",
    "http://portal.invalid@evil.invalid/", "javascript:portal.invalid", "http://[malformed",
])
def test_whitelist_cannot_be_bypassed(location):
    assert not trusted_redirect("http://probe.invalid/", location, ("portal.invalid",))


def test_exact_host_match_normalizes_case_and_trailing_dot():
    assert trusted_redirect("http://probe.invalid/", "http://PORTAL.INVALID./", ("portal.invalid",))


@pytest.mark.parametrize("status", [302, 511])
def test_unknown_portal_never_authorizes_authentication(status):
    result = run(lambda _: httpx.Response(status, headers={"location": "http://unknown.invalid"}))
    assert result.state == NetworkState.SUSPECTED_PORTAL
    assert not any(p.trusted_portal for p in result.probes)


def test_failed_probes_do_not_prove_a_portal():
    def handler(request):
        raise httpx.ConnectError("not connected", request=request)
    assert run(handler).state == NetworkState.UNKNOWN


def test_html_with_status_200_is_not_online():
    assert run(lambda _: httpx.Response(200, text="<form>login</form>")).state == NetworkState.UNKNOWN


def test_http_success_alone_is_limited():
    def handler(request):
        if request.url.scheme == "http":
            return httpx.Response(200, content=b"Microsoft Connect Test")
        raise httpx.ConnectError("unavailable", request=request)
    assert run(handler).state == NetworkState.LIMITED


def test_probe_body_is_bounded():
    result = run(lambda _: httpx.Response(200, content=b"x" * 10_000))
    assert result.state == NetworkState.UNKNOWN
    assert all(p.outcome == "unexpected_content" for p in result.probes)


def test_total_deadline_prevents_slow_response():
    async def handler(request):
        await asyncio.sleep(0.1)
        return httpx.Response(204)
    result = run(handler, Config(timeout_seconds=0.01))
    assert result.state == NetworkState.UNKNOWN
    assert all(p.outcome == "timeout" for p in result.probes)


def test_environment_proxy_is_not_used(monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://SECRET:SECRET@127.0.0.1:1")
    monkeypatch.setenv("HTTPS_PROXY", "http://SECRET:SECRET@127.0.0.1:1")
    result = run(lambda _: httpx.Response(204))
    assert result.state == NetworkState.ONLINE
