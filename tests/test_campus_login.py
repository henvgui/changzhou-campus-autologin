import asyncio
import json

import httpx
import pytest

from campus_autologin.campus_login import CampusLoginStatus, login_campus
from campus_autologin.config import Config
from campus_autologin.models import Credentials
from campus_autologin.portal.changzhou import API, ENTRY, WEB

CLIENT_IP = "10.20.30.40"
AC_IP = "10.90.80.70"
AC_NAME = "SYNTHETIC-AC"
LANDING = f"{WEB}/a79.htm?wlanuserip={CLIENT_IP}&wlanacip={AC_IP}&wlanacname={AC_NAME}"
ACCOUNT = "test id+1"
PASSWORD = "demo &= ?#% pwd"
PROFILE = {
    "login_method": "1",
    "account_prefix": "1",
    "account_suffix": "",
    "enable_r3": "0",
    "password_cut": "0",
    "en_md5": "0",
    "ep_http_port": "801",
}


def jsonp(request, payload, encoding="utf-8"):
    callback = request.url.params["callback"]
    body = f"{callback}({json.dumps(payload, ensure_ascii=False)});"
    return httpx.Response(200, content=body.encode(encoding))


def fail_if_credentials_requested():
    pytest.fail("The program requested credentials before confirming an eligible Portal session.")


class PortalFixture:
    def __init__(self):
        self.calls = []
        self.before_location = LANDING
        self.entry_location = None
        self.status = 0
        self.profile = PROFILE
        self.login_payload = {"result": 1, "msg": "synthetic success"}
        self.login_location = None
        self.encoding = "utf-8"
        self.online = False
        self.online_after_login = True

    def handle(self, request):
        self.calls.append(request)
        if request.url.host == "cp.cloudflare.com":
            if self.online:
                return httpx.Response(204)
            raise httpx.ConnectError("synthetic connection error", request=request)
        if request.url.host == "www.msftconnecttest.com":
            return httpx.Response(302, headers={"Location": self.before_location})
        if str(request.url) == ENTRY:
            if self.entry_location:
                return httpx.Response(302, headers={"Location": self.entry_location})
            return httpx.Response(200, text="<html>synthetic unrelated site</html>")
        if str(request.url) == f"{WEB}/":
            raise httpx.ConnectError("synthetic portal root is unavailable", request=request)
        if request.url.host == "192.168.255.4" and request.url.path == "/drcom/chkstatus":
            assert request.url.port is None
            return jsonp(request, {"result": self.status, "msg": "合成状态"}, self.encoding)
        if request.url.host == "192.168.255.4" and request.url.path == "/eportal/portal/page/loadConfig":
            assert request.url.port == 801
            assert request.url.params["wlan_user_ip"] == CLIENT_IP
            assert request.url.params["wlan_ac_ip"] == AC_IP
            return jsonp(request, {"code": 1, "data": self.profile})
        if request.url.host == "192.168.255.4" and request.url.path == "/eportal/portal/login":
            if self.login_location:
                return httpx.Response(302, headers={"Location": self.login_location})
            if self.login_payload["result"] == 1 and self.online_after_login:
                self.online = True
            return jsonp(request, self.login_payload, self.encoding)
        pytest.fail(f"Unexpected request to {request.url.host}{request.url.path}")

    @property
    def submissions(self):
        return [request for request in self.calls if request.url.path == "/eportal/portal/login"]

    def run(self, credentials=fail_if_credentials_requested):
        return asyncio.run(login_campus(Config(), credentials, transport=httpx.MockTransport(self.handle)))


def test_online_takes_priority_over_matching_redirect():
    portal = PortalFixture()
    portal.online = True
    assert portal.run() == CampusLoginStatus.ALREADY_ONLINE
    assert {request.url.host for request in portal.calls} == {"cp.cloudflare.com", "www.msftconnecttest.com"}


def test_reads_logged_in_portal_status_without_credentials():
    portal = PortalFixture()
    portal.status = 1
    assert portal.run() == CampusLoginStatus.ALREADY_AUTHENTICATED
    assert not portal.submissions


@pytest.mark.parametrize("location", [
    "http://unrecognized.invalid/a79.htm?wlanuserip=10.20.30.40",
    LANDING.replace("255.4", "255.4:801"),
    LANDING.replace("255.4", "255.4@unrecognized.invalid"),
    LANDING + "&wlanacname=OTHER",
    LANDING.replace(CLIENT_IP, "not-an-ip"),
])
def test_rejects_unreviewed_or_ambiguous_locations(location):
    portal = PortalFixture()
    portal.before_location = location
    assert portal.run() == CampusLoginStatus.NO_SESSION
    assert len(portal.calls) == 3
    assert not portal.submissions


def test_rejects_external_redirect_from_known_entry():
    portal = PortalFixture()
    portal.before_location = ENTRY
    portal.entry_location = LANDING.replace(WEB, "http://outside.invalid")
    assert portal.run() == CampusLoginStatus.NO_SESSION
    assert not portal.submissions


@pytest.mark.parametrize("change", [
    {"account_suffix": "@example"},
    {"account_prefix": "0"},
    {"en_md5": "1"},
    {"ep_http_port": "9999"},
])
def test_stops_when_portal_password_profile_differs(change):
    portal = PortalFixture()
    portal.profile = {**PROFILE, **change}
    assert portal.run() == CampusLoginStatus.UNRECOGNIZED_PROFILE
    assert not portal.submissions


@pytest.mark.parametrize("uses_entry", [False, True])
def test_one_password_submission_uses_fresh_context_and_verifies_online(uses_entry):
    portal = PortalFixture()
    if uses_entry:
        portal.before_location = ENTRY
        portal.entry_location = LANDING
    assert portal.run(lambda: Credentials(ACCOUNT, PASSWORD)) == CampusLoginStatus.AUTHENTICATED
    [request] = portal.submissions
    assert str(request.url).split("?", 1)[0] == f"{API}/eportal/portal/login"
    assert request.url.params["user_account"] == f",0,{ACCOUNT}"
    assert request.url.params["user_password"] == PASSWORD
    assert request.url.params["wlan_user_ip"] == CLIENT_IP
    assert request.url.params["wlan_ac_ip"] == AC_IP
    assert request.url.params["wlan_ac_name"] == AC_NAME
    assert request.url.params.get_list("lang") == ["zh-cn", "zh"]
    assert request.headers["referer"] == f"{WEB}/"
    assert len([request for request in portal.calls if request.url.host == "cp.cloudflare.com"]) == 2
    assert all("user_password" not in call.url.params for call in portal.calls if call is not request)


def test_jsonp_from_portal_can_use_gb18030():
    portal = PortalFixture()
    portal.encoding = "gb18030"
    portal.login_payload = {"result": 1, "msg": "合成成功"}
    assert portal.run(lambda: Credentials(ACCOUNT, PASSWORD)) == CampusLoginStatus.AUTHENTICATED
    assert len(portal.submissions) == 1


def test_known_entry_is_still_checked_if_the_portal_root_fails():
    portal = PortalFixture()
    portal.before_location = f"{WEB}/"
    portal.entry_location = LANDING
    assert portal.run(lambda: Credentials(ACCOUNT, PASSWORD)) == CampusLoginStatus.AUTHENTICATED
    assert len(portal.submissions) == 1


def test_login_redirect_is_not_followed():
    portal = PortalFixture()
    portal.login_location = "http://outside.invalid/"
    assert portal.run(lambda: Credentials(ACCOUNT, PASSWORD)) == CampusLoginStatus.REQUEST_ERROR
    assert len(portal.submissions) == 1


def test_unrecognized_status_does_not_trigger_login():
    portal = PortalFixture()
    portal.status = 2
    assert portal.run() == CampusLoginStatus.UNRECOGNIZED_PROFILE
    assert not portal.submissions


def test_rejection_waits_for_manual_browser_login():
    portal = PortalFixture()
    portal.login_payload = {"result": 0, "msg": "synthetic raw message"}
    assert portal.run(lambda: Credentials(ACCOUNT, PASSWORD)) == CampusLoginStatus.NEEDS_BROWSER
    assert len(portal.submissions) == 1


def test_internet_verification_does_not_resubmit_password(monkeypatch):
    portal = PortalFixture()
    portal.online_after_login = False
    waits = []

    async def remember_delay(delay):
        waits.append(delay)

    monkeypatch.setattr("campus_autologin.campus_login.asyncio.sleep", remember_delay)
    assert portal.run(lambda: Credentials(ACCOUNT, PASSWORD)) == CampusLoginStatus.INTERNET_UNVERIFIED
    assert len(portal.submissions) == 1
    assert waits == [1, 2]
