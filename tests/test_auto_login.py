import asyncio
from concurrent.futures import ThreadPoolExecutor
import sys
from types import SimpleNamespace

import pytest

from campus_autologin import auto_login
from campus_autologin.campus_login import CampusLoginStatus
from campus_autologin.config import Config
from campus_autologin.models import Credentials


@pytest.fixture
def automation(tmp_path, monkeypatch):
    state = SimpleNamespace(
        outcomes=[], delays=[], submits=0, probes=0, vault_reads=0,
        credentials=Credentials("synthetic_account", "synthetic_secret"), wifi=True,
    )

    async def simulate_login(config, get_credentials):
        state.probes += 1
        outcome = state.outcomes.pop(0)
        if outcome is not None:
            return outcome
        credentials = get_credentials()
        assert credentials is state.credentials
        state.submits += 1
        return state.outcomes.pop(0)

    async def remember_delay(delay):
        state.delays.append(delay)

    def load_credentials():
        state.vault_reads += 1
        return state.credentials

    monkeypatch.setattr(auto_login, "on_campus_wifi", lambda: state.wifi)
    monkeypatch.setattr(auto_login, "login_campus", simulate_login)
    monkeypatch.setattr(auto_login.asyncio, "sleep", remember_delay)
    monkeypatch.setattr(auto_login, "CredentialStore", lambda: SimpleNamespace(load=load_credentials))
    state.run = lambda: asyncio.run(auto_login.login_automatically(Config(), tmp_path))
    state.reset = lambda: auto_login.reset_authentication_pause(tmp_path)
    state.state_path = tmp_path / auto_login.STATE_FILE
    return state


def test_background_login_skips_other_wifi(automation):
    automation.wifi = False
    assert automation.run() == CampusLoginStatus.OTHER_WIFI
    assert automation.probes == 0
    assert automation.vault_reads == 0


def test_already_online_does_not_access_saved_credentials_or_throttle(automation):
    automation.outcomes = [CampusLoginStatus.ALREADY_ONLINE]
    assert automation.run() == CampusLoginStatus.ALREADY_ONLINE
    assert automation.vault_reads == 0
    assert not automation.state_path.exists()


def test_wifi_switch_during_preflight_prevents_authentication(automation, monkeypatch):
    states = iter([True, False])
    monkeypatch.setattr(auto_login, "on_campus_wifi", lambda: next(states))
    automation.outcomes = [None, CampusLoginStatus.AUTHENTICATED]
    assert automation.run() == CampusLoginStatus.OTHER_WIFI
    assert automation.vault_reads == 0
    assert automation.submits == 0


def test_missing_credentials_do_not_consume_the_cooldown(automation):
    automation.credentials = None
    automation.outcomes = [None]
    assert automation.run() == CampusLoginStatus.CREDENTIALS_REQUIRED
    automation.credentials = Credentials("synthetic_account", "synthetic_secret")
    automation.outcomes = [None, CampusLoginStatus.AUTHENTICATED]
    assert automation.run() == CampusLoginStatus.AUTHENTICATED
    assert automation.submits == 1


def test_early_connection_rechecks_before_the_single_submission(automation):
    automation.outcomes = [
        CampusLoginStatus.NO_SESSION, CampusLoginStatus.REQUEST_ERROR, None,
        CampusLoginStatus.AUTHENTICATED,
    ]
    assert automation.run() == CampusLoginStatus.AUTHENTICATED
    assert automation.delays == [3, 7]
    assert automation.submits == 1


def test_confirmed_success_does_not_block_the_next_connection(automation):
    automation.outcomes = [
        None, CampusLoginStatus.AUTHENTICATED, None, CampusLoginStatus.AUTHENTICATED,
    ]
    assert automation.run() == CampusLoginStatus.AUTHENTICATED
    assert automation.run() == CampusLoginStatus.AUTHENTICATED
    assert automation.submits == 2


@pytest.mark.parametrize("outcome", [
    CampusLoginStatus.REQUEST_ERROR,
    CampusLoginStatus.INTERNET_UNVERIFIED,
])
def test_ambiguous_submission_is_throttled_across_invocations(automation, outcome):
    automation.outcomes = [None, outcome, None]
    assert automation.run() == outcome
    assert automation.run() == CampusLoginStatus.COOLDOWN
    assert automation.submits == 1
    assert automation.vault_reads == 1
    assert not automation.delays


def test_rejected_login_stays_paused_until_credentials_are_saved_again(automation, monkeypatch):
    monkeypatch.setattr(auto_login.time, "time_ns", lambda: 1_000_000_000)
    automation.outcomes = [None, CampusLoginStatus.NEEDS_BROWSER, None]
    assert automation.run() == CampusLoginStatus.NEEDS_BROWSER
    monkeypatch.setattr(auto_login.time, "time_ns", lambda: 3_600_000_000_000)
    assert automation.run() == CampusLoginStatus.AUTOMATIC_PAUSED
    automation.reset()
    automation.outcomes = [None, CampusLoginStatus.AUTHENTICATED]
    assert automation.run() == CampusLoginStatus.AUTHENTICATED
    assert automation.submits == 2


def test_parallel_automatic_runs_can_reserve_only_one_submission(automation):
    def reserve():
        try:
            auto_login._reserve_submission(automation.state_path, 900)
        except auto_login._StopAutomaticLogin as error:
            return error.status
        return None

    with ThreadPoolExecutor(max_workers=2) as workers:
        reservations = [workers.submit(reserve) for _ in range(2)]
        assert {reservation.result() for reservation in reservations} == {
            None, CampusLoginStatus.COOLDOWN,
        }
    assert automation.vault_reads == 1


@pytest.mark.skipif(sys.platform != "win32", reason="uses Windows code pages and netsh")
@pytest.mark.parametrize(("netsh_output", "expected"), [
    ("    SSID     : 常州工学院\r\n    BSSID    : 02:00:00:00:00:01", True),
    ("    SSID     : 常州工学院 2\r\n    BSSID    : 02:00:00:00:00:01", True),
    ("    SSID     : eduroam\r\n", True),
    ("    SSID     : CZUST\r\n", True),
    ("    SSID     : CZUST-Guest\r\n", False),
    ("    BSSID    : 常州工学院\r\n", False),
])
def test_windows_runtime_check_matches_the_exact_connected_ssid(monkeypatch, netsh_output, expected):
    fake_process = SimpleNamespace(returncode=0, stdout=netsh_output.encode("utf-8"))
    monkeypatch.setattr(auto_login.subprocess, "run", lambda *args, **kwargs: fake_process)
    assert auto_login.on_campus_wifi() is expected
