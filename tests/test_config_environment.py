import pytest

from campus_autologin.config import ConfigError, load_config
from campus_autologin.environment import infer_environment
from campus_autologin.models import Mode, Operator


def test_example_config_loads():
    from pathlib import Path
    config = load_config(Path(__file__).resolve().parents[1] / "config.example.toml")
    assert config.mode == Mode.AUTO
    assert not config.portal_hosts


@pytest.mark.parametrize("text", [
    'password = "SECRET"', 'username = "SECRET"', 'mode = "bad"',
    'operator = "bad"', 'portal_hosts = ["https://portal.invalid/login"]',
    'portal_hosts = ["*.invalid"]', 'portal_hosts = ["portal.invalid:80"]',
    'timeout_seconds = nan', 'timeout_seconds = inf', 'timeout_seconds = true',
    'poll_seconds = 0', '[retry]\nmax_attempts = 50', '[retry]\nmax_attempts = true',
    '[retry]\ninitial_seconds = 600\nmaximum_seconds = 30',
])
def test_config_rejects_unsafe_values(tmp_path, text):
    path = tmp_path / "config.toml"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(ConfigError) as error:
        load_config(path)
    assert "SECRET" not in str(error.value)


def test_unknown_environment_requires_evidence():
    env = infer_environment(Mode.AUTO, Operator.MOBILE)
    assert env.needs_confirmation
    assert env.mode == Mode.AUTO


def test_verified_carrier_control_selects_dorm():
    env = infer_environment(Mode.AUTO, Operator.UNICOM, carrier_control=True)
    assert env.mode == Mode.DORM and env.operator == Operator.UNICOM
    assert not env.needs_confirmation


def test_ordinary_campus_does_not_send_operator():
    env = infer_environment(Mode.AUTO, Operator.TELECOM, carrier_control=False)
    assert env.mode == Mode.CAMPUS and env.operator == Operator.UNKNOWN


def test_dorm_requires_users_actual_subscription():
    assert infer_environment(Mode.DORM, Operator.UNKNOWN).needs_confirmation


def test_manual_mode_overrides_detection():
    env = infer_environment(Mode.CAMPUS, Operator.MOBILE, carrier_control=True)
    assert env.mode == Mode.CAMPUS
