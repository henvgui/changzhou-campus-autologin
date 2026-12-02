import pytest

from campus_autologin.config import RetryConfig
from campus_autologin.portal.base import AuthOutcome, UnconfiguredPortal
from campus_autologin.retry import RetryGate


def test_bounded_retries_exponential_backoff_and_cooldown():
    gate = RetryGate(RetryConfig())
    assert gate.begin(0)
    assert not gate.begin(1)  # single in-flight attempt
    gate.finish(AuthOutcome.TRANSIENT_ERROR, 0)
    assert not gate.begin(29)
    assert gate.begin(30)
    gate.finish(AuthOutcome.TRANSIENT_ERROR, 30)
    assert not gate.begin(89)
    assert gate.begin(90)
    gate.finish(AuthOutcome.TRANSIENT_ERROR, 90)
    assert not gate.begin(989)
    assert gate.begin(990)
    assert gate.attempts == 1


@pytest.mark.parametrize("outcome", [AuthOutcome.INVALID_CREDENTIALS,
                                     AuthOutcome.INTERACTIVE_REQUIRED, AuthOutcome.UNSUPPORTED])
def test_permanent_failures_need_explicit_reset(outcome):
    gate = RetryGate(RetryConfig())
    assert gate.begin(0)
    gate.finish(outcome, 0)
    assert not gate.begin(999_999)
    gate.credentials_changed()
    assert gate.begin(999_999)


def test_success_suppresses_repeated_login():
    gate = RetryGate(RetryConfig())
    assert gate.begin(0)
    gate.finish(AuthOutcome.SUCCESS, 0)
    assert not gate.begin(899)


def test_jitter_stays_bounded():
    gate = RetryGate(RetryConfig())
    gate.begin(0)
    gate.finish(AuthOutcome.TRANSIENT_ERROR, 0, jitter=0.2)
    assert gate.next_at == 36


def test_unconfigured_adapter_never_tries_login():
    from campus_autologin.models import Credentials, Environment, Mode, Operator
    result = UnconfiguredPortal().authenticate(
        Credentials("synthetic", "synthetic"), Environment(Mode.AUTO, Operator.UNKNOWN, "test")
    )
    assert result.outcome == AuthOutcome.UNSUPPORTED
