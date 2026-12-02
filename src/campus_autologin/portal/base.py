from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol

from ..models import Credentials, Environment


class AuthOutcome(StrEnum):
    SUCCESS = "success"
    TRANSIENT_ERROR = "transient_error"
    INVALID_CREDENTIALS = "invalid_credentials"
    INTERACTIVE_REQUIRED = "interactive_required"
    UNSUPPORTED = "unsupported"


@dataclass(frozen=True)
class AuthResult:
    outcome: AuthOutcome


class PortalAdapter(Protocol):
    """Implement only against observed traffic.

    Fetch fresh runtime parameters; pin every credential destination to reviewed
    exact origins; never forward credentials across a redirect. SUCCESS must be
    followed by an independent connectivity check before reporting online.
    """

    def authenticate(self, credentials: Credentials, environment: Environment) -> AuthResult: ...


class UnconfiguredPortal:
    def authenticate(self, credentials: Credentials, environment: Environment) -> AuthResult:
        return AuthResult(AuthOutcome.UNSUPPORTED)
