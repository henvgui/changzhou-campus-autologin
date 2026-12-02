"""Pure retry policy, not an active background login loop in the diagnostic release."""

from dataclasses import dataclass

from .config import RetryConfig
from .portal.base import AuthOutcome


@dataclass
class RetryGate:
    config: RetryConfig
    attempts: int = 0
    next_at: float = 0.0
    blocked: bool = False
    in_flight: bool = False

    def begin(self, now: float) -> bool:
        """Call from one serialized controller, using time.monotonic()."""
        if self.blocked or self.in_flight or now < self.next_at:
            return False
        if self.attempts >= self.config.max_attempts:
            self.attempts = 0
        self.attempts += 1
        self.in_flight = True
        return True

    def finish(self, outcome: AuthOutcome, now: float, *, jitter: float = 0.0) -> None:
        if not self.in_flight:
            raise RuntimeError("No authentication attempt in progress")
        if not 0 <= jitter <= 0.2:
            raise ValueError("Jitter must be between 0 and 0.2")
        self.in_flight = False
        if outcome in {
            AuthOutcome.INVALID_CREDENTIALS, AuthOutcome.INTERACTIVE_REQUIRED, AuthOutcome.UNSUPPORTED
        }:
            self.blocked = True
        elif outcome == AuthOutcome.SUCCESS:
            self.attempts = 0
            self.next_at = now + self.config.cooldown_seconds
        elif self.attempts >= self.config.max_attempts:
            self.next_at = now + self.config.cooldown_seconds
        else:
            delay = self.config.initial_seconds * (2 ** (self.attempts - 1)) * (1 + jitter)
            self.next_at = now + min(self.config.maximum_seconds, delay)

    def credentials_changed(self) -> None:
        if self.in_flight:
            raise RuntimeError("Cannot reset an active authentication attempt")
        self.attempts = 0
        self.next_at = 0.0
        self.blocked = False
