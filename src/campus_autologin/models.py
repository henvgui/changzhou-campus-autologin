from dataclasses import dataclass, field
from enum import StrEnum


class NetworkState(StrEnum):
    ONLINE = "online"
    PORTAL = "portal_detected"
    SUSPECTED_PORTAL = "portal_suspected"
    LIMITED = "limited"
    UNKNOWN = "unknown"


class Mode(StrEnum):
    AUTO = "auto"
    DORM = "dorm"
    CAMPUS = "campus"


class Operator(StrEnum):
    UNKNOWN = "unknown"
    MOBILE = "mobile"
    UNICOM = "unicom"
    TELECOM = "telecom"


@dataclass(frozen=True)
class Credentials:
    username: str = field(repr=False)
    password: str = field(repr=False)


@dataclass(frozen=True)
class Environment:
    mode: Mode
    operator: Operator
    reason: str
    needs_confirmation: bool = False
