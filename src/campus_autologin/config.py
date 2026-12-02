import math
import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from .models import Mode, Operator


class ConfigError(ValueError):
    """Messages must be static: never include user-supplied configuration values."""


@dataclass(frozen=True)
class RetryConfig:
    max_attempts: int = 3
    initial_seconds: float = 30.0
    maximum_seconds: float = 600.0
    cooldown_seconds: float = 900.0


@dataclass(frozen=True)
class Config:
    mode: Mode = Mode.AUTO
    operator: Operator = Operator.UNKNOWN
    portal_hosts: tuple[str, ...] = ()
    timeout_seconds: float = 5.0
    poll_seconds: float = 30.0
    retry: RetryConfig = field(default_factory=RetryConfig)


def data_directory() -> Path:
    root = os.environ.get("LOCALAPPDATA")
    return Path(root) / "CampusAutoLogin" if root else Path.home() / ".campus-autologin"


def _number(value: object, low: float, high: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConfigError("配置中的数值格式不正确。")
    if not math.isfinite(value) or not low <= value <= high:
        raise ConfigError("配置中的数值超出安全范围。")
    return float(value)


def normalize_host(value: str) -> str:
    if not value or any(char in value for char in "/@?#*\\ \t\r\n"):
        raise ConfigError("Portal 白名单只能包含确切域名或 IP，不含端口或 URL。")
    try:
        parsed = urlsplit("//" + value)
        if parsed.port is not None or not parsed.hostname:
            raise ValueError
        return parsed.hostname.rstrip(".").encode("idna").decode("ascii").lower()
    except (ValueError, UnicodeError):
        raise ConfigError("Portal 域名格式不正确。") from None


def load_config(path: Path | None = None) -> Config:
    if path is None:
        path = data_directory() / "config.toml"
        if not path.exists():
            return Config()
    try:
        if path.stat().st_size > 64 * 1024:
            raise ConfigError("配置文件过大。")
        raw = tomllib.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeError, tomllib.TOMLDecodeError):
        raise ConfigError("无法读取配置，请检查路径、编码和 TOML 格式。") from None
    if set(raw) - {"mode", "operator", "portal_hosts", "timeout_seconds", "poll_seconds", "retry"}:
        raise ConfigError("配置含未知字段；账号密码必须保存到 Windows 凭据管理器。")
    try:
        mode = Mode(raw.get("mode", "auto"))
        operator = Operator(raw.get("operator", "unknown"))
    except (ValueError, TypeError):
        raise ConfigError("模式或运营商选项不正确。") from None
    hosts = raw.get("portal_hosts", [])
    if not isinstance(hosts, list) or len(hosts) > 20 or not all(
        isinstance(host, str) for host in hosts
    ):
        raise ConfigError("Portal 白名单必须是最多 20 个域名组成的列表。")
    retry = raw.get("retry", {})
    if not isinstance(retry, dict) or set(retry) - {
        "max_attempts", "initial_seconds", "maximum_seconds", "cooldown_seconds"
    }:
        raise ConfigError("重试配置格式不正确。")
    attempts = retry.get("max_attempts", 3)
    if type(attempts) is not int or not 1 <= attempts <= 5:
        raise ConfigError("每轮最大重试次数必须是 1 到 5 的整数。")
    initial = _number(retry.get("initial_seconds", 30), 5, 3600)
    maximum = _number(retry.get("maximum_seconds", 600), initial, 7200)
    cooldown = _number(retry.get("cooldown_seconds", 900), maximum, 86400)
    return Config(
        mode=mode, operator=operator, portal_hosts=tuple(normalize_host(h) for h in hosts),
        timeout_seconds=_number(raw.get("timeout_seconds", 5), 1, 30),
        poll_seconds=_number(raw.get("poll_seconds", 30), 10, 3600),
        retry=RetryConfig(attempts, initial, maximum, cooldown),
    )
