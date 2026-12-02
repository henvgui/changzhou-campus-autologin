import json
import sys
from typing import Protocol

from .models import Credentials


class CredentialError(RuntimeError):
    pass


class Vault(Protocol):
    def get_password(self, service: str, username: str) -> str | None: ...
    def set_password(self, service: str, username: str, password: str) -> None: ...
    def delete_password(self, service: str, username: str) -> None: ...


def windows_vault() -> Vault:
    if sys.platform != "win32":
        raise CredentialError("凭据管理仅支持 Windows；不允许回退到明文文件。")
    try:
        from keyring.backends.Windows import WinVaultKeyring

        return WinVaultKeyring()
    except Exception:
        raise CredentialError("Windows 凭据管理器不可用。") from None


class CredentialStore:
    def __init__(self, vault: Vault | None = None, *, service: str = "CampusAutoLogin/v1"):
        self._vault = vault if vault is not None else windows_vault()
        self._service = service
        self._entry = "account"

    def save(self, credentials: Credentials) -> None:
        if not credentials.username.strip() or not credentials.password:
            raise CredentialError("账号和密码不能为空。")
        payload = json.dumps(
            {"username": credentials.username, "password": credentials.password}, ensure_ascii=False
        )
        if len(payload.encode("utf-16-le")) > 2400:
            raise CredentialError("凭据过长，无法安全保存。")
        try:
            self._vault.set_password(self._service, self._entry, payload)
        except Exception:
            raise CredentialError("保存到 Windows 凭据管理器失败。") from None

    def load(self) -> Credentials | None:
        try:
            payload = self._vault.get_password(self._service, self._entry)
            if payload is None:
                return None
            value = json.loads(payload)
            if not isinstance(value, dict) or set(value) != {"username", "password"}:
                raise ValueError
            if not all(isinstance(v, str) and v for v in value.values()):
                raise ValueError
            return Credentials(value["username"], value["password"])
        except Exception:
            raise CredentialError("读取 Windows 凭据失败；可重新设置。") from None

    def delete(self) -> None:
        try:
            if self._vault.get_password(self._service, self._entry) is not None:
                self._vault.delete_password(self._service, self._entry)
        except Exception:
            raise CredentialError("删除 Windows 凭据失败。") from None
