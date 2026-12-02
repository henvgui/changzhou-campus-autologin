import sys
import uuid

import pytest

from campus_autologin.credentials import CredentialError, CredentialStore
from campus_autologin.models import Credentials
from campus_autologin.safe_logging import EventLog


class MemoryVault:
    """Test double only; production cannot select a plaintext backend."""
    value = None

    def get_password(self, service, username):
        return self.value

    def set_password(self, service, username, password):
        self.value = password

    def delete_password(self, service, username):
        self.value = None


def test_credential_roundtrip_and_repr():
    store = CredentialStore(MemoryVault())
    credentials = Credentials("synthetic-account", "synthetic-secret")
    assert "synthetic" not in repr(credentials)
    assert store.load() is None
    store.save(credentials)
    assert store.load() == credentials
    store.delete()
    assert store.load() is None
    store.delete()


def test_corrupt_backend_is_safe():
    vault = MemoryVault()
    vault.value = "CORRUPT_SECRET"
    with pytest.raises(CredentialError) as error:
        CredentialStore(vault).load()
    assert "CORRUPT_SECRET" not in str(error.value)


def test_backend_exception_is_not_disclosed():
    class BrokenVault(MemoryVault):
        def set_password(self, service, username, password):
            raise RuntimeError("BACKEND_SECRET")
    with pytest.raises(CredentialError) as error:
        CredentialStore(BrokenVault()).save(Credentials("test", "test"))
    assert "BACKEND_SECRET" not in str(error.value)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows Credential Manager required")
def test_real_windows_vault_with_temporary_synthetic_account():
    store = CredentialStore(service="CampusAutoLogin/test/" + uuid.uuid4().hex)
    credentials = Credentials("synthetic-test-account", "synthetic-test-password-" + uuid.uuid4().hex)
    try:
        store.save(credentials)
        assert store.load() == credentials
    finally:
        store.delete()
    assert store.load() is None


def test_non_windows_has_no_plaintext_fallback(monkeypatch):
    monkeypatch.setattr("campus_autologin.credentials.sys.platform", "linux")
    with pytest.raises(CredentialError):
        CredentialStore()


def test_logs_reject_arbitrary_payload_and_rotate(tmp_path):
    log = EventLog(tmp_path)
    try:
        log.emit("har_complete", entries=2, candidates=1)
        log.emit("operation_failed", error=True, exit_code=2)
        with pytest.raises(ValueError):
            log.emit("SECRET")
        with pytest.raises(ValueError):
            log.emit("har_complete", password="SECRET")
        with pytest.raises(ValueError):
            log.emit("har_complete", entries="SECRET")
        assert all(handler.maxBytes == 512 * 1024 for handler in log.logger.handlers)
    finally:
        log.close()
    assert "SECRET" not in (tmp_path / "app.log").read_text(encoding="utf-8")
    assert "har_complete" not in (tmp_path / "error.log").read_text(encoding="utf-8")
    assert "operation_failed" in (tmp_path / "error.log").read_text(encoding="utf-8")
