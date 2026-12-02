import runpy
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
private_path = runpy.run_path(str(ROOT / "scripts/check_staged.py"))["private_path"]


@pytest.mark.parametrize("path", [
    "private/captures/dorm.har", "capture.HAR", "capture.HAR.json", "config.toml",
    "a/config.local.json", "test/.env", "logs/app.log.1", "capture.zip", "secrets.toml",
])
def test_commit_guard_rejects_private_artifacts(path):
    assert private_path(path)


@pytest.mark.parametrize("path", [
    "src/campus_autologin/credentials.py", "src/campus_autologin/diagnostics/har.py",
    "tests/test_har.py", "config.example.toml", "requirements.lock",
])
def test_commit_guard_allows_implementation(path):
    assert not private_path(path)


def test_git_ignore_does_not_hide_security_modules():
    if not (ROOT / ".git").exists():
        pytest.skip("Source archive without Git metadata")
    result = subprocess.run(
        ["git", "check-ignore", "--no-index", "src/campus_autologin/credentials.py",
         "src/campus_autologin/diagnostics/har.py"], cwd=ROOT, capture_output=True,
    )
    assert result.returncode == 1 and not result.stdout
