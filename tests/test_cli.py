import json

import pytest

from campus_autologin.cli import main, write_report
from campus_autologin.diagnostics.har import HarError


def test_har_cli_creates_report_without_touching_source(tmp_path, monkeypatch, har_factory,
                                                      login_entry, capsys):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "appdata"))
    source = har_factory([login_entry])
    original = source.read_bytes()
    output = tmp_path / "report.json"
    assert main(["har", str(source), "--scenario", "dorm", "--output", str(output)]) == 0
    assert source.read_bytes() == original
    assert json.loads(output.read_text(encoding="utf-8"))["candidate_count"] == 1
    assert "synthetic_password" not in capsys.readouterr().out


def test_har_cannot_be_overwritten(tmp_path):
    source = tmp_path / "capture.har"
    source.write_text("keep", encoding="utf-8")
    with pytest.raises(HarError):
        write_report(source, {})
    assert source.read_text(encoding="utf-8") == "keep"


def test_missing_input_errors_hide_file_names(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    result = main(["har", str(tmp_path / "SECRET.har"), "--scenario", "campus"])
    assert result == 2
    assert "SECRET" not in capsys.readouterr().err


def test_batch_with_one_scene(tmp_path, monkeypatch, login_entry):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "appdata"))
    folder = tmp_path / "private/captures"
    folder.mkdir(parents=True)
    (folder / "campus.har").write_text(
        json.dumps({"log": {"entries": [login_entry]}}), encoding="utf-8"
    )
    assert main(["har-batch"]) == 0
    assert (tmp_path / "private/reports/campus.report.json").is_file()


def test_batch_without_capture_is_actionable(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "appdata"))
    assert main(["har-batch"]) == 2


def test_login_cli_skips_vault_when_online(tmp_path, monkeypatch, capsys):
    from campus_autologin.campus_login import CampusLoginStatus

    async def online(config, get_credentials):
        return CampusLoginStatus.ALREADY_ONLINE

    def fail_if_called():
        pytest.fail("The CLI accessed the credential manager while already online.")

    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setattr("campus_autologin.cli.login_campus", online)
    monkeypatch.setattr("campus_autologin.cli.CredentialStore", fail_if_called)
    assert main(["login-campus"]) == 0
    assert "\u5df2\u8054\u7f51" in capsys.readouterr().out
