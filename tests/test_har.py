import base64
import copy
import json

import pytest

from campus_autologin.diagnostics.har import HarError, analyze_har


def test_form_roles_and_response_structure(har_factory, login_entry):
    report = analyze_har(har_factory([login_entry]), scenario="dorm")
    assert report["candidate_count"] == 1
    request = report["requests"][0]
    assert request["entry_index"] == 0
    assert {f["role"] for f in request["fields"]} == {"account", "password", "operator", "client_ip"}
    assert len(request["fields"]) == 4  # URL and HAR queryString duplicates are consolidated.
    assert request["cookie_present"] and request["set_cookie_present"]
    assert request["response_json_fields"] == ["success", "token"]
    assert all(o["observation"] == "insufficient_samples" for o in report["parameter_observations"])


def test_no_arbitrary_har_strings_escape(har_factory, login_entry):
    marker = "DO_NOT_EXPORT_987654321"
    request = login_entry["request"]
    request["url"] = f"https://{marker}.invalid/{marker}?username={marker}#{marker}"
    request["queryString"] = [{"name": marker, "value": marker}]
    request["headers"] += [{"name": marker, "value": marker}]
    request["postData"]["text"] = f"password={marker}&{marker}={marker}"
    response = login_entry["response"]
    response["redirectURL"] = f"https://other.invalid/{marker}"
    response["content"] = {"mimeType": f"application/{marker}", "text": marker}
    result = analyze_har(har_factory([login_entry], marker + ".har"), scenario="dorm")
    output = json.dumps(result)
    assert marker not in output
    for secret in ("synthetic_user", "synthetic_password", "synthetic_cookie_value", "synthetic_token"):
        assert secret not in output
    assert "field_1" in output and "host_1" in output and "endpoint_1" in output


def test_nested_json_and_base64_response(har_factory, login_entry):
    login_entry["request"]["postData"] = {
        "mimeType": "application/json; charset=utf-8",
        "text": json.dumps({"outer": {"username": "test", "password": "example"}, "nonce": [1, 2]}),
    }
    login_entry["response"]["content"] = {
        "mimeType": "application/json", "encoding": "base64",
        "text": base64.b64encode(b'{"token":"NEVER_OUTPUT","code":0}').decode(),
    }
    report = analyze_har(har_factory([login_entry]), scenario="campus")
    assert "token_or_challenge" in report["roles_seen"]
    assert "NEVER_OUTPUT" not in json.dumps(report)
    assert report["requests"][0]["response_json_fields"] == ["code", "token"]


def test_repeated_samples_are_observations_not_constants(har_factory, login_entry):
    changed = copy.deepcopy(login_entry)
    login_entry["request"]["postData"]["text"] += "&token=first"
    changed["request"]["postData"]["text"] += "&token=second"
    report = analyze_har(har_factory([login_entry, changed]), scenario="campus")
    fields = {item["name"]: item["observation"] for item in report["parameter_observations"]}
    assert fields["token"] == "observed_change"
    assert fields["username"] == "same_in_capture"


@pytest.mark.parametrize("post", [
    {"mimeType": "text/plain", "text": "opaque_secret"},
    {"mimeType": "application/json", "text": "{malformed_opaque_secret"},
    {"mimeType": "multipart/form-data", "text": "multipart_opaque_secret"},
])
def test_opaque_bodies_never_appear(har_factory, login_entry, post):
    login_entry["request"]["postData"] = post
    report = analyze_har(har_factory([login_entry]), scenario="dorm")
    assert report["requests"][0]["body_kind"] == "opaque"
    assert "opaque_secret" not in json.dumps(report)


def test_multipart_params_are_structural(har_factory, login_entry):
    login_entry["request"]["postData"] = {
        "mimeType": "multipart/form-data", "params": [
            {"name": "username", "value": "sample"}, {"name": "password", "value": "sample"}
        ],
    }
    report = analyze_har(har_factory([login_entry]), scenario="campus")
    assert report["requests"][0]["body_kind"] == "structured"
    assert "password" in report["roles_seen"]


@pytest.mark.parametrize("payload", ["invalid_SECRET", "{}", '{"log":{"entries":[]}}',
                                     '{"log":{"entries":[{"request":"SECRET"}]}}'])
def test_invalid_har_errors_are_safe(tmp_path, payload):
    path = tmp_path / "SECRET.har"
    path.write_text(payload, encoding="utf-8")
    with pytest.raises(HarError) as error:
        analyze_har(path, scenario="dorm")
    assert "SECRET" not in str(error.value)


def test_har_size_limit(tmp_path, monkeypatch):
    monkeypatch.setattr("campus_autologin.diagnostics.har.MAX_BYTES", 10)
    path = tmp_path / "large.har"
    path.write_bytes(b"x" * 11)
    with pytest.raises(HarError, match="50 MB"):
        analyze_har(path, scenario="dorm")


def test_field_limit_and_bad_url_fail_safely(har_factory, login_entry):
    login_entry["request"]["url"] = "http://[secret_bad_url"
    with pytest.raises(HarError) as error:
        analyze_har(har_factory([login_entry]), scenario="dorm")
    assert "secret_bad_url" not in str(error.value)


def test_scenario_is_not_inferred_from_unrelated_requests(har_factory, login_entry):
    report = analyze_har(har_factory([login_entry]), scenario="campus")
    assert report["scenario"] == "campus"
