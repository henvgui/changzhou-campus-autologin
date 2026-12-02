import json

import pytest


@pytest.fixture
def har_factory(tmp_path):
    def create(entries, name="capture.har"):
        path = tmp_path / name
        path.write_text(json.dumps({"log": {"version": "1.2", "entries": entries}}), encoding="utf-8")
        return path
    return create


@pytest.fixture
def login_entry():
    # Entirely synthetic traffic, not a proposed school interface.
    return {
        "request": {
            "method": "POST", "url": "http://portal.example.invalid/login?ip=192.0.2.1",
            "headers": [{"name": "Cookie", "value": "synthetic_cookie_value"}],
            "queryString": [{"name": "ip", "value": "192.0.2.1"}],
            "postData": {"mimeType": "application/x-www-form-urlencoded",
                         "text": "username=synthetic_user&password=synthetic_password&operator=2"},
        },
        "response": {
            "status": 200, "headers": [{"name": "Set-Cookie", "value": "synthetic_token"}],
            "content": {"mimeType": "application/json", "text": '{"success":true,"token":"fake"}'},
        },
    }
