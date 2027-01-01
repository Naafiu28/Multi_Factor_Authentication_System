"""The web server, called the way a browser calls it."""

import base64
import io
import json
import os

import pytest
from conftest import PASSWORD

from mfa import totp
from mfa.server import describe, make_app, read_key


@pytest.fixture
def call(service):
    app = make_app(service)

    def go(path, data=None, *, cookies="", method="POST", header="1", agent="Mozilla/5.0 (Windows NT 10.0) Chrome/140.0 Safari/537.36"):
        raw = data if isinstance(data, bytes) else json.dumps(data or {}).encode()
        seen = {}
        environ = {"REQUEST_METHOD": method, "PATH_INFO": path, "CONTENT_LENGTH": str(len(raw)), "wsgi.input": io.BytesIO(raw),
                   "REMOTE_ADDR": "203.0.113.20", "HTTP_COOKIE": cookies, "HTTP_USER_AGENT": agent}
        if header:
            environ["HTTP_X_SECOND_KEY"] = header
        body = b"".join(app(environ, lambda status, headers: seen.update(status=int(status[:3]), headers=headers)))
        return seen["status"], body, seen["headers"]

    return go


def test_tokens_stay_in_cookies_that_scripts_cannot_read(call, clock):
    _, body, _ = call("/api/sign-up", {"username": "nafi", "password": PASSWORD})
    made = json.loads(body)
    code = totp.code_at(base64.b32decode(made["secret"] + "=" * (-len(made["secret"]) % 8)), int(clock.now // 30))
    status, body, headers = call("/api/confirm", {"enrol": made["enrol"], "code": code})
    assert status == 200
    answer = json.loads(body)
    assert (answer["session"], answer["device"]) == (True, True)
    cookies = [value for name, value in headers if name == "Set-Cookie"]
    assert len(cookies) == 2
    assert all("HttpOnly" in c and "SameSite=Strict" in c for c in cookies)
    jar = "; ".join(c.split(";")[0] for c in cookies)
    status, body, _ = call("/api/account", cookies=jar)
    assert json.loads(body)["devices"][0]["label"] == "Chrome on Windows"


def test_requests_from_other_sites(call):
    assert call("/api/sign-up", {"username": "nafi", "password": PASSWORD}, header="")[0] == 403
    assert call("/api/account", method="GET")[0] == 405


@pytest.mark.parametrize("path, data, status", [
    ("/api/nothing", {}, 404), ("/api/account", {}, 401), ("/api/begin", b"{broken", 400), ("/api/begin", b"[1]", 401),
    ("/api/begin", {"username": 5}, 400), ("/api/finish", {"challenge": "x", "kind": "code"}, 410),
    ("/api/begin", b"x" * 20_001, 413), ("/api/forget-device", {"id": "1"}, 400),
])
def test_odd_requests_get_a_clear_answer(call, path, data, status):
    got, body, _ = call(path, data)
    assert got == status
    assert json.loads(body)["error"]


def test_files(call):
    status, body, headers = call("/", method="GET")
    assert status == 200
    assert b'data-server="python"' in body
    assert dict(headers)["Content-Security-Policy"].startswith("default-src 'self'")
    for path in ["/../mfa/service.py", "/..%2fmfa/service.py", "/js/../../README.md", "/nothing.html", "//etc/passwd"]:
        assert call(path, method="GET")[0] == 404


def test_the_key_file_is_private_and_stays_the_same(tmp_path):
    key = read_key(tmp_path / "server.key")
    assert len(key) == 32
    assert read_key(tmp_path / "server.key") == key
    if os.name == "posix":
        assert (tmp_path / "server.key").stat().st_mode & 0o077 == 0


def test_device_names():
    assert describe("Mozilla/5.0 (iPhone; CPU iPhone OS 18_0) Version/18.0 Mobile Safari/604.1") == "Safari on iPhone"
    assert describe("Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/140.0") == "Firefox on Linux"
    assert describe("curl/8") == "A browser on an unknown system"
