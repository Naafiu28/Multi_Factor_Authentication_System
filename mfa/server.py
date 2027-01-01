"""The web server: cookies and JSON in front of the service. Standard library only."""

from __future__ import annotations

import json
import mimetypes
import os
import secrets
import sys
import traceback
from http.cookies import SimpleCookie
from pathlib import Path
from socketserver import ThreadingMixIn
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, make_server

from mfa.service import Refused, Service

WEB = Path(__file__).resolve().parent.parent / "web"
SYSTEMS = (("iPhone", "iPhone"), ("iPad", "iPad"), ("Android", "Android"), ("Windows", "Windows"), ("Mac OS", "Mac"), ("Linux", "Linux"))
BROWSERS = (("Edg/", "Edge"), ("OPR/", "Opera"), ("Firefox/", "Firefox"), ("Chrome/", "Chrome"), ("Safari/", "Safari"))
KINDS = {".js": "text/javascript", ".woff2": "font/woff2", ".svg": "image/svg+xml"}  # some Windows computers have these wrong
HEADERS = [
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"),
]


def describe(agent: str) -> str:
    """'Chrome on Windows', for the list of devices."""
    browser = next((name for mark, name in BROWSERS if mark in agent), "A browser")
    system = next((name for mark, name in SYSTEMS if mark in agent), "an unknown system")
    return f"{browser} on {system}"


def read_key(path: Path) -> bytes:
    """The server's key lives in its own file, away from the database."""
    if not path.exists():
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as file:
            file.write(secrets.token_bytes(32))
    return path.read_bytes()


def make_app(service: Service):
    secure = service.origin.startswith("https://")

    def cookie(name: str, value: str, life: int) -> tuple[str, str]:
        return "Set-Cookie", f"{name}={value}; Path=/; Max-Age={life}; HttpOnly; SameSite=Strict{'; Secure' if secure else ''}"

    def api(action: str, data: dict, cookies: SimpleCookie, address: str, label: str) -> tuple[dict, list]:
        session = cookies["session"].value if "session" in cookies else None
        device = cookies["device"].value if "device" in cookies else None

        def text(name: str) -> str:
            value = data.get(name, "")
            if not isinstance(value, str) or len(value) > 5000:
                raise Refused(f'"{name}" has to be text')
            return value

        def inside(answer: dict) -> tuple[dict, list]:
            """Moves the two tokens out of the answer and into cookies that scripts can't read."""
            if "session" not in answer:
                return answer, []
            return answer | {"session": True, "device": True}, [cookie("session", answer["session"], 12 * 3600), cookie("device", answer["device"], 365 * 86400)]

        match action:
            case "sign-up":
                return service.sign_up(text("username"), text("password")), []
            case "confirm":
                return inside(service.confirm(text("enrol"), text("code"), address, label))
            case "begin":
                return inside(service.begin(text("username"), text("password"), device, address, label))
            case "finish":
                return inside(service.finish(text("challenge"), text("kind"), data.get("value"), device, address, label))
            case "account":
                return service.account(session), []
            case "sign-out":
                return service.sign_out(session), [cookie("session", "", 0)]
            case "forget-device":
                if not isinstance(data.get("id"), int):
                    raise Refused('"id" has to be a number')
                return service.forget_device(session, data["id"]), []
            case "new-codes":
                return service.new_backup_codes(session), []
            case "start-passkey":
                return service.start_passkey(session), []
            case "add-passkey":
                return service.add_passkey(session, text("token"), data.get("answer") if isinstance(data.get("answer"), dict) else {}, text("name")), []
            case "remove-passkey":
                return service.remove_passkey(session, text("id")), []
        raise Refused("There is nothing here", 404)

    def app(environ, start_response):
        path = environ.get("PATH_INFO", "/")
        if path.startswith("/api/"):
            status, extra = 200, []
            try:
                if environ["REQUEST_METHOD"] != "POST":
                    raise Refused("Use POST", 405)
                # A page on another site can't add this header, so it can't act in your name.
                if environ.get("HTTP_X_SECOND_KEY") != "1":
                    raise Refused("This request didn't come from the page", 403)
                size = int(environ.get("CONTENT_LENGTH") or 0)
                if size > 20_000:
                    raise Refused("That is too much", 413)
                try:
                    data = json.loads(environ["wsgi.input"].read(size) or b"{}")
                except ValueError:
                    raise Refused("The request isn't JSON") from None
                body, extra = api(path[5:], data if isinstance(data, dict) else {}, SimpleCookie(environ.get("HTTP_COOKIE", "")),
                                  environ.get("REMOTE_ADDR", "127.0.0.1"), describe(environ.get("HTTP_USER_AGENT", "")))
            except Refused as refusal:
                status, body = refusal.status, {"error": str(refusal)}
            except Exception:
                traceback.print_exc()
                status, body = 500, {"error": "Something broke on the server. Its window says what."}
            payload = json.dumps(body).encode()
            start_response(f"{status} -", [("Content-Type", "application/json"), ("Cache-Control", "no-store"), ("Content-Length", str(len(payload))), *HEADERS, *extra])
            return [payload]

        file = (WEB / (path.lstrip("/") or "index.html")).resolve()
        if not file.is_relative_to(WEB) or not file.is_file():
            start_response("404 Not Found", [("Content-Type", "text/plain"), *HEADERS])
            return [b"There is nothing here"]
        content = file.read_bytes()
        if file.name == "index.html":
            content = content.replace(b'data-server="demo"', b'data-server="python"')
        kind = KINDS.get(file.suffix) or mimetypes.guess_type(file.name)[0] or "application/octet-stream"
        if kind.startswith("text/"):
            kind += "; charset=utf-8"
        start_response("200 OK", [("Content-Type", kind), ("Content-Length", str(len(content))), ("Cache-Control", "no-cache"), *HEADERS])
        return [content]

    return app


class Server(ThreadingMixIn, WSGIServer):
    daemon_threads = True


class Quiet(WSGIRequestHandler):
    def log_message(self, form: str, *args) -> None:
        if len(args) > 1 and not str(args[1]).startswith(("2", "3", "4")):
            super().log_message(form, *args)


def main() -> None:
    port = int(os.environ.get("PORT", "8000"))
    folder = Path(os.environ.get("SECOND_KEY_DATA", "data"))
    folder.mkdir(parents=True, exist_ok=True)
    origin = os.environ.get("SECOND_KEY_ORIGIN", f"http://localhost:{port}")
    service = Service(folder / "accounts.db", read_key(folder / "server.key"), origin=origin)
    with make_server("127.0.0.1", port, make_app(service), Server, Quiet) as server:
        print(f"Second Key is at {origin}  (Ctrl+C stops it)", file=sys.stderr)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print(file=sys.stderr)
