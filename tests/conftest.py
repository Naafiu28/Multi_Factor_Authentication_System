import hashlib
import json
import secrets
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from mfa import p256, passkey, totp  # noqa: E402
from mfa.service import Service  # noqa: E402

HOME, CAFE = "203.0.113.20", "198.51.100.7"
LAPTOP, PHONE = "Chrome on Windows", "Safari on iPhone"
PASSWORD = "correct horse battery"


class Clock:
    def __init__(self):
        self.now = 1_800_000_000.0

    def __call__(self):
        return self.now

    def later(self, seconds):
        self.now += seconds


class Person:
    """Someone with an account, an authenticator app and a laptop that is known."""

    def __init__(self, service, clock, name="nafi"):
        self.service, self.clock, self.name = service, clock, name
        made = service.sign_up(name, PASSWORD)
        self.secret = made["secret"]
        inside = service.confirm(made["enrol"], self.code(), HOME, LAPTOP)
        self.device, self.session, self.backup = inside["device"], inside["session"], inside["backup_codes"]
        clock.later(30)  # so that the next code is a new one

    def code(self, shift=0):
        import base64
        secret = base64.b32decode(self.secret + "=" * (-len(self.secret) % 8))
        return totp.code_at(secret, int(self.clock.now // 30) + shift)

    def begin(self, device=None, address=CAFE, password=PASSWORD, label=PHONE):
        return self.service.begin(self.name, password, device, address, label)

    def finish(self, challenge, kind, value, address=CAFE, label=PHONE, device=None):
        return self.service.finish(challenge, kind, value, device, address, label)


class SoftPasskey:
    """A passkey made of numbers, for the tests. Real ones live in a chip."""

    def __init__(self, origin="http://localhost:8000", rp_id="localhost"):
        self.origin, self.rp_id, self.counter = origin, rp_id, 0
        self.private = secrets.randbelow(p256.N - 1) + 1
        self.public = p256.times(self.private, p256.G)
        self.id = passkey.encode(secrets.token_bytes(16))

    def _client(self, kind, challenge):
        return json.dumps({"type": kind, "challenge": challenge, "origin": self.origin}).encode()

    def _auth(self, flags=0x05):
        self.counter += 1
        return hashlib.sha256(self.rp_id.encode()).digest() + bytes([flags]) + self.counter.to_bytes(4)

    def make(self, challenge):
        spki = p256.SPKI_START + self.public[0].to_bytes(32) + self.public[1].to_bytes(32)
        return {"id": self.id, "clientData": passkey.encode(self._client("webauthn.create", challenge)),
                "authData": passkey.encode(self._auth()), "publicKey": passkey.encode(spki)}

    def use(self, challenge, flags=0x05):
        client, auth = self._client("webauthn.get", challenge), self._auth(flags)
        e = int.from_bytes(hashlib.sha256(auth + hashlib.sha256(client).digest()).digest())
        k = secrets.randbelow(p256.N - 1) + 1
        r = p256.times(k, p256.G)[0] % p256.N
        s = pow(k, -1, p256.N) * (e + r * self.private) % p256.N

        def number(n):
            raw = n.to_bytes(n.bit_length() // 8 + 1)
            return bytes([2, len(raw)]) + raw

        body = number(r) + number(s)
        return {"id": self.id, "clientData": passkey.encode(client), "authData": passkey.encode(auth),
                "signature": passkey.encode(bytes([0x30, len(body)]) + body)}


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def service(tmp_path, clock):
    return Service(tmp_path / "accounts.db", b"k" * 32, clock=clock, rounds=1000)


@pytest.fixture
def person(service, clock):
    return Person(service, clock)
