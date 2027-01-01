"""Six digits that change every 30 seconds (RFC 6238), and count only once."""

from __future__ import annotations

import base64
import hashlib
import hmac
import struct
from urllib.parse import quote

STEP = 30
DIGITS = 6


def secret_for(key: bytes, user_id: int, nonce: str) -> bytes:
    """The secret is worked out from the server's key file, and never stored.

    Someone who steals only the database gets the nonce, which is useless alone.
    """
    return hmac.new(key, f"totp/{user_id}/{nonce}".encode(), hashlib.sha1).digest()


def code_at(secret: bytes, step: int) -> str:
    digest = hmac.new(secret, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 15
    number = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(number % 10**DIGITS).zfill(DIGITS)


def matching_step(secret: bytes, code: str, now: float, last_used: int = 0) -> int | None:
    """The 30-second step this code belongs to, or None.

    One step either way is fine, because phone clocks drift. A step that was used
    before, or anything older, is not: otherwise someone who reads the code over
    your shoulder could use it after you.
    """
    digits = "".join(code.split())
    if len(digits) != DIGITS or not digits.isascii() or not digits.isdigit():
        return None
    here = int(now // STEP)
    found = None
    for step in (here - 1, here, here + 1):
        if hmac.compare_digest(code_at(secret, step), digits) and step > last_used:
            found = step
    return found


def base32(secret: bytes) -> str:
    return base64.b32encode(secret).decode().rstrip("=")


def link(secret: bytes, username: str, issuer: str = "Second Key") -> str:
    """What the QR code holds. Authenticator apps read this format."""
    return f"otpauth://totp/{quote(issuer)}:{quote(username)}?secret={base32(secret)}&issuer={quote(issuer)}"
