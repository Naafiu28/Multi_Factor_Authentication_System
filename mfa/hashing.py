"""Passwords, tokens and codes, so that a stolen database is worth little."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets

ROUNDS = 600_000  # OWASP's number for PBKDF2 with SHA-256


def hash_password(password: str, rounds: int = ROUNDS) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, rounds)
    return f"pbkdf2_sha256${rounds}${base64.b64encode(salt).decode()}${base64.b64encode(digest).decode()}"


def check_password(password: str, stored: str) -> bool:
    scheme, rounds, salt, digest = stored.split("$")
    if scheme != "pbkdf2_sha256":
        raise ValueError(f"unknown password hash: {scheme}")
    again = hashlib.pbkdf2_hmac("sha256", password.encode(), base64.b64decode(salt), int(rounds))
    return hmac.compare_digest(again, base64.b64decode(digest))


def is_old(stored: str) -> bool:
    return int(stored.split("$")[1]) < ROUNDS


def token() -> str:
    """256 random bits. Nobody guesses one, so a plain SHA-256 is enough to store it."""
    return secrets.token_urlsafe(32)


def fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


# No 0/O, 1/I/L or U, so a code survives handwriting.
ALPHABET = "23456789ABCDEFGHJKMNPQRSTVWXYZ"


def backup_code() -> str:
    letters = "".join(secrets.choice(ALPHABET) for _ in range(10))
    return f"{letters[:5]}-{letters[5:]}"


def backup_hash(key: bytes, user_id: int, code: str) -> str:
    """Ten letters could be guessed offline, so this hash also needs the server's key."""
    plain = "".join(c for c in code.upper() if c.isalnum())
    return hmac.new(key, f"backup/{user_id}/{plain}".encode(), hashlib.sha256).hexdigest()
