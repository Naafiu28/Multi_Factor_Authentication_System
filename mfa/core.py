"""PBKDF2 password hashing, RFC 6238 TOTP, backup codes & risk scoring engine."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import struct
import time
from dataclasses import dataclass

_ITERATIONS = 100_000


def hash_secret(plain: str) -> str:
    salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", plain.encode("utf-8"), salt, _ITERATIONS)
    return f"pbkdf2_sha256${_ITERATIONS}${base64.b64encode(salt).decode()}${base64.b64encode(digest).decode()}"


def verify_secret(plain: str, stored: str) -> bool:
    try:
        scheme, iters, salt_b64, dig_b64 = stored.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(dig_b64)
        actual = hashlib.pbkdf2_hmac("sha256", plain.encode("utf-8"), salt, int(iters))
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def generate_totp_secret() -> str:
    return base64.b32encode(os.urandom(20)).decode("ascii").rstrip("=")


def totp_code(secret_b32: str, timestamp: float | None = None, step: int = 30, digits: int = 6) -> str:
    """RFC 6238 TOTP generator using HMAC-SHA1."""
    padded = secret_b32.upper() + "=" * (-len(secret_b32) % 8)
    key = base64.b32decode(padded, casefold=True)
    counter = int((time.time() if timestamp is None else timestamp) // step)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return f"{code_int:0{digits}d}"


def verify_totp(secret_b32: str, code: str, window: int = 1, timestamp: float | None = None) -> bool:
    ts = time.time() if timestamp is None else timestamp
    candidate = code.strip()
    if not candidate.isdigit() or len(candidate) != 6:
        return False
    for delta in range(-window, window + 1):
        if hmac.compare_digest(totp_code(secret_b32, ts + delta * 30), candidate):
            return True
    return False


def generate_backup_codes(count: int = 6) -> list[str]:
    return [f"{secrets.token_hex(2).upper()}-{secrets.token_hex(2).upper()}" for _ in range(count)]


@dataclass(frozen=True)
class RiskAssessment:
    score: int
    level: str            # LOW | MEDIUM | HIGH
    required_factor: str  # NONE | TOTP | TOTP_OR_BACKUP
    reasons: list[str]


def evaluate_login_risk(
    *,
    is_known_device: bool,
    is_known_ip: bool,
    failed_attempts_recent: int,
    unusual_hour: bool = False,
) -> RiskAssessment:
    """Explainable risk-based authentication scoring engine."""
    score = 0
    reasons: list[str] = []

    if not is_known_device:
        score += 35
        reasons.append("New unrecognized device")
    if not is_known_ip:
        score += 25
        reasons.append("Unfamiliar IP address / subnet")
    if failed_attempts_recent >= 3:
        score += 40
        reasons.append(f"{failed_attempts_recent} recent failed logins")
    elif failed_attempts_recent > 0:
        score += 15
        reasons.append(f"{failed_attempts_recent} recent failed login(s)")
    if unusual_hour:
        score += 15
        reasons.append("Outside normal active hours")

    score = min(100, score)
    if score >= 60:
        return RiskAssessment(score, "HIGH", "TOTP_OR_BACKUP", reasons)
    if score >= 25:
        return RiskAssessment(score, "MEDIUM", "TOTP", reasons)
    return RiskAssessment(score, "LOW", "NONE", reasons or ["Trusted device & network"])
