"""Tests for Risk-Based MFA (PBKDF2, RFC 6238 TOTP, backup codes, lockout, audit)."""

from pathlib import Path

import pytest

from mfa.core import evaluate_login_risk, totp_code, verify_totp
from mfa.service import AuthError, MFAService


def test_totp_rfc6238_and_risk_engine() -> None:
    secret = "JBSWY3DPEHPK3PXP"
    code = totp_code(secret, timestamp=1_700_000_000)
    assert len(code) == 6 and code.isdigit()
    assert verify_totp(secret, code, window=1, timestamp=1_700_000_000)
    assert verify_totp(secret, code, window=1, timestamp=1_700_000_029)
    assert not verify_totp(secret, "000000", window=0, timestamp=1_700_000_000)

    low = evaluate_login_risk(is_known_device=True, is_known_ip=True, failed_attempts_recent=0)
    assert low.level == "LOW"
    high = evaluate_login_risk(is_known_device=False, is_known_ip=False, failed_attempts_recent=3)
    assert high.level == "HIGH"


def test_full_mfa_flow_and_backup_code_single_use(tmp_path: Path) -> None:
    svc = MFAService(tmp_path / "mfa.db")
    reg = svc.register("nafees", "StrongPass99", "laptop-1", "10.0.0.5")

    # Trusted device + IP -> LOW risk direct login
    r1 = svc.begin_login("nafees", "StrongPass99", "laptop-1", "10.0.0.5")
    assert r1["status"] == "AUTHENTICATED"

    # New device + new IP -> HIGH risk MFA step-up
    r2 = svc.begin_login("nafees", "StrongPass99", "phone-99", "198.51.100.7")
    assert r2["status"] == "MFA_REQUIRED"
    assert r2["risk_level"] == "HIGH"

    # Verify with live TOTP
    code = totp_code(reg["totp_secret"])
    v1 = svc.verify_mfa(r2["challenge_id"], code)
    assert v1["status"] == "AUTHENTICATED" and v1["method"] == "TOTP"

    # Second challenge verified with single-use backup code
    r3 = svc.begin_login("nafees", "StrongPass99", "tablet-2", "203.0.113.9")
    backup = reg["backup_codes"][0]
    v2 = svc.verify_mfa(r3["challenge_id"], backup)
    assert v2["method"] == "BACKUP_CODE"

    # Reusing the same backup code MUST fail
    r4 = svc.begin_login("nafees", "StrongPass99", "tablet-3", "203.0.113.10")
    with pytest.raises(AuthError):
        svc.verify_mfa(r4["challenge_id"], backup)


def test_account_lockout_after_five_bad_passwords(tmp_path: Path) -> None:
    svc = MFAService(tmp_path / "lock.db")
    svc.register("alice", "AlicePass1", "dev-1", "127.0.0.1")
    for _ in range(5):
        with pytest.raises(AuthError):
            svc.begin_login("alice", "WrongPass", "dev-1", "127.0.0.1")
    with pytest.raises(AuthError, match="locked"):
        svc.begin_login("alice", "AlicePass1", "dev-1", "127.0.0.1")
