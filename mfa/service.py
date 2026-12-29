"""SQLite-backed MFA user store, challenges, backup codes, lockout & audit log."""

from __future__ import annotations

import secrets
import sqlite3
from pathlib import Path
from typing import Any

from mfa.core import (
    evaluate_login_risk,
    generate_backup_codes,
    generate_totp_secret,
    hash_secret,
    verify_secret,
    verify_totp,
)


class AuthError(Exception):
    """Authentication or MFA verification error."""


class MFAService:
    MAX_FAILS = 5

    def __init__(self, db_path: Path | str = "mfa_auth.db") -> None:
        self.db_path = Path(db_path)
        self._init_schema()

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        return conn

    def _init_schema(self) -> None:
        with self._conn() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    user_id         INTEGER PRIMARY KEY AUTOINCREMENT,
                    username        TEXT NOT NULL UNIQUE,
                    password_hash   TEXT NOT NULL,
                    totp_secret     TEXT NOT NULL,
                    known_devices   TEXT NOT NULL DEFAULT '',
                    known_ips       TEXT NOT NULL DEFAULT '',
                    failed_attempts INTEGER NOT NULL DEFAULT 0,
                    locked          INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS backup_codes (
                    id        INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id   INTEGER NOT NULL,
                    code_hash TEXT NOT NULL,
                    used      INTEGER NOT NULL DEFAULT 0,
                    FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
                );
                CREATE TABLE IF NOT EXISTS challenges (
                    challenge_id TEXT PRIMARY KEY,
                    user_id      INTEGER NOT NULL,
                    risk_level   TEXT NOT NULL,
                    risk_score   INTEGER NOT NULL,
                    completed    INTEGER NOT NULL DEFAULT 0,
                    FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
                );
                CREATE TABLE IF NOT EXISTS audit_events (
                    id         INTEGER PRIMARY KEY AUTOINCREMENT,
                    username   TEXT NOT NULL,
                    event      TEXT NOT NULL,
                    details    TEXT NOT NULL,
                    created_at TEXT NOT NULL DEFAULT (datetime('now'))
                );
                """
            )

    def _log(self, conn: sqlite3.Connection, username: str, event: str, details: str) -> None:
        conn.execute("INSERT INTO audit_events (username, event, details) VALUES (?, ?, ?)", (username, event, details))

    def register(self, username: str, password: str, device_id: str, ip: str) -> dict[str, Any]:
        uname = username.strip().lower()
        if len(password) < 6:
            raise AuthError("Password must be at least 6 characters.")
        totp_secret = generate_totp_secret()
        codes = generate_backup_codes(6)
        try:
            with self._conn() as conn:
                cur = conn.execute(
                    """
                    INSERT INTO users (username, password_hash, totp_secret, known_devices, known_ips)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (uname, hash_secret(password), totp_secret, device_id, ip),
                )
                uid = cur.lastrowid
                for c in codes:
                    conn.execute("INSERT INTO backup_codes (user_id, code_hash) VALUES (?, ?)", (uid, hash_secret(c)))
                self._log(conn, uname, "REGISTER", f"Enrolled device={device_id}, ip={ip}")
                conn.commit()
        except sqlite3.IntegrityError as exc:
            raise AuthError("Username already exists.") from exc
        return {"username": uname, "totp_secret": totp_secret, "backup_codes": codes}

    def begin_login(
        self, username: str, password: str, device_id: str, ip: str, unusual_hour: bool = False
    ) -> dict[str, Any]:
        uname = username.strip().lower()
        with self._conn() as conn:
            user = conn.execute("SELECT * FROM users WHERE username = ?", (uname,)).fetchone()
            if not user:
                self._log(conn, uname, "LOGIN_FAIL", "Unknown username")
                conn.commit()
                raise AuthError("Invalid credentials.")
            if user["locked"]:
                self._log(conn, uname, "LOCKED_ATTEMPT", f"Blocked login from {ip}")
                conn.commit()
                raise AuthError("Account is locked due to too many failed attempts.")
            if not verify_secret(password, user["password_hash"]):
                fails = user["failed_attempts"] + 1
                locked = 1 if fails >= self.MAX_FAILS else 0
                conn.execute("UPDATE users SET failed_attempts = ?, locked = ? WHERE user_id = ?", (fails, locked, user["user_id"]))
                self._log(conn, uname, "LOGIN_FAIL", f"Bad password (attempt {fails}/{self.MAX_FAILS})")
                conn.commit()
                raise AuthError("Account locked." if locked else "Invalid credentials.")

            devices = {d for d in user["known_devices"].split(",") if d}
            ips = {i for i in user["known_ips"].split(",") if i}
            risk = evaluate_login_risk(
                is_known_device=device_id in devices,
                is_known_ip=ip in ips,
                failed_attempts_recent=user["failed_attempts"],
                unusual_hour=unusual_hour,
            )

            if risk.level == "LOW":
                conn.execute("UPDATE users SET failed_attempts = 0 WHERE user_id = ?", (user["user_id"],))
                self._log(conn, uname, "LOGIN_ALLOW", f"Low risk ({risk.score}) from trusted context")
                conn.commit()
                return {"status": "AUTHENTICATED", "risk_level": risk.level, "risk_score": risk.score, "reasons": risk.reasons}

            cid = secrets.token_urlsafe(16)
            conn.execute(
                "INSERT INTO challenges (challenge_id, user_id, risk_level, risk_score) VALUES (?, ?, ?, ?)",
                (cid, user["user_id"], risk.level, risk.score),
            )
            self._log(conn, uname, "MFA_CHALLENGE", f"{risk.level} risk ({risk.score}): {', '.join(risk.reasons)}")
            conn.commit()
            return {
                "status": "MFA_REQUIRED",
                "challenge_id": cid,
                "risk_level": risk.level,
                "risk_score": risk.score,
                "required_factor": risk.required_factor,
                "reasons": risk.reasons,
            }

    def verify_mfa(self, challenge_id: str, code: str) -> dict[str, Any]:
        with self._conn() as conn:
            ch = conn.execute("SELECT * FROM challenges WHERE challenge_id = ?", (challenge_id,)).fetchone()
            if not ch or ch["completed"]:
                raise AuthError("Invalid or already used MFA challenge.")
            user = conn.execute("SELECT * FROM users WHERE user_id = ?", (ch["user_id"],)).fetchone()

            if verify_totp(user["totp_secret"], code):
                method = "TOTP"
            else:
                # Try one-time hashed backup recovery codes
                matched_id = None
                for row in conn.execute("SELECT id, code_hash FROM backup_codes WHERE user_id = ? AND used = 0", (user["user_id"],)):
                    if verify_secret(code.strip().upper(), row["code_hash"]):
                        matched_id = row["id"]
                        break
                if matched_id is None:
                    self._log(conn, user["username"], "MFA_FAIL", "Invalid TOTP or backup code")
                    conn.commit()
                    raise AuthError("Invalid TOTP or backup recovery code.")
                conn.execute("UPDATE backup_codes SET used = 1 WHERE id = ?", (matched_id,))
                method = "BACKUP_CODE"

            conn.execute("UPDATE challenges SET completed = 1 WHERE challenge_id = ?", (challenge_id,))
            conn.execute("UPDATE users SET failed_attempts = 0 WHERE user_id = ?", (user["user_id"],))
            self._log(conn, user["username"], "MFA_SUCCESS", f"Verified via {method}")
            conn.commit()
            return {"status": "AUTHENTICATED", "method": method, "username": user["username"]}

    def get_audit_events(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute("SELECT username, event, details, created_at FROM audit_events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]
