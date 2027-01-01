"""Accounts, sign-ins and sessions. Everything the web page can ask for goes through here."""

from __future__ import annotations

import contextlib
import ipaddress
import re
import sqlite3
import time
from collections.abc import Callable, Iterator
from pathlib import Path

from mfa import hashing, passkey, risk, totp

MINUTE, HOUR, DAY = 60, 3600, 86400
MAX_FAILURES = 5               # wrong passwords in 15 minutes
LOCK = 15 * MINUTE
CHALLENGE_TRIES = 5            # wrong second keys for one sign-in
CHALLENGE_LIFE = 5 * MINUTE
SESSION_LIFE, SESSION_IDLE = 12 * HOUR, 30 * MINUTE
BACKUP_CODES = 10
COMMON = {"password", "password1", "12345678", "123456789", "1234567890", "qwerty123", "qwertyui", "iloveyou",
          "11111111", "00000000", "bangladesh", "abcd1234", "letmein1", "football", "sunshine"}

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    user_id        INTEGER PRIMARY KEY,
    username       TEXT NOT NULL UNIQUE,
    password_hash  TEXT NOT NULL,
    totp_nonce     TEXT NOT NULL,
    totp_last_step INTEGER NOT NULL DEFAULT 0,
    created_at     REAL NOT NULL,
    confirmed_at   REAL
);
CREATE TABLE IF NOT EXISTS backup_codes (
    user_id   INTEGER NOT NULL REFERENCES users ON DELETE CASCADE,
    code_hash TEXT NOT NULL,
    used_at   REAL,
    PRIMARY KEY (user_id, code_hash)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS passkeys (
    credential_id TEXT PRIMARY KEY,
    user_id       INTEGER NOT NULL REFERENCES users ON DELETE CASCADE,
    public_key    BLOB NOT NULL,
    counter       INTEGER NOT NULL,
    name          TEXT NOT NULL,
    added_at      REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS devices (
    device_id  INTEGER PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    label      TEXT NOT NULL,
    first_seen REAL NOT NULL,
    last_seen  REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS networks (
    user_id   INTEGER NOT NULL REFERENCES users ON DELETE CASCADE,
    prefix    TEXT NOT NULL,
    last_seen REAL NOT NULL,
    PRIMARY KEY (user_id, prefix)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS failures (
    account     TEXT NOT NULL,
    device_id   INTEGER,  -- empty for a device we don't know
    happened_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_failures ON failures (account, happened_at);
CREATE TABLE IF NOT EXISTS challenges (
    token_hash TEXT PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users ON DELETE CASCADE,
    purpose    TEXT NOT NULL CHECK (purpose IN ('enrol', 'sign-in', 'passkey')),
    level      TEXT NOT NULL,
    nonce      TEXT NOT NULL,
    tries      INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash    TEXT PRIMARY KEY,
    user_id       INTEGER NOT NULL REFERENCES users ON DELETE CASCADE,
    device_id     INTEGER REFERENCES devices ON DELETE CASCADE,
    limited_until REAL NOT NULL,
    created_at    REAL NOT NULL,
    last_seen     REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
    event_id    INTEGER PRIMARY KEY,
    account     TEXT NOT NULL,
    what        TEXT NOT NULL,
    detail      TEXT NOT NULL,
    happened_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_events ON events (account, event_id);
"""


class Refused(Exception):
    def __init__(self, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.status = status


def network_of(address: str) -> str:
    """Your home gets a new address now and then, usually from the same block."""
    ip = ipaddress.ip_address(address)
    return str(ipaddress.ip_network(f"{ip}/{24 if ip.version == 4 else 48}", strict=False))


class Service:
    def __init__(self, path: str | Path, key: bytes, *, origin: str = "http://localhost:8000",
                 clock: Callable[[], float] = time.time, rounds: int = hashing.ROUNDS) -> None:
        if len(key) < 32:
            raise ValueError("the server key needs at least 32 bytes")
        self.path, self.key, self.clock, self.rounds = str(path), key, clock, rounds
        self.origin = origin
        self.rp_id = re.sub(r"^https?://|:\d+$", "", origin)
        # Checked when a name doesn't exist, so that the answer takes just as long
        self._nobody = hashing.hash_password(hashing.token(), rounds)
        with self._open() as db:
            db.executescript(SCHEMA)

    @contextlib.contextmanager
    def _open(self) -> Iterator[sqlite3.Connection]:
        db = sqlite3.connect(self.path, isolation_level=None, timeout=10)
        try:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys = ON")
            db.execute("PRAGMA journal_mode = WAL")
            yield db
        finally:
            db.close()

    @contextlib.contextmanager
    def _change(self) -> Iterator[sqlite3.Connection]:
        """One writer at a time, and all of it or nothing. A refusal is saved too: it was counted."""
        with self._open() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                yield db
            except Refused:
                db.execute("COMMIT")
                raise
            except BaseException:
                db.execute("ROLLBACK")
                raise
            db.execute("COMMIT")

    def _note(self, db: sqlite3.Connection, account: str, what: str, detail: str = "") -> None:
        db.execute("INSERT INTO events (account, what, detail, happened_at) VALUES (?, ?, ?, ?)", (account, what, detail, self.clock()))

    def _challenge(self, db: sqlite3.Connection, user_id: int, purpose: str, level: str) -> tuple[str, str]:
        token, nonce = hashing.token(), hashing.token()
        db.execute("DELETE FROM challenges WHERE created_at < ?", (self.clock() - DAY,))
        db.execute("INSERT INTO challenges (token_hash, user_id, purpose, level, nonce, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                   (hashing.fingerprint(token), user_id, purpose, level, nonce, self.clock()))
        return token, nonce

    def _take_try(self, db: sqlite3.Connection, token: str, purpose: str) -> sqlite3.Row:
        """Finds a challenge and uses up one of its tries before anything is compared."""
        row = db.execute("SELECT * FROM challenges WHERE token_hash = ? AND purpose = ?", (hashing.fingerprint(token), purpose)).fetchone()
        if row is None:
            raise Refused("This sign-in is over. Start again", 410)
        life = CHALLENGE_LIFE * (3 if purpose == "enrol" else 1)
        if self.clock() - row["created_at"] > life or row["tries"] >= CHALLENGE_TRIES:
            db.execute("DELETE FROM challenges WHERE token_hash = ?", (row["token_hash"],))
            raise Refused("This sign-in took too long. Start again" if row["tries"] < CHALLENGE_TRIES else "Too many wrong tries. Start again", 410)
        db.execute("UPDATE challenges SET tries = tries + 1 WHERE token_hash = ?", (row["token_hash"],))
        return row

    # Making an account ----------------------------------------------------------

    def sign_up(self, username: str, password: str) -> dict:
        name = username.strip().lower()
        if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{2,29}", name):
            raise Refused("A user name has 3 to 30 letters, digits, dots or dashes")
        if len(password) < 8:
            raise Refused("The password needs at least 8 characters")
        if len(password) > 128:
            raise Refused("The password can have 128 characters at most")
        if password.lower() in COMMON or password.lower() == name:
            raise Refused("That password is one of the first that attackers try")
        stored = hashing.hash_password(password, self.rounds)
        with self._change() as db:
            old = db.execute("SELECT * FROM users WHERE username = ?", (name,)).fetchone()
            if old and (old["confirmed_at"] or self.clock() - old["created_at"] < 3 * CHALLENGE_LIFE):
                raise Refused("That user name is taken", 409)
            if old:  # someone started and never scanned the code
                db.execute("DELETE FROM users WHERE user_id = ?", (old["user_id"],))
            nonce = hashing.token()
            user_id = db.execute("INSERT INTO users (username, password_hash, totp_nonce, created_at) VALUES (?, ?, ?, ?)",
                                 (name, stored, nonce, self.clock())).lastrowid
            token, _ = self._challenge(db, user_id, "enrol", "low")
        secret = totp.secret_for(self.key, user_id, nonce)
        return {"enrol": token, "username": name, "secret": totp.base32(secret), "link": totp.link(secret, name)}

    def confirm(self, token: str, code: str, address: str, label: str) -> dict:
        """The first code proves that the phone really has the secret."""
        with self._change() as db:
            row = self._take_try(db, token, "enrol")
            user = db.execute("SELECT * FROM users WHERE user_id = ?", (row["user_id"],)).fetchone()
            step = totp.matching_step(totp.secret_for(self.key, user["user_id"], user["totp_nonce"]), code, self.clock())
            if step is None:
                raise Refused("That isn't the code we expected. Check the clock on your phone", 401)
            db.execute("DELETE FROM challenges WHERE token_hash = ?", (row["token_hash"],))
            db.execute("UPDATE users SET confirmed_at = ?, totp_last_step = ? WHERE user_id = ?", (self.clock(), step, user["user_id"]))
            self._note(db, user["username"], "Account made")
            codes = self._new_codes(db, user["user_id"])
            return {**self._let_in(db, user, None, address, label, "low", "authenticator app"), "backup_codes": codes}

    def _new_codes(self, db: sqlite3.Connection, user_id: int) -> list[str]:
        codes = [hashing.backup_code() for _ in range(BACKUP_CODES)]
        db.execute("DELETE FROM backup_codes WHERE user_id = ?", (user_id,))
        db.executemany("INSERT INTO backup_codes (user_id, code_hash) VALUES (?, ?)",
                       [(user_id, hashing.backup_hash(self.key, user_id, code)) for code in codes])
        return codes

    # Signing in -----------------------------------------------------------------

    def begin(self, username: str, password: str, device: str | None, address: str, label: str) -> dict:
        """The password. Lets a familiar sign-in through, and asks for the second key otherwise."""
        name = username.strip().lower()[:60]
        now = self.clock()
        with self._open() as db:
            user = db.execute("SELECT * FROM users WHERE username = ? AND confirmed_at IS NOT NULL", (name,)).fetchone()
        right = hashing.check_password(password[:1000], user["password_hash"] if user else self._nobody) and user is not None

        with self._change() as db:
            seen = self._known(db, user["user_id"] if user else 0, device)
            device_id = seen["device_id"] if seen else None
            db.execute("DELETE FROM failures WHERE happened_at < ?", (now - DAY,))
            # Strangers and each known device are counted apart. Otherwise anyone could
            # lock you out of your own laptop by typing five wrong passwords.
            tries = db.execute("SELECT COUNT(*) FROM failures WHERE account = ? AND device_id IS ? AND happened_at > ?", (name, device_id, now - LOCK)).fetchone()[0]
            if tries >= MAX_FAILURES:  # also for a right password, and for a name that doesn't exist
                self._note(db, name, "Refused", "Too many wrong passwords")
                raise Refused("Too many wrong passwords. Wait 15 minutes", 429)
            if not right:
                db.execute("INSERT INTO failures VALUES (?, ?, ?)", (name, device_id, now))
                self._note(db, name, "Wrong password", label)
                raise Refused("The user name or the password is wrong", 401)

            if hashing.is_old(user["password_hash"]) and self.rounds >= hashing.ROUNDS:
                db.execute("UPDATE users SET password_hash = ? WHERE user_id = ?", (hashing.hash_password(password, self.rounds), user["user_id"]))
            hours = [int(row["happened_at"] // HOUR % 24) for row in db.execute(
                "SELECT happened_at FROM events WHERE account = ? AND what = 'Signed in' ORDER BY event_id DESC LIMIT 50", (name,))]
            found = risk.assess(
                known_device=seen is not None,
                known_network=db.execute("SELECT 1 FROM networks WHERE user_id = ? AND prefix = ?", (user["user_id"], network_of(address))).fetchone() is not None,
                failures=db.execute("SELECT COUNT(*) FROM failures WHERE account = ? AND happened_at > ?", (name, now - HOUR)).fetchone()[0],
                usual_hour=risk.is_usual_hour(int(now // HOUR % 24), hours),
            )
            answer = {"score": found.score, "level": found.level, "reasons": found.reasons}
            if found.level == "low":
                return {**answer, **self._let_in(db, user, device if seen else None, address, label, "low", "password, familiar device")}
            token, nonce = self._challenge(db, user["user_id"], "sign-in", found.level)
            self._note(db, name, "Asked for the second key", f"Score {found.score}")
            keys = [row["credential_id"] for row in db.execute("SELECT credential_id FROM passkeys WHERE user_id = ? ORDER BY added_at", (user["user_id"],))]
            return {**answer, "challenge": token, "passkey": {"challenge": nonce, "rpId": self.rp_id, "allow": keys} if keys else None}

    def _known(self, db: sqlite3.Connection, user_id: int, device: str | None) -> sqlite3.Row | None:
        return db.execute("SELECT * FROM devices WHERE token_hash = ? AND user_id = ?", (hashing.fingerprint(device or ""), user_id)).fetchone()

    def finish(self, token: str, kind: str, value: object, device: str | None, address: str, label: str) -> dict:
        """The second key: a code from the app, a backup code or a passkey."""
        with self._change() as db:
            row = self._take_try(db, token, "sign-in")
            user = db.execute("SELECT * FROM users WHERE user_id = ?", (row["user_id"],)).fetchone()
            try:
                how = {"code": self._use_code, "backup": self._use_backup, "passkey": self._use_passkey}[kind](db, user, value, row["nonce"])
            except KeyError:
                raise Refused("There is no such kind of key") from None
            except Refused as refusal:
                self._note(db, user["username"], "Wrong second key", label)
                left = CHALLENGE_TRIES - row["tries"] - 1
                if left == 0:
                    db.execute("DELETE FROM challenges WHERE token_hash = ?", (row["token_hash"],))
                    db.execute("INSERT INTO failures VALUES (?, NULL, ?)", (user["username"], self.clock()))
                    raise Refused("Too many wrong tries. Start again", 410) from refusal
                raise
            db.execute("DELETE FROM challenges WHERE token_hash = ?", (row["token_hash"],))
            return self._let_in(db, user, device if self._known(db, user["user_id"], device) else None, address, label, row["level"], how)

    def _use_code(self, db: sqlite3.Connection, user: sqlite3.Row, value: object, _: str) -> str:
        secret = totp.secret_for(self.key, user["user_id"], user["totp_nonce"])
        step = totp.matching_step(secret, str(value), self.clock(), user["totp_last_step"])
        if step is None:
            used = totp.matching_step(secret, str(value), self.clock())
            raise Refused("That code was used already. Wait for the next one" if used else "That code is wrong", 401)
        db.execute("UPDATE users SET totp_last_step = ? WHERE user_id = ?", (step, user["user_id"]))
        return "authenticator app"

    def _use_backup(self, db: sqlite3.Connection, user: sqlite3.Row, value: object, _: str) -> str:
        changed = db.execute("UPDATE backup_codes SET used_at = ? WHERE user_id = ? AND code_hash = ? AND used_at IS NULL",
                             (self.clock(), user["user_id"], hashing.backup_hash(self.key, user["user_id"], str(value)))).rowcount
        if changed != 1:
            raise Refused("That backup code is wrong or was used already", 401)
        return "backup code"

    def _use_passkey(self, db: sqlite3.Connection, user: sqlite3.Row, value: object, nonce: str) -> str:
        if not isinstance(value, dict):
            raise Refused("The passkey didn't answer", 401)
        key = db.execute("SELECT * FROM passkeys WHERE credential_id = ? AND user_id = ?", (str(value.get("id")), user["user_id"])).fetchone()
        if key is None:
            raise Refused("This passkey isn't on your account", 401)
        try:
            counter = passkey.check_use(value, key["public_key"], key["counter"], nonce, self.origin, self.rp_id)
        except (passkey.BadPasskey, KeyError) as error:
            raise Refused(f"Passkey refused: {error}", 401) from error
        db.execute("UPDATE passkeys SET counter = ? WHERE credential_id = ?", (counter, key["credential_id"]))
        return "passkey"

    def _let_in(self, db: sqlite3.Connection, user: sqlite3.Row, device: str | None, address: str, label: str, level: str, how: str) -> dict:
        now, user_id, known = self.clock(), user["user_id"], device is not None
        if device is None:
            device = hashing.token()
            db.execute("INSERT INTO devices (user_id, token_hash, label, first_seen, last_seen) VALUES (?, ?, ?, ?, ?)",
                       (user_id, hashing.fingerprint(device), label[:60], now, now))
        db.execute("UPDATE devices SET last_seen = ? WHERE token_hash = ?", (now, hashing.fingerprint(device)))
        device_id = db.execute("SELECT device_id FROM devices WHERE token_hash = ?", (hashing.fingerprint(device),)).fetchone()["device_id"]
        db.execute("INSERT INTO networks VALUES (?, ?, ?) ON CONFLICT DO UPDATE SET last_seen = excluded.last_seen", (user_id, network_of(address), now))
        db.execute("DELETE FROM failures WHERE account = ? AND device_id IS ?", (user["username"], device_id if known else None))
        db.execute("DELETE FROM sessions WHERE created_at < ?", (now - SESSION_LIFE,))
        session = hashing.token()
        db.execute("INSERT INTO sessions VALUES (?, ?, ?, ?, ?, ?)",
                   (hashing.fingerprint(session), user_id, device_id, now + DAY if level == "high" else 0, now, now))
        self._note(db, user["username"], "Signed in", f"{label}, {how}")
        return {"session": session, "device": device, "username": user["username"], "how": how}

    # Inside ---------------------------------------------------------------------

    def _inside(self, db: sqlite3.Connection, session: str | None, *, full: bool = False) -> sqlite3.Row:
        now = self.clock()
        row = db.execute("SELECT s.*, u.username FROM sessions s JOIN users u USING (user_id) WHERE token_hash = ?",
                         (hashing.fingerprint(session or ""),)).fetchone()
        if row is None or now - row["created_at"] > SESSION_LIFE or now - row["last_seen"] > SESSION_IDLE:
            raise Refused("Sign in first", 401)
        if full and row["limited_until"] > now:
            raise Refused("This sign-in looked risky, so it can't change security settings for a day", 403)
        db.execute("UPDATE sessions SET last_seen = ? WHERE token_hash = ?", (now, row["token_hash"]))
        return row

    def account(self, session: str | None) -> dict:
        with self._change() as db:
            me = self._inside(db, session)
            user = (me["user_id"],)
            return {
                "username": me["username"],
                "limited": me["limited_until"] > self.clock(),
                "codes_left": db.execute("SELECT COUNT(*) FROM backup_codes WHERE user_id = ? AND used_at IS NULL", user).fetchone()[0],
                "passkeys": [{"id": r["credential_id"], "name": r["name"], "added": r["added_at"]}
                             for r in db.execute("SELECT * FROM passkeys WHERE user_id = ? ORDER BY added_at", user)],
                "devices": [{"id": r["device_id"], "label": r["label"], "last": r["last_seen"], "this": r["device_id"] == me["device_id"]}
                            for r in db.execute("SELECT * FROM devices WHERE user_id = ? ORDER BY last_seen DESC, device_id DESC", user)],
                "events": [{"what": r["what"], "detail": r["detail"], "at": r["happened_at"]}
                           for r in db.execute("SELECT * FROM events WHERE account = ? ORDER BY event_id DESC LIMIT 30", (me["username"],))],
            }

    def sign_out(self, session: str | None) -> dict:
        with self._change() as db:
            db.execute("DELETE FROM sessions WHERE token_hash = ?", (hashing.fingerprint(session or ""),))
        return {"done": True}

    def forget_device(self, session: str | None, device_id: int) -> dict:
        """Ends its sessions too, because they belong to the device."""
        with self._change() as db:
            me = self._inside(db, session, full=True)
            row = db.execute("DELETE FROM devices WHERE device_id = ? AND user_id = ? RETURNING label", (device_id, me["user_id"])).fetchone()
            if row is None:
                raise Refused("There is no such device", 404)
            self._note(db, me["username"], "Device forgotten", row["label"])
        return {"done": True}

    def new_backup_codes(self, session: str | None) -> dict:
        with self._change() as db:
            me = self._inside(db, session, full=True)
            self._note(db, me["username"], "New backup codes", "The old ones stopped working")
            return {"backup_codes": self._new_codes(db, me["user_id"])}

    def start_passkey(self, session: str | None) -> dict:
        with self._change() as db:
            me = self._inside(db, session, full=True)
            token, nonce = self._challenge(db, me["user_id"], "passkey", "low")
            have = [row["credential_id"] for row in db.execute("SELECT credential_id FROM passkeys WHERE user_id = ?", (me["user_id"],))]
            return {"token": token, "challenge": nonce, "rpId": self.rp_id, "username": me["username"],
                    "user": hashing.fingerprint(f"user/{me['user_id']}"), "have": have}

    def add_passkey(self, session: str | None, token: str, answer: dict, name: str) -> dict:
        with self._change() as db:
            me = self._inside(db, session, full=True)
            row = self._take_try(db, token, "passkey")
            if row["user_id"] != me["user_id"]:
                raise Refused("This sign-in is over. Start again", 410)
            try:
                key, counter = passkey.check_new(answer, row["nonce"], self.origin, self.rp_id)
                db.execute("INSERT INTO passkeys VALUES (?, ?, ?, ?, ?, ?)",
                           (str(answer["id"]), me["user_id"], key, counter, name.strip()[:40] or "Passkey", self.clock()))
            except (passkey.BadPasskey, KeyError) as error:
                raise Refused(f"Passkey refused: {error}") from error
            except sqlite3.IntegrityError as error:
                raise Refused("This passkey is already on an account", 409) from error
            db.execute("DELETE FROM challenges WHERE token_hash = ?", (row["token_hash"],))
            self._note(db, me["username"], "Passkey added", name.strip()[:40] or "Passkey")
        return {"done": True}

    def remove_passkey(self, session: str | None, credential_id: str) -> dict:
        with self._change() as db:
            me = self._inside(db, session, full=True)
            row = db.execute("DELETE FROM passkeys WHERE credential_id = ? AND user_id = ? RETURNING name", (credential_id, me["user_id"])).fetchone()
            if row is None:
                raise Refused("There is no such passkey", 404)
            self._note(db, me["username"], "Passkey removed", row["name"])
        return {"done": True}
