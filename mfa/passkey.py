"""Passkeys (WebAuthn). The browser signs our random challenge together with the
address of the page it is on, so a copy of this site on another address gets a
signature that doesn't work here.
"""

from __future__ import annotations

import base64
import hashlib
import json

from mfa import p256, rsa

PRESENT, VERIFIED = 0x01, 0x04  # someone touched it; and they showed a face, finger or PIN


class BadPasskey(Exception):
    pass


def encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def decode(text: str) -> bytes:
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (ValueError, TypeError) as error:
        raise BadPasskey("unreadable passkey data") from error


def _check_client(client_data: bytes, kind: str, challenge: str, origin: str) -> None:
    try:
        said = json.loads(client_data)
    except ValueError as error:
        raise BadPasskey("unreadable passkey data") from error
    if said.get("type") != kind:
        raise BadPasskey("wrong kind of passkey answer")
    if said.get("challenge") != challenge:
        raise BadPasskey("the passkey answered an old question")
    if said.get("origin") != origin:
        raise BadPasskey(f"the passkey was used on {said.get('origin')}, not here")


def _check_device(auth_data: bytes, rp_id: str) -> int:
    if len(auth_data) < 37 or auth_data[:32] != hashlib.sha256(rp_id.encode()).digest():
        raise BadPasskey("the passkey belongs to another site")
    if not auth_data[32] & PRESENT or not auth_data[32] & VERIFIED:
        raise BadPasskey("nobody confirmed it on the device")
    return int.from_bytes(auth_data[33:37])


def check_new(answer: dict, challenge: str, origin: str, rp_id: str) -> tuple[bytes, int]:
    """A new passkey. Returns its public key and its counter."""
    _check_client(decode(answer["clientData"]), "webauthn.create", challenge, origin)
    counter = _check_device(decode(answer["authData"]), rp_id)
    key = decode(answer["publicKey"])
    _read_key(key)
    return key, counter


def _read_key(key: bytes) -> tuple[object, object]:
    """The two kinds that browsers offer: P-256 nearly everywhere, RSA on many Windows computers."""
    for kind in (p256, rsa):
        try:
            return kind, kind.read_public_key(key)
        except ValueError as error:
            problem = error
    raise BadPasskey("we can't read this kind of passkey") from problem


def check_use(answer: dict, public_key: bytes, last_counter: int, challenge: str, origin: str, rp_id: str) -> int:
    """A sign-in with a passkey. Returns its new counter."""
    client_data, auth_data = decode(answer["clientData"]), decode(answer["authData"])
    _check_client(client_data, "webauthn.get", challenge, origin)
    counter = _check_device(auth_data, rp_id)
    kind, key = _read_key(public_key)
    signature = decode(answer["signature"])
    if kind is p256:
        try:
            signature = p256.read_signature(signature)
        except ValueError as error:
            raise BadPasskey(str(error)) from error
    if not kind.verify(key, auth_data + hashlib.sha256(client_data).digest(), signature):
        raise BadPasskey("the signature is wrong")
    if (counter or last_counter) and counter <= last_counter:
        raise BadPasskey("the counter went backwards, so this passkey may have been copied")
    return counter
