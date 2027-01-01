"""Checks RSA signatures (PKCS #1 v1.5 with SHA-256), because many Windows Hello
devices only make RSA passkeys. Like p256.py, it only ever checks.
"""

from __future__ import annotations

import hashlib

RSA = bytes.fromhex("06092a864886f70d0101010500")            # "this is an RSA key"
SHA256 = bytes.fromhex("3031300d060960864801650304020105000420")  # "this is a SHA-256 hash"


def _part(data: bytes, at: int, kind: int) -> tuple[int, int]:
    """One DER value: where its content starts and ends."""
    if data[at] != kind:
        raise ValueError("not an RSA public key")
    size, at = data[at + 1], at + 2
    if size > 127:
        count = size & 127
        size, at = int.from_bytes(data[at:at + count]), at + count
    if at + size > len(data):
        raise ValueError("not an RSA public key")
    return at, at + size


def read_public_key(spki: bytes) -> tuple[int, int]:
    """SubjectPublicKeyInfo: a sequence with the kind of key, then a bit string with n and e."""
    try:
        at, end = _part(spki, 0, 0x30)
        if end != len(spki):
            raise ValueError("not an RSA public key")
        kind_at, kind_end = _part(spki, at, 0x30)
        if spki[kind_at:kind_end] != RSA:
            raise ValueError("not an RSA public key")
        bits_at, _ = _part(spki, kind_end, 0x03)
        at, _ = _part(spki, bits_at + 1, 0x30)
        n_at, n_end = _part(spki, at, 0x02)
        e_at, e_end = _part(spki, n_end, 0x02)
    except IndexError as error:
        raise ValueError("not an RSA public key") from error
    n, e = int.from_bytes(spki[n_at:n_end]), int.from_bytes(spki[e_at:e_end])
    if n.bit_length() < 2048 or e < 65537 or e % 2 == 0:
        raise ValueError("this RSA key is too weak")
    return n, e


def verify(public_key: tuple[int, int], message: bytes, signature: bytes) -> bool:
    n, e = public_key
    size = (n.bit_length() + 7) // 8
    number = int.from_bytes(signature)
    if len(signature) != size or number >= n:
        return False
    # Build what a right signature has to contain, and compare all of it. Taking the
    # signature apart instead is how forgeries have slipped through in the past.
    content = SHA256 + hashlib.sha256(message).digest()
    expected = b"\x00\x01" + b"\xff" * (size - len(content) - 3) + b"\x00" + content
    return pow(number, e, n).to_bytes(size) == expected
