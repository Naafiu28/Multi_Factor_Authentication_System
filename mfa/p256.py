"""Checks ECDSA signatures on the curve P-256, which is what passkeys use.

The standard library has no elliptic curves. This only ever checks signatures, so
it handles public numbers and never a secret. Don't use it to sign.
"""

from __future__ import annotations

import hashlib

P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
G = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
     0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)

Point = tuple[int, int] | None  # None is the point at infinity


def add(a: Point, b: Point) -> Point:
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0]:
        if (a[1] + b[1]) % P == 0:
            return None
        slope = (3 * a[0] * a[0] - 3) * pow(2 * a[1], -1, P)
    else:
        slope = (b[1] - a[1]) * pow(b[0] - a[0], -1, P)
    x = (slope * slope - a[0] - b[0]) % P
    return x, (slope * (a[0] - x) - a[1]) % P


def times(k: int, point: Point) -> Point:
    result = None
    while k:
        if k & 1:
            result = add(result, point)
        point = add(point, point)
        k >>= 1
    return result


def on_curve(point: tuple[int, int]) -> bool:
    x, y = point
    return 0 <= x < P and 0 <= y < P and (y * y - (x * x * x - 3 * x + B)) % P == 0


SPKI_START = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d03010703420004")


def read_public_key(spki: bytes) -> tuple[int, int]:
    """Reads the key as browsers give it: SubjectPublicKeyInfo for P-256, uncompressed."""
    if len(spki) != 91 or not spki.startswith(SPKI_START):
        raise ValueError("not a P-256 public key")
    point = int.from_bytes(spki[27:59]), int.from_bytes(spki[59:91])
    if not on_curve(point):
        raise ValueError("not a point on P-256")
    return point


def read_signature(der: bytes) -> tuple[int, int]:
    """DER: 30 length 02 length r 02 length s."""
    def whole_number(at: int) -> tuple[int, int]:
        if der[at] != 2 or der[at + 1] > 33 or der[at + 1] == 0:
            raise ValueError("not an ECDSA signature")
        end = at + 2 + der[at + 1]
        return int.from_bytes(der[at + 2:end]), end

    try:
        if der[0] != 0x30 or der[1] != len(der) - 2:
            raise ValueError("not an ECDSA signature")
        r, at = whole_number(2)
        s, at = whole_number(at)
    except IndexError as error:
        raise ValueError("not an ECDSA signature") from error
    if at != len(der):
        raise ValueError("not an ECDSA signature")
    return r, s


def verify(public_key: tuple[int, int], message: bytes, signature: tuple[int, int]) -> bool:
    r, s = signature
    if not (0 < r < N and 0 < s < N):
        return False
    e = int.from_bytes(hashlib.sha256(message).digest())
    w = pow(s, -1, N)
    point = add(times(e * w % N, G), times(r * w % N, public_key))
    return point is not None and point[0] % N == r
