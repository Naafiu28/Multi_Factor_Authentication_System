"""The maths, against numbers that other people published."""

import base64
import hashlib

import pytest

from mfa import hashing, p256, rsa, totp

RFC_6238 = {59: "94287082", 1111111109: "07081804", 1111111111: "14050471", 1234567890: "89005924", 2000000000: "69279037", 20000000000: "65353130"}


@pytest.mark.parametrize("moment", RFC_6238)
def test_codes_match_rfc_6238(moment):
    assert totp.code_at(b"12345678901234567890", moment // 30) == RFC_6238[moment][-6:]


# RFC 6979, appendix A.2.5
KEY = (0x60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6, 0x7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299)
SAMPLE = (0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716, 0xF7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8)
TEST = (0xF1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367, 0x019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083)


def test_signatures_match_rfc_6979():
    assert p256.on_curve(KEY)
    assert p256.verify(KEY, b"sample", SAMPLE)
    assert p256.verify(KEY, b"test", TEST)


def test_wrong_signatures_are_refused():
    r, s = SAMPLE
    assert not p256.verify(KEY, b"Sample", SAMPLE)
    assert not p256.verify(KEY, b"sample", TEST)
    for bad in [(0, s), (r, 0), (r + p256.N, s), (r, s + p256.N), (p256.N, s), (1, 1)]:
        assert not p256.verify(KEY, b"sample", bad)


@pytest.mark.parametrize("junk", ["", "30", "3006020100020100ff", "30060200020100", "300602010002", "3106020101020101", "30060301010201ff"])
def test_broken_signature_formats_are_refused(junk):
    with pytest.raises(ValueError):
        p256.read_signature(bytes.fromhex(junk))


def test_a_point_off_the_curve_is_no_key():
    spki = p256.SPKI_START + KEY[0].to_bytes(32) + (KEY[1] + 1).to_bytes(32)
    with pytest.raises(ValueError, match="not a point"):
        p256.read_public_key(spki)


def test_passwords():
    stored = hashing.hash_password("নাফি's password", 1000)
    assert hashing.check_password("নাফি's password", stored)
    assert not hashing.check_password("nafi's password", stored)
    assert hashing.hash_password("same", 1000) != hashing.hash_password("same", 1000)


def test_backup_codes_survive_handwriting():
    code = hashing.backup_code()
    assert len(code) == 11
    assert not set(code) & set("01ILOU")
    assert hashing.backup_hash(b"k", 1, code) == hashing.backup_hash(b"k", 1, f" {code.lower().replace('-', ' ')} ")
    assert hashing.backup_hash(b"k", 1, code) != hashing.backup_hash(b"k", 2, code)


# openssl genrsa 2048; printf 'second key' | openssl dgst -sha256 -sign
RSA_KEY = base64.b64decode(
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA01x3hMWbTGHNOhTbGF8ZZAji0xtMkg6R4Y+aQErAg/r/UbBmqjNBh4c1Dbga7JrAsU0ro64xY02u"
    "IvRTgzkLe9kc2vfCg5CH3uSxq//CWxUvCd92xPzIyBHFeJRfstaBEDFgxlkAAzkmtc2u8q8Dc+E+SjNh9jxn6KSRDvq3jNyhEeEDSSosL9AfNttZJNiQSr4f"
    "h2J2gVdOXkVdpr/d304OZkRNuaS6bSbw9CVawQTxwsSnckYmeUXRBCbmqe5LuvA+kaqxa2sC63aMXI+hSJOlzrsstMrVce4EVn4uLZlluXkB874x7zZz4Kov"
    "sjHi8Y8jEmU2phvEATLsUThO6wIDAQAB"
)
RSA_SIGNATURE = base64.b64decode(
    "IoUCcoEU+8P/gTKUtyNM2t44vdsN5wjYq/lDJHBBUazpDUJAnase7SgfJ9IHkOqFaUHoieqyCKKwzHjZuIWQmAtaggYzjP3JufJKTkEpJnDHNwWdGpHBztSa"
    "2QwCrIzlz8YaSLCCkE+CS6plP1WHW417G3uOLfzVq8G7b/PvRzrg2fDs0IqiBhLZaQPkKLUlYz9vDh1Ye++rHhJ2KNGfziDbCUfRuKBgh5IIuNDlpzBuf27v"
    "4MbEovUNH4vHc7ycWaHD9pANs3RDyt7eEqrZx58QnH2yQZ+IPRzCuwIYYLaZmIB533mjGZTfjBMjfLbylktblnlJgvoDGZU39/33qA=="
)


def test_rsa_signatures_made_by_openssl():
    key = rsa.read_public_key(RSA_KEY)
    assert rsa.verify(key, b"second key", RSA_SIGNATURE)
    assert not rsa.verify(key, b"second Key", RSA_SIGNATURE)
    for bad in [b"", bytes(256), RSA_SIGNATURE[1:], b"\x00" + RSA_SIGNATURE, bytes([RSA_SIGNATURE[0] ^ 1]) + RSA_SIGNATURE[1:], key[0].to_bytes(256)]:
        assert not rsa.verify(key, b"second key", bad)


def test_a_forged_rsa_signature():
    """Bleichenbacher, 2006. With exponent 3, a cube root is enough to forge a signature that
    starts right and has rubbish behind the hash. Checks that read from the left accept it."""
    n, _ = rsa.read_public_key(RSA_KEY)
    start = b"\x00\x01" + b"\xff" * 8 + b"\x00" + rsa.SHA256 + hashlib.sha256(b"second key").digest()
    target = int.from_bytes(start + b"\xff" * (256 - len(start)))
    low, high = 0, 1 << 700
    while low < high:  # the largest number whose cube still fits
        middle = (low + high + 1) // 2
        low, high = (middle, high) if middle**3 <= target else (low, middle - 1)
    assert (low**3).to_bytes(256).startswith(start)
    assert not rsa.verify((n, 3), b"second key", low.to_bytes(256))
    with pytest.raises(ValueError, match="too weak"):
        rsa.read_public_key(RSA_KEY.replace(b"\x02\x03\x01\x00\x01", b"\x02\x03\x00\x00\x03"))


@pytest.mark.parametrize("junk", [b"", b"\x30", RSA_KEY[:-1], RSA_KEY + b"\x00", RSA_KEY[:20], bytes(91)])
def test_broken_rsa_keys_are_refused(junk):
    with pytest.raises(ValueError):
        rsa.read_public_key(junk)
