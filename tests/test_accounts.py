"""Ordinary use."""

import pytest
from conftest import CAFE, HOME, LAPTOP, PASSWORD, PHONE, Person, SoftPasskey

from mfa.service import Refused


def test_a_familiar_sign_in_needs_only_the_password(person):
    answer = person.begin(device=person.device, address=HOME, label=LAPTOP)
    assert (answer["score"], answer["level"]) == (0, "low")
    assert person.service.account(answer["session"])["username"] == "nafi"


@pytest.mark.parametrize("known_device, address, wrong, score, level", [
    (True, HOME, 0, 0, "low"),
    (True, HOME, 1, 15, "low"),
    (True, CAFE, 0, 25, "medium"),
    (False, HOME, 0, 35, "medium"),
    (True, HOME, 3, 40, "medium"),
    (False, CAFE, 0, 60, "high"),
    (False, CAFE, 3, 100, "high"),
])
def test_odd_things_add_up(person, known_device, address, wrong, score, level):
    for _ in range(wrong):
        with pytest.raises(Refused):
            person.begin(password="typo")
    answer = person.begin(device=person.device if known_device else None, address=address)
    assert (answer["score"], answer["level"]) == (score, level)
    assert sum(reason["points"] for reason in answer["reasons"]) == score


def test_an_odd_hour_counts_once_there_is_a_habit(person, clock):
    clock.now = 1_800_000_000 // 86400 * 86400 + 9 * 3600  # nine in the morning
    for _ in range(6):
        clock.later(86400)
        assert person.begin(device=person.device, address=HOME)["score"] == 0
    clock.later(18 * 3600)  # three at night
    answer = person.begin(device=person.device, address=HOME)
    assert [reason["why"] for reason in answer["reasons"]] == ["An unusual time of day"]


def test_a_new_phone_is_remembered(person, clock):
    inside = person.finish(person.begin()["challenge"], "code", person.code())
    again = person.begin(device=inside["device"])
    assert again["level"] == "low"
    assert [device["label"] for device in person.service.account(again["session"])["devices"]] == [PHONE, LAPTOP]


def test_a_known_laptop_stays_one_device(person):
    """It asks for a code when the laptop is in a café, and remembers the café, not a second laptop."""
    answer = person.begin(device=person.device, label=LAPTOP)
    inside = person.finish(answer["challenge"], "code", person.code(), CAFE, LAPTOP, person.device)
    assert len(person.service.account(inside["session"])["devices"]) == 1
    assert person.begin(device=person.device)["score"] == 0


def test_codes_from_a_phone_whose_clock_is_a_little_off(person, clock):
    assert person.finish(person.begin()["challenge"], "code", person.code(1))
    clock.later(120)
    assert person.finish(person.begin(address="192.0.2.9")["challenge"], "code", f"{person.code(-1)[:3]} {person.code(-1)[3:]}")


def test_forgetting_a_device_ends_its_session(person):
    phone = person.finish(person.begin()["challenge"], "code", person.code())
    lost = next(d for d in person.service.account(person.session)["devices"] if d["label"] == PHONE)
    person.service.forget_device(person.session, lost["id"])
    with pytest.raises(Refused, match="Sign in first"):
        person.service.account(phone["session"])
    assert "challenge" in person.begin(device=phone["device"])


def test_you_can_only_forget_your_own_devices(service, clock, person):
    other = Person(service, clock, "mou")
    theirs = service.account(other.session)["devices"][0]["id"]
    with pytest.raises(Refused, match="no such device"):
        service.forget_device(person.session, theirs)


def test_new_backup_codes_replace_the_old_ones(person):
    fresh = person.service.new_backup_codes(person.session)["backup_codes"]
    assert len(set(fresh)) == 10
    with pytest.raises(Refused):
        person.finish(person.begin()["challenge"], "backup", person.backup[0])
    person.finish(person.begin()["challenge"], "backup", fresh[0])
    assert person.service.account(person.session)["codes_left"] == 9


def test_passkey_from_start_to_end(person):
    key = SoftPasskey()
    start = person.service.start_passkey(person.session)
    person.service.add_passkey(person.session, start["token"], key.make(start["challenge"]), "My phone")
    begun = person.begin()
    assert begun["passkey"]["allow"] == [key.id]
    assert person.finish(begun["challenge"], "passkey", key.use(begun["passkey"]["challenge"]))["how"] == "passkey"
    start = person.service.start_passkey(person.session)
    with pytest.raises(Refused, match="already"):
        person.service.add_passkey(person.session, start["token"], key.make(start["challenge"]), "Again")
    person.service.remove_passkey(person.session, key.id)
    assert person.begin()["passkey"] is None


def test_sessions_end(person, clock):
    person.service.account(person.session)
    clock.later(31 * 60)
    with pytest.raises(Refused, match="Sign in first"):
        person.service.account(person.session)
    session = person.begin(device=person.device, address=HOME)["session"]
    for _ in range(25):
        clock.later(29 * 60)
        try:
            person.service.account(session)
        except Refused:
            break
    assert clock.now - 1_800_000_000 < 14 * 3600, "a session lives for 12 hours at most"
    session = person.begin(device=person.device, address=HOME)["session"]
    person.service.sign_out(session)
    with pytest.raises(Refused):
        person.service.account(session)


@pytest.mark.parametrize("name, password, match", [
    ("ab", PASSWORD, "3 to 30"), ("no spaces", PASSWORD, "3 to 30"), ("nafi", "short", "8 characters"),
    ("nafi", "password1", "first that attackers"), ("nafi.ahmed", "Nafi.Ahmed", "first that attackers"), ("nafi", "x" * 129, "128"),
])
def test_bad_sign_ups(service, name, password, match):
    with pytest.raises(Refused, match=match):
        service.sign_up(name, password)


def test_old_password_hashes_are_renewed(tmp_path, clock):
    import sqlite3

    from mfa import hashing
    from mfa.service import Service
    old = Service(tmp_path / "a.db", b"k" * 32, clock=clock, rounds=1000)
    person = Person(old, clock)
    person.service = Service(tmp_path / "a.db", b"k" * 32, clock=clock)
    person.begin(device=person.device, address=HOME)
    stored = sqlite3.connect(tmp_path / "a.db").execute("SELECT password_hash FROM users").fetchone()[0]
    assert not hashing.is_old(stored)
    assert "session" in person.begin(device=person.device, address=HOME)
