"""Ways to get into someone's account. The first version of this project allowed most of them."""

import sqlite3
from concurrent.futures import ThreadPoolExecutor

import pytest
from conftest import CAFE, HOME, LAPTOP, PASSWORD, PHONE, Person, SoftPasskey

from mfa.service import Refused


def refused(call, *args, match=None, **kwargs):
    with pytest.raises(Refused, match=match) as caught:
        call(*args, **kwargs)
    return caught.value


def test_guessing_the_six_digits(person):
    token = person.begin()["challenge"]
    wrong = str((int(person.code()) + 500_000) % 1_000_000).zfill(6)
    for _ in range(4):
        refused(person.finish, token, "code", wrong, match="That code is wrong")
    refused(person.finish, token, "code", wrong, match="Too many wrong tries")
    refused(person.finish, token, "code", person.code(), match="Start again")


def test_starting_over_to_get_more_guesses(person):
    """Every failed sign-in counts as a wrong password, so the account locks after five."""
    for _ in range(5):
        token = person.begin()["challenge"]
        for _ in range(5):
            refused(person.finish, token, "code", "no")
    refused(person.begin, match="Too many wrong passwords")


def test_using_a_code_that_was_seen(person):
    code = person.code()
    person.finish(person.begin()["challenge"], "code", code)
    refused(person.finish, person.begin(address="192.0.2.9")["challenge"], "code", code, match="used already")


def test_using_an_older_code_after_a_newer_one(person):
    older = person.code(-1)
    person.finish(person.begin()["challenge"], "code", person.code())
    refused(person.finish, person.begin(address="192.0.2.9")["challenge"], "code", older, match="used already")


def test_two_people_with_one_code_at_the_same_moment(person):
    challenges = [person.begin()["challenge"] for _ in range(6)]
    code = person.code()

    def go(token):
        try:
            return person.finish(token, "code", code)["how"]
        except Refused:
            return None

    with ThreadPoolExecutor(6) as pool:
        assert sorted(filter(None, pool.map(go, challenges))) == ["authenticator app"]


def test_using_a_backup_code_twice(person):
    code = person.backup[0]
    assert person.finish(person.begin()["challenge"], "backup", code.lower())["how"] == "backup code"
    refused(person.finish, person.begin(address="192.0.2.9")["challenge"], "backup", code, match="used already")
    assert person.finish(person.begin(address="192.0.2.9")["challenge"], "backup", person.backup[1])


def test_pretending_to_be_the_known_laptop(person):
    for claim in [LAPTOP, "laptop-1", "1", "", "' OR 1=1 --"]:
        assert "challenge" in person.begin(device=claim, address=HOME, label=LAPTOP)
    assert "session" in person.begin(device=person.device, address=HOME, label=LAPTOP)


def test_using_somebody_elses_known_laptop(service, clock, person):
    other = Person(service, clock, "mou")
    assert "challenge" in person.begin(device=other.device, address=HOME)


def test_an_old_sign_in_page(person, clock):
    token = person.begin()["challenge"]
    clock.later(5 * 60 + 1)
    refused(person.finish, token, "code", person.code(), match="took too long")


def test_using_a_sign_in_twice(person, clock):
    token = person.begin()["challenge"]
    person.finish(token, "code", person.code())
    clock.later(60)
    refused(person.finish, token, "code", person.code(), match="Start again")


def test_guessing_the_password(person, clock):
    for _ in range(5):
        refused(person.begin, password="guess", match="user name or the password is wrong")
    assert refused(person.begin, match="Wait 15 minutes").status == 429
    clock.later(15 * 60 + 1)  # the old version locked the account for ever
    assert person.begin(device=person.device, address=HOME)["level"] == "medium"


def test_locking_the_owner_out(person):
    """Five wrong passwords from a stranger don't lock the laptop that is known."""
    for _ in range(5):
        refused(person.begin, password="guess")
    refused(person.begin, match="Wait 15 minutes")
    answer = person.begin(device=person.device, address=HOME)
    assert [reason["why"] for reason in answer["reasons"]] == ["5 wrong tries in the last hour"]
    person.finish(answer["challenge"], "code", person.code(), HOME, LAPTOP, person.device)
    refused(person.begin, match="Wait 15 minutes")


def test_finding_out_who_has_an_account(person):
    real, made_up = [], []
    for _ in range(6):
        real.append(str(refused(person.begin, password="guess")))
        made_up.append(str(refused(person.service.begin, "nobody", "guess", None, CAFE, PHONE)))
    assert real == made_up


def test_an_account_nobody_confirmed(service, clock):
    service.sign_up("rony", PASSWORD)
    refused(service.begin, "rony", PASSWORD, None, CAFE, PHONE, match="user name or the password is wrong")
    refused(service.sign_up, "rony", PASSWORD, match="taken")
    clock.later(16 * 60)
    service.sign_up("rony", PASSWORD)


def test_a_risky_session_cannot_change_the_locks(person, clock):
    begun = person.begin()
    assert begun["level"] == "high"
    session = person.finish(begun["challenge"], "code", person.code())["session"]
    account = person.service.account(session)
    assert account["limited"]
    for change in [lambda: person.service.new_backup_codes(session), lambda: person.service.start_passkey(session),
                   lambda: person.service.forget_device(session, account["devices"][-1]["id"])]:
        refused(change, match="for a day")


def test_a_copy_of_the_site_cannot_use_a_passkey(person):
    key = SoftPasskey()
    start = person.service.start_passkey(person.session)
    person.service.add_passkey(person.session, start["token"], key.make(start["challenge"]), "Phone")
    key.origin = "http://second-key.example"  # the browser writes the address it is really on
    begun = person.begin()
    refused(person.finish, begun["challenge"], "passkey", key.use(begun["passkey"]["challenge"]), match="not here")
    key.origin, key.rp_id = "http://localhost:8000", "second-key.example"
    refused(person.finish, begun["challenge"], "passkey", key.use(begun["passkey"]["challenge"]), match="another site")


def test_passkey_tricks(person):
    service, key = person.service, SoftPasskey()
    start = service.start_passkey(person.session)
    service.add_passkey(person.session, start["token"], key.make(start["challenge"]), "Phone")

    def attempt(answer, match):
        begun = person.begin()
        refused(person.finish, begun["challenge"], "passkey", answer(begun["passkey"]["challenge"]), match=match)

    attempt(lambda challenge: key.use("an old challenge"), "old question")
    attempt(lambda challenge: key.use(challenge, flags=0x01), "nobody confirmed")
    attempt(lambda challenge: {**SoftPasskey().use(challenge), "id": key.id}, "signature is wrong")
    attempt(lambda challenge: SoftPasskey().use(challenge), "isn't on your account")
    attempt(lambda challenge: {"id": key.id}, "Passkey refused")
    attempt(lambda challenge: "nonsense", "didn't answer")


def test_a_copied_passkey(person, clock):
    key = SoftPasskey()
    start = person.service.start_passkey(person.session)
    person.service.add_passkey(person.session, start["token"], key.make(start["challenge"]), "Phone")
    begun = person.begin()
    assert person.finish(begun["challenge"], "passkey", key.use(begun["passkey"]["challenge"]))["how"] == "passkey"
    key.counter = 1  # the copy doesn't know that the real one was used
    begun = person.begin(address="192.0.2.9")
    refused(person.finish, begun["challenge"], "passkey", key.use(begun["passkey"]["challenge"]), match="may have been copied")


def test_stealing_the_database(person):
    """Nothing in the file opens an account."""
    db = sqlite3.connect(person.service.path)
    everything = "\n".join(str(row) for (table,) in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
                           for row in db.execute(f"SELECT * FROM {table}"))
    for secret in [PASSWORD, person.secret, person.session, person.device, *person.backup, *[code.replace("-", "") for code in person.backup]]:
        assert secret not in everything
    assert "nafi" in everything  # so the search does look at the data
