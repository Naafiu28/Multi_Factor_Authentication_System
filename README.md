# Second Key

Multi-factor authentication that asks for more when a sign-in looks odd. It has authenticator codes, passkeys and backup codes, and it's written in Python with nothing but the standard library.

**[Open the live page](https://naafiu28.github.io/Multi_Factor_Authentication_System/)**, scan the code with your own phone, and see it show the same six digits. Then [try to break in](https://naafiu28.github.io/Multi_Factor_Authentication_System/#/break-in): ten attacks run for real in the page, and one of them works.

![Six huge digits on a screen that drains from one colour to another](docs/home.webp)

## How it decides

Every sign-in gets points. From 25, the password alone is not enough. From 60, the person still gets in with a second key, but for a day that session can't change any security settings.

| What looks odd | Points |
| --- | --- |
| A device we haven't seen | 35 |
| A network we haven't seen | 25 |
| One or two wrong tries in the last hour | 15 |
| Three or more | 40 |
| A time of day this person never signs in at | 15 |

![A sentence with choices, and the points it adds up to](docs/risk.webp)

## What it stops

Each line is a test in [`tests/test_attacks.py`](tests/test_attacks.py), and most of them worked against the first version of this project.

- **Guessing the six digits.** Five tries for each sign-in, and every failed sign-in counts as a wrong password.
- **Using a code twice.** The server remembers the last code it took and accepts nothing older, also when two people send it at the same moment.
- **Pretending to be a known laptop.** A device is 256 random bits in an `HttpOnly` cookie, not a name.
- **Locking someone out.** Wrong passwords from strangers don't count against a device that is known.
- **Finding out who has an account.** A name that doesn't exist gets the same answer after the same work.
- **Stealing the database.** Passwords are hashed 600,000 times. The authenticator secret isn't in there: it's worked out from a value in the database and a key in another file.
- **Copying the site.** Passkeys sign the address of the page they are used on, so a copy on another address gets a signature that doesn't work.

What it can't stop: a copied site that asks for six digits and passes them on within 30 seconds. That works against every site that uses authenticator codes. The page shows it, and shows why a passkey fixes it.

![The one attack that works](docs/break-in.webp)

## Run it

You need Python 3.11 or newer. There is nothing to install.

```bash
git clone https://github.com/Naafiu28/Multi_Factor_Authentication_System
cd Multi_Factor_Authentication_System
python -m mfa
```

Open http://localhost:8000, make an account, and scan the code with an authenticator app. Accounts and the server's key are kept in the folder `data`.

| Setting | What it does | Normally |
| --- | --- | --- |
| `PORT` | The port | `8000` |
| `SECOND_KEY_DATA` | Folder for the database and the key file | `data` |
| `SECOND_KEY_ORIGIN` | The address people type. Passkeys depend on it | `http://localhost:8000` |

On a real address it needs https, so put it behind a web server such as Caddy or nginx.

To use the engine in your own program:

```python
from mfa import Service, Refused

service = Service("accounts.db", key=open("server.key", "rb").read(), origin="https://example.com")
answer = service.begin("nafi", "the password", device_cookie, "203.0.113.20", "Chrome on Windows")
if "challenge" in answer:
    answer = service.finish(answer["challenge"], "code", "493 021", device_cookie, "203.0.113.20", "Chrome on Windows")
```

## What is where

```
mfa/service.py    accounts, sign-ins, sessions
mfa/risk.py       the points
mfa/totp.py       six-digit codes (RFC 6238)
mfa/passkey.py    passkeys (WebAuthn)
mfa/p256.py       checks the signatures of passkeys
mfa/rsa.py        the same for Windows Hello
mfa/hashing.py    passwords, tokens, backup codes
mfa/server.py     cookies and JSON
web/              the pages, without any library
```

GitHub Pages can't run Python, so the live page uses a copy of the engine in JavaScript ([`web/js/engine.js`](web/js/engine.js)). [One test](tests/contract.test.mjs) sends the same requests to the copy and to the Python server, and every answer has to match. [docs/DESIGN.md](docs/DESIGN.md) explains the choices and the limits.

## Tests

```bash
pip install pytest
pytest                                   # 82 tests: published vectors, attacks, accounts, server
node --test tests/contract.test.mjs      # the JavaScript copy
```

The codes are checked against RFC 6238, the signatures against RFC 6979 and OpenSSL, and a real browser with a virtual passkey device goes through an account from start to end.

## Credits

The idea of scoring a sign-in comes from [AlbabRahman/Multi-Factor-Authentication-System](https://github.com/AlbabRahman/Multi-Factor-Authentication-System). The code here is its own.

[MIT](LICENSE). The typefaces [Anybody](web/fonts/OFL-Anybody.txt) and [Onest](web/fonts/OFL-Onest.txt) are under the SIL Open Font License.
