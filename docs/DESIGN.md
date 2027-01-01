# Choices and limits

This is a student project that tries to get the details right. Nobody has audited it. For something people depend on, use a product that has been.

## One sign-in, step by step

1. `begin` looks up the name and checks the password. If the name doesn't exist, it checks the password against a made-up hash, so both cases do the same work.
2. It counts wrong passwords of the last 15 minutes. Strangers are counted together. Each known device has its own count.
3. `risk.assess` adds up the points. Below 25 the session starts.
4. Otherwise the person gets a challenge: a random token that lives for five minutes and allows five tries. Each try is used up before anything is compared, so trying in parallel gains nothing.
5. `finish` takes a code, a backup code or a passkey. All of it happens in one database transaction with a write lock.
6. The device gets a cookie with 256 random bits, and the network is remembered. Next time neither is new.

## What is stored

| What | How |
| --- | --- |
| Passwords | PBKDF2 with SHA-256, 600,000 rounds, its own salt. Older hashes are renewed at the next sign-in |
| Authenticator secret | Not stored. `HMAC(server key, user, random value)`, and only the random value is in the database |
| Backup codes | `HMAC(server key, user, code)`. Ten letters alone could be guessed offline |
| Session, device and challenge tokens | SHA-256. They are 256 random bits, so nothing slower is needed |
| Passkeys | The public key and a counter |

Losing the key file means that nobody's authenticator or backup codes work any more. Keep a copy somewhere else than the database.

## Choices that could have gone another way

- **Low risk means no second key.** That is the idea of risk-based sign-in, and it's a trade: someone with the password, the laptop and the network gets in. To always ask, set `ASK = 0` in `mfa/risk.py`.
- **Backup codes work at any risk.** People need them exactly when everything looks odd: new phone, new place. The limit on the session covers the risk.
- **A risky session is limited for a day.** A thief who gets in with a relayed code can't add a passkey or read new backup codes, and the owner sees the sign-in in the list.
- **Python's own maths for signatures.** The standard library has no elliptic curves. `p256.py` and `rsa.py` only check signatures, which needs no secrets, so timing leaks nothing. They are tested with published vectors and with a forged signature.
- **SHA-1 in the codes.** RFC 6238 uses HMAC-SHA-1 and many authenticator apps ignore anything else. The known weaknesses of SHA-1 don't affect HMAC.

## What it doesn't do

- Send anything. There is no email or SMS, so there is no "forgot password".
- Know where a network is. "A network we haven't seen" is a new /24 block (or /48 for IPv6), nothing more. Behind a proxy the server sees the proxy's address, so teach `server.py` about your proxy before you trust that signal.
- Limit how many accounts one address can try. Put a rate limit in the web server in front of it.
- Protect a computer that is already taken over.
