<p align="center">
  <img src="assets/images/hero-banner.png" alt="Risk-Based Multi-Factor Authentication System" width="100%" />
</p>

<p align="center">
  <img src="assets/badges/python.svg" alt="Python stdlib only" />
  <img src="assets/badges/rfc.svg" alt="TOTP RFC 6238" />
  <img src="assets/badges/tests.svg" alt="pytest 3 passed" />
  <img src="assets/badges/license.svg" alt="MIT License" />
</p>

<p align="center">
  <a href="https://naafiu28.github.io/Multi_Factor_Authentication_System/"><strong>Live Demo (GitHub Pages) ↗</strong></a>
</p>

## Overview

**`Multi_Factor_Authentication_System`** is a **zero-dependency Python 3 security project** implementing an **adaptive, risk-based Multi-Factor Authentication (MFA) engine** — inspired by the risk-screening concept of [AlbabRahman/Multi-Factor-Authentication-System](https://github.com/AlbabRahman/Multi-Factor-Authentication-System) using pure Python standard library cryptography and SQLite persistence.

## Features

- **Salted PBKDF2-HMAC-SHA256** password & backup-code hashing (`hmac.compare_digest` verification).
- **Explainable Risk Scoring Engine:** Evaluates unrecognized device (+35), unfamiliar IP (+25), recent failed attempts (+15 / +40), and unusual login hours (+15):
  - `LOW` (< 25): Allow direct login
  - `MEDIUM` (25–59): Require **RFC 6238 TOTP**
  - `HIGH` (≥ 60): Require **TOTP or Single-Use Backup Recovery Code**
- **Brute-Force Lockout:** Locks account automatically after 5 consecutive bad passwords.
- **Single-Use Backup Codes:** 6 hashed recovery codes invalidated immediately upon use.
- **Audit Trail:** Records enrollment, login successes/failures, risk challenges, lockouts, and MFA methods.

## Quick Start

```bash
python -m pytest tests -v
```

## License

MIT License — see [LICENSE](LICENSE). Inspired by [AlbabRahman/Multi-Factor-Authentication-System](https://github.com/AlbabRahman/Multi-Factor-Authentication-System).
