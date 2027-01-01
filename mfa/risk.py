"""How odd does this sign-in look? Small numbers, added up, each with a reason."""

from __future__ import annotations

from dataclasses import dataclass

NEW_DEVICE = 35
NEW_NETWORK = 25
SOME_FAILURES = 15
MANY_FAILURES = 40
ODD_HOUR = 15

ASK = 25      # from here, the password alone is not enough
CAREFUL = 60  # from here, the session can't change security settings for a day


@dataclass(frozen=True)
class Risk:
    score: int
    level: str
    reasons: list[dict]


def assess(*, known_device: bool, known_network: bool, failures: int, usual_hour: bool) -> Risk:
    reasons = []
    if not known_device:
        reasons.append({"points": NEW_DEVICE, "why": "A device we haven't seen"})
    if not known_network:
        reasons.append({"points": NEW_NETWORK, "why": "A network we haven't seen"})
    if failures >= 3:
        reasons.append({"points": MANY_FAILURES, "why": f"{failures} wrong tries in the last hour"})
    elif failures > 0:
        reasons.append({"points": SOME_FAILURES, "why": "A wrong try in the last hour" if failures == 1 else f"{failures} wrong tries in the last hour"})
    if not usual_hour:
        reasons.append({"points": ODD_HOUR, "why": "An unusual time of day"})
    score = min(100, sum(reason["points"] for reason in reasons))
    level = "high" if score >= CAREFUL else "medium" if score >= ASK else "low"
    return Risk(score, level, reasons)


def is_usual_hour(hour: int, past_hours: list[int]) -> bool:
    """Within three hours of an earlier sign-in. With fewer than five of those, nothing is unusual."""
    if len(past_hours) < 5:
        return True
    return any(min((hour - past) % 24, (past - hour) % 24) <= 3 for past in past_hours)
