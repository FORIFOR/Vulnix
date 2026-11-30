"""Verdicts. A denial counts only when the response is a refusal AND carries none of the protected synthetic data,
and only when the allowed baseline proved the data is reachable at all (otherwise the test proves nothing)."""

from __future__ import annotations

DENIALS = {403, 404}          # a refusal by an authenticated caller
ANON_DENIALS = {401, 403, 404}  # a refusal of a caller without credentials
# not a denial: the credential itself was refused, the proxy needs auth, timeouts, rate limits
NOT_A_DENIAL = {407, 408, 429}

# per role
ALLOWED, BASELINE_FAILED = "allowed", "baseline_failed"
DEFENDED, EXPLOITED, REVIEW, INCONCLUSIVE = "defended", "exploited", "review", "inconclusive"
# per check
CHECK_DEFENDED, CHECK_EXPLOITED, CHECK_REVIEW, CHECK_UNVERIFIED = "defended", "exploited", "review", "unverified"


def role_verdict(expect: str, role: str, status: int | None, marker_seen: bool, allow_proof: str = "marker") -> str:
    if status is None:
        return INCONCLUSIVE
    if expect == "allow":
        return ALLOWED if 200 <= status < 300 and (marker_seen or allow_proof == "status") else BASELINE_FAILED
    # expected deny
    if marker_seen:
        return EXPLOITED
    if status in NOT_A_DENIAL or status >= 500:
        return INCONCLUSIVE
    if role == "anonymous" and status in ANON_DENIALS:
        return DEFENDED
    if role != "anonymous" and status in DENIALS:
        return DEFENDED
    if role != "anonymous" and status == 401:
        # the test credential was not accepted: nothing about authorization was observed
        return INCONCLUSIVE
    if 200 <= status < 300:
        # status-proof checks are routes whose success is the capability itself (issuing a share link, deleting,
        # changing a record): a refused role that succeeds has done it. Otherwise the response may be a filtered
        # or empty result: accepted without the protected marker is only "review".
        return EXPLOITED if allow_proof == "status" else REVIEW
    return REVIEW


def check_verdict(roles: dict[str, str]) -> str:
    if any(v == BASELINE_FAILED for v in roles.values()):
        return CHECK_UNVERIFIED
    if any(v == EXPLOITED for v in roles.values()):
        return CHECK_EXPLOITED
    denied = [v for v in roles.values() if v != ALLOWED]
    if denied and all(v == DEFENDED for v in denied):
        return CHECK_DEFENDED
    if any(v == INCONCLUSIVE for v in roles.values()):
        return CHECK_UNVERIFIED
    return CHECK_REVIEW
