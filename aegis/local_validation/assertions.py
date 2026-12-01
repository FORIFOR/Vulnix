"""Verdicts. A denial counts only when the response is a refusal AND carries none of the protected synthetic data,
and only when the allowed baseline proved the data is reachable at all (otherwise the test proves nothing)."""

from __future__ import annotations

DENIALS = {403, 404}          # a refusal by an authenticated caller
ANON_DENIALS = {401, 403, 404}  # a refusal of a caller without credentials
# not a denial: the credential itself was refused, the proxy needs auth, timeouts, rate limits
NOT_A_DENIAL = {407, 408, 429}

# per role
ALLOWED, BASELINE_FAILED = "allowed", "baseline_failed"
VALIDATION = (400, 409, 422)
DEFENDED, EXPLOITED, REVIEW, INCONCLUSIVE = "defended", "exploited", "review", "inconclusive"
# a refused role's request succeeded, but no protected data / record change was observed: unauthorised success, not a proven leak
SUCCEEDED = "succeeded"
# a refused role's change request succeeded, but the subject's record was measured unchanged (it changed something
# of its own): a defence once the owner's own change proved the read-back works
UNAFFECTED = "unaffected"
# per check
CHECK_DEFENDED, CHECK_EXPLOITED, CHECK_REVIEW, CHECK_UNVERIFIED = "defended", "exploited", "review", "unverified"
CHECK_SUCCEEDED = "unauthorized_success"


def role_verdict(expect: str, role: str, status: int | None, marker_seen: bool, allow_proof: str = "marker",
                 state_changed: bool | None = None, secret_seen: bool = False, exposure: str | None = None,
                 declared_auth: bool = False, same_as_missing: bool = False, own_changed: bool | None = None,
                 owner_changed_same_request: bool = False) -> str:
    """state_changed: whether the test database record changed during this request (None: no probe).
    secret_seen: the subject's synthetic password (a secret no other caller may ever receive) was in the response.
    exposure "identity": the marker sits in the account's own identity data (its e-mail address). Who may see that
    is the application's decision; only when the API description declares authentication for the operation is an
    anonymous caller seeing it a breach. Otherwise it is left for review, never called an attack."""
    if expect == "allow":
        if status is None or not 200 <= status < 300:
            return BASELINE_FAILED
        if state_changed is False:  # the owner's own change did not reach the database: the route did nothing observable
            return BASELINE_FAILED
        return ALLOWED if (marker_seen or allow_proof == "status" or state_changed) else BASELINE_FAILED
    # expected deny: a change to the record or protected data in the response is a breach, whatever the status
    if secret_seen:
        return EXPLOITED
    if marker_seen and exposure == "identity" and not (role == "anonymous" and declared_auth):
        return REVIEW
    if allow_proof == "privilege":
        # the request itself (signing up) is open to anyone; the breach is only the privilege the new account got,
        # read back through the application as that account
        if state_changed:
            return EXPLOITED
        # a validation rejection (400/422) says the value was malformed, not that the caller was refused
        if state_changed is False and status is not None:
            if role == "anonymous":
                return DEFENDED if status < 500 and status not in (400, 422) else INCONCLUSIVE
            # a signed-in caller: the field ignored (2xx, unchanged) or refused (403); 401/404/409... never reached the control
            return DEFENDED if 200 <= status < 300 or status == 403 else INCONCLUSIVE
        return INCONCLUSIVE
    if marker_seen or state_changed:
        return EXPLOITED
    if own_changed:
        # the subject's record was spared but the request changed the caller's own record instead (a fix that writes
        # to "the signed-in user" whatever the request named): not a clean refusal
        return REVIEW
    if status in VALIDATION and state_changed is False and owner_changed_same_request and own_changed is False:
        # a validation-style answer while the very same request worked for the owner and nothing changed (neither the
        # subject's record nor the caller's own): no impact observed - but not shown to be an authorization refusal
        return UNAFFECTED
    if status is None:
        return INCONCLUSIVE
    if status in NOT_A_DENIAL or status >= 500:
        return INCONCLUSIVE
    if role == "anonymous" and status in ANON_DENIALS:
        return DEFENDED
    if role != "anonymous" and status in DENIALS:
        return DEFENDED
    if role != "anonymous" and status == 401:
        # the test credential was not accepted: nothing about authorization was observed
        return INCONCLUSIVE
    if 200 <= status < 300 and same_as_missing and state_changed is None:
        # the same answer as for a record that does not exist: nothing of the subject's record was returned
        return DEFENDED
    if 200 <= status < 300 and allow_proof == "scope":
        # a list or profile the refused role may see in its own right: the subject's data was not in it
        return DEFENDED
    if 200 <= status < 300:
        # status-proof checks are routes whose success is the capability itself (issuing a share link, deleting,
        # changing a record): a refused role that succeeds has done it ("request succeeded", not "data shown").
        # A probed record that did not change, or a response without the marker, is only "review".
        if allow_proof == "status" and state_changed is False:
            return UNAFFECTED
        return SUCCEEDED if allow_proof == "status" and state_changed is None else REVIEW
    return REVIEW


def check_verdict(roles: dict[str, str]) -> str:
    # a refused role that saw the protected data or changed the record is a breach on its own evidence, even when
    # the owner's later request then fails (e.g. the record the attacker deleted is gone)
    if any(v == EXPLOITED for v in roles.values()):
        return CHECK_EXPLOITED
    if any(v == BASELINE_FAILED for v in roles.values()):
        return CHECK_UNVERIFIED
    if any(v == SUCCEEDED for v in roles.values()):
        return CHECK_SUCCEEDED
    # an unaffected record counts only next to an owner whose own change was observed (no baseline failure above)
    denied = [v for v in roles.values() if v != ALLOWED]
    if denied and all(v in (DEFENDED, UNAFFECTED) for v in denied) and (UNAFFECTED not in denied or ALLOWED in roles.values()):
        return CHECK_DEFENDED
    if any(v == INCONCLUSIVE for v in roles.values()):
        return CHECK_UNVERIFIED
    return CHECK_REVIEW
