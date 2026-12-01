"""Validated runtime-verification plans (A2B: authentication, object ownership, tenant isolation, admin functions)."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from urllib.parse import urlsplit

ROLES = ("subject", "same_org", "other_org", "admin", "member", "anonymous")
KINDS = ("authentication", "object_ownership", "tenant_isolation", "function_level", "information_exposure",
         "account_takeover", "privilege_escalation")
FIELD = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,40}$")
EXPECT = ("allow", "deny")
METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE")
MARKER = re.compile(r"^VULNIX-SYN-[A-Za-z0-9]{8,40}$")
PARAM = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")
# a parameter is a fixed synthetic identifier, or "seed:<name>": the id of a synthetic record created for this run
# through the application's own API (resolved from the seed file, whose digest is bound into the evidence)
VALUE = re.compile(r"(?:seed:[A-Za-z0-9_.-]{1,120}|[A-Za-z0-9_.:-]{1,128})")


class PlanError(ValueError):
    pass


def _loopback(url: str) -> str:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or parts.username or parts.password or parts.query or parts.fragment:
        raise PlanError("target must be a plain http(s) origin")
    host = parts.hostname or ""
    try:
        if not ipaddress.ip_address(host).is_loopback:
            raise PlanError("target must be a loopback address")
    except ValueError:
        if host != "localhost":
            raise PlanError("target must be a loopback address") from None
    if parts.path not in ("", "/"):
        raise PlanError("target is an origin without a path")
    return f"{parts.scheme}://{parts.netloc}"


def _loopback_url(url: str) -> str:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or parts.username or parts.password:
        raise PlanError("probe must be a plain http(s) URL")
    host = parts.hostname or ""
    try:
        ok = ipaddress.ip_address(host).is_loopback
    except ValueError:
        ok = host == "localhost"
    if not ok:
        raise PlanError("probe must be a loopback URL (the test database emulator)")
    return url


def canonical(plan: dict) -> bytes:
    return json.dumps(plan, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()


def digest(plan: dict) -> str:
    return hashlib.sha256(canonical(plan)).hexdigest()


def validate(raw: dict) -> dict:
    """Return a normalised plan or raise PlanError. Rejects anything that is not a loopback, synthetic-data test."""
    if not isinstance(raw, dict) or raw.get("version") != 1:
        raise PlanError("unsupported plan version")
    target = _loopback(str(raw.get("target", "")))
    roles = raw.get("roles")
    if not isinstance(roles, dict) or not roles:
        raise PlanError("roles are required")
    norm_roles = {}
    for role, spec in roles.items():
        if role not in ROLES:
            raise PlanError(f"unknown role {role}")
        if role == "anonymous":
            norm_roles[role] = None
            continue
        env = (spec or {}).get("token_env") if isinstance(spec, dict) else None
        if not isinstance(env, str) or not re.fullmatch(r"VULNIX_TEST_TOKEN_[A-Z0-9_]{1,40}", env):
            raise PlanError(f"role {role} needs token_env named VULNIX_TEST_TOKEN_*")
        norm_roles[role] = {"token_env": env}
    checks = raw.get("checks")
    if not isinstance(checks, list) or not 1 <= len(checks) <= 200:
        raise PlanError("1-200 checks are required")
    seen = set()
    out = []
    for c in checks:
        if not isinstance(c, dict):
            raise PlanError("check must be an object")
        cid = str(c.get("id", ""))
        if not cid or cid in seen or len(cid) > 200:
            raise PlanError("check ids must be unique")
        seen.add(cid)
        kind, method, path = c.get("kind"), str(c.get("method", "")).upper(), str(c.get("path", ""))
        if kind not in KINDS or method not in METHODS or not path.startswith("/") or "://" in path or ".." in path:
            raise PlanError(f"check {cid}: bad kind, method or path")
        params = c.get("params") or {}
        if set(PARAM.findall(path)) != set(params):
            raise PlanError(f"check {cid}: every path parameter needs a synthetic value")
        if any(not VALUE.fullmatch(str(v)) for v in params.values()):
            raise PlanError(f"check {cid}: parameter values must be simple identifiers")
        marker = c.get("marker")
        if marker is not None and not MARKER.match(str(marker)):
            raise PlanError(f"check {cid}: marker must be a synthetic VULNIX-SYN-* value")
        expect = c.get("expect") or {}
        if not expect or any(r not in norm_roles or e not in EXPECT for r, e in expect.items()):
            raise PlanError(f"check {cid}: expect maps known roles to allow/deny")
        allow_proof = c.get("allow_proof", "marker")
        # a denial proves nothing unless a legitimate caller succeeds on the same request. A privilege check has no
        # allowed caller: its baseline is that the privilege field is readable at all (unreadable = inconclusive)
        if "deny" not in expect.values() or ("allow" not in expect.values() and allow_proof != "privilege"):
            raise PlanError(f"check {cid}: needs at least one allowed and one refused role")
        # scope: a list/profile route open to every caller in its own right; only the subject's data must stay out
        if allow_proof not in ("marker", "status", "scope", "privilege"):
            raise PlanError(f"check {cid}: allow_proof is marker, status, scope or privilege")
        secret = c.get("secret")
        if secret is not None and not MARKER.match(str(secret)):
            raise PlanError(f"check {cid}: secret must be a synthetic VULNIX-SYN-* value")
        exposure = c.get("exposure")
        if exposure not in (None, "identity"):
            raise PlanError(f"check {cid}: exposure is identity or absent")
        if allow_proof == "scope" and (marker is None or method != "GET"):
            raise PlanError(f"check {cid}: a scope check is a GET with a marker")
        if marker is None and allow_proof == "marker" and "allow" in expect.values():
            raise PlanError(f"check {cid}: an allowed baseline needs a marker (or allow_proof: status) to prove the route works")
        if method != "GET" and method != "HEAD" and not c.get("disposable"):
            raise PlanError(f"check {cid}: changing requests run only on disposable synthetic records")
        state = c.get("state")
        if state is not None:
            if not isinstance(state, dict):
                raise PlanError(f"check {cid}: state must be an object")
            if "path" in state:
                # read the record back through the application itself, as a role of this plan, on the same target
                sp, spp = str(state.get("path", "")), state.get("params") or {}
                if not sp.startswith("/") or "://" in sp or ".." in sp or set(PARAM.findall(sp)) != set(spp) \
                        or any(not VALUE.fullmatch(str(v)) for v in spp.values()) or state.get("as") not in norm_roles \
                        or state.get("as") == "anonymous" or set(state) - {"path", "params", "as", "watch"} \
                        or (state.get("watch") is not None and not MARKER.match(str(state["watch"]))):
                    raise PlanError(f"check {cid}: state reads a target path as a plan role")
                # what counts as a change: the status (deleted or not) and, for updates, whether the written marker is
                # there; never the whole body (timestamps and counters change on every read)
                state = {"path": sp, "params": {k: str(v) for k, v in spp.items()}, "as": state["as"], "watch": state.get("watch")}
            elif "login" in state:
                # log in through the application's own login route with fixed synthetic credentials: did a password
                # change take effect ("token" or not); with "me"/"field", which privilege the account holds
                lp, me, fields = str(state.get("login", "")), state.get("me"), state.get("fields")
                bad = ("me" in state and me is None) or (not lp.startswith("/") or "://" in lp or ".." in lp or PARAM.search(lp) or not isinstance(fields, dict)
                       or not 1 <= len(fields) <= 6 or any(not FIELD.match(str(k)) or not VALUE.fullmatch(str(v)) for k, v in fields.items())
                       or set(state) - {"login", "fields", "form", "me", "field", "value"}
                       or ("value" in state and ("field" not in state or not VALUE.fullmatch(str(state["value"]))))
                       or (me is not None and (not str(me).startswith("/") or "://" in str(me) or ".." in str(me) or PARAM.search(str(me))))
                       or (("me" in state) != ("field" in state)) or ("field" in state and not FIELD.match(str(state["field"]))))
                if bad:
                    raise PlanError(f"check {cid}: state logs in through a target path with synthetic credentials")
                state = {"login": lp, "fields": {str(k): str(v) for k, v in fields.items()}, "form": bool(state.get("form")),
                         **({"me": str(me), "field": str(state["field"])} if me is not None else {}),
                         **({"value": str(state["value"])} if "value" in state else {})}
            else:
                if set(state) - {"probe", "probe_auth"}:
                    raise PlanError(f"check {cid}: unknown state fields")
                _loopback_url(str(state.get("probe", "")))
                if state.get("probe_auth") not in (None, "emulator-owner"):
                    raise PlanError(f"check {cid}: probe_auth is emulator-owner or absent")
                state = {"probe": str(state["probe"]), **({"probe_auth": state["probe_auth"]} if state.get("probe_auth") else {})}
        # judged on the normalised state: the privilege is really read back (login, who-am-I route, field)
        # a privilege check: only an administrator may be the allowed caller (granting the privilege legitimately)
        if allow_proof == "privilege" and (kind != "privilege_escalation" or any(e == "allow" and r != "admin" for r, e in expect.items()) or not isinstance(state, dict)
                                           or not {"login", "me", "field"} <= set(state)):
            raise PlanError(f"check {cid}: a privilege check reads the new account's privilege back and has no allowed role")
        if method not in ("GET", "HEAD") and state is None:
            raise PlanError(f"check {cid}: a changing request needs a state probe of the test database")
        body = c.get("body")
        if body is not None and (not isinstance(body, dict) or len(json.dumps(body)) > 20000):
            raise PlanError(f"check {cid}: body must be a JSON object")
        out.append({"id": cid, "kind": kind, "method": method, "path": path, "params": {k: str(v) for k, v in params.items()},
                    "state": state, "marker": marker, "allow_proof": allow_proof,
                    **({"secret": secret} if secret else {}), **({"exposure": exposure, "declared_auth": bool(c.get("declared_auth"))} if exposure else {}), "expect": dict(expect), "body": body, "disposable": bool(c.get("disposable")),
                    "source": c.get("source") if isinstance(c.get("source"), dict) else None})
    # operations the plan could not cover, kept in the plan (and its digest) so they are reported, never dropped
    unplanned = raw.get("unplanned") or []
    if not isinstance(unplanned, list) or len(unplanned) > 2000 or not all(isinstance(u, dict) for u in unplanned):
        raise PlanError("unplanned must be a list of up to 2000 objects")
    gaps = [{"method": str(u.get("method", ""))[:10], "path": str(u.get("path", ""))[:300], "reason": str(u.get("reason", ""))[:300]}
            for u in unplanned]
    plan = {"version": 1, "title": str(raw.get("title", ""))[:200], "target": target, "roles": norm_roles, "checks": out,
            "environment": str(raw.get("environment", ""))[:200]}
    if gaps:
        plan["unplanned"] = gaps
    return plan
