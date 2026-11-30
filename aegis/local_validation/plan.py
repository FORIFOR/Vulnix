"""Validated runtime-verification plans (A2B: authentication, object ownership, tenant isolation, admin functions)."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from urllib.parse import urlsplit

ROLES = ("subject", "same_org", "other_org", "admin", "member", "anonymous")
KINDS = ("authentication", "object_ownership", "tenant_isolation", "function_level", "information_exposure")
EXPECT = ("allow", "deny")
METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE")
MARKER = re.compile(r"^VULNIX-SYN-[A-Za-z0-9]{8,40}$")
PARAM = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")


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
        if any(not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", str(v)) for v in params.values()):
            raise PlanError(f"check {cid}: parameter values must be simple identifiers")
        marker = c.get("marker")
        if marker is not None and not MARKER.match(str(marker)):
            raise PlanError(f"check {cid}: marker must be a synthetic VULNIX-SYN-* value")
        expect = c.get("expect") or {}
        if not expect or any(r not in norm_roles or e not in EXPECT for r, e in expect.items()):
            raise PlanError(f"check {cid}: expect maps known roles to allow/deny")
        # a denial proves nothing unless a legitimate caller succeeds on the same request
        if "allow" not in expect.values() or "deny" not in expect.values():
            raise PlanError(f"check {cid}: needs at least one allowed and one refused role")
        allow_proof = c.get("allow_proof", "marker")
        if allow_proof not in ("marker", "status"):
            raise PlanError(f"check {cid}: allow_proof is marker or status")
        if marker is None and allow_proof == "marker" and "allow" in expect.values():
            raise PlanError(f"check {cid}: an allowed baseline needs a marker (or allow_proof: status) to prove the route works")
        if method != "GET" and method != "HEAD" and not c.get("disposable"):
            raise PlanError(f"check {cid}: changing requests run only on disposable synthetic records")
        state = c.get("state")
        if state is not None:
            if not isinstance(state, dict):
                raise PlanError(f"check {cid}: state must be an object")
            _loopback_url(str(state.get("probe", "")))
            if state.get("probe_auth") not in (None, "emulator-owner"):
                raise PlanError(f"check {cid}: probe_auth is emulator-owner or absent")
        if method not in ("GET", "HEAD") and state is None:
            raise PlanError(f"check {cid}: a changing request needs a state probe of the test database")
        body = c.get("body")
        if body is not None and not isinstance(body, dict):
            raise PlanError(f"check {cid}: body must be a JSON object")
        out.append({"id": cid, "kind": kind, "method": method, "path": path, "params": {k: str(v) for k, v in params.items()},
                    "state": state, "marker": marker, "allow_proof": allow_proof, "expect": dict(expect), "body": body, "disposable": bool(c.get("disposable")),
                    "source": c.get("source") if isinstance(c.get("source"), dict) else None})
    return {"version": 1, "title": str(raw.get("title", ""))[:200], "target": target, "roles": norm_roles, "checks": out,
            "environment": str(raw.get("environment", ""))[:200]}
