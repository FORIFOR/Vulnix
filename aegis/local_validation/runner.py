"""Run an approved runtime-verification plan against a loopback target. Standard library only, so it runs inside
the isolated machine next to the application. Usage:

    python3 -m aegis.local_validation.runner plan.json                 # shows the plan and its SHA-256
    python3 -m aegis.local_validation.runner plan.json --approve <sha>  # runs it, prints the evidence JSON
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import socket
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

from urllib.parse import urlsplit

from . import assertions, attest
from .autoplan import _token
from .plan import PlanError, digest, validate

MAX_BODY = 2 * 1024 * 1024


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # a redirect is an observation, never followed (it could leave loopback)
        return None


def _opener():
    # no proxies: environment proxy variables must not route test traffic anywhere else
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())


def _request(opener, target: str, check: dict, token: str | None, timeout: float) -> tuple[int | None, bytes, float]:
    path = check["path"]
    for k, v in check["params"].items():
        path = path.replace("{" + k + "}", v)
    data = json.dumps(check["body"]).encode() if check["body"] is not None else None
    req = urllib.request.Request(target + path, data=data, method=check["method"])
    req.add_header("Accept", "application/json")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    started = time.monotonic()
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, resp.read(MAX_BODY), time.monotonic() - started
    except urllib.error.HTTPError as e:
        try:
            body = e.read(MAX_BODY)
        except Exception:
            body = b""
        finally:
            e.close()
        return e.code, body, time.monotonic() - started
    except (urllib.error.URLError, socket.timeout, ConnectionError, OSError):
        return None, b"", time.monotonic() - started


def _resolve(params: dict, refs: dict, allowed: str = r"[A-Za-z0-9_.:-]{1,128}") -> dict | None:
    """Fixed values as they are; "seed:<name>" from this run's synthetic records. None when a record is missing."""
    out = {}
    for k, v in params.items():
        if v.startswith("seed:"):
            r = refs.get(v[5:])
            if not isinstance(r, str) or not re.fullmatch(allowed, r):
                return None
            v = r
        out[k] = v
    return out


def _resolve_body(body, refs: dict):
    """String values "seed:<name>" in a request body (unique e-mail addresses, user names) from this run's seed.
    False when one is missing."""
    if body is None:
        return None
    missing = []

    def walk(v):
        if isinstance(v, str) and v.startswith("seed:"):
            r = refs.get(v[5:])
            if not isinstance(r, str):
                missing.append(v)
            return r
        if isinstance(v, dict):
            return {k: walk(x) for k, x in v.items()}
        if isinstance(v, list):
            return [walk(x) for x in v]
        return v
    out = walk(body)
    return False if missing else out


def _find(obj, field: str, depth: int = 0):
    if isinstance(obj, dict):
        if field in obj:
            return True, obj[field]
        for v in obj.values():
            if depth < 3:
                hit = _find(v, field, depth + 1)
                if hit[0]:
                    return hit
    return False, None


def _login(opener, state: dict, timeout: float, target: str) -> tuple[str | None, int | None]:
    """Log in with the synthetic credentials: (token or None, status); status None when the app was unreachable."""
    from urllib.parse import urlencode
    form = state.get("form")
    data = urlencode(state["fields"]).encode() if form else json.dumps(state["fields"]).encode()
    req = urllib.request.Request(target + state["login"], data=data, method="POST")
    req.add_header("Content-Type", "application/x-www-form-urlencoded" if form else "application/json")
    req.add_header("Accept", "application/json")
    try:
        with opener.open(req, timeout=timeout) as r:
            status, body = r.status, r.read(MAX_BODY)
    except urllib.error.HTTPError as e:
        try:
            status, body = e.code, e.read(MAX_BODY)
        finally:
            e.close()
    except (urllib.error.URLError, socket.timeout, OSError):
        return None, None
    try:
        token = _token(json.loads(body)) if 200 <= status < 300 else None
    except ValueError:
        token = None
    return token, status


def _privilege_field(opener, state: dict, timeout: float, target: str) -> tuple[bool, object]:
    """(found, value) of the account's privilege field, read back as the account itself."""
    token, _ = _login(opener, state, timeout, target)
    if not token:
        return False, None
    st, me, _ = _request(opener, target, {"path": state["me"], "params": {}, "body": None, "method": "GET"}, token, timeout)
    try:
        return _find(json.loads(me), state["field"]) if st and 200 <= st < 300 else (False, None)
    except ValueError:
        return False, None


def _login_probe(opener, state: dict, timeout: float, target: str) -> str:
    """Log in with the synthetic credentials: "token" when the application issued one (a 200 with an error message is
    not a login), else "refused:<status>". With "me"/"field": "granted" / "not-granted" for the account's privilege,
    "unreadable" when the field could not be read."""
    if "field" not in state:
        token, status = _login(opener, state, timeout, target)
        if status is None:
            return "unreachable"
        return "token" if token else f"refused:{status}"
    found, value = _privilege_field(opener, state, timeout, target)
    if not found:
        return "unreadable"
    if "value" in state:  # a named role (e.g. "Employee"): granted when the account now holds exactly that role
        if isinstance(value, (str, int, bool)) and str(value).lower() == state["value"].lower():
            return "granted"
        return _privilege(value)  # another value: known basic roles are not granted; anything else unreadable
    return _privilege(value)


ADMIN_WORD = re.compile(r"(?i)^(?:super_?)?admin(?:istrator)?$|^superuser$|^owner$|^root$|^staff$")
NO_PRIVILEGE = re.compile(r"(?i)^(?:false|0|no|none|user|member|viewer|guest|basic|standard|customer)?$")


def _privilege(value) -> str:
    """Only values known to mean "no privilege" are not granted; anything unrecognised is unreadable, never safe."""
    if isinstance(value, bool):
        return "granted" if value else "not-granted"
    if value is None:
        return "not-granted"
    if isinstance(value, int):
        return "granted" if value == 1 else "not-granted" if value == 0 else "unreadable"
    if isinstance(value, str):
        v = value.strip()
        if v.lower() in ("true", "1", "yes") or ADMIN_WORD.match(v):
            return "granted"
        return "not-granted" if NO_PRIVILEGE.match(v) else "unreadable"
    if isinstance(value, list):
        if any(isinstance(x, str) and ADMIN_WORD.match(x.strip()) for x in value):
            return "granted"
        return "not-granted" if all(isinstance(x, str) and NO_PRIVILEGE.match(x.strip()) for x in value) else "unreadable"
    return "unreadable"


def _probe(opener, state: dict | None, timeout: float, target: str = "", tokens: dict | None = None) -> str | None:
    """Digest of the test-database record the check may change (status + body), or None without a probe."""
    if not state:
        return None
    if "login" in state:
        return _login_probe(opener, state, timeout, target)
    if "path" in state:  # read back through the application, as the given role (already resolved)
        token = (tokens or {}).get(state["as"])
        status, body, _ = _request(opener, target, {"path": state["path"], "params": state["params"], "body": None, "method": "GET"}, token, timeout)
        if status is None:
            return "unreachable"
        watch = state.get("watch")
        return f"{status}|{bool(watch) and watch.encode() in body}"
    req = urllib.request.Request(state["probe"], method="GET")
    if state.get("probe_auth") == "emulator-owner":
        req.add_header("Authorization", "Bearer owner")  # the Firestore emulator's own admin access, not a credential
    try:
        with opener.open(req, timeout=timeout) as r:
            body, status = r.read(MAX_BODY), r.status
    except urllib.error.HTTPError as e:
        try:
            body, status = e.read(MAX_BODY), e.code
        finally:
            e.close()
    except (urllib.error.URLError, socket.timeout, OSError):
        return "unreachable"
    return hashlib.sha256(str(status).encode() + b"\0" + body).hexdigest()


def run(plan: dict, env: dict[str, str], timeout: float = 15.0, attestation: dict | None = None, bindings: dict | None = None,
        stop_file: str | None = None, refs: dict | None = None, reset=None) -> dict:
    """reset: returns True after putting the test database back to the state right after seeding (a snapshot); called
    before every caller of a change, so each starts from the same state and one caller's change cannot affect another."""
    opener = _opener()
    stopped = lambda: bool(stop_file) and os.path.exists(stop_file)
    tokens = {r: (env.get(s["token_env"]) if s else None) for r, s in plan["roles"].items()}
    missing = sorted(r for r, s in plan["roles"].items() if s and not tokens[r])
    isolated = bool(attestation and attestation.get("ok"))

    def one(planned: dict) -> dict:
        roles = {}
        params = _resolve(planned["params"], refs or {})
        state = planned.get("state")
        sparams = _resolve(state["params"], refs or {}) if state and "path" in state else \
            _resolve(state["fields"], refs or {}, r"[A-Za-z0-9_.:@+-]{1,200}") if state and "login" in state else {}
        if params is None or sparams is None:
            # the synthetic record this check needs could not be created in this run: recorded, never skipped silently
            return ({"id": planned["id"], "kind": planned["kind"], "method": planned["method"], "path": planned["path"],
                            "source": planned["source"], "verdict": assertions.CHECK_UNVERIFIED, "roles": {},
                            "note": "the synthetic record for this check could not be prepared"})
        body = _resolve_body(planned.get("body"), refs or {})
        if body is False:
            return ({"id": planned["id"], "kind": planned["kind"], "method": planned["method"], "path": planned["path"],
                            "source": planned["source"], "verdict": assertions.CHECK_UNVERIFIED, "roles": {},
                            "note": "the synthetic values for this request could not be prepared"})
        check = {**planned, "body": body, "params": params,
                 "state": {**state, "params": sparams} if state and "path" in state else {**state, "fields": sparams} if state and "login" in state else state}
        privilege = planned["allow_proof"] == "privilege"
        # reads: the allowed baseline first (it proves the synthetic record is there and reachable);
        # changes (delete, update): the refused roles first, so the owner's own change cannot hide them
        reads = check["method"] in ("GET", "HEAD")
        order = sorted(check["expect"].items(), key=lambda kv: (kv[1] != "allow") if reads else (kv[1] == "allow"))
        base_check = check
        start_value = None  # a privilege check: the field's value before anyone called, to undo an earlier caller's change
        if privilege and isinstance(check.get("state"), dict) and "field" in check["state"]:
            found, v = _privilege_field(opener, check["state"], timeout, plan["target"])
            start_value = v if found and isinstance(v, (str, int, bool)) else None
        for role, expect in order:
            if stopped():
                raise SystemExit("stopped")
            # each caller writes its own variant of the marker: an earlier caller's write can neither hide nor fake
            # a later caller's (the owner's own update stays observable after an attacker's)
            watch = (base_check.get("state") or {}).get("watch") if isinstance(base_check.get("state"), dict) else None
            if watch and base_check.get("body") is not None:
                own = watch + "R" + hashlib.sha256(role.encode()).hexdigest()[:4]
                check = {**base_check, "body": json.loads(json.dumps(base_check["body"]).replace(watch, own)),
                         "state": {**base_check["state"], "watch": own}}
            else:
                check = base_check
            if role in missing:
                roles[role] = {"expect": expect, "status": None, "marker_seen": False, "verdict": assertions.INCONCLUSIVE, "note": "test credential not provided"}
                continue
            # a privilege check's account does not exist before the request: only the state after it is read
            was_reset = None
            if reset is not None and not reads:
                try:
                    was_reset = bool(reset())
                except Exception:  # noqa: BLE001 - a failed reset is recorded, the request is not made
                    was_reset = False
                if not was_reset:
                    roles[role] = {"expect": expect, "status": None, "marker_seen": False, "reset": False,
                                   "verdict": assertions.INCONCLUSIVE if expect == "deny" else assertions.BASELINE_FAILED,
                                   "note": "the test database could not be put back to its starting state"}
                    continue
            before = _probe(opener, check.get("state"), timeout, plan["target"], tokens)
            restored = False
            field = (check.get("state") or {}).get("field") if privilege else None
            if privilege and expect == "allow" and before == "granted" and start_value is not None \
                    and isinstance(check.get("body"), dict) and field in check["body"]:
                # an earlier (refused) caller's change left the privilege granted: the allowed caller first sets it
                # back to the starting value through the same operation, so its own change is observable again;
                # if that does not work the probe still reads "granted" and nothing is concluded
                _request(opener, plan["target"], {**check, "body": {**check["body"], field: start_value}}, tokens.get(role), timeout)
                before, restored = _probe(opener, check.get("state"), timeout, plan["target"], tokens), True
            # the caller's own record of the same kind (e.g. its own profile), read as the caller before and after:
            # a request that spares the subject but rewrites the caller's own record is not a clean refusal
            st0 = check.get("state") if isinstance(check.get("state"), dict) else {}
            self_state = ({**st0, "as": role} if not reads and expect == "deny" and role != "anonymous" and tokens.get(role)
                          and "path" in st0 and "{" not in st0["path"] and not st0.get("params") and st0.get("watch")
                          and st0.get("as") != role else None)  # only a caller-relative route ("my profile") with a marker
            own_before = _probe(opener, self_state, timeout, plan["target"], tokens) if self_state else None
            status, body, seconds = _request(opener, plan["target"], check, tokens.get(role), timeout)
            after = _probe(opener, check.get("state"), timeout, plan["target"], tokens)
            own_after = _probe(opener, self_state, timeout, plan["target"], tokens) if self_state else None
            own_changed = None
            if self_state and isinstance(own_before, str) and isinstance(own_after, str) and own_before[:1] == "2" and own_after[:1] == "2":
                own_changed = own_before != own_after
            if privilege:
                # the account may not exist yet (sign-up: "unreadable" before); one that already held the privilege
                # proves nothing
                probe_failed = after in ("unreadable", "unreachable") or before == "granted" or before == "unreachable"
                changed = None if probe_failed else after == "granted"
            elif check.get("state") and "login" in check["state"]:
                # a takeover is only the new password starting to log in; a rate limit, lock-out or error observes nothing
                bad = lambda x: x is None or x == "unreachable" or x in ("refused:423", "refused:429") or x.startswith("refused:5")
                probe_failed = bad(before) or bad(after)
                changed = None if probe_failed else (after == "token" and before != "token")
            else:
                probe_failed = before is not None and "unreachable" in (before, after)
                st = check.get("state") or {}
                if not probe_failed and isinstance(st, dict) and "path" in st:
                    # the record must have been read before; after the request too, unless it was a delete
                    ok = lambda x: isinstance(x, str) and x[:1] == "2"
                    probe_failed = not ok(before) or (check["method"] != "DELETE" and not ok(after))
                changed = None if before is None or probe_failed else before != after
            seen = bool(check["marker"]) and check["marker"].encode() in body
            secret = bool(check.get("secret")) and expect == "deny" and check["secret"].encode() in body
            # a refused caller's success that is byte-for-byte what it gets for a record that does not exist shows
            # nothing of the subject's record (an "empty list for unknown ids" design), measured, not assumed
            # only when the subject's own reply differs from it (otherwise the record shows nothing to leak either)
            missing_same, ghost_sha = None, None
            own = next((v.get("body_sha256") for v in roles.values() if v.get("expect") == "allow" and v.get("verdict") == assertions.ALLOWED), None)
            if expect == "deny" and reads and check["method"] == "GET" and check["params"] and status is not None and 200 <= status < 300 \
                    and not seen and not secret and own:
                ghost = {**check, "params": {k: "vx0missing0" + hashlib.sha256(k.encode()).hexdigest()[:8] for k in check["params"]}}
                gs, gbody, _ = _request(opener, plan["target"], ghost, tokens.get(role), timeout)
                ghost_sha = hashlib.sha256(gbody).hexdigest()
                missing_same = gs == status and gbody == body and ghost_sha != own
            roles[role] = {"expect": expect, "status": status, "marker_seen": seen, "secret_seen": secret, "state_changed": changed, "bytes": len(body),
                           **({"same_as_missing": missing_same, "missing_sha256": ghost_sha} if missing_same is not None else {}),
                           "body_sha256": hashlib.sha256(body).hexdigest(), "seconds": round(seconds, 3),
                           **({"restored_before": True} if restored else {}), **({"reset": True} if was_reset else {}),
                           **({"own_changed": own_changed} if own_changed is not None else {}),
                           # a change whose effect on the test database could not be read proves nothing either way
                           "verdict": (assertions.BASELINE_FAILED if expect == "allow" else assertions.INCONCLUSIVE) if probe_failed and not (seen or secret)
                           else assertions.role_verdict(expect, role, status, seen, check["allow_proof"], changed, secret,
                                                        check.get("exposure"), check.get("declared_auth", False), bool(missing_same),
                                                        own_changed)}
        # refused callers go first, so whether the owner's identical request worked is only known now
        if any(v["expect"] == "allow" and v["verdict"] == assertions.ALLOWED and v.get("state_changed") is True for v in roles.values()):
            for role, v in roles.items():
                if v["expect"] == "deny" and v["verdict"] == assertions.REVIEW:
                    v["verdict"] = assertions.role_verdict("deny", role, v["status"], v["marker_seen"], check["allow_proof"],
                                                           v["state_changed"], v.get("secret_seen", False), check.get("exposure"),
                                                           check.get("declared_auth", False), bool(v.get("same_as_missing")),
                                                           v.get("own_changed"), True)
        verdict = assertions.check_verdict({r: v["verdict"] for r, v in roles.items()})
        # a defence can only be confirmed in an environment confirmed as isolated
        if verdict == assertions.CHECK_DEFENDED and not isolated:
            verdict = assertions.CHECK_UNVERIFIED
        return ({"id": check["id"], "kind": check["kind"], "method": check["method"], "path": check["path"], "source": check["source"],
                        "verdict": verdict, "roles": roles})

    # reads that change nothing are independent of each other: run them side by side; every changing check runs
    # afterwards, one at a time, in the plan order (a change must never race another check)
    checks = plan["checks"]
    parallel = [i for i, c in enumerate(checks) if not c.get("disposable") and c["method"] in ("GET", "HEAD") and not c.get("state")]
    done: dict[int, dict] = {}
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=8) as pool:
        for i, r in zip(parallel, pool.map(lambda i: one(checks[i]), parallel)):
            done[i] = r
    for i, c in enumerate(checks):
        if i not in done:
            done[i] = one(c)
    results = [done[i] for i in range(len(checks))]
    summary = {}
    for r in results:
        summary[r["verdict"]] = summary.get(r["verdict"], 0) + 1
    report = {"kind": "vulnix.runtime_a2b.v1", "state_reset": "snapshot" if reset is not None else "none", "plan_sha256": digest(plan), "target": plan["target"], "environment": plan["environment"],
              "attestation": attestation or {"ok": False, "reason": "not checked"},
              "bindings": {**(bindings or {}), "plan_sha256": digest(plan),
                           "attestation_sha256": hashlib.sha256(json.dumps(attestation or {}, sort_keys=True).encode()).hexdigest()},
              "finished_at": datetime.now(timezone.utc).isoformat(), "summary": summary, "results": results,
              "note": "Synthetic data in an isolated copy. Response bodies are not stored; only status, size, digest and whether the synthetic marker appeared."}
    report["report_sha256"] = hashlib.sha256(json.dumps(report, sort_keys=True).encode()).hexdigest()
    return report


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("plan")
    ap.add_argument("--approve", help="SHA-256 of the displayed plan")
    ap.add_argument("--out", help="write the evidence JSON here")
    ap.add_argument("--source", help="application source folder: its Python files are hashed into the evidence")
    ap.add_argument("--source-prefix", default="", help="path prefix of that folder as the browser sees it (e.g. app/)")
    ap.add_argument("--seed", help="synthetic data description file, hashed into the evidence")
    ap.add_argument("--stop-file", help="stop before the next request as soon as this file exists")
    ap.add_argument("--running-source", help="file holding the source digest the running application was started from")
    ap.add_argument("--reset-dyn", help="the environment's prepared folder: the test database is put back to its seeded "
                    "snapshot before every caller of a change")
    args = ap.parse_args(argv)
    try:
        with open(args.plan, encoding="utf-8") as f:
            plan = validate(json.load(f))
    except (OSError, json.JSONDecodeError, PlanError) as e:
        ap.error(f"invalid plan: {e}")
    sha = digest(plan)
    if not args.approve:
        print(json.dumps({"plan": plan, "plan_sha256": sha}, ensure_ascii=False, indent=2))
        return
    if args.approve != sha:
        ap.error("approval does not match this plan")
    target = urlsplit(plan["target"])
    port = target.port or (443 if target.scheme == "https" else 80)
    source = attest.source_manifest(args.source, args.source_prefix) if args.source else None
    attestation = {"egress": attest.egress_blocked(), "application": attest.app_environment(port)}
    # the code on disk must be the code the running application was started from
    loaded = None
    if args.running_source:
        try:
            loaded = open(args.running_source).read().strip()
        except OSError:
            loaded = None
    attestation["code_loaded"] = {"ok": bool(source and loaded == source["sha256"]),
                                  "reason": None if source and loaded == source["sha256"] else "the running application may have been started from other code"}
    attestation["ok"] = attestation["egress"]["ok"] and attestation["application"]["ok"] and attestation["code_loaded"]["ok"]
    bindings = {"source": source, "seed_sha256": attest.file_sha256(args.seed)}
    refs = {}
    if args.seed:
        try:
            with open(args.seed, encoding="utf-8") as f:
                loaded_seed = json.load(f)
            refs = loaded_seed.get("refs", {}) if isinstance(loaded_seed, dict) and isinstance(loaded_seed.get("refs"), dict) else {}
        except (OSError, ValueError):
            refs = {}
    try:
        reset = None
        if args.reset_dyn:
            from pathlib import Path

            from . import vmprep
            # only with the snapshot taken right after this run's seeding; otherwise recorded as "none" in the report
            if vmprep.snapshots_supported(vmprep.load_app(Path(args.reset_dyn))) and (Path(args.reset_dyn) / "db-seeded.snapshot").exists():
                reset = lambda: vmprep.reset(args.reset_dyn)  # noqa: E731
        report = run(plan, dict(os.environ), attestation=attestation, bindings=bindings, stop_file=args.stop_file, refs=refs, reset=reset)
    except SystemExit:
        print(json.dumps({"kind": "vulnix.runtime_a2b.v1", "stopped": True}))
        sys.exit(3)
    text = json.dumps(report, ensure_ascii=False, indent=2)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(text)
    print(text)
    if report["summary"].get("exploited"):
        sys.exit(2)


if __name__ == "__main__":
    main()
