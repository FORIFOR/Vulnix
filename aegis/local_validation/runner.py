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


def _resolve(params: dict, refs: dict) -> dict | None:
    """Fixed values as they are; "seed:<name>" from this run's synthetic records. None when a record is missing."""
    out = {}
    for k, v in params.items():
        if v.startswith("seed:"):
            r = refs.get(v[5:])
            if not isinstance(r, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", r):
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


def _probe(opener, state: dict | None, timeout: float, target: str = "", tokens: dict | None = None) -> str | None:
    """Digest of the test-database record the check may change (status + body), or None without a probe."""
    if not state:
        return None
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
        stop_file: str | None = None, refs: dict | None = None) -> dict:
    opener = _opener()
    stopped = lambda: bool(stop_file) and os.path.exists(stop_file)
    tokens = {r: (env.get(s["token_env"]) if s else None) for r, s in plan["roles"].items()}
    missing = sorted(r for r, s in plan["roles"].items() if s and not tokens[r])
    results = []
    for planned in plan["checks"]:
        roles = {}
        params = _resolve(planned["params"], refs or {})
        state = planned.get("state")
        sparams = _resolve(state["params"], refs or {}) if state and "path" in state else {}
        if params is None or sparams is None:
            # the synthetic record this check needs could not be created in this run: recorded, never skipped silently
            results.append({"id": planned["id"], "kind": planned["kind"], "method": planned["method"], "path": planned["path"],
                            "source": planned["source"], "verdict": assertions.CHECK_UNVERIFIED, "roles": {},
                            "note": "the synthetic record for this check could not be prepared"})
            continue
        body = _resolve_body(planned.get("body"), refs or {})
        if body is False:
            results.append({"id": planned["id"], "kind": planned["kind"], "method": planned["method"], "path": planned["path"],
                            "source": planned["source"], "verdict": assertions.CHECK_UNVERIFIED, "roles": {},
                            "note": "the synthetic values for this request could not be prepared"})
            continue
        check = {**planned, "body": body, "params": params, "state": {**state, "params": sparams} if state and "path" in state else state}
        # reads: the allowed baseline first (it proves the synthetic record is there and reachable);
        # changes (delete, update): the refused roles first, so the owner's own change cannot hide them
        reads = check["method"] in ("GET", "HEAD")
        order = sorted(check["expect"].items(), key=lambda kv: (kv[1] != "allow") if reads else (kv[1] == "allow"))
        for role, expect in order:
            if stopped():
                raise SystemExit("stopped")
            if role in missing:
                roles[role] = {"expect": expect, "status": None, "marker_seen": False, "verdict": assertions.INCONCLUSIVE, "note": "test credential not provided"}
                continue
            before = _probe(opener, check.get("state"), timeout, plan["target"], tokens)
            status, body, seconds = _request(opener, plan["target"], check, tokens.get(role), timeout)
            after = _probe(opener, check.get("state"), timeout, plan["target"], tokens)
            probe_failed = before is not None and "unreachable" in (before, after)
            changed = None if before is None or probe_failed else before != after
            seen = bool(check["marker"]) and check["marker"].encode() in body
            roles[role] = {"expect": expect, "status": status, "marker_seen": seen, "state_changed": changed, "bytes": len(body),
                           "body_sha256": hashlib.sha256(body).hexdigest(), "seconds": round(seconds, 3),
                           # a change whose effect on the test database could not be read proves nothing either way
                           "verdict": (assertions.BASELINE_FAILED if expect == "allow" else assertions.INCONCLUSIVE) if probe_failed and not seen
                           else assertions.role_verdict(expect, role, status, seen, check["allow_proof"], changed)}
        verdict = assertions.check_verdict({r: v["verdict"] for r, v in roles.items()})
        isolated = bool(attestation and attestation.get("ok"))
        # a defence can only be confirmed in an environment confirmed as isolated
        if verdict == assertions.CHECK_DEFENDED and not isolated:
            verdict = assertions.CHECK_UNVERIFIED
        results.append({"id": check["id"], "kind": check["kind"], "method": check["method"], "path": check["path"], "source": check["source"],
                        "verdict": verdict, "roles": roles})
    summary = {}
    for r in results:
        summary[r["verdict"]] = summary.get(r["verdict"], 0) + 1
    report = {"kind": "vulnix.runtime_a2b.v1", "plan_sha256": digest(plan), "target": plan["target"], "environment": plan["environment"],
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
        report = run(plan, dict(os.environ), attestation=attestation, bindings=bindings, stop_file=args.stop_file, refs=refs)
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
