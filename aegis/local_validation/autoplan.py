"""Generate the verification plan, the test accounts and the synthetic records for an application, without
app-specific scripts. Standard library only; it runs inside the isolated machine next to the application and only
talks to loopback addresses (the application and its local emulators).

Sources, in order:
- the application's own API description (OpenAPI: FastAPI and many others serve it at /openapi.json);
- optional static hints from Vulnix's code analysis (which routes check the caller, which are administrative).

What it makes:
- test accounts: Firebase Auth emulator users, or the application's own sign-up and login endpoints;
- synthetic records: created through the application's own create endpoints as the "subject" account, with a
  VULNIX-SYN-* marker in their text fields; fresh records every run (update and delete consume them);
- the plan: stable across runs (record ids are "seed:<name>" references resolved per run), so one approved plan
  can be run again. Operations it cannot plan are listed in the plan with the reason, never dropped.

Usage (inside the isolated machine):
    python3 -m aegis.local_validation.autoplan --target http://127.0.0.1:8000 --out-dir ~/dyn \
        [--firebase-auth 127.0.0.1:9099 --project demo-x --admin-claims '{"admin": true}'] [--hints hints.json]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request

from .plan import PlanError, _loopback, validate

METHODS = ("get", "post", "put", "patch", "delete")
PARAM = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")
# administrative areas: a request from an ordinary account or without credentials must be refused there
ADMINISH = re.compile(r"/(?:admin|internal|ops|manage|management|dashboard|staff|superuser|backoffice)(?:/|$)", re.I)
SIGNUP = re.compile(r"/(?:register|signup|sign-up|sign_up)(?:/|$)|/users/?$", re.I)
LOGIN = re.compile(r"/(?:login|signin|sign-in|token)(?:/|$)|/access-token/?$", re.I)
TOKEN_KEYS = ("access_token", "token", "idToken", "id_token", "jwt")
ID_KEYS = ("id", "uuid", "_id", "pk", "key", "uid")
SAFE_ID = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
ROLE_ENV = {"subject": "VULNIX_TEST_TOKEN_SUBJECT", "other_org": "VULNIX_TEST_TOKEN_OTHER", "admin": "VULNIX_TEST_TOKEN_ADMIN"}


def marker(name: str) -> str:
    """Stable per resource, so the plan does not change between runs."""
    return "VULNIX-SYN-" + hashlib.sha256(name.encode()).hexdigest()[:16]


# --- the API description ---------------------------------------------------------------------------------------------

def _deref(spec: dict, schema, depth: int = 0) -> dict:
    if not isinstance(schema, dict) or depth > 12:
        return {}
    if "$ref" in schema:
        ref = str(schema["$ref"])
        if not ref.startswith("#/"):
            return {}
        node = spec
        for part in ref[2:].split("/"):
            node = node.get(part, {}) if isinstance(node, dict) else {}
        return _deref(spec, node, depth + 1)
    if "allOf" in schema:
        merged: dict = {"type": "object", "properties": {}, "required": []}
        for s in schema["allOf"]:
            d = _deref(spec, s, depth + 1)
            merged["properties"].update(d.get("properties", {}))
            merged["required"] += d.get("required", [])
        return merged
    for key in ("anyOf", "oneOf"):
        if key in schema:
            options = [_deref(spec, s, depth + 1) for s in schema[key]]
            options = [o for o in options if o.get("type") != "null"]
            return options[0] if options else {}
    return schema


def _body_schema(spec: dict, op: dict) -> tuple[dict | None, str | None]:
    content = ((op.get("requestBody") or {}).get("content") or {})
    for kind in ("application/json", "application/x-www-form-urlencoded", "multipart/form-data"):
        if kind in content:
            return _deref(spec, content[kind].get("schema")), kind
    return None, None


def operations(spec: dict) -> list[dict]:
    out = []
    default_security = bool(spec.get("security"))
    for path, item in sorted((spec.get("paths") or {}).items()):
        if not isinstance(item, dict) or not path.startswith("/"):
            continue
        for method in METHODS:
            op = item.get(method)
            if not isinstance(op, dict):
                continue
            body, ctype = _body_schema(spec, op)
            security = op.get("security", None)
            out.append({"method": method.upper(), "path": path, "params": PARAM.findall(path), "body": body, "content_type": ctype,
                        "secured": bool(security) if security is not None else default_security})
    return out


def synth(spec: dict, schema: dict, mark: str, depth: int = 0, name: str = "") -> object:
    """A synthetic value for a schema. The first free-text field carries the marker."""
    schema = _deref(spec, schema)
    if "enum" in schema and schema["enum"]:
        return schema["enum"][0]
    t = schema.get("type")
    if t == "object" or "properties" in schema:
        props = schema.get("properties") or {}
        required = set(schema.get("required") or [])
        out = {}
        for k, sub in props.items():
            sub_d = _deref(spec, sub)
            # required fields, and text fields that can carry the marker
            if k in required or (sub_d.get("type") == "string" and "format" not in sub_d and "enum" not in sub_d and depth == 0):
                out[k] = synth(spec, sub_d, mark, depth + 1, k)
        return out
    if t == "array":
        return [synth(spec, schema.get("items") or {}, mark, depth + 1, name)] if schema.get("minItems") else []
    if t == "integer":
        return max(1, int(schema.get("minimum", 1)))
    if t == "number":
        return float(schema.get("minimum", 1))
    if t == "boolean":
        return False
    if t == "string" or not t:
        fmt = schema.get("format")
        if fmt == "email" or "email" in name.lower():
            return f"{mark.lower()}@example.test"
        if fmt == "date-time":
            return "2026-01-01T00:00:00Z"
        if fmt == "date":
            return "2026-01-01"
        if fmt == "uuid":
            h = hashlib.sha256((mark + name).encode()).hexdigest()
            return f"{h[:8]}-{h[8:12]}-4{h[13:16]}-8{h[17:20]}-{h[20:32]}"
        if fmt in ("uri", "url") or "url" in name.lower():
            return "http://127.0.0.1:9/" + mark  # a discard address on loopback; never fetched by the plan
        if "password" in name.lower():
            return "Vx-" + hashlib.sha256(mark.encode()).hexdigest()[:20]
        return mark
    return None


# --- the plan --------------------------------------------------------------------------------------------------------

def _hint(hints: dict, method: str, path: str) -> dict:
    return hints.get(f"{method} {path}") or {}


def families(ops: list[dict]) -> dict[str, dict]:
    """Collections with a create endpoint: POST /x, and items /x/{id} (+ sub-resources /x/{id}/y)."""
    out: dict[str, dict] = {}
    creates = {o["path"].rstrip("/") or "/": o for o in ops if o["method"] == "POST" and not o["params"] and o["body"] is not None}
    for o in ops:
        m = re.fullmatch(r"(.*?)/\{([A-Za-z_][A-Za-z0-9_]*)\}(/.*)?", o["path"])
        if not m or len(o["params"]) != 1:
            continue
        base = m.group(1) or "/"
        if base in creates and not SIGNUP.search(base + "/") and not LOGIN.search(base + "/"):
            out.setdefault(base, {"create": creates[base], "param": m.group(2), "ops": []})["ops"].append(o)
    return out


def build_plan(spec: dict, target: str, roles: set[str], hints: dict | None = None, title: str = "") -> dict:
    hints = hints or {}
    ops = operations(spec)
    fam = families(ops)
    covered: set[tuple[str, str]] = set()
    checks, gaps = [], []
    role_specs = {r: {"token_env": ROLE_ENV[r]} for r in ("subject", "other_org", "admin") if r in roles}
    role_specs["anonymous"] = None
    have_admin = "admin" in roles

    def add(cid, **c):
        # roles whose test account could not be made are left out; a check without both an allowed and a refused
        # role proves nothing and is recorded as a gap instead
        expect = {r: e for r, e in c["expect"].items() if r in role_specs}
        if "allow" not in expect.values() or "deny" not in expect.values():
            gaps.append({"method": c["method"], "path": c["path"], "reason": "試験用アカウントを用意できず、許可側と拒否側の両方を試せない"})
            return
        checks.append({"id": cid, **c, "expect": expect})

    for base, f in sorted(fam.items()):
        name = base.strip("/").replace("/", ".") or "root"
        mark = marker(base)
        covered.add(("POST", f["create"]["path"]))
        item_get = next((o for o in f["ops"] if o["method"] == "GET" and o["path"] == f"{base}/{{{f['param']}}}"), None)
        has_text = isinstance(synth(spec, f["create"]["body"] or {}, mark), dict) and mark in json.dumps(synth(spec, f["create"]["body"] or {}, mark))
        for o in f["ops"]:
            key = (o["method"], o["path"])
            covered.add(key)
            p = f["param"]
            deny = {"other_org": "deny", "anonymous": "deny"}
            if ADMINISH.search(o["path"]) or _hint(hints, *key).get("admin"):
                gaps.append({"method": o["method"], "path": o["path"], "reason": "管理用の記録：管理者の記録は汎用の手順では作れない"})
                continue
            sub = o["path"] != f"{base}/{{{p}}}"
            if o["method"] == "GET":
                proof_marker = mark if (not sub and has_text) else None
                suffix = re.sub(r"[^A-Za-z0-9_.-]+", ".", o["path"][len(f"{base}/{{{p}}}"):]).strip(".")
                add(f"{name}.read" + (f".{suffix}" if sub else ""), kind="object_ownership", method="GET", path=o["path"],
                    params={p: f"seed:{name}.read"}, marker=proof_marker, allow_proof="marker" if proof_marker else "status",
                    expect={"subject": "allow", **deny}, source=None)
            elif o["method"] in ("PATCH", "PUT", "DELETE") and not sub:
                if not item_get:
                    gaps.append({"method": o["method"], "path": o["path"], "reason": "記録を読み戻すAPIがなく、変更を観測できない"})
                    continue
                purpose = "delete" if o["method"] == "DELETE" else "update"
                body = None
                if purpose == "update":
                    body = synth(spec, o["body"] or {}, mark + "U") if o["body"] is not None else None
                    if not isinstance(body, dict) or o["content_type"] != "application/json":
                        gaps.append({"method": o["method"], "path": o["path"], "reason": "更新の本文（JSON）の定義がない"})
                        continue
                    body = json.loads(json.dumps(body).replace(mark + "U", marker(base + "#u")))
                add(f"{name}.{purpose}", kind="object_ownership", method=o["method"], path=o["path"], params={p: f"seed:{name}.{purpose}"},
                    marker=None, allow_proof="status", disposable=True, body=body,
                    state={"path": item_get["path"], "params": {p: f"seed:{name}.{purpose}"}, "as": "subject",
                           "watch": marker(base + "#u") if purpose == "update" else None},
                    expect={**deny, "subject": "allow"}, source=None)
            else:
                gaps.append({"method": o["method"], "path": o["path"], "reason": "下位リソースの変更は未対応"})

    for o in ops:
        key = (o["method"], o["path"])
        if key in covered:
            continue
        h = _hint(hints, *key)
        if SIGNUP.search(o["path"]) or LOGIN.search(o["path"]):
            gaps.append({"method": o["method"], "path": o["path"], "reason": "登録・ログイン：試験用アカウントの作成に使用"})
            continue
        if o["params"]:
            gaps.append({"method": o["method"], "path": o["path"], "reason": "このパラメーターの合成データを作るAPIがない"})
            continue
        if o["method"] != "GET":
            gaps.append({"method": o["method"], "path": o["path"], "reason": "使い捨てにできる記録がない変更要求"})
            continue
        cid = "auth." + (o["path"].strip("/").replace("/", ".") or "root")
        if ADMINISH.search(o["path"]) or h.get("admin"):
            if not have_admin:
                gaps.append({"method": "GET", "path": o["path"], "reason": "管理機能：管理者の試験用アカウントがなく、正常動作を確認できない"})
                continue
            add(cid, kind="function_level", method="GET", path=o["path"], params={}, marker=None, allow_proof="status",
                expect={"admin": "allow", "subject": "deny", "anonymous": "deny"}, source=h.get("source"))
        elif o["secured"] or h.get("auth"):
            add(cid, kind="authentication", method="GET", path=o["path"], params={}, marker=None, allow_proof="status",
                expect={"subject": "allow", "anonymous": "deny"}, source=h.get("source"))
        else:
            # the intended access cannot be read from the code or the API description: not called a weakness
            gaps.append({"method": "GET", "path": o["path"], "reason": "認証の宣言・検出なし：本来の公開範囲が不明（脆弱性とは判定しない）"})
    raw = {"version": 1, "title": title or "Generated A2B plan", "target": target,
           "environment": "isolated copy, synthetic accounts and records, outbound blocked",
           "roles": role_specs, "checks": checks[:200], "unplanned": gaps}
    if len(checks) > 200:
        raw["unplanned"] += [{"method": c["method"], "path": c["path"], "reason": "200項目の上限を超過"} for c in checks[200:]]
    if not checks:
        raise PlanError("no operation could be planned: " + "; ".join(sorted({g["reason"] for g in gaps}))[:500])
    return validate(raw)


# --- loopback HTTP ---------------------------------------------------------------------------------------------------

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())


def _call(url: str, method: str = "GET", body: object = None, token: str | None = None, form: bool = False,
          headers: dict | None = None, timeout: float = 15.0) -> tuple[int | None, object, dict]:
    parts = urllib.parse.urlsplit(url)
    _loopback(f"{parts.scheme}://{parts.netloc}")  # never anything but loopback
    data = None
    req_headers = {"Accept": "application/json", **(headers or {})}
    if body is not None:
        data = urllib.parse.urlencode(body).encode() if form else json.dumps(body).encode()
        req_headers["Content-Type"] = "application/x-www-form-urlencoded" if form else "application/json"
    if token:
        req_headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, method=method, headers=req_headers)
    try:
        with _OPENER.open(req, timeout=timeout) as r:
            raw, status, h = r.read(2_000_000), r.status, dict(r.headers)
    except urllib.error.HTTPError as e:
        try:
            raw, status, h = e.read(2_000_000), e.code, dict(e.headers or {})
        finally:
            e.close()
    except (urllib.error.URLError, OSError):
        return None, None, {}
    try:
        return status, json.loads(raw or b"null"), h
    except ValueError:
        return status, raw.decode(errors="replace"), h


# --- test accounts ---------------------------------------------------------------------------------------------------

def firebase_accounts(auth_host: str, project: str, admin_claims: dict | None) -> dict[str, str]:
    """Users of the Firebase Auth emulator (loopback). The emulator accepts any API key and 'Bearer owner' as admin."""
    if not project.startswith("demo-"):
        raise ValueError("only demo-* (emulator-only) projects")
    base = f"http://{auth_host}/identitytoolkit.googleapis.com/v1"
    tokens = {}
    for role in ("subject", "other_org") + (("admin",) if admin_claims else ()):
        email, password = f"vulnix-{role.replace('_', '-')}@example.test", "Vx-" + hashlib.sha256(role.encode()).hexdigest()[:20]
        status, body, _ = _call(f"{base}/accounts:signInWithPassword?key=fake", "POST", {"email": email, "password": password, "returnSecureToken": True})
        if status != 200:
            status, body, _ = _call(f"{base}/accounts:signUp?key=fake", "POST", {"email": email, "password": password, "returnSecureToken": True})
        if status != 200 or not isinstance(body, dict):
            continue
        if role == "admin":
            _call(f"{base}/projects/{project}/accounts:update", "POST", {"localId": body.get("localId"), "customAttributes": json.dumps(admin_claims)},
                  headers={"Authorization": "Bearer owner"})
            status, body, _ = _call(f"{base}/accounts:signInWithPassword?key=fake", "POST", {"email": email, "password": password, "returnSecureToken": True})
        if status == 200 and isinstance(body, dict) and body.get("idToken"):
            tokens[role] = body["idToken"]
    return tokens


def app_accounts(spec: dict, target: str) -> tuple[dict[str, str], list[str]]:
    """The application's own sign-up and login endpoints, with synthetic users. Administrators are not created."""
    ops = operations(spec)
    notes = []
    signup = next((o for o in ops if o["method"] == "POST" and SIGNUP.search(o["path"]) and o["body"]), None)
    login = next((o for o in ops if o["method"] == "POST" and LOGIN.search(o["path"]) and o["body"]), None)
    if not signup or not login:
        return {}, ["no sign-up or login endpoint in the API description"]
    tokens = {}
    for role in ("subject", "other_org"):
        mark = marker("account:" + role)
        body = synth(spec, signup["body"], mark)
        if not isinstance(body, dict):
            return {}, ["the sign-up body could not be synthesised"]
        _call(target + signup["path"], "POST", body, form=signup["content_type"] != "application/json")
        props = (login["body"] or {}).get("properties") or {}
        user_key = next((k for k in ("username", "email", "login") if k in props), None)
        pass_key = next((k for k in ("password",) if k in props), None)
        if not user_key or not pass_key:
            return {}, ["the login body has no user name and password"]
        ident = next((body[k] for k in ("email", "username", "login") if k in body), None)
        secret = body.get("password")
        status, resp, _ = _call(target + login["path"], "POST", {user_key: ident, pass_key: secret}, form=login["content_type"] != "application/json")
        token = next((resp.get(k) for k in TOKEN_KEYS if isinstance(resp, dict) and isinstance(resp.get(k), str)), None)
        if token:
            tokens[role] = token
        else:
            notes.append(f"login for {role} failed (status {status})")
    return tokens, notes


# --- synthetic records -----------------------------------------------------------------------------------------------

def _id_of(body: object, headers: dict, param: str) -> str | None:
    if isinstance(body, dict):
        for k in (param, *ID_KEYS):
            v = body.get(k)
            if isinstance(v, (str, int)) and SAFE_ID.fullmatch(str(v)):
                return str(v)
        for v in body.values():  # {"session": {...}} wrappers
            if isinstance(v, dict):
                got = _id_of(v, {}, param)
                if got:
                    return got
    loc = headers.get("Location") or headers.get("location")
    if loc:
        last = loc.rstrip("/").rsplit("/", 1)[-1]
        if SAFE_ID.fullmatch(last):
            return last
    return None


def seed(spec: dict, target: str, tokens: dict[str, str], plan: dict) -> dict:
    """Fresh records for every 'seed:<name>' the plan uses, created as the subject through the app's own API."""
    fam = families(operations(spec))
    wanted = sorted({v[5:] for c in plan["checks"] for v in c["params"].values() if v.startswith("seed:")})
    refs, failures = {}, []
    for ref in wanted:
        name, purpose = ref.rsplit(".", 1)
        base = next((b for b in fam if (b.strip("/").replace("/", ".") or "root") == name), None)
        if base is None or "subject" not in tokens:
            failures.append({"ref": ref, "reason": "no create endpoint or no subject account"})
            continue
        f = fam[base]
        body = synth(spec, f["create"]["body"] or {}, marker(base))
        status, resp, headers = _call(target + f["create"]["path"], "POST", body, tokens["subject"], form=f["create"]["content_type"] != "application/json")
        rid = _id_of(resp, headers, f["param"]) if status and 200 <= status < 300 else None
        if rid:
            refs[ref] = rid
        else:
            failures.append({"ref": ref, "reason": f"create returned {status}"})
    return {"refs": refs, "failures": failures}


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--target", required=True)
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--openapi", default="/openapi.json", help="path of the API description on the target")
    ap.add_argument("--firebase-auth", help="host:port of the Firebase Auth emulator (loopback)")
    ap.add_argument("--project", default="")
    ap.add_argument("--admin-claims", help="custom claims that make an administrator, as JSON")
    ap.add_argument("--hints", help="static-analysis hints: {\"GET /path\": {\"auth\": true, \"admin\": false, \"source\": {...}}}")
    ap.add_argument("--title", default="")
    a = ap.parse_args(argv)
    target = _loopback(a.target)
    status, spec, _ = _call(target + a.openapi)
    if status != 200 or not isinstance(spec, dict):
        raise SystemExit(f"the API description could not be read ({status})")
    notes: list[str] = []
    if a.firebase_auth:
        tokens = firebase_accounts(a.firebase_auth, a.project, json.loads(a.admin_claims) if a.admin_claims else None)
    else:
        tokens, notes = app_accounts(spec, target)
    hints = json.load(open(a.hints)) if a.hints else {}
    plan = build_plan(spec, target, set(tokens), hints, a.title)
    out = os.path.expanduser(a.out_dir)
    os.makedirs(out, exist_ok=True)
    seeded = seed(spec, target, tokens, plan)
    seeded["accounts"] = sorted(tokens)
    seeded["notes"] = notes
    old = os.umask(0o077)
    try:
        with open(os.path.join(out, "tokens.env"), "w") as f:
            for role, tok in tokens.items():
                f.write(f"export {ROLE_ENV[role]}={tok}\n")
        os.chmod(os.path.join(out, "tokens.env"), 0o600)
    finally:
        os.umask(old)
    with open(os.path.join(out, "plan.json"), "w", encoding="utf-8") as f:
        json.dump(plan, f, ensure_ascii=False, indent=1)
    with open(os.path.join(out, "seed.json"), "w", encoding="utf-8") as f:
        json.dump(seeded, f, ensure_ascii=False, indent=1)
    print(json.dumps({"checks": len(plan["checks"]), "unplanned": len(plan.get("unplanned", [])), "accounts": sorted(tokens),
                      "records": len(seeded["refs"]), "record_failures": len(seeded["failures"]), "notes": notes}))


if __name__ == "__main__":
    main()
