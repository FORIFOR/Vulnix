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
import secrets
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


ACCOUNT_PARAM = re.compile(r"^(?:user(?:_?name|_?id)?|uid|email|login|account(?:_?id)?|member_?id)$", re.I)
ACCOUNT_PATH = re.compile(r"/(?:users?|accounts?|members?|profiles?)(?:/|$)", re.I)
ME_PATH = re.compile(r"/(?:users?/)?me/?$", re.I)
# the caller's own account, read back as itself (who am I, my profile)
SELF_PATH = re.compile(r"/(?:users?/)?(?:me|profile|whoami|account)/?$", re.I)
IDENT_FIELD = re.compile(r"^(?:user_?name|login|e_?mail|user_?id|uid)$", re.I)
ELEVATED = re.compile(r"admin|super|owner|root|staff|employee|manager|moderator|operator", re.I)
IDENTITY = re.compile(r"^(?:email|e_?mail|username|user_?name|login)$", re.I)
ACCOUNT_MARK = marker("account")
# the subject's synthetic password: a secret no other caller may ever receive (plain text in a response is a leak)
SECRET_MARK = marker("secret")
SUBJECT_PASSWORD = SECRET_MARK + "-Aa1"
ESCALATE_PASSWORD = marker("secret:esc") + "-Aa1"  # the account a privilege check signs up
PRIVILEGE = re.compile(r"^(?:is_?)?(?:admin|administrator|superuser|staff)$|^role$", re.I)


# optional fields worth filling: free text a person writes (the marker goes there); ids, colours, schedules and codes
# are left to their defaults, where a made-up value would only be rejected
CODE_LIKE = re.compile(r"(?i)(?:id|ids|colou?r|type|kind|status|state|channel|timezone|tz|rrule|cron|schedule|locale|lang|language|currency"
                       r"|code|position|order|sort|mode|format|version|token|hash|url|uri|path|key)$")
CONTENT = re.compile(r"(?i)^(?:title|name|description|content|text|body|notes?|comment|summary|message|memo|label|subject|caption|secret)$")


def _text(schema: dict) -> bool:
    return schema.get("type") == "string" and "format" not in schema and "enum" not in schema


def synth(spec: dict, schema: dict, mark: str, depth: int = 0, name: str = "", nonce: str | None = None, minimal: bool = False) -> object:
    """A synthetic value for a schema. Free-text fields carry the marker. Identity fields (e-mail, user name) are made
    unique with the run's nonce; without a nonce (a plan that must stay the same between runs) they become
    'seed:<name>' references that each run fills in."""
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
            if k in required or (depth == 0 and ((_text(sub_d) and (CONTENT.match(k) if minimal else not CODE_LIKE.search(k)))
                                               or IDENTITY.match(k) or "password" in k.lower())):
                out[k] = synth(spec, sub_d, mark, depth + 1, k, nonce)
        return out
    if t == "array":
        return [synth(spec, schema.get("items") or {}, mark, depth + 1, name, nonce)] if schema.get("minItems") else []
    if t == "integer":
        return max(1, int(schema.get("minimum", 1)))
    if t == "number":
        return float(schema.get("minimum", 1))
    if t == "boolean":
        return False
    if t == "string" or not t:
        fmt, low = schema.get("format"), name.lower()
        if fmt == "email" or "email" in low or "mail" == low:
            return f"{mark}.{nonce}@example.com" if nonce else f"seed:mail.{mark}"
        if re.fullmatch(r"user_?name|login", low):
            return f"vx{nonce}{hashlib.sha256(mark.encode()).hexdigest()[:6]}" if nonce else f"seed:name.{mark}"
        if re.search(r"phone|mobile|tel$", low):  # often unique per account, like the e-mail
            return _phone(mark, nonce) if nonce else f"seed:phone.{mark}"
        if fmt == "date-time":
            return "2026-01-01T00:00:00Z"
        if fmt == "date":
            return "2026-01-01"
        if fmt == "uuid":
            h = hashlib.sha256((mark + name).encode()).hexdigest()
            return f"{h[:8]}-{h[8:12]}-4{h[13:16]}-8{h[17:20]}-{h[20:32]}"
        if fmt in ("uri", "url") or "url" in low:
            return "http://127.0.0.1:9/" + mark  # a discard address on loopback; never fetched by the plan
        if "password" in low:
            return "Vx-" + hashlib.sha256(mark.encode()).hexdigest()[:20]
        limit = schema.get("maxLength")
        if isinstance(limit, int) and limit < len(mark):  # too short for the marker: a plain short value
            return ("vx" + hashlib.sha256(mark.encode()).hexdigest())[:max(1, limit)]
        return mark
    return None


def _phone(mark: str, nonce: str) -> str:
    return "+8190" + str(int(hashlib.sha256((mark + nonce).encode()).hexdigest(), 16))[:8]


def _seed_values(body: object) -> set[str]:
    out = set()
    if isinstance(body, str) and body.startswith("seed:"):
        out.add(body[5:])
    elif isinstance(body, dict):
        for v in body.values():
            out |= _seed_values(v)
    elif isinstance(body, list):
        for v in body:
            out |= _seed_values(v)
    return out


# --- the plan --------------------------------------------------------------------------------------------------------

def _hint(hints: dict, method: str, path: str) -> dict:
    return hints.get(f"{method} {path}") or {}


def _account_op(o: dict) -> bool:
    return len(o["params"]) == 1 and bool(ACCOUNT_PARAM.match(o["params"][0])) and bool(ACCOUNT_PATH.search(o["path"])) \
        and not SIGNUP.search(o["path"]) and not LOGIN.search(o["path"])


def _account_kind(param: str) -> str:
    p = param.lower()
    return "email" if "mail" in p else "id" if re.search(r"id$", p) else "username"


def families(ops: list[dict]) -> dict[str, dict]:
    """Collections with a create endpoint: POST /x, and items /x/{id} (+ sub-resources /x/{id}/y)."""
    out: dict[str, dict] = {}
    creates = {o["path"].rstrip("/") or "/": o for o in ops if o["method"] == "POST" and not o["params"] and o["body"] is not None}
    for o in ops:
        m = re.fullmatch(r"(.*?)/\{([A-Za-z_][A-Za-z0-9_]*)\}(/.*)?", o["path"])
        if not m or len(o["params"]) != 1 or _account_op(o):
            continue
        base = m.group(1) or "/"
        if base in creates and not SIGNUP.search(base + "/") and not LOGIN.search(base + "/"):
            out.setdefault(base, {"create": creates[base], "param": m.group(2), "ops": []})["ops"].append(o)
    return out


CHILD_MARK = marker("child-records")


def _child_creators(ops: list[dict], item: str) -> list[dict]:
    """POST routes that add a child record under one record (/x/{id}/tasks), not actions (/x/{id}/decks:generate)."""
    return [o for o in ops if o["method"] == "POST" and len(o["params"]) == 1 and o["path"].startswith(item + "/")
            and re.fullmatch(r"/[A-Za-z0-9_-]+/?", o["path"][len(item):]) and o["body"] is not None and o["content_type"] == "application/json"]


def _name(path: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", ".", path).strip(".") or "root"


def _login_op(spec: dict) -> tuple[dict, str, str] | None:
    login = next((o for o in operations(spec) if o["method"] == "POST" and LOGIN.search(o["path"]) and o["body"]), None)
    if not login:
        return None
    props = (_deref(spec, login["body"]) or {}).get("properties") or {}
    user_key = next((k for k in props if re.fullmatch(r"(?i)username|user_?name|email|login|user", k)), None)
    pass_key = next((k for k in props if "password" in k.lower()), None)
    return (login, user_key, pass_key) if user_key and pass_key else None


def _signup_op(ops: list[dict]) -> dict | None:
    # an explicit sign-up path first; a bare POST /users is often an administrator's "create user"
    cands = [o for o in ops if o["method"] == "POST" and SIGNUP.search(o["path"]) and o["body"]]
    return sorted(cands, key=lambda o: not re.search(r"register|sign-?up|sign_up", o["path"], re.I))[0] if cands else None


def _privilege_field(spec: dict, schema, depth: int = 0) -> str | None:
    schema = _deref(spec, schema)
    for k, sub in (schema.get("properties") or {}).items():
        if PRIVILEGE.match(k):
            return k
        if depth < 3:
            got = _privilege_field(spec, sub, depth + 1)
            if got:
                return got
    return None


def _me_privilege(spec: dict) -> tuple[dict, str] | None:
    """The 'who am I' route whose documented response shows the account's privilege (admin flag, role)."""
    for path, item in sorted((spec.get("paths") or {}).items()):
        get = item.get("get") if isinstance(item, dict) else None
        if not isinstance(get, dict) or not ME_PATH.search(path) or PARAM.search(path):
            continue
        for code, resp in (get.get("responses") or {}).items():
            if not str(code).startswith("2"):
                continue
            resp = _deref(spec, resp)
            for media in ((resp.get("content") or {}).values() if isinstance(resp.get("content"), dict) else []):
                field = _privilege_field(spec, (media or {}).get("schema") or {})
                if field:
                    return {"path": path}, field
            if resp.get("schema"):  # Swagger 2
                field = _privilege_field(spec, resp["schema"])
                if field:
                    return {"path": path}, field
    return None


def _self_read(spec: dict, ops: list[dict], path: str) -> dict | None:
    """The route that reads the caller's own account back: the same path, else a who-am-I / profile route."""
    # only routes about the account itself: a shared list (comments, feedback) would show anyone's writes
    same = next((x for x in ops if x["method"] == "GET" and x["path"] == path and not x["params"]
                 and (SELF_PATH.search(path) or ACCOUNT_PATH.search(path))), None)
    return same or next((x for x in ops if x["method"] == "GET" and not x["params"] and SELF_PATH.search(x["path"])), None)


def _body_account_checks(spec: dict, ops: list[dict], o: dict, login, add, checks: list, has_subject: bool = True,
                         enums: dict | None = None, has_admin: bool = False) -> str | None:
    """A change whose body names the account (username/e-mail in the body, not the path):
    - with a role / admin field: the subject must not raise its own privilege (read back as itself);
    - otherwise: another account must not change the subject's account (read back as the subject).
    Returns the reason when nothing could be planned."""
    if o["body"] is None or o["content_type"] != "application/json":
        return "使い捨てにできる記録がない変更要求"
    schema = _deref(spec, o["body"])
    props = schema.get("properties") or {}
    ident = next((k for k in props if IDENT_FIELD.match(k)), None)
    priv = next((k for k in props if PRIVILEGE.match(k)), None)
    back = _self_read(spec, ops, o["path"])
    if not ident or not back:
        return "使い捨てにできる記録がない変更要求"
    if SELF_PATH.search(o["path"]) and ident not in set(schema.get("required") or []):
        # "my own account" with an optional e-mail/username field: the field is a new value, not who is changed
        return "自分のアカウントの変更：本文の識別子は対象の指定ではない（任意項目）"
    kind = "email" if "mail" in ident.lower() else "id" if re.search(r"id$", ident, re.I) else "username"
    ref = f"seed:account.subject.{kind}"
    required = set(schema.get("required") or [])
    if priv:
        if not login or not has_subject:
            return "権限の変更：ログインAPIがなく、権限を読み戻せない"
        sub = _deref(spec, props[priv])
        # the values the API description allows, else the role names static analysis found in the code
        values = [v for v in (sub.get("enum") or (enums or {}).get(priv.lower()) or []) if isinstance(v, str)]
        # the most privileged name first (admin before staff/employee)
        rank = ("admin", "super", "owner", "root", "manager", "moderator", "operator", "staff", "employee")
        ranked = sorted((v for v in values if ELEVATED.search(v)), key=lambda v: next(i for i, w in enumerate(rank) if w in v.lower()))
        value = True if sub.get("type") == "boolean" else (ranked[0] if ranked else None)
        if value is None or not VALUE_OK.fullmatch(str(value)):
            return "権限の変更：昇格後の値を仕様から特定できない"
        lop, ukey, pkey = login
        body = {k: synth(spec, props[k], marker(o["path"] + "#p"), 1, k) for k in required if k not in (ident, priv)}
        body.update({ident: ref, priv: value})
        checks.append({"id": f"account.privilege.{_name(o['path'])}", "source": None, "kind": "privilege_escalation", "method": o["method"],
                       "path": o["path"], "params": {}, "marker": None, "allow_proof": "privilege", "disposable": True, "body": body,
                       "state": {"login": lop["path"], "fields": {ukey: "seed:account.subject." + ("email" if "mail" in ukey.lower() else "username"),
                                                                  pkey: SUBJECT_PASSWORD},
                                 "form": lop["content_type"] != "application/json", "me": back["path"], "field": priv,
                                 **({} if value is True else {"value": str(value)})},
                       # an administrator granting it is the legitimate use a fix must keep working
                       "expect": {"subject": "deny", **({"admin": "allow"} if has_admin else {})}})
        return None
    text = next((k for k in props if k not in (ident,) and _text(_deref(spec, props[k])) and not CODE_LIKE.search(k)
                 and not IDENT_FIELD.match(k) and "password" not in k.lower()), None)
    if not text:
        return "アカウントの変更：読み戻せる項目がない"
    watch = marker(o["path"] + "#b")
    body = {k: synth(spec, props[k], watch, 1, k) for k in required if k not in (ident, text)}
    body.update({ident: ref, text: watch})
    add(f"account.update.{_name(o['path'])}.{o['method'].lower()}", kind="object_ownership", method=o["method"], path=o["path"], params={},
        marker=None, allow_proof="status", disposable=True, body=body,
        state={"path": back["path"], "params": {}, "as": "subject", "watch": watch},
        expect={"other_org": "deny", "anonymous": "deny", "subject": "allow"})
    return None


VALUE_OK = re.compile(r"[A-Za-z0-9_.:-]{1,64}")


def build_plan(spec: dict, target: str, roles: set[str], hints: dict | None = None, title: str = "") -> dict:
    hints = hints or {}
    ops = operations(spec)
    fam = families(ops)
    covered: set[tuple[str, str]] = set()
    checks, gaps = [], []
    role_specs = {r: {"token_env": ROLE_ENV[r]} for r in ("subject", "other_org", "admin") if r in roles}
    role_specs["anonymous"] = None
    have_admin = "admin" in roles
    deny = {"other_org": "deny", "anonymous": "deny"}
    login = _login_op(spec)

    def gap(o, reason):
        gaps.append({"method": o["method"], "path": o["path"], "reason": reason})

    def add(cid, **c):
        # roles whose test account could not be made are left out; a check without both an allowed and a refused
        # role proves nothing and is recorded as a gap instead
        expect = {r: e for r, e in c["expect"].items() if r in role_specs}
        if "allow" not in expect.values() or "deny" not in expect.values():
            gaps.append({"method": c["method"], "path": c["path"], "reason": "試験用アカウントを用意できず、許可側と拒否側の両方を試せない"})
            return
        checks.append({"id": cid, "source": None, **c, "expect": expect})

    def update_body(o, mark):
        if o["body"] is None or o["content_type"] != "application/json":
            return None, "更新の本文（JSON）の定義がない"
        body = synth(spec, o["body"], mark)
        if not isinstance(body, dict) or mark not in json.dumps(body):
            return None, "更新内容に読み戻せる項目がない（パスワードなど）"
        return body, None

    # records the app lets an account create: ownership of reading, changing, deleting them; lists must not leak them
    for base, f in sorted(fam.items()):
        name, mark, p = _name(base), marker(base), f["param"]
        covered.add(("POST", f["create"]["path"]))
        item = f"{base}/{{{p}}}"
        item_get = next((o for o in f["ops"] if o["method"] == "GET" and o["path"] == item), None)
        create_body = synth(spec, f["create"]["body"] or {}, mark)
        has_text = mark in json.dumps(create_body)
        for o in f["ops"]:
            key = (o["method"], o["path"])
            covered.add(key)
            if ADMINISH.search(o["path"]) or _hint(hints, *key).get("admin"):
                gap(o, "管理用の記録：管理者の記録は汎用の手順では作れない")
                continue
            sub = o["path"] != item
            if o["method"] == "GET":
                proof = mark if (not sub and has_text) else None
                add(f"{name}.read" + (f".{_name(o['path'][len(item):])}" if sub else ""), kind="object_ownership", method="GET", path=o["path"],
                    params={p: f"seed:{name}.read"}, marker=proof, allow_proof="marker" if proof else "status", expect={"subject": "allow", **deny})
                if sub and _child_creators(ops, item):
                    # a sub-resource read that answers for another account proves nothing until it holds the subject's
                    # data: child records with a marker are made under the subject's record, and the marker is looked for
                    add(f"{name}.read.{_name(o['path'][len(item):])}.data", kind="object_ownership", method="GET", path=o["path"],
                        params={p: f"seed:{name}.children"}, marker=CHILD_MARK, allow_proof="marker", expect={"subject": "allow", **deny})
            elif o["method"] in ("PATCH", "PUT", "DELETE") and not sub:
                if not item_get:
                    gap(o, "記録を読み戻すAPIがなく、変更を観測できない")
                    continue
                purpose, body, watch = ("delete", None, None) if o["method"] == "DELETE" else ("update", None, marker(base + "#u"))
                if purpose == "update":
                    body, why = update_body(o, watch)
                    if why:
                        gap(o, why)
                        continue
                add(f"{name}.{purpose}", kind="object_ownership", method=o["method"], path=o["path"], params={p: f"seed:{name}.{purpose}"},
                    marker=None, allow_proof="status", disposable=True, body=body,
                    state={"path": item_get["path"], "params": {p: f"seed:{name}.{purpose}"}, "as": "subject", "watch": watch},
                    expect={**deny, "subject": "allow"})
            elif o["method"] == "POST" and o in _child_creators(ops, item):
                # writing into the subject's record (a message into its session): read back as the subject
                tail = o["path"][len(item):]
                back = next((x for x in f["ops"] if x["method"] == "GET" and x["path"] == o["path"]), None) or item_get
                if not back:
                    gap(o, "記録を読み戻すAPIがなく、変更を観測できない")
                    continue
                watch = marker(o["path"] + "#w")
                body = synth(spec, o["body"], watch)
                if not isinstance(body, dict) or watch not in json.dumps(body):
                    gap(o, "書き込む内容に読み戻せる項目がない")
                    continue
                add(f"{name}.write.{_name(tail)}", kind="object_ownership", method="POST", path=o["path"], params={p: f"seed:{name}.write"},
                    marker=None, allow_proof="status", disposable=True, body=body,
                    state={"path": back["path"], "params": {p: f"seed:{name}.write"}, "as": "subject", "watch": watch},
                    expect={**deny, "subject": "allow"})
            else:
                gap(o, "下位リソースの操作（生成・実行などの動作）は未対応" if ":" in o["path"] else "下位リソースの変更は未対応")
        lst = next((o for o in ops if o["method"] == "GET" and o["path"].rstrip("/") == base.rstrip("/") and not o["params"]), None)
        if lst and has_text:
            covered.add(("GET", lst["path"]))
            add(f"{name}.list", kind="information_exposure", method="GET", path=lst["path"], params={}, marker=mark, allow_proof="scope",
                expect={"subject": "allow", **deny}, scope_ref=f"{name}.read")

    # the accounts themselves: another account must not read or change the subject's account
    for o in ops:
        key = (o["method"], o["path"])
        if key in covered or not _account_op(o):
            continue
        covered.add(key)
        p = o["params"][0]
        ref = f"seed:account.subject.{_account_kind(p)}"
        if o["method"] == "GET":
            if _account_kind(p) == "email":
                gap(o, "アカウントをメールアドレスで指定：応答の印が要求由来か区別できず、公開範囲も不明")
                continue
            add(f"account.read.{_name(o['path'])}", kind="object_ownership", method="GET", path=o["path"], params={p: ref},
                marker=ACCOUNT_MARK, allow_proof="marker", expect={"subject": "allow", **deny}, exposure="identity", declared_auth=o["secured"])
        elif o["method"] in ("PUT", "PATCH", "POST") and o["body"] is not None and login and any(
                "password" in k.lower() for k in (_deref(spec, o["body"]).get("properties") or {})):
            # a password change: did it take effect? Observed by logging in with the new password, never by the status
            lop, ukey, pkey = login
            # the subject logs in with what its sign-up had: a user name if sign-up asks for one, else the e-mail
            su = _signup_op(ops)
            su_props = (_deref(spec, su["body"]).get("properties") or {}) if su else {}
            has_name = any(re.fullmatch(r"(?i)user_?name|login", k) for k in su_props)
            ident_ref = "seed:account.subject." + ("email" if "mail" in ukey.lower() or not has_name else "username")
            # only the password fields and what the schema requires: other fields must not change the account
            # (a new e-mail or is_active=false would make the new password unprovable)
            schema = _deref(spec, o["body"])
            required = set(schema.get("required") or [])
            new_pw = marker("secret:new" + o["path"]) + "-Aa1"  # per check: one check's change cannot mask another's
            body = {}
            for k, sub in (schema.get("properties") or {}).items():
                if "password" in k.lower():
                    body[k] = SUBJECT_PASSWORD if re.search(r"(?i)old|current", k) else new_pw
                elif k in required:
                    body[k] = synth(spec, sub, marker(o["path"] + "#u"), 1, k)
            if new_pw not in body.values():
                gap(o, "新しいパスワードの項目が特定できない")
                continue
            add(f"account.password.{_name(o['path'])}", kind="account_takeover", method=o["method"], path=o["path"], params={p: ref},
                marker=None, allow_proof="status", disposable=True, body=body,
                state={"login": lop["path"], "fields": {ukey: ident_ref, pkey: new_pw}, "form": lop["content_type"] != "application/json"},
                expect={**deny, "subject": "allow"})
        elif o["method"] in ("PUT", "PATCH"):
            back = next((x for x in ops if x["method"] == "GET" and _account_op(x) and x["path"].count("/") <= o["path"].count("/")
                         and o["path"].startswith(x["path"].rstrip("/"))), None)
            if not back:
                gap(o, "アカウントを読み戻すAPIがなく、変更を観測できない")
                continue
            watch = marker(o["path"] + "#u")
            body, why = update_body(o, watch)
            if why:
                gap(o, why)
                continue
            add(f"account.update.{_name(o['path'])}", kind="object_ownership", method=o["method"], path=o["path"], params={p: ref},
                marker=None, allow_proof="status", disposable=True, body=body,
                state={"path": back["path"], "params": {back["params"][0]: f"seed:account.subject.{_account_kind(back['params'][0])}"}, "as": "subject", "watch": watch},
                expect={**deny, "subject": "allow"})
        else:
            gap(o, "アカウントの削除・作成：使い捨てアカウントでの検証は未対応")

    for o in ops:
        key = (o["method"], o["path"])
        if key in covered:
            continue
        h = _hint(hints, *key)
        if o["method"] == "POST" and (SIGNUP.search(o["path"]) or LOGIN.search(o["path"])):  # GET /users is a list, not a sign-up
            gap(o, "登録・ログイン：試験用アカウントの作成に使用")
            continue
        if o["params"]:
            # a route elsewhere that takes the id of a record kind this plan already makes (session_id ...): reads only
            names = [f["param"] for f in fam.values()]
            by_param = {f["param"]: b for b, f in fam.items() if names.count(f["param"]) == 1 and f["param"].lower() != "id"}
            if o["method"] == "GET" and len(o["params"]) == 1 and o["params"][0] in by_param and not ADMINISH.search(o["path"]):
                b = by_param[o["params"][0]]
                add(f"{_name(b)}.read.via.{_name(o['path'])}", kind="object_ownership", method="GET", path=o["path"],
                    params={o["params"][0]: f"seed:{_name(b)}.read"}, marker=None, allow_proof="status", expect={"subject": "allow", **deny},
                    source=h.get("source"))
                continue
            gap(o, "このパラメーターの合成データを作るAPIがない")
            continue
        if o["method"] != "GET":
            planned = _body_account_checks(spec, ops, o, login, add, checks, "subject" in roles, hints.get("_enums"), have_admin)
            if planned:
                gap(o, planned)
            continue
        cid = "auth." + _name(o["path"])
        if ACCOUNT_PATH.search(o["path"]) and not SELF_PATH.search(o["path"]):  # "my profile" is not a list of accounts
            # a list of accounts: the subject's private data (its e-mail) must reach only those allowed to list
            add("account.list." + _name(o["path"]), kind="information_exposure", method="GET", path=o["path"], params={}, marker=ACCOUNT_MARK,
                allow_proof="scope", expect={("admin" if have_admin else "subject"): "allow", **deny}, source=h.get("source"),
                exposure="identity", declared_auth=o["secured"])
        elif ADMINISH.search(o["path"]) or h.get("admin"):
            if not have_admin:
                gap(o, "管理機能：管理者の試験用アカウントがなく、正常動作を確認できない")
                continue
            add(cid, kind="function_level", method="GET", path=o["path"], params={}, marker=None, allow_proof="status",
                expect={"admin": "allow", "subject": "deny", "anonymous": "deny"}, source=h.get("source"))
        elif o["secured"] or h.get("auth"):
            add(cid, kind="authentication", method="GET", path=o["path"], params={}, marker=None, allow_proof="status",
                expect={"subject": "allow", "anonymous": "deny"}, source=h.get("source"))
        else:
            # the intended access cannot be read from the code or the API description: not called a weakness
            gap(o, "認証の宣言・検出なし：本来の公開範囲が不明（脆弱性とは判定しない）")
    # signing up with a privilege the caller should not be able to give itself (mass assignment): the new account's
    # privilege is read back through the application's own "who am I" route, as that account
    signup, mep = _signup_op(ops), _me_privilege(spec)
    if signup and login and mep and signup["content_type"] == "application/json":
        lop, ukey, pkey = login
        body = synth(spec, signup["body"], marker("account:escalate"))
        sprops = _deref(spec, signup["body"]).get("properties") or {}
        field = next((k for k in sprops if PRIVILEGE.match(k)), mep[1])
        if isinstance(body, dict):
            for k in list(body):
                if "password" in k.lower():
                    body[k] = ESCALATE_PASSWORD
            body[field] = "admin" if field.lower() == "role" else True
            who = body.get(ukey) or next((v for k, v in body.items() if "mail" in k.lower() or re.fullmatch(r"(?i)user_?name|login", k)), None)
            if isinstance(who, str):
                checks.append({"id": "account.privilege.signup", "source": None, "kind": "privilege_escalation", "method": "POST",
                               "path": signup["path"], "params": {}, "marker": None, "allow_proof": "privilege", "disposable": True, "body": body,
                               "state": {"login": lop["path"], "fields": {ukey: who, pkey: ESCALATE_PASSWORD}, "form": lop["content_type"] != "application/json",
                                         "me": mep[0]["path"], "field": mep[1]},
                               "expect": {"anonymous": "deny"}})
                # the sign-up route is covered by this check now, not only used to make the test accounts
                gaps[:] = [g for g in gaps if (g["method"], g["path"]) != ("POST", signup["path"])]
    elif signup:
        gap(signup, "登録時の権限指定：権限を読み戻せる「自分の情報」APIの定義がない" if not mep else "登録時の権限指定：ログインAPIがない")
    for c in checks:
        c.pop("scope_ref", None)
        if c["method"] == "GET":
            c["secret"] = SECRET_MARK
    # reads first, changes last: a change to the subject's own account must not hide what later reads look for
    checks.sort(key=lambda c: (c.get("disposable", False), c["id"].startswith("account.") and c.get("disposable", False)))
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

def firebase_accounts(auth_host: str, project: str, admin_claims: dict | None, admin_uid: str | None = None) -> tuple[dict[str, str], dict[str, dict]]:
    """Users of the Firebase Auth emulator (loopback). The emulator accepts any API key and 'Bearer owner' as admin.
    admin_uid: the administrator the app's synthetic settings name (e.g. ADMIN_UIDS), created with that user id."""
    if not project.startswith("demo-"):
        raise ValueError("only demo-* (emulator-only) projects")
    base = f"http://{auth_host}/identitytoolkit.googleapis.com/v1"
    tokens, idents = {}, {}
    for role in ("subject", "other_org") + (("admin",) if admin_claims or admin_uid else ()):
        email, password = f"vulnix-{role.replace('_', '-')}@example.com", "Vx-" + hashlib.sha256(role.encode()).hexdigest()[:20]
        if role == "subject":
            password = SUBJECT_PASSWORD
        if role == "admin" and admin_uid:
            email = f"{admin_uid}@example.com"
            _call(f"{base}/projects/{project}/accounts", "POST", {"localId": admin_uid, "email": email, "password": password},
                  headers={"Authorization": "Bearer owner"})
        status, body, _ = _call(f"{base}/accounts:signInWithPassword?key=fake", "POST", {"email": email, "password": password, "returnSecureToken": True})
        if status != 200:
            status, body, _ = _call(f"{base}/accounts:signUp?key=fake", "POST", {"email": email, "password": password, "returnSecureToken": True})
        if status != 200 or not isinstance(body, dict):
            continue
        if role == "admin" and admin_claims:
            _call(f"{base}/projects/{project}/accounts:update", "POST", {"localId": body.get("localId"), "customAttributes": json.dumps(admin_claims)},
                  headers={"Authorization": "Bearer owner"})
            status, body, _ = _call(f"{base}/accounts:signInWithPassword?key=fake", "POST", {"email": email, "password": password, "returnSecureToken": True})
        if status == 200 and isinstance(body, dict) and body.get("idToken"):
            tokens[role] = body["idToken"]
            idents[role] = {"email": email, "id": str(body.get("localId", ""))}
    return tokens, idents


def _token(resp: object) -> str | None:
    """An access token in a login response: a string under a key naming a token, or a JWT-shaped string."""
    if isinstance(resp, str):
        return resp if re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", resp.strip('"')) else None
    if isinstance(resp, dict):
        for k, v in resp.items():
            if isinstance(v, str) and "token" in k.lower() and "type" not in k.lower() and "refresh" not in k.lower():
                return v
        for v in resp.values():
            got = _token(v)
            if got:
                return got
    return None


def _login(spec: dict, target: str, ident: str, secret: str, signup_body: dict | None = None) -> tuple[str | None, int | None]:
    login = next((o for o in operations(spec) if o["method"] == "POST" and LOGIN.search(o["path"]) and o["body"]), None)
    if not login:
        return None, None
    props = (login["body"] or {}).get("properties") or {}
    user_key = next((k for k in props if re.fullmatch(r"(?i)username|user_?name|email|login|user", k)), None)
    pass_key = next((k for k in props if "password" in k.lower()), None)
    if not user_key or not pass_key:
        return None, None
    value = (signup_body or {}).get(user_key) or ident
    status, resp, _ = _call(target + login["path"], "POST", {user_key: value, pass_key: secret}, form=login["content_type"] != "application/json")
    return _token(resp), status


def _whoami(spec: dict, target: str, token: str) -> dict:
    found: dict = {}
    for me in (o for o in operations(spec) if o["method"] == "GET" and ME_PATH.search(o["path"]) and not o["params"]):
        status, resp, _ = _call(target + me["path"], token=token)
        if status == 200 and isinstance(resp, dict):
            found = {**resp, **found}
            if any(isinstance(resp.get(k), (str, int)) for k in ID_KEYS):
                return {**found, **resp}
    return found


def app_accounts(spec: dict, target: str, nonce: str, admin: dict | None = None) -> tuple[dict[str, str], dict[str, dict], list[str]]:
    """Fresh synthetic users through the application's own sign-up and login (unique per run). An administrator only
    from credentials the environment builder put into the app's synthetic configuration."""
    ops = operations(spec)
    notes, tokens, idents = [], {}, {}
    signup = _signup_op(ops)
    if not signup:
        notes.append("no sign-up endpoint in the API description")
    for role in ("subject", "other_org") if signup else ():
        # only the subject's account carries the marker the plan looks for; the other account must not
        body = synth(spec, signup["body"], ACCOUNT_MARK if role == "subject" else marker("account:" + role), nonce=f"{nonce}{role[:1]}")
        if not isinstance(body, dict):
            notes.append("the sign-up body could not be synthesised")
            break
        if role == "subject":  # its password is the secret no other caller may receive
            body = {k: (SUBJECT_PASSWORD if "password" in k.lower() else v) for k, v in body.items()}
        status, resp, _ = _call(target + signup["path"], "POST", body, form=signup["content_type"] != "application/json")
        email = next((v for k, v in body.items() if "mail" in k.lower() and isinstance(v, str)), None)
        user = next((v for k, v in body.items() if re.fullmatch(r"(?i)user_?name|login", k) and isinstance(v, str)), None)
        secret = next((v for k, v in body.items() if "password" in k.lower()), None)
        token, lstatus = _login(spec, target, email or user or "", secret or "", body)
        if not token:
            notes.append(f"{role}: sign-up {status}, login {lstatus}")
            continue
        tokens[role] = token
        me = _whoami(spec, target, token)
        rid = next((str(me[k]) for k in ID_KEYS if isinstance(me.get(k), (str, int)) and SAFE_ID.fullmatch(str(me[k]))), None) or \
            next((str(resp[k]) for k in ID_KEYS if isinstance(resp, dict) and isinstance(resp.get(k), (str, int)) and SAFE_ID.fullmatch(str(resp[k]))), None)
        idents[role] = {k: v for k, v in {"email": email, "username": user or me.get("username"), "id": rid}.items() if isinstance(v, str)}
    if admin and admin.get("username") and admin.get("password"):
        token, lstatus = _login(spec, target, admin["username"], admin["password"])
        if token:
            tokens["admin"] = token
        else:
            notes.append(f"admin login {lstatus}")
    return tokens, idents, notes


# --- synthetic records -----------------------------------------------------------------------------------------------

def _id_of(body: object, headers: dict, param: str) -> str | None:
    if isinstance(body, dict):
        squash = lambda k: k.lower().replace("_", "").replace("-", "")
        for k, v in body.items():  # thread_id in the path, threadId in the response
            if squash(k) == squash(param) and isinstance(v, (str, int)) and SAFE_ID.fullmatch(str(v)):
                return str(v)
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


def _repair(spec: dict, schema: dict, body: object, resp: object, mark: str) -> dict | None:
    """A request body corrected from a validation error (FastAPI/pydantic style detail list): the expected literal,
    a shorter value, a missing field, an extra field removed. None when nothing could be corrected."""
    if not isinstance(body, dict) or not isinstance(resp, dict) or not isinstance(resp.get("detail"), list):
        return None
    out, changed = dict(body), False
    props = (_deref(spec, schema).get("properties") or {})
    for e in resp["detail"][:20]:
        loc = e.get("loc") if isinstance(e, dict) else None
        if not isinstance(loc, list) or len(loc) != 2 or loc[0] != "body" or not isinstance(loc[1], str):
            continue
        k, t, ctx = loc[1], str(e.get("type", "")), e.get("ctx") if isinstance(e.get("ctx"), dict) else {}
        if t in ("literal_error", "enum") and isinstance(ctx.get("expected"), str):
            m = re.search(r"'([^']{1,80})'", ctx["expected"])
            if m:
                out[k], changed = m.group(1), True
        elif t == "string_too_long" and isinstance(ctx.get("max_length"), int) and isinstance(out.get(k), str):
            out[k], changed = out[k][:ctx["max_length"]], True
        elif t == "missing" and k in props:
            out[k], changed = synth(spec, props[k], mark, 1, k), True
        elif t == "extra_forbidden" and k in out:
            out.pop(k)
            changed = True
    return out if changed and out != body else None


def seed(spec: dict, target: str, tokens: dict[str, str], plan: dict, nonce: str, idents: dict | None = None) -> dict:
    """Fresh records for every 'seed:<name>' the plan uses, created as the subject through the app's own API, plus the
    unique values its request bodies need."""
    fam = families(operations(spec))
    refs: dict[str, str] = {}
    failures = []
    for role, ident in (idents or {}).items():
        for k, v in ident.items():
            refs[f"account.{role}.{k}"] = v
    wanted = sorted({v[5:] for c in plan["checks"] for v in c["params"].values() if v.startswith("seed:")} |
                    {v[5:] for c in plan["checks"] if c.get("state") and "params" in c["state"] for v in c["state"]["params"].values() if v.startswith("seed:")})
    for c in plan["checks"]:
        for ref in _seed_values(c.get("body")):
            kind, mark = ref.split(".", 1)
            if kind not in ("mail", "name", "phone"):  # account.* and record ids come from the run itself, never made up
                continue
            refs[ref] = (f"{mark}.{nonce}@example.com" if kind == "mail" else _phone(mark, nonce) if kind == "phone"
                         else f"vx{nonce}{hashlib.sha256(mark.encode()).hexdigest()[:6]}")
    for ref in wanted:
        if ref in refs:
            continue
        if ref.startswith("account."):
            failures.append({"ref": ref, "reason": "the account identifier is unknown"})
            continue
        name, purpose = ref.rsplit(".", 1)
        base = next((b for b in fam if _name(b) == name), None)
        if base is None or "subject" not in tokens:
            failures.append({"ref": ref, "reason": "no create endpoint or no subject account"})
            continue
        f = fam[base]
        body = synth(spec, f["create"]["body"] or {}, marker(base), nonce=nonce + purpose[:1])
        natural = isinstance(body, dict) and f["param"] in body
        if natural:  # the record is addressed by a field of its own (a title, a slug): unique per run and purpose
            body[f["param"]] = f"vx{nonce}{purpose}"
        status, resp, headers = _call(target + f["create"]["path"], "POST", body, tokens["subject"], form=f["create"]["content_type"] != "application/json")
        for _ in range(3):  # the application's own validation errors say which value it expects
            fixed = _repair(spec, f["create"]["body"] or {}, body, resp, marker(base)) if status == 422 else None
            if not fixed:
                break
            body = fixed
            status, resp, headers = _call(target + f["create"]["path"], "POST", body, tokens["subject"], form=f["create"]["content_type"] != "application/json")
        if not (status and 200 <= status < 300):  # a fallback: only what the schema requires and plain free text
            lean = synth(spec, f["create"]["body"] or {}, marker(base), nonce=nonce + purpose[:1], minimal=True)
            if isinstance(lean, dict) and lean != body:
                if natural:
                    lean[f["param"]] = body[f["param"]]
                body = lean
                status, resp, headers = _call(target + f["create"]["path"], "POST", body, tokens["subject"], form=f["create"]["content_type"] != "application/json")
        ok = bool(status and 200 <= status < 300)
        rid = (_id_of(resp, headers, f["param"]) if ok else None) or (body[f["param"]] if ok and natural else None)
        if rid:
            refs[ref] = str(rid)
            if purpose == "children":  # marked child records under the subject's record, through the app's own routes
                item = f"{base}/{{{f['param']}}}"
                made = 0
                for c in _child_creators(operations(spec), item)[:10]:
                    cbody = synth(spec, c["body"], CHILD_MARK, nonce=nonce + "c")
                    st, _, _ = _call(target + c["path"].replace("{" + f["param"] + "}", str(rid)), "POST", cbody, tokens["subject"])
                    made += bool(st and 200 <= st < 300)
                if not made:
                    failures.append({"ref": ref, "reason": "no child record could be created under it"})
        else:
            failures.append({"ref": ref, "reason": f"create returned {status}"})
    return {"refs": refs, "failures": failures}


OPENAPI_PATHS = ("/openapi.json", "/api/openapi.json", "/api/v1/openapi.json", "/v1/openapi.json", "/swagger.json", "/api/swagger.json",
                 "/docs/openapi.json", "/api-docs", "/v3/api-docs")


def discover(target: str, path: str | None = None) -> tuple[str | None, dict | None]:
    for p in ([path] if path else OPENAPI_PATHS):
        status, spec, _ = _call(target + p)
        if status == 200 and isinstance(spec, dict) and isinstance(spec.get("paths"), dict):
            return p, spec
    return None, None


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--target", required=True)
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--openapi", help="path of the API description on the target (default: common locations)")
    ap.add_argument("--firebase-auth", help="host:port of the Firebase Auth emulator (loopback)")
    ap.add_argument("--project", default="")
    ap.add_argument("--admin-claims", help="custom claims that make an administrator, as JSON")
    ap.add_argument("--admin-uid", help="user id of the administrator the app's synthetic settings name (Firebase Auth emulator)")
    ap.add_argument("--admin-login", help="file with {\"username\", \"password\"} of the administrator in the app's synthetic configuration")
    ap.add_argument("--hints", help="static-analysis hints: {\"GET /path\": {\"auth\": true, \"admin\": false, \"source\": {...}}}")
    ap.add_argument("--title", default="")
    a = ap.parse_args(argv)
    target = _loopback(a.target)
    where, spec = discover(target, a.openapi)
    if spec is None:
        raise SystemExit("the API description could not be read")
    nonce = secrets.token_hex(3)
    notes: list[str] = []
    idents: dict = {}
    if a.firebase_auth:
        tokens, idents = firebase_accounts(a.firebase_auth, a.project, json.loads(a.admin_claims) if a.admin_claims else None, a.admin_uid)
    else:
        admin = None
        if a.admin_login:
            with open(os.path.expanduser(a.admin_login), encoding="utf-8") as f:
                admin = json.load(f)
        tokens, idents, notes = app_accounts(spec, target, nonce, admin)
    hints = {}
    if a.hints:
        with open(a.hints, encoding="utf-8") as f:
            hints = json.load(f)
    plan = build_plan(spec, target, set(tokens), hints, a.title)
    out = os.path.expanduser(a.out_dir)
    os.makedirs(out, exist_ok=True)
    seeded = seed(spec, target, tokens, plan, nonce, idents)
    seeded.update({"accounts": sorted(tokens), "notes": notes, "openapi": where})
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
                      "records": len(seeded["refs"]), "record_failures": len(seeded["failures"]), "notes": notes, "openapi": where}))


if __name__ == "__main__":
    main()
