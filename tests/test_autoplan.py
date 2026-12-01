"""Plans, test accounts and synthetic records generated from an application's own API description (no app-specific
script), run end to end against a small synthetic app on loopback."""

import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from aegis.local_validation import assertions, autoplan
from aegis.local_validation.plan import PlanError, digest, validate
from aegis.local_validation.runner import run

SPEC = {
    "openapi": "3.1.0",
    "paths": {
        "/api/signup": {"post": {"requestBody": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/Signup"}}}}}},
        "/api/login": {"post": {"requestBody": {"content": {"application/x-www-form-urlencoded": {"schema": {
            "type": "object", "properties": {"username": {"type": "string"}, "password": {"type": "string"}}, "required": ["username", "password"]}}}}}},
        "/api/me": {"get": {"security": [{"bearer": []}]}},
        "/api/users/me": {"get": {}},
        "/api/users/{user_id}": {"get": {}},
        "/api/users/{user_id}/profile": {"put": {"requestBody": {"content": {"application/json": {"schema": {
            "type": "object", "properties": {"email": {"type": "string", "format": "email"}}, "required": ["email"]}}}}}},
        "/api/members": {"get": {}},
        "/api/health": {"get": {}},
        "/api/admin/stats": {"get": {}},
        "/api/notes": {"post": {"requestBody": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/Note"}}}}}},
        "/api/notes/{note_id}": {
            "get": {}, "delete": {},
            "patch": {"requestBody": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/Note"}}}}}},
        "/api/notes/{note_id}/share": {"get": {}},
        "/api/docs": {"post": {"requestBody": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/Note"}}}}}},
        "/api/docs/{doc_id}": {"get": {}, "delete": {}},
        "/api/orgs/{org}/members/{uid}": {"get": {}},
    },
    "components": {"schemas": {
        "Signup": {"type": "object", "properties": {"email": {"type": "string", "format": "email"}, "password": {"type": "string"}},
                   "required": ["email", "password"]},
        "Note": {"type": "object", "properties": {"title": {"type": "string"}, "pinned": {"type": "boolean"}}, "required": ["title"]},
    }},
}


class App(BaseHTTPRequestHandler):
    """Notes: reading anyone's note is possible (the bug); share links, update and delete check the owner.
    /api/admin/stats is open to everyone (the bug, but no administrator account exists to prove the route)."""
    users: dict = {}
    notes: dict = {}
    seq = [0]

    def log_message(self, *a):
        pass

    def _send(self, code, obj=None):
        body = json.dumps(obj).encode() if obj is not None else b""
        self.send_response(code); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(body)))
        self.end_headers(); self.wfile.write(body)

    def _who(self):
        auth = self.headers.get("Authorization", "")
        return next((u for u, tok in App.users.items() if auth == f"Bearer {tok}"), None)

    def _body(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if "form" in (self.headers.get("Content-Type") or ""):
            return {k: v[0] for k, v in parse_qs(raw.decode()).items()}
        return json.loads(raw or b"{}")

    def do_GET(self):
        who, p = self._who(), self.path
        if p.startswith("/api/docs/"):  # owner-only reads, with a field that changes on every read
            d = App.notes.get(p.split("/")[3])
            if not d:
                return self._send(404, {})
            App.seq[0] += 1
            return self._send(200, {**d, "read_at": App.seq[0]}) if who == d["owner"] else self._send(403, {})
        if p == "/openapi.json":
            return self._send(200, SPEC)
        if p == "/api/me":
            return self._send(200, {"user": who}) if who else self._send(401, {})
        if p == "/api/users/me":
            return self._send(200, {"id": App.users[who].replace("tok", "u"), "email": who}) if who else self._send(401, {})
        if p.startswith("/api/users/"):  # BUG: any signed-in account reads any account
            u = next((e for e, t in App.users.items() if t.replace("tok", "u") == p.split("/")[3]), None)
            return self._send(200, {"id": p.split("/")[3], "email": u}) if who and u else self._send(404 if who else 401, {})
        if p == "/api/members":  # each account sees only itself
            return self._send(200, [{"email": who}]) if who else self._send(401, {})
        if p in ("/api/health", "/api/admin/stats"):
            return self._send(200, {"ok": True})
        if p.startswith("/api/notes/"):
            parts = p.split("/")
            note = App.notes.get(parts[3])
            if not note:
                return self._send(404, {})
            if len(parts) == 5:  # share link: owner only
                return self._send(200, {"url": "x"}) if who == note["owner"] else self._send(403, {})
            return self._send(200, note) if who else self._send(401, {})  # BUG: any signed-in user reads any note
        self._send(404, {})

    def do_POST(self):
        b = self._body()
        if self.path == "/api/signup":
            App.users.setdefault(b["email"], "tok-" + str(len(App.users) + 1))
            return self._send(201, {})
        if self.path == "/api/login":
            return self._send(200, {"access_token": App.users[b["username"]], "token_type": "bearer"}) if b.get("username") in App.users else self._send(400, {})
        if self.path in ("/api/notes", "/api/docs"):
            who = self._who()
            if not who:
                return self._send(401, {})
            App.seq[0] += 1
            nid = f"n{App.seq[0]}"
            App.notes[nid] = {"id": nid, "owner": who, **b}
            return self._send(201, App.notes[nid])
        self._send(404, {})

    def _owned(self):
        nid = self.path.split("/")[3]
        note, who = App.notes.get(nid), self._who()
        if not note:
            self._send(404, {}); return None
        if not who:
            self._send(401, {}); return None
        if who != note["owner"]:
            self._send(403, {}); return None
        return nid

    def do_PUT(self):  # profile change: owner only, the e-mail is replaced (users are keyed by e-mail here)
        uid, who = self.path.split("/")[3], self._who()
        if not who:
            return self._send(401, {})
        if App.users[who].replace("tok", "u") != uid:
            return self._send(403, {})
        b = self._body()
        App.users[b["email"]] = App.users.pop(who)
        self._send(200, {})

    def do_PATCH(self):
        nid = self._owned()
        if nid:
            App.notes[nid].update(self._body()); self._send(200, App.notes[nid])

    def do_DELETE(self):
        if self.path.startswith("/api/docs/"):  # BUG: any signed-in account deletes any doc
            nid = self.path.split("/")[3]
            if nid in App.notes and self._who():
                del App.notes[nid]; return self._send(204)
            return self._send(404 if self._who() else 401, {})
        nid = self._owned()
        if nid:
            del App.notes[nid]; self._send(204)


class AutoPlan(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), App)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.target = f"http://127.0.0.1:{cls.srv.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def test_plan_is_stable_and_lists_what_it_could_not_plan(self):
        p1 = autoplan.build_plan(SPEC, self.target, {"subject", "other_org"})
        p2 = autoplan.build_plan(SPEC, self.target, {"subject", "other_org"})
        self.assertEqual(digest(p1), digest(p2))  # one approval covers later runs: ids are resolved per run
        ids = {c["id"]: c for c in p1["checks"]}
        self.assertEqual(ids["api.notes.read"]["params"], {"note_id": "seed:api.notes.read"})
        self.assertEqual(ids["api.notes.delete"]["state"], {"path": "/api/notes/{note_id}", "params": {"note_id": "seed:api.notes.delete"}, "as": "subject", "watch": None})
        self.assertIn("auth.api.me", ids)  # declared security: anonymous must be refused
        gaps = {(g["method"], g["path"]): g["reason"] for g in p1["unplanned"]}
        self.assertIn("本来の公開範囲が不明", gaps[("GET", "/api/health")])  # not called a weakness
        self.assertIn("管理者の試験用アカウントがなく", gaps[("GET", "/api/admin/stats")])
        self.assertIn("合成データを作るAPIがない", gaps[("GET", "/api/orgs/{org}/members/{uid}")])
        self.assertEqual(validate(p1), p1)

    def test_end_to_end_accounts_records_and_verdicts(self):
        tokens, idents, notes = autoplan.app_accounts(SPEC, self.target, "abc123")
        self.assertEqual(set(tokens), {"subject", "other_org"}, notes)
        plan = autoplan.build_plan(SPEC, self.target, set(tokens))
        seeded = autoplan.seed(SPEC, self.target, tokens, plan, "abc123", idents)
        self.assertEqual(seeded["failures"], [])
        env = {autoplan.ROLE_ENV[r]: t for r, t in tokens.items()}
        report = run(plan, env, attestation={"ok": True}, refs=seeded["refs"])
        v = {r["id"]: r["verdict"] for r in report["results"]}
        self.assertEqual(v["api.notes.read"], assertions.CHECK_EXPLOITED)  # another account read the note
        self.assertEqual(v["api.notes.update"], assertions.CHECK_DEFENDED)
        self.assertEqual(v["api.notes.delete"], assertions.CHECK_DEFENDED)
        self.assertEqual(v["api.notes.read.share"], assertions.CHECK_DEFENDED)  # the share link checks the owner
        self.assertEqual(v["auth.api.me"], assertions.CHECK_DEFENDED)
        # another account deleted the record; the owner's own delete then fails: still a breach, not "unverified"
        self.assertEqual(v["api.docs.delete"], assertions.CHECK_EXPLOITED)
        # another account sees the subject's e-mail, but the API description says nothing about who may: review,
        # never "attack succeeded" (and never "safe")
        self.assertEqual(v["account.read.api.users.user_id"], assertions.CHECK_REVIEW)
        self.assertEqual(v["account.list.api.members"], assertions.CHECK_DEFENDED)
        # a read-back whose timestamp changes on every read is not mistaken for a change
        self.assertEqual(v["api.docs.read"], assertions.CHECK_DEFENDED)

    def test_a_missing_test_account_shrinks_checks_and_records_gaps(self):
        plan = autoplan.build_plan(SPEC, self.target, {"subject"})
        self.assertTrue(all(set(c["expect"]) <= {"subject", "anonymous"} for c in plan["checks"]))
        with self.assertRaises(PlanError):
            autoplan.build_plan(SPEC, self.target, set())

    def test_a_record_that_could_not_be_made_is_reported_unverified(self):
        plan = autoplan.build_plan(SPEC, self.target, {"subject", "other_org"})
        report = run(plan, {}, attestation={"ok": True}, refs={})
        notes = [r for r in report["results"] if r.get("note")]
        self.assertTrue(notes and all(r["verdict"] == assertions.CHECK_UNVERIFIED for r in notes))

    def test_generator_refuses_non_loopback_and_real_projects(self):
        with self.assertRaises(PlanError):
            autoplan.build_plan(SPEC, "http://10.0.0.5:8000", {"subject", "other_org"})
        with self.assertRaises(PlanError):
            autoplan._call("http://example.com/openapi.json")
        with self.assertRaises(ValueError):
            autoplan.firebase_accounts("127.0.0.1:9", "my-real-project", None)

    def test_state_read_back_is_restricted_to_plan_roles_on_the_target(self):
        plan = autoplan.build_plan(SPEC, self.target, {"subject", "other_org"})
        raw = json.loads(json.dumps(plan))
        upd = next(c for c in raw["checks"] if c["id"] == "api.notes.update")
        for bad in ({**upd["state"], "as": "anonymous"}, {**upd["state"], "as": "root"}, {**upd["state"], "path": "http://x/"},
                    {**upd["state"], "extra": 1}):
            upd["state"] = bad
            with self.assertRaises(PlanError):
                validate(raw)

    def test_cli_writes_private_tokens(self):
        with tempfile.TemporaryDirectory() as d:
            autoplan.main(["--target", self.target, "--out-dir", d])
            self.assertEqual(os.stat(os.path.join(d, "tokens.env")).st_mode & 0o777, 0o600)
            with open(os.path.join(d, "seed.json")) as f:
                seeded = json.load(f)
            self.assertTrue(seeded["refs"])
            self.assertNotIn("tok-", json.dumps(seeded))  # credentials never land in the seed (it is hashed into evidence)


ACC_SPEC = {
    "openapi": "3.0.0",
    "paths": {
        "/signup": {"post": {"requestBody": {"content": {"application/json": {"schema": {
            "type": "object", "properties": {"username": {"type": "string"}, "email": {"type": "string"}, "password": {"type": "string"}},
            "required": ["username", "email", "password"]}}}}}},
        "/login": {"post": {"requestBody": {"content": {"application/json": {"schema": {
            "type": "object", "properties": {"username": {"type": "string"}, "password": {"type": "string"}}}}}}}},
        "/me": {"get": {"security": [{"bearer": []}], "responses": {"200": {"content": {"application/json": {"schema": {
            "type": "object", "properties": {"data": {"type": "object", "properties": {
                "username": {"type": "string"}, "email": {"type": "string"}, "admin": {"type": "boolean"}}}}}}}}}}},
        "/users": {"get": {}},
        "/users/_debug": {"get": {}},
        "/profile": {"get": {"security": [{"bearer": []}]}, "put": {"security": [{"bearer": []}], "requestBody": {"content": {"application/json": {"schema": {
            "type": "object", "properties": {"username": {"type": "string"}, "nickname": {"type": "string"}}, "required": ["username"]}}}}}},
        "/users/{username}/password": {"put": {"security": [{"bearer": []}], "requestBody": {"content": {"application/json": {"schema": {
            "type": "object", "properties": {"password": {"type": "string"}}, "required": ["password"]}}}}}},
    },
}


def accounts_app(vuln: bool):
    users: dict = {}

    class A(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, obj=None):
            body = json.dumps(obj).encode() if obj is not None else b""
            self.send_response(code); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(body)))
            self.end_headers(); self.wfile.write(body)

        def _who(self):
            auth = self.headers.get("Authorization", "")
            return next((u for u, d in users.items() if auth == f"Bearer t-{u}"), None)

        def _body(self):
            return json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")

        def do_GET(self):
            who = self._who()
            if self.path == "/openapi.json":
                return self._send(200, ACC_SPEC)
            if self.path == "/me":
                return self._send(200, {"data": {"username": who, **{k: users[who][k] for k in ("email", "admin")}}}) if who else self._send(401, {})
            if self.path == "/users":  # e-mails of every account to anyone: the spec does not say whether that is intended
                return self._send(200, [{"username": u, "email": d["email"]} for u, d in users.items()])
            if self.path == "/users/_debug":  # BUG (both builds): passwords in plain text to anyone
                return self._send(200, [{"username": u, **d} for u, d in users.items()])
            if self.path == "/profile":
                return self._send(200, {"username": who, "nickname": users[who].get("nickname")}) if who else self._send(401, {})
            self._send(404, {})

        def do_POST(self):
            b = self._body()
            if self.path == "/signup":
                if b["username"] in users:
                    return self._send(200, {"status": "fail"})
                users[b["username"]] = {"email": b["email"], "password": b["password"], "admin": bool(vuln and b.get("admin"))}  # BUG when vuln
                return self._send(201, {"status": "success"})
            if self.path == "/login":  # a wrong password is a 200 with an error message: the status proves nothing
                u = users.get(b.get("username"))
                return self._send(200, {"auth_token": f"t-{b['username']}"} if u and u["password"] == b.get("password") else {"status": "fail"})
            self._send(404, {})

        def do_PUT(self):
            if self.path == "/profile":  # BUG when vuln: the account to change is taken from the body
                who, b = self._who(), self._body()
                if not who:
                    return self._send(401, {})
                if not vuln and b.get("username") not in (None, who):
                    return self._send(403, {})  # another account named: refused (writing the caller's own is tested separately)
                target = b.get("username") if vuln else who
                if target not in users:
                    return self._send(404, {})
                users[target]["nickname"] = b.get("nickname")
                return self._send(200, {})
            who, name = self._who(), self.path.split("/")[2]
            if not who:
                return self._send(401, {})
            if name not in users:
                return self._send(404, {})
            if not vuln and who != name:
                return self._send(403, {})
            users[name]["password"] = self._body()["password"]  # BUG when vuln: anyone changes anyone's password
            self._send(204)
    return A


class AccountChecks(unittest.TestCase):
    """Account takeover and privilege checks observe the state change (logging in, reading the privilege back),
    never the status; exposed e-mails follow the API description, plain-text passwords are always a leak."""

    def _run(self, vuln: bool) -> dict:
        srv = ThreadingHTTPServer(("127.0.0.1", 0), accounts_app(vuln))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        target = f"http://127.0.0.1:{srv.server_address[1]}"
        tokens, idents, notes = autoplan.app_accounts(ACC_SPEC, target, "n1")
        self.assertEqual(set(tokens), {"subject", "other_org"}, notes)
        plan = autoplan.build_plan(ACC_SPEC, target, set(tokens))
        self.assertEqual(validate(plan), plan)
        seeded = autoplan.seed(ACC_SPEC, target, tokens, plan, "n1", idents)
        report = run(plan, {autoplan.ROLE_ENV[r]: t for r, t in tokens.items()}, attestation={"ok": True}, refs=seeded["refs"])
        return {r["id"]: r for r in report["results"]}

    def test_vulnerable_build(self):
        r = self._run(True)
        self.assertEqual(r["account.list.users"]["verdict"], assertions.CHECK_REVIEW)  # e-mail only, access undeclared
        self.assertEqual(r["account.list.users._debug"]["verdict"], assertions.CHECK_EXPLOITED)  # the password itself
        self.assertTrue(r["account.list.users._debug"]["roles"]["anonymous"]["secret_seen"])
        pw = r["account.password.users.username.password"]
        self.assertEqual(pw["verdict"], assertions.CHECK_EXPLOITED)
        self.assertTrue(pw["roles"]["other_org"]["state_changed"])  # the new password logs in: observed, not inferred
        self.assertEqual(r["account.privilege.signup"]["verdict"], assertions.CHECK_EXPLOITED)
        prof = r["account.update.profile.put"]
        self.assertEqual(prof["verdict"], assertions.CHECK_EXPLOITED)
        # the owner's own change is still observed after the attacker's (each caller writes its own marker)
        self.assertEqual(prof["roles"]["subject"]["verdict"], assertions.ALLOWED)

    def test_secure_build(self):
        r = self._run(False)
        self.assertEqual(r["account.list.users"]["verdict"], assertions.CHECK_REVIEW)
        self.assertEqual(r["account.list.users._debug"]["verdict"], assertions.CHECK_EXPLOITED)
        self.assertEqual(r["account.password.users.username.password"]["verdict"], assertions.CHECK_DEFENDED)
        self.assertEqual(r["account.privilege.signup"]["verdict"], assertions.CHECK_DEFENDED)  # the field was ignored
        self.assertEqual(r["account.update.profile.put"]["verdict"], assertions.CHECK_DEFENDED)

    def test_identity_exposure_rules(self):
        rv = assertions.role_verdict
        self.assertEqual(rv("deny", "anonymous", 200, True, "scope", None, False, "identity", True), assertions.EXPLOITED)
        self.assertEqual(rv("deny", "anonymous", 200, True, "scope", None, False, "identity", False), assertions.REVIEW)
        self.assertEqual(rv("deny", "other_org", 200, True, "marker", None, False, "identity", True), assertions.REVIEW)
        self.assertEqual(rv("deny", "other_org", 200, False, "marker", None, True, "identity", False), assertions.EXPLOITED)
        self.assertEqual(rv("deny", "anonymous", 200, False, "privilege", None), assertions.INCONCLUSIVE)  # unreadable is not safe

    def test_body_named_account_changes(self):
        base = {"/login": {"post": {"requestBody": {"content": {"application/json": {"schema": {
                    "type": "object", "properties": {"username": {"type": "string"}, "password": {"type": "string"}}}}}}}},
                "/profile": {"get": {}}}
        def plan(required):
            spec = {"paths": {**base, "/profile": {"get": {}, "put": {"requestBody": {"content": {"application/json": {"schema": {
                "type": "object", "properties": {"username": {"type": "string"}, "first_name": {"type": "string"}}, "required": required}}}}}},
                "/users/update_role": {"put": {"requestBody": {"content": {"application/json": {"schema": {
                    "type": "object", "properties": {"username": {"type": "string"}, "role": {"type": "string"}}, "required": ["username", "role"]}}}}}}}}
            return {c["id"]: c for c in autoplan.build_plan(spec, "http://127.0.0.1:1", {"subject", "other_org"}, {"_enums": {"role": ["Customer", "Employee"]}})["checks"]}
        ids = plan(["username"])  # the body names the account to change: another account must not change the subject's
        self.assertEqual(ids["account.update.profile.put"]["body"]["username"], "seed:account.subject.username")
        self.assertEqual(ids["account.privilege.users.update_role"]["state"]["value"], "Employee")  # a role name from the code
        self.assertNotIn("account.update.profile.put", plan([]))  # an optional e-mail/username on "my profile" is a new value

    def test_child_records_and_routes_taking_a_known_record_id(self):
        body = {"requestBody": {"content": {"application/json": {"schema": {"type": "object", "properties": {"title": {"type": "string"}}}}}}}
        spec = {"paths": {"/x": {"post": body}, "/x/{x_id}": {"get": {}}, "/x/{x_id}/items": {"get": {}, "post": body},
                          "/x/{x_id}/run:go": {"post": body}, "/reports/{x_id}": {"get": {}}}}
        ids = {c["id"]: c for c in autoplan.build_plan(spec, "http://127.0.0.1:1", {"subject", "other_org"})["checks"]}
        self.assertEqual(ids["x.read.items.data"]["marker"], autoplan.CHILD_MARK)  # the subject's own child data, looked for
        self.assertEqual(ids["x.write.items"]["state"]["path"], "/x/{x_id}/items")  # writing into the subject's record
        self.assertEqual(ids["x.read.via.reports.x_id"]["params"], {"x_id": "seed:x.read"})
        self.assertNotIn("x.write.run_go", ids)  # actions (":generate") are not child records

    def test_review_fixes_privilege_and_shared_lists(self):
        rv = assertions.role_verdict
        # a signed-in caller whose request never reached the control (404, 401, 409) is not a defence
        for st in (401, 404, 409):
            self.assertEqual(rv("deny", "subject", st, False, "privilege", False), assertions.INCONCLUSIVE, st)
        self.assertEqual(rv("deny", "subject", 403, False, "privilege", False), assertions.DEFENDED)
        self.assertEqual(rv("deny", "subject", 200, False, "privilege", False), assertions.DEFENDED)  # field ignored
        body = {"requestBody": {"content": {"application/json": {"schema": {"type": "object", "required": ["username", "role"],
                "properties": {"username": {"type": "string"}, "role": {"type": "string", "enum": ["employee", "manager", "admin"]}}}}}}}
        spec = {"paths": {"/login": {"post": {"requestBody": {"content": {"application/json": {"schema": {"type": "object", "properties": {
                    "username": {"type": "string"}, "password": {"type": "string"}}}}}}}}, "/profile": {"get": {}}, "/roles": {"put": body},
                "/comments": {"get": {}, "post": {"requestBody": {"content": {"application/json": {"schema": {"type": "object", "required": ["username"],
                    "properties": {"username": {"type": "string"}, "text": {"type": "string"}}}}}}}}}}
        ids = {c["id"]: c for c in autoplan.build_plan(spec, "http://127.0.0.1:1", {"subject", "other_org"})["checks"]}
        self.assertEqual(ids["account.privilege.roles"]["body"]["role"], "admin")  # the most privileged, not the default
        with_admin = {c["id"]: c for c in autoplan.build_plan(spec, "http://127.0.0.1:1", {"subject", "other_org", "admin"})["checks"]}
        # an administrator granting the privilege is the legitimate use a fix must keep
        self.assertEqual(with_admin["account.privilege.roles"]["expect"], {"subject": "deny", "admin": "allow"})
        # a comment naming the subject is read back through the subject's own profile, never the shared list
        self.assertEqual(ids["account.update.comments.post"]["state"]["path"], "/profile")

    def test_a_read_back_that_never_reads_the_record_is_no_defence(self):
        class Blind(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _reply(self, code):
                self.send_response(code); self.send_header("Content-Length", "2"); self.end_headers(); self.wfile.write(b"{}")

            def do_GET(self):  # the read-back route fails for everyone
                self._reply(404)

            def do_PUT(self):
                self.rfile.read(int(self.headers.get("Content-Length") or 0)); self._reply(200)
        srv = ThreadingHTTPServer(("127.0.0.1", 0), Blind)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        w = autoplan.marker("w")
        plan = validate({"version": 1, "target": f"http://127.0.0.1:{srv.server_address[1]}", "roles": {
            "subject": {"token_env": "VULNIX_TEST_TOKEN_SUBJECT"}, "other_org": {"token_env": "VULNIX_TEST_TOKEN_OTHER"}},
            "checks": [{"id": "r.update", "kind": "object_ownership", "method": "PUT", "path": "/r/{id}", "params": {"id": "x1"}, "disposable": True,
                        "allow_proof": "status", "body": {"title": w}, "state": {"path": "/r/{id}", "params": {"id": "x1"}, "as": "subject", "watch": w},
                        "expect": {"other_org": "deny", "subject": "allow"}}]})
        rep = run(plan, {"VULNIX_TEST_TOKEN_SUBJECT": "a", "VULNIX_TEST_TOKEN_OTHER": "b"}, attestation={"ok": True})
        self.assertEqual(rep["results"][0]["verdict"], assertions.CHECK_UNVERIFIED)
        self.assertEqual(rep["results"][0]["roles"]["other_org"]["verdict"], assertions.INCONCLUSIVE)

    def test_same_answer_as_for_a_missing_record_is_a_refusal(self):
        rv = assertions.role_verdict
        self.assertEqual(rv("deny", "other_org", 200, False, "status", None, False, None, False, True), assertions.DEFENDED)
        self.assertEqual(rv("deny", "other_org", 200, False, "status", None, False, None, False, False), assertions.SUCCEEDED)
        self.assertEqual(rv("deny", "other_org", 200, True, "status", None, False, None, False, True), assertions.EXPLOITED)  # data wins
        self.assertEqual(rv("deny", "other_org", 200, False, "status", True, False, None, False, True), assertions.EXPLOITED)  # a change too

    def test_privilege_checks_need_a_read_back(self):
        raw = {"version": 1, "target": "http://127.0.0.1:1", "roles": {"anonymous": None},
               "checks": [{"id": "p", "kind": "privilege_escalation", "method": "POST", "path": "/signup", "disposable": True,
                           "allow_proof": "privilege", "expect": {"anonymous": "deny"}, "body": {},
                           "state": {"login": "/login", "fields": {"username": "x", "password": "y"}}}]}
        with self.assertRaises(PlanError):
            validate(raw)
        raw["checks"][0]["state"].update({"me": "http://evil/", "field": "admin"})
        with self.assertRaises(PlanError):
            validate(raw)
        raw["checks"][0]["state"]["me"] = "/me"
        self.assertEqual(validate(raw)["checks"][0]["state"]["field"], "admin")
        for bad in ({"login": "/login", "fields": {"username": "x"}, "me": None, "field": "admin"},  # never read back
                    {"probe": "http://127.0.0.1:1/x", "field": "admin"}):
            raw["checks"][0]["state"] = bad
            with self.assertRaises(PlanError):
                validate(raw)

    def test_sign_up_without_required_list_still_gets_identity_and_password(self):
        schema = {"type": "object", "properties": {"username": {"type": "string"}, "password": {"type": "string"},
                                                   "email": {"type": "string"}, "color": {"type": "string"}}}
        body = autoplan.synth({}, schema, autoplan.marker("a"), nonce="n")
        self.assertEqual(set(body), {"username", "password", "email"})  # no made-up colour

    def test_account_references_in_bodies_are_never_made_up(self):
        plan = {"checks": [{"params": {}, "state": None, "body": {"username": "seed:account.subject.username", "email": "seed:mail.x"}}]}
        seeded = autoplan.seed({"paths": {}}, "http://127.0.0.1:1", {}, plan, "n1", {"subject": {"username": "real-user"}})
        self.assertEqual(seeded["refs"]["account.subject.username"], "real-user")
        self.assertTrue(seeded["refs"]["mail.x"].endswith("@example.com"))

    def test_validation_errors_repair_the_record_body(self):
        schema = {"type": "object", "properties": {"kind": {"type": "string"}, "color": {"type": "string"}, "title": {"type": "string"}}}
        body = {"kind": "x", "color": "VULNIX-SYN-0123456789abcdef", "junk": 1}
        resp = {"detail": [{"type": "literal_error", "loc": ["body", "kind"], "ctx": {"expected": "'session'"}},
                           {"type": "string_too_long", "loc": ["body", "color"], "ctx": {"max_length": 7}},
                           {"type": "missing", "loc": ["body", "title"]}, {"type": "extra_forbidden", "loc": ["body", "junk"]}]}
        fixed = autoplan._repair({}, schema, body, resp, autoplan.marker("x"))
        self.assertEqual((fixed["kind"], len(fixed["color"]), fixed["title"]), ("session", 7, autoplan.marker("x")))
        self.assertNotIn("junk", fixed)
        self.assertIsNone(autoplan._repair({}, schema, body, {"detail": "nope"}, "m"))

    def test_the_allowed_callers_change_stays_observable_after_an_escalation(self):
        def app(vuln):
            roles = {"sub": "Customer", "adm": "Employee"}
            class H(BaseHTTPRequestHandler):
                def log_message(self, *a): pass
                def _send(self, code, obj):
                    b = json.dumps(obj).encode()
                    self.send_response(code); self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
                def _who(self):
                    return self.headers.get("Authorization", "").replace("Bearer ", "") or None
                def do_GET(self):
                    who = self._who()
                    return self._send(200, {"username": who, "role": roles[who]}) if who in roles else self._send(401, {})
                def do_POST(self):
                    form = parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
                    return self._send(200, {"access_token": form["username"][0]})
                def do_PUT(self):
                    who, body = self._who(), json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                    if who not in roles or (not vuln and roles[who] != "Employee"):
                        return self._send(403, {})
                    roles[body["username"]] = body["role"]
                    return self._send(200, {})
            return H
        def go(vuln):
            srv = ThreadingHTTPServer(("127.0.0.1", 0), app(vuln))
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            self.addCleanup(srv.shutdown)
            plan = validate({"version": 1, "target": f"http://127.0.0.1:{srv.server_address[1]}",
                             "roles": {"subject": {"token_env": "VULNIX_TEST_TOKEN_S"}, "admin": {"token_env": "VULNIX_TEST_TOKEN_A"}},
                             "checks": [{"id": "role", "kind": "privilege_escalation", "method": "PUT", "path": "/users/update_role",
                                         "disposable": True, "allow_proof": "privilege", "expect": {"subject": "deny", "admin": "allow"},
                                         "body": {"username": "sub", "role": "Employee"},
                                         "state": {"login": "/token", "form": True, "fields": {"username": "sub", "password": "p"},
                                                   "me": "/profile", "field": "role", "value": "Employee"}}]})
            return run(plan, {"VULNIX_TEST_TOKEN_S": "sub", "VULNIX_TEST_TOKEN_A": "adm"}, attestation={"ok": True})["results"][0]
        r = go(True)
        self.assertEqual(r["roles"]["subject"]["verdict"], assertions.EXPLOITED)
        self.assertEqual(r["roles"]["admin"]["verdict"], assertions.ALLOWED)  # restored first, then observed
        self.assertTrue(r["roles"]["admin"]["restored_before"])
        r = go(False)
        self.assertEqual((r["verdict"], r["roles"]["admin"]["verdict"]), (assertions.CHECK_DEFENDED, assertions.ALLOWED))
        self.assertNotIn("restored_before", r["roles"]["admin"])

    def test_every_caller_of_a_change_starts_from_the_same_database_state(self):
        state = {"role": "Customer"}
        resets = []
        class H(BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def _send(self, code, obj):
                b = json.dumps(obj).encode()
                self.send_response(code); self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
            def do_GET(self):
                return self._send(200, {"role": state["role"]})
            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                return self._send(200, {"access_token": "t"})
            def do_PUT(self):
                state["role"] = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["role"]
                return self._send(200, {})
        srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        plan = validate({"version": 1, "target": f"http://127.0.0.1:{srv.server_address[1]}",
                         "roles": {"subject": {"token_env": "VULNIX_TEST_TOKEN_S"}, "admin": {"token_env": "VULNIX_TEST_TOKEN_A"}},
                         "checks": [{"id": "role", "kind": "privilege_escalation", "method": "PUT", "path": "/r", "disposable": True,
                                     "allow_proof": "privilege", "expect": {"subject": "deny", "admin": "allow"}, "body": {"role": "Employee"},
                                     "state": {"login": "/token", "form": True, "fields": {"username": "s", "password": "p"},
                                               "me": "/me", "field": "role", "value": "Employee"}}]})
        def reset():
            resets.append(state["role"]); state["role"] = "Customer"; return True
        rep = run(plan, {"VULNIX_TEST_TOKEN_S": "s", "VULNIX_TEST_TOKEN_A": "a"}, attestation={"ok": True}, reset=reset)
        r = rep["results"][0]
        self.assertEqual(resets, ["Customer", "Employee"])  # the admin started from the state before the escalation
        self.assertEqual((r["roles"]["subject"]["verdict"], r["roles"]["admin"]["verdict"]), (assertions.EXPLOITED, assertions.ALLOWED))
        self.assertTrue(r["roles"]["admin"]["reset"])
        self.assertNotIn("restored_before", r["roles"]["admin"])  # no API undo needed
        self.assertEqual(rep["state_reset"], "snapshot")
        rep = run(plan, {"VULNIX_TEST_TOKEN_S": "s", "VULNIX_TEST_TOKEN_A": "a"}, attestation={"ok": True}, reset=lambda: False)
        self.assertEqual(rep["results"][0]["verdict"], assertions.CHECK_UNVERIFIED)  # an unknown starting state proves nothing

    def test_a_refusal_is_judged_by_who_calls_and_what_changed_not_by_the_status(self):
        def go(mode):
            prof = {"sub": "", "att": ""}
            class H(BaseHTTPRequestHandler):
                def log_message(self, *a): pass
                def _send(self, code, obj):
                    b = json.dumps(obj).encode()
                    self.send_response(code); self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
                def do_GET(self):
                    who = self.headers.get("Authorization", "").replace("Bearer ", "")
                    return self._send(200, {"username": who, "bio": prof[who]})
                def do_PUT(self):
                    who = self.headers.get("Authorization", "").replace("Bearer ", "")
                    body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                    if mode == "vulnerable":
                        prof[body["username"]] = body["bio"]
                    elif body["username"] != who:
                        if mode == "taken":
                            return self._send(400, {"detail": "Username already taken"})
                        if mode == "writes_self":
                            prof[who] = body["bio"]  # the named account is ignored: the caller's own profile changes
                            return self._send(200, {})
                        if mode == "everyone":
                            return self._send(400, {})
                    elif mode == "everyone":
                        return self._send(400, {})
                    else:
                        prof[who] = body["bio"]
                    return self._send(200, {})
            srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            self.addCleanup(srv.shutdown)
            w = autoplan.marker("w")
            plan = validate({"version": 1, "target": f"http://127.0.0.1:{srv.server_address[1]}",
                             "roles": {"subject": {"token_env": "VULNIX_TEST_TOKEN_S"}, "other_org": {"token_env": "VULNIX_TEST_TOKEN_O"}},
                             "checks": [{"id": "p", "kind": "object_ownership", "method": "PUT", "path": "/profile", "allow_proof": "status", "disposable": True,
                                         "expect": {"other_org": "deny", "subject": "allow"}, "body": {"username": "sub", "bio": w},
                                         "state": {"path": "/profile", "params": {}, "as": "subject", "watch": w}}]})
            return run(plan, {"VULNIX_TEST_TOKEN_S": "sub", "VULNIX_TEST_TOKEN_O": "att"}, attestation={"ok": True})["results"][0]
        self.assertEqual(go("vulnerable")["verdict"], assertions.CHECK_EXPLOITED)
        r = go("taken")  # 400 while the same request worked for the owner and nothing changed: no impact, not proven authorization
        self.assertEqual((r["roles"]["other_org"]["verdict"], r["roles"]["other_org"]["own_changed"]), (assertions.UNAFFECTED, False))
        r = go("writes_self")  # the subject was spared, but the attacker's own profile was rewritten
        self.assertEqual((r["roles"]["other_org"]["verdict"], r["roles"]["other_org"]["own_changed"]), (assertions.REVIEW, True))
        self.assertNotEqual(r["verdict"], assertions.CHECK_DEFENDED)
        self.assertEqual(go("everyone")["verdict"], assertions.CHECK_UNVERIFIED)  # refusing the owner too is no fix

    def test_privilege_values_unknown_are_never_safe(self):
        from aegis.local_validation.runner import _privilege
        for v in (True, 1, "1", "true", "admin", "SuperAdmin", ["user", "admin"]):
            self.assertEqual(_privilege(v), "granted", v)
        for v in (False, 0, None, "user", "", ["member"]):
            self.assertEqual(_privilege(v), "not-granted", v)
        for v in (7, "editor", {"x": 1}, ["editor"]):
            self.assertEqual(_privilege(v), "unreadable", v)

    def test_password_body_changes_only_the_password(self):
        spec = {**ACC_SPEC, "paths": {**ACC_SPEC["paths"], "/users/{username}/password": {"put": {"requestBody": {"content": {"application/json": {"schema": {
            "type": "object", "properties": {"current_password": {"type": "string"}, "new_password": {"type": "string"},
                                             "email": {"type": "string"}, "is_active": {"type": "boolean"}}, "required": ["new_password"]}}}}}}}}
        plan = autoplan.build_plan(spec, "http://127.0.0.1:1", {"subject", "other_org"})
        c = next(x for x in plan["checks"] if x["kind"] == "account_takeover")
        self.assertEqual(set(c["body"]), {"current_password", "new_password"})  # no e-mail change, no deactivation
        self.assertEqual(c["body"]["current_password"], autoplan.SUBJECT_PASSWORD)
        self.assertEqual(c["state"]["fields"]["password"], c["body"]["new_password"])


if __name__ == "__main__":
    unittest.main()
