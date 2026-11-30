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
        self.assertEqual(v["account.read.api.users.user_id"], assertions.CHECK_EXPLOITED)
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


if __name__ == "__main__":
    unittest.main()
