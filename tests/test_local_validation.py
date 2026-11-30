import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from aegis.local_validation import assertions, attest
from aegis.local_validation.plan import PlanError, digest, validate
from aegis.local_validation.runner import main, run

MARK = "VULNIX-SYN-a1b2c3d4e5f6"
ISOLATED = {"ok": True}


class App(BaseHTTPRequestHandler):
    """A tiny synthetic app. /safe/{id} checks the owner, /leaky/{id} does not, /broken never shows the data,
    /store/r1 is a record: PATCH by the owner changes it; /sneaky/r1 returns 403 but changes it anyway."""
    record = {"v": 0}

    def log_message(self, *a):
        pass

    def _who(self):
        return {"Bearer owner": "owner", "Bearer other": "other"}.get(self.headers.get("Authorization", ""))

    def _send(self, code, body=b""):
        self.send_response(code); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)

    def do_GET(self):
        who = self._who()
        if self.path == "/_probe/r1":
            return self._send(200, json.dumps(App.record).encode())
        if self.path == "/redirect":
            self.send_response(302); self.send_header("Location", "http://198.51.100.1/"); self.send_header("Content-Length", "0"); self.end_headers(); return
        if who is None:
            return self._send(401)
        if self.path == "/safe/r1" and who != "owner":
            return self._send(404)
        if self.path in ("/safe/r1", "/leaky/r1"):
            return self._send(200, json.dumps({"id": "r1", "title": MARK}).encode())
        if self.path == "/broken/r1":
            return self._send(500)
        self._send(404)

    def do_PATCH(self):
        who = self._who()
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path == "/store/r1":
            if who != "owner":
                return self._send(403 if who else 401)
            App.record["v"] += 1
            return self._send(200, b"{}")
        if self.path == "/sneaky/r1":
            App.record["v"] += 1
            return self._send(403 if who != "owner" else 200, b"{}")
        if self.path == "/noop/r1":
            return self._send(200 if who else 401, b"{}")
        self._send(404)


def plan(port, path="/safe/{id}", expect=None, **extra):
    check = {"id": "c1", "kind": "object_ownership", "method": "GET", "path": path, "params": {"id": "r1"}, "marker": MARK,
             "expect": expect or {"subject": "allow", "other_org": "deny", "anonymous": "deny"}}
    check.update(extra)
    return {"version": 1, "target": f"http://127.0.0.1:{port}", "environment": "unit test",
            "roles": {"subject": {"token_env": "VULNIX_TEST_TOKEN_OWNER"}, "other_org": {"token_env": "VULNIX_TEST_TOKEN_OTHER"}, "anonymous": None},
            "checks": [check]}


class LocalValidationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), App)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    env = {"VULNIX_TEST_TOKEN_OWNER": "owner", "VULNIX_TEST_TOKEN_OTHER": "other"}

    def go(self, p, env=None, attestation=ISOLATED):
        return run(validate(p), self.env if env is None else env, attestation=attestation)["results"][0]

    def test_owner_check_holds_and_missing_check_is_exploited(self):
        safe = self.go(plan(self.port))
        self.assertEqual(safe["verdict"], "defended")
        self.assertEqual(safe["roles"]["other_org"]["status"], 404)
        leaky = self.go(plan(self.port, "/leaky/{id}"))
        self.assertEqual(leaky["verdict"], "exploited")
        self.assertTrue(leaky["roles"]["other_org"]["marker_seen"])

    def test_no_defence_is_confirmed_outside_a_confirmed_isolated_environment(self):
        self.assertEqual(self.go(plan(self.port), attestation=None)["verdict"], "unverified")
        self.assertEqual(self.go(plan(self.port), attestation={"ok": False})["verdict"], "unverified")
        # a breach is still reported: it was observed
        self.assertEqual(self.go(plan(self.port, "/leaky/{id}"), attestation=None)["verdict"], "exploited")

    def test_a_denial_without_a_working_baseline_proves_nothing(self):
        r = self.go(plan(self.port, "/broken/{id}"))
        self.assertEqual(r["roles"]["subject"]["verdict"], "baseline_failed")
        self.assertEqual(r["verdict"], "unverified")
        self.assertEqual(self.go(plan(self.port), env={"VULNIX_TEST_TOKEN_OWNER": "owner"})["verdict"], "unverified")
        with self.assertRaises(PlanError):  # every check needs an allowed role
            validate(plan(1, expect={"other_org": "deny", "anonymous": "deny"}))

    def test_changes_are_judged_by_the_test_database_state(self):
        probe = {"probe": f"http://127.0.0.1:{self.port}/_probe/r1"}
        common = dict(method="PATCH", disposable=True, marker=None, allow_proof="status", state=probe, body={"title": "x"})
        ok = self.go(plan(self.port, "/store/{id}", **common))
        self.assertEqual(ok["verdict"], "defended")
        self.assertEqual([ok["roles"][r]["state_changed"] for r in ("other_org", "anonymous", "subject")], [False, False, True])
        # refused with 403, but the record changed: a breach
        sneaky = self.go(plan(self.port, "/sneaky/{id}", **common))
        self.assertEqual(sneaky["roles"]["other_org"]["verdict"], "exploited")
        self.assertEqual(sneaky["verdict"], "exploited")
        # the owner's change never reaches the database: the test proves nothing
        self.assertEqual(self.go(plan(self.port, "/noop/{id}", **common))["verdict"], "unverified")
        with self.assertRaises(PlanError):  # a change without a state probe is not accepted
            validate(plan(1, "/store/{id}", method="PATCH", disposable=True, marker=None, allow_proof="status"))
        with self.assertRaises(PlanError):  # the probe is loopback only
            validate(plan(1, "/store/{id}", **{**common, "state": {"probe": "http://10.0.0.1/x"}}))

    def test_status_rules(self):
        v = assertions.role_verdict
        self.assertEqual(v("deny", "other_org", 401, False), "inconclusive")  # credential refused, not an authz decision
        self.assertEqual(v("deny", "anonymous", 401, False), "defended")
        self.assertEqual(v("deny", "other_org", 429, False), "inconclusive")
        self.assertEqual(v("deny", "other_org", 200, False), "review")
        self.assertEqual(v("deny", "other_org", 403, True), "exploited")  # data in a refusal is still a leak
        # an unauthorised request that succeeded, without observed data or record change: not a proven leak
        self.assertEqual(v("deny", "other_org", 204, False, "status"), "succeeded")
        self.assertEqual(assertions.check_verdict({"subject": "allowed", "other_org": "succeeded"}), "unauthorized_success")

    def test_redirects_are_not_followed_and_bodies_are_not_kept(self):
        r = self.go(plan(self.port, "/redirect", {"subject": "allow", "anonymous": "deny"}, params={}, marker=None, allow_proof="status"))
        self.assertEqual(r["roles"]["anonymous"]["status"], 302)
        self.assertNotIn(MARK, json.dumps(run(validate(plan(self.port, "/leaky/{id}")), self.env, attestation=ISOLATED)))

    def test_only_loopback_synthetic_plans_are_accepted(self):
        for target in ("http://10.0.0.5:8000", "https://example.com", "http://user:pw@127.0.0.1:1", "http://127.0.0.1:1/api"):
            p = plan(1); p["target"] = target
            with self.assertRaises(PlanError):
                validate(p)
        with self.assertRaises(PlanError):  # changing requests only on disposable records
            validate(plan(1, method="DELETE"))
        with self.assertRaises(PlanError):
            validate(plan(1, marker="real-customer-title"))
        p = plan(1); p["roles"]["subject"] = {"token_env": "HOME"}
        with self.assertRaises(PlanError):
            validate(p)

    def test_source_manifest_and_run_needs_the_digest_of_the_shown_plan(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(f"{d}/routes/__pycache__")
            open(f"{d}/routes/a.py", "w").write("x = 1\n")
            open(f"{d}/routes/__pycache__/a.cpython-312.pyc", "w").write("junk")
            m1 = attest.source_manifest(d, "app/")
            self.assertEqual(m1["files"], 1)
            open(f"{d}/routes/a.py", "w").write("x = 2\n")
            self.assertNotEqual(attest.source_manifest(d, "app/")["sha256"], m1["sha256"])
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump(plan(self.port), f)
        try:
            with self.assertRaises(SystemExit):
                main([f.name, "--approve", "0" * 64])
            self.assertEqual(len(digest(validate(plan(self.port)))), 64)
        finally:
            os.unlink(f.name)


if __name__ == "__main__":
    unittest.main()
