import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from aegis.local_validation import assertions
from aegis.local_validation.plan import PlanError, digest, validate
from aegis.local_validation.runner import main, run

MARK = "VULNIX-SYN-a1b2c3d4e5f6"


class App(BaseHTTPRequestHandler):
    """A tiny synthetic app: /safe/{id} checks the owner, /leaky/{id} does not, /broken never shows the data."""
    def log_message(self, *a):
        pass

    def do_GET(self):
        who = {"Bearer owner": "owner", "Bearer other": "other"}.get(self.headers.get("Authorization", ""))
        if self.path == "/redirect":
            self.send_response(302); self.send_header("Location", "http://198.51.100.1/"); self.end_headers(); return
        if who is None:
            self.send_response(401); self.end_headers(); return
        if self.path == "/safe/r1" and who != "owner":
            self.send_response(404); self.end_headers(); return
        if self.path in ("/safe/r1", "/leaky/r1"):
            body = json.dumps({"id": "r1", "title": MARK}).encode()
            self.send_response(200); self.end_headers(); self.wfile.write(body); return
        if self.path == "/broken/r1":
            self.send_response(500); self.end_headers(); return
        self.send_response(404); self.end_headers()


def plan(port, path="/safe/{id}", expect=None):
    return {"version": 1, "target": f"http://127.0.0.1:{port}", "environment": "unit test",
            "roles": {"subject": {"token_env": "VULNIX_TEST_TOKEN_OWNER"}, "other_org": {"token_env": "VULNIX_TEST_TOKEN_OTHER"}, "anonymous": None},
            "checks": [{"id": "c1", "kind": "object_ownership", "method": "GET", "path": path, "params": {"id": "r1"}, "marker": MARK,
                        "expect": expect or {"subject": "allow", "other_org": "deny", "anonymous": "deny"}}]}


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

    def test_owner_check_holds_and_missing_check_is_exploited(self):
        safe = run(validate(plan(self.port)), self.env)["results"][0]
        self.assertEqual(safe["verdict"], "defended")
        self.assertEqual(safe["roles"]["other_org"]["status"], 404)
        leaky = run(validate(plan(self.port, "/leaky/{id}")), self.env)["results"][0]
        self.assertEqual(leaky["verdict"], "exploited")
        self.assertTrue(leaky["roles"]["other_org"]["marker_seen"])

    def test_a_denial_without_a_working_baseline_proves_nothing(self):
        r = run(validate(plan(self.port, "/broken/{id}")), self.env)["results"][0]
        self.assertEqual(r["roles"]["subject"]["verdict"], "baseline_failed")
        self.assertEqual(r["verdict"], "unverified")
        # a missing test credential is inconclusive, not a denial
        r = run(validate(plan(self.port)), {"VULNIX_TEST_TOKEN_OWNER": "owner"})["results"][0]
        self.assertEqual(r["verdict"], "unverified")

    def test_status_baseline_and_change_order(self):
        p = plan(self.port, "/broken/{id}")
        p["checks"][0].update(marker=None, allow_proof="status")
        self.assertEqual(run(validate(p), self.env)["results"][0]["verdict"], "unverified")  # 500 for the owner: no baseline
        p = plan(1); p["checks"][0].update(method="DELETE", disposable=True, marker=None, allow_proof="status")
        v = validate(p)
        self.assertEqual(v["checks"][0]["allow_proof"], "status")
        p = plan(1); p["checks"][0].update(marker=None)
        with self.assertRaises(PlanError):
            validate(p)

    def test_status_rules(self):
        v = assertions.role_verdict
        self.assertEqual(v("deny", "other_org", 401, False), "inconclusive")  # credential refused, not an authz decision
        self.assertEqual(v("deny", "anonymous", 401, False), "defended")
        self.assertEqual(v("deny", "other_org", 429, False), "inconclusive")
        self.assertEqual(v("deny", "other_org", 200, False), "review")
        self.assertEqual(v("deny", "other_org", 403, True), "exploited")  # data in a refusal is still a leak
        self.assertEqual(v("deny", "other_org", 204, False, "status"), "exploited")  # e.g. someone else's record was deleted

    def test_redirects_are_not_followed_and_bodies_are_not_kept(self):
        p = plan(self.port, "/redirect", {"anonymous": "deny"})
        p["checks"][0].update(params={}, marker=None)
        r = run(validate(p), {})
        self.assertEqual(r["results"][0]["roles"]["anonymous"]["status"], 302)
        self.assertNotIn(MARK, json.dumps(run(validate(plan(self.port, "/leaky/{id}")), self.env)))

    def test_only_loopback_synthetic_plans_are_accepted(self):
        for target in ("http://10.0.0.5:8000", "https://example.com", "http://user:pw@127.0.0.1:1", "http://127.0.0.1:1/api"):
            p = plan(1); p["target"] = target
            with self.assertRaises(PlanError):
                validate(p)
        p = plan(1); p["checks"][0]["method"] = "DELETE"
        with self.assertRaises(PlanError):  # changing requests only on disposable records
            validate(p)
        p = plan(1); p["checks"][0]["marker"] = "real-customer-title"
        with self.assertRaises(PlanError):
            validate(p)
        p = plan(1); p["roles"]["subject"] = {"token_env": "HOME"}
        with self.assertRaises(PlanError):
            validate(p)

    def test_run_needs_the_digest_of_the_shown_plan(self):
        import os, tempfile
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
