"""Control-plane API: auth, CSRF guard, approval gating, emergency stop, SSE resume."""
import tests  # noqa: F401  (hermetic revocation-marker directory)
import json
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

from aegis import ownership
from aegis.assessment import AssessmentService
from aegis.lab import set_lab_mode, start_lab
from aegis.operators import OperatorStore, hash_password, totp_code
from aegis.runtime import WorkerPool
from aegis.server import make_handler

LAB_PORT = 18093


def seed_file(dir_: Path) -> Path:
    """Deterministic operators so tests know the passwords."""
    p = dir_ / "operators.json"
    p.write_text(json.dumps({"operators": [
        {"name": "op", "display": "操作者", "roles": ["operator"],
         "password_hash": hash_password("op-pw")},
        {"name": "appr", "display": "承認者", "roles": ["operator", "approver"],
         "password_hash": hash_password("appr-pw")},
    ]}))
    return p


class TestServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lab = start_lab(LAB_PORT)

    @classmethod
    def tearDownClass(cls):
        cls.lab.shutdown()
        cls.lab.server_close()

    def setUp(self):
        set_lab_mode("vulnerable")
        self.tmp = tempfile.TemporaryDirectory()
        d = Path(self.tmp.name)
        self.svc = AssessmentService(d, LAB_PORT, verify_seconds=30)
        self.ops = OperatorStore(seed_file(d))
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(self.svc, self.ops))
        self.srv.daemon_threads = True
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.root = f"http://127.0.0.1:{self.srv.server_port}/api"
        self.base = f"{self.root}/assessments/scan_001"
        self.cookie = None

    def tearDown(self):
        # SSE tests may leave the scan runner active after closing the stream.
        # Stop and join it before removing the service's temporary storage;
        # otherwise a late state/audit write can recreate an entry during rmtree.
        runner = self.svc._thread
        if runner is not None and runner.is_alive():
            self.svc.emergency_stop("test_teardown")
            runner.join(timeout=10)
            self.assertFalse(runner.is_alive(), "scan runner outlived the test")
        self.svc.workers.kill_all()
        self.srv.shutdown()
        self.srv.server_close()
        self.tmp.cleanup()

    def _req(self, url, body=None, headers=None, method=None):
        h = {"Content-Type": "application/json"}
        if body is not None:
            h["X-Aegis-Request"] = "1"
        h.update(headers or {})          # explicit headers override defaults
        if self.cookie and "Cookie" not in h:
            h["Cookie"] = self.cookie
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data, h, method=method)
        try:
            with urllib.request.urlopen(req) as r:
                sc = r.headers.get("Set-Cookie")
                if sc:
                    self.cookie = sc.split(";")[0]
                return r.status, json.load(r)
        except urllib.error.HTTPError as e:
            with e:
                return e.code, json.load(e)

    def post(self, path, body=None, headers=None):
        return self._req(self.base + path, body if body is not None else {}, headers)

    def get(self, path=""):
        return self._req(self.base + path)[1]

    def login(self, name, password):
        return self._req(f"{self.root}/auth/login", {"name": name, "password": password})

    def wait_for(self, pred, timeout=10):
        end = time.time() + timeout
        while time.time() < end:
            s = self.get()
            if pred(s):
                return s
            time.sleep(0.1)
        self.fail(f"condition not met; last state={s['state']}")

    # ---- auth ---------------------------------------------------------------
    def test_requires_login(self):
        self.assertEqual(self.post("/start")[0], 401)
        # reads need a session by default; only the session probe and health are public
        for path in ("", "/logs", "/report", "/remotion", "/events"):
            self.assertEqual(self._req(self.base + path)[0], 401, path)
        for path in ("/assets", "/assets/secrets-status", "/router/status", "/cve/status",
                     "/system/verify-controls", "/cve/real-software-verify", "/operators"):
            self.assertEqual(self._req(self.root + path)[0], 401, path)
        self.assertEqual(self._req(f"{self.root}/auth/me"), (200, {"session": None, "self_registration": False,
                                                                 "real_service_diagnosis": False, "real_site_read_only": True, "google_ownership": False,
                                                                 "dns_txt_available": ownership.dns_txt_available(),
                                                                 "cloud_inventory_configured": False, "ownership_traffic_mode": "existing",
                                                                 "external_site_traffic_enabled": True,
                                                                 "optional_status_check": False, "development": False}))
        self.assertEqual(self._req(f"{self.root}/health"), (200, {"ok": True}))
        self.login("op", "op-pw")
        self.assertEqual(self.get()["state"], "idle")

    def test_reviewed_start_refuses_changed_target_or_authority(self):
        self.login("op", "op-pw")
        snapshot = self.get()
        review = {
            "reviewed_asset_id": snapshot["asset"]["id"],
            "reviewed_authority_generation": snapshot["authority_generation"],
        }
        with patch.object(self.svc, "start") as start:
            self.assertEqual(self.post("/start", {**review, "reviewed_asset_id": "other"})[0], 409)
            self.assertEqual(self.post("/start", {**review, "reviewed_authority_generation": "stale"})[0], 409)
            self.assertEqual(self.post("/start", {"reviewed_asset_id": review["reviewed_asset_id"]})[0], 409)
            start.assert_not_called()
            self.assertEqual(self.post("/start", review)[0], 200)
            start.assert_called_once_with(actor="op")

    def test_single_org_logout_after_binding_cannot_read_logs(self):
        self.login("op", "op-pw")
        token = self.cookie.split("=", 1)[1]
        entered, release = threading.Event(), threading.Event()
        response = []
        handler = self.srv.RequestHandlerClass
        original_bind = handler._bind

        def paused_bind(request, *args, **kwargs):
            bound = original_bind(request, *args, **kwargs)
            if request.path == "/api/assessments/scan_001/logs":
                entered.set()
                if not release.wait(5):
                    raise TimeoutError("single-org read test did not release")
            return bound

        with patch.object(handler, "_bind", paused_bind):
            thread = threading.Thread(target=lambda: response.append(self._req(self.base + "/logs")))
            thread.start()
            self.assertTrue(entered.wait(5))
            self.ops.logout(token)
            release.set()
            thread.join(5)
        self.assertFalse(thread.is_alive())
        self.assertEqual(response[0][0], 401)

    def test_single_org_approver_can_read_planner_preview(self):
        self.login("appr", "appr-pw")
        code, _ = self._req(self.base + "/artex/llm-preview")
        self.assertEqual(code, 200)

    def test_open_reads_remain_available_as_an_explicit_opt_out(self):
        open_srv = ThreadingHTTPServer(("127.0.0.1", 0),
                                       make_handler(self.svc, self.ops, require_read_auth=False))
        open_srv.daemon_threads = True
        threading.Thread(target=open_srv.serve_forever, daemon=True).start()
        try:
            root = f"http://127.0.0.1:{open_srv.server_port}/api"
            self.assertEqual(self._req(f"{root}/assessments/scan_001")[0], 200)
            self.assertEqual(self._req(f"{root}/assets")[0], 200)
            self.assertEqual(self._req(f"{root}/operators")[0], 403)     # never open, whatever the setting
        finally:
            open_srv.shutdown()
            open_srv.server_close()

    def test_bad_password_rejected(self):
        self.assertEqual(self.login("op", "wrong")[0], 401)
        self.assertEqual(self.login("nobody", "op-pw")[0], 401)
        self.assertEqual(self.post("/start")[0], 401)

    def test_login_then_start(self):
        code, body = self.login("op", "op-pw")
        self.assertEqual(code, 200)
        self.assertEqual(body["session"]["operator"], "op")
        self.assertIsNotNone(self.cookie)
        self.assertEqual(self.post("/start")[0], 200)
        self.assertIn("auth.login", [e["event"] for e in self.get("/logs")["entries"]])

    def test_logout_invalidates_session(self):
        self.login("op", "op-pw")
        self.assertEqual(self._req(f"{self.root}/auth/logout", {})[0], 200)
        self.assertEqual(self.post("/pause")[0], 401)

    def test_operator_cannot_approve(self):
        self.login("op", "op-pw")
        self.post("/start")
        s = self.wait_for(lambda s: any(a["status"] == "pending" for a in s["approvals"]))
        rid = s["approvals"][0]["id"]
        self.assertEqual(self.post(f"/approvals/{rid}", {"decision": "approve"})[0], 403)

    def test_change_password_endpoint(self):
        pw = f"{self.root}/auth/password"
        self.assertEqual(self._req(pw, {"current": "op-pw", "new": "brand-new-pw"})[0], 401)  # needs login
        self.login("op", "op-pw")
        self.assertEqual(self._req(pw, {"current": "wrong", "new": "brand-new-pw"})[0], 400)
        self.assertEqual(self._req(pw, {"current": "op-pw", "new": "brand-new-pw"})[0], 200)
        self.assertIn("auth.password_changed", [e["event"] for e in self.get("/logs")["entries"]])
        # Old password is dead, new one works.
        self.assertEqual(self.login("op", "op-pw")[0], 401)
        self.assertEqual(self.login("op", "brand-new-pw")[0], 200)

    def test_mfa_enroll_and_login_flow(self):
        root = self.root
        self.login("op", "op-pw")
        # Enroll: get a secret, confirm with a current code.
        code, body = self._req(f"{root}/auth/totp/enroll", {})
        self.assertEqual(code, 200)
        secret = body["secret"]
        self.assertEqual(self._req(f"{root}/auth/totp/confirm", {"code": "000000"})[0], 400)  # wrong
        self.assertEqual(self._req(f"{root}/auth/totp/confirm", {"code": totp_code(secret)})[0], 200)
        # me now reports mfa_enabled.
        self.assertTrue(self._req(f"{root}/auth/me")[1]["session"]["mfa_enabled"])
        # A fresh client: password alone is challenged, password+code succeeds.
        self.cookie = None
        c, b = self.login("op", "op-pw")
        self.assertEqual(c, 401)
        self.assertTrue(b.get("mfa_required"))
        self.cookie = None
        self.assertEqual(self._req(f"{root}/auth/login",
                                   {"name": "op", "password": "op-pw",
                                    # the enrollment code is spent: the next step's code (within the window)
                                    "code": totp_code(secret, time.time() + 30)})[0], 200)
        events = [e["event"] for e in self.get("/logs")["entries"]]
        self.assertIn("auth.mfa_enabled", events)

    def test_router_status_reports_no_autonomous_execution(self):
        self.login("op", "op-pw")
        status = self._req(f"{self.root}/router/status")[1]
        self.assertFalse(status["autonomous_execution"])    # off by design
        self.assertIn("connected", status)
        self.assertIsInstance(status["backends"], list)     # none configured in tests

    def test_evidence_summary_through_approval_and_lab_defense(self):
        self.login("appr", "appr-pw")
        self.svc.set_verify_seconds(0.05)
        initial = self.get()
        self.assertEqual(initial["evidence_summary"]["candidate"], 3)
        self.login("op", "op-pw")                   # the requester; a different person approves
        self.post("/start")
        pending = self.wait_for(lambda s: any(a["status"] == "pending" for a in s["approvals"]))
        self.login("appr", "appr-pw")
        self.assertGreater(pending["evidence_summary"]["detected"], 0)
        self.assertEqual(next(f for f in pending["findings"] if f["id"] == "f_banner")["evidence_status"], "detected")
        for approval in pending["approvals"]:
            self.assertEqual(self.post(f"/approvals/{approval['id']}", {"decision": "approve"})[0], 200)
        completed = self.wait_for(lambda s: s["state"] == "completed", timeout=15)
        self.assertEqual(next(f for f in completed["findings"] if f["id"] == "f_banner")["evidence_status"], "proven")
        code, after = self.post("/verify-fix")
        self.assertEqual(code, 200)
        self.assertEqual(after["evidence_summary"]["proven"], 0)
        self.assertGreater(after["evidence_summary"]["not_reproduced"], 0)
        self.assertTrue(after["defense_comparison"]["items"])
        self.assertTrue(self.get("/logs")["chain_valid"])
        for finding in after["findings"]:
            if finding["evidence_status"] == "not_reproduced":
                self.assertTrue(finding["evidence"][-1]["audit_hash"])
                self.assertIsNotNone(finding["evidence"][-1]["saved_at"])

    # ---- CSRF (independent of auth) ----------------------------------------
    def test_csrf_guard(self):
        self.login("appr", "appr-pw")
        self.assertEqual(self.post("/start", headers={"X-Aegis-Request": "0"})[0], 403)
        self.assertEqual(self.post("/start", headers={"Origin": "http://evil.example"})[0], 403)
        self.assertEqual(self.get()["state"], "idle")

    # ---- full flow with an approver ----------------------------------------
    def test_l2_waits_for_human_and_stop_kills_worker(self):
        self.login("op", "op-pw")                   # the requester; a different person approves
        self.assertEqual(self.post("/start")[0], 200)
        s = self.wait_for(lambda s: any(a["status"] == "pending" for a in s["approvals"]))
        self.login("appr", "appr-pw")
        self.assertNotIn("demo_verify", json.dumps(self.get("/logs")))
        rid = s["approvals"][0]["id"]
        self.assertEqual(self.post(f"/approvals/{rid}", {"decision": "approve"})[0], 200)
        self.wait_for(lambda s: any(f.get("_in_verification") for f in s["findings"]))
        time.sleep(0.5)
        code, body = self.post("/emergency-stop")
        rep = body["stop_report"]
        self.assertEqual(code, 200)
        self.assertTrue(rep["confirmed"])
        self.assertEqual(len(rep["killed_pids"]), 1)
        self.assertFalse(WorkerPool.group_alive(rep["killed_pids"][0]))
        s = self.get()
        self.assertEqual(s["state"], "stopped")
        self.assertEqual(next(f for f in s["findings"] if f["id"] == "f_banner")["verdict"], "aborted")
        self.assertEqual(self.post("/resume")[0], 409)
        self.assertTrue(self.get("/logs")["chain_valid"])

    def test_one_person_alone_leaves_the_l2_waiting(self):
        # the approver who started the run cannot approve its L2 (403); it stays pending -
        # nothing relaxes the rule on its own - and a rejection is still possible
        self.login("appr", "appr-pw")
        self.assertEqual(self.post("/start")[0], 200)
        s = self.wait_for(lambda s: any(a["status"] == "pending" for a in s["approvals"]))
        rid = s["approvals"][0]["id"]
        self.assertEqual(self.post(f"/approvals/{rid}", {"decision": "approve"})[0], 403)
        time.sleep(0.5)
        self.assertEqual(next(a for a in self.get()["approvals"] if a["id"] == rid)["status"], "pending")
        self.assertIn("approval.denied", [e["event"] for e in self.get("/logs")["entries"]])
        self.assertEqual(self.post(f"/approvals/{rid}", {"decision": "reject"})[0], 200)
        self.wait_for(lambda s: s["state"] == "completed", timeout=15)

    def test_reject_skips_verification(self):
        self.login("appr", "appr-pw")
        self.post("/start")
        s = self.wait_for(lambda s: any(a["status"] == "pending" for a in s["approvals"]))
        self.post(f"/approvals/{s['approvals'][0]['id']}", {"decision": "reject"})
        s = self.wait_for(lambda s: s["state"] == "completed")
        v = next(p for p in s["phases"] if p["key"] == "verification")
        self.assertEqual(v["status"], "skipped")
        self.assertEqual(next(f for f in s["findings"] if f["id"] == "f_banner")["verdict"], "detected")

    def test_sse_resumes_after_last_event_id(self):
        self.login("appr", "appr-pw")
        self.post("/start")
        self.wait_for(lambda s: s["last_seq"] >= 5)
        req = urllib.request.Request(self.base + "/events",
                                     headers={"Last-Event-ID": "evt_3", "Cookie": self.cookie})
        with urllib.request.urlopen(req, timeout=5) as r:
            ids = []
            for line in r:
                if line.startswith(b"id: "):
                    ids.append(int(line[len(b"id: evt_"):]))
                if len(ids) >= 2:
                    break
        self.assertEqual(ids, [4, 5])

    def test_idle_sse_heartbeat_reports_last_transmitted_sequence(self):
        self.login("appr", "appr-pw")
        last = self.get()["last_seq"]
        req = urllib.request.Request(self.base + f"/events?after={last}",
                                     headers={"Cookie": self.cookie})
        with urllib.request.urlopen(req, timeout=12) as stream:
            lines = []
            while len(lines) < 8:
                line = stream.readline().decode("utf-8").strip()
                if line:
                    lines.append(line)
                if line.startswith("data: "):
                    break
        self.assertIn("event: heartbeat", lines)
        sent = next(line for line in lines if line.startswith("data: "))
        self.assertEqual(json.loads(sent.removeprefix("data: "))["seq"], last)

    def test_chat_and_report_and_history(self):
        self.login("op", "op-pw")
        code, body = self.post("/chat", {"question": "なぜ検出されたのですか？", "term": "idor"})
        self.assertEqual(code, 200)
        self.assertIn("なぜ検出されたか", body["message"]["text"])
        self.assertEqual(len(body["chat_messages"]), 2)
        self.assertEqual(body["message"]["source"], "builtin")
        self.assertEqual(body["message"]["actor"], "内蔵解説")
        self.assertIn("chat.asked", [e["event"] for e in self.get("/logs")["entries"]])

        rep = self.get("/report")
        self.assertIn("# Vulnix セキュリティ診断レポート", rep["markdown"])
        self.assertTrue(rep["filename"].endswith(".md"))

        s = self.get()
        self.assertIn("history", s)
        self.assertEqual(s["history"]["previous_assessment_id"], "scan_000")

    def test_p0_live_control_verification_and_cve_sync(self):
        self.login("op", "op-pw")
        # starting a verification job needs an approver or admin, and is POST only
        self.assertEqual(self._req(f"{self.root}/system/verify-controls", {})[0], 403)
        self.assertEqual(self._req(f"{self.root}/system/verify-controls")[0], 405)
        self.login("appr", "appr-pw")
        code, rep = self._req(f"{self.root}/system/verify-controls", {})
        self.assertEqual(code, 200)
        self.assertTrue(rep["all_passed"])
        check_ids = {c["id"]: c["passed"] for c in rep["checks"]}
        self.assertEqual(check_ids, {
            "egress_isolation": True,
            "privilege_escalation_prevention": True,
            "l2_approval_gate": True,
            "emergency_stop_sigkill": True,
            "netfilter_ruleset": True,
            "l2_worker_confinement": True,
        })

        cve_st = self._req(f"{self.root}/cve/status")[1]
        self.assertGreaterEqual(cve_st["cve_count"], 2)
        self.assertGreaterEqual(cve_st["kev_count"], 2)
        sync_code, sync_res = self._req(f"{self.root}/cve/sync", {})
        self.assertEqual(sync_code, 200)
        self.assertGreaterEqual(sync_res["sync_count"], 1)

    def test_l2_reproduction_proof_and_post_patch_verify_fix(self):
        # Use short verify_seconds so L2 completes quickly with real reproduction_probe
        self.svc.set_verify_seconds(0.05)
        self.login("op", "op-pw")                   # the requester; a different person approves
        self.assertEqual(self.post("/start")[0], 200)
        s = self.wait_for(lambda s: any(a["status"] == "pending" for a in s["approvals"]))
        self.login("appr", "appr-pw")
        rid = s["approvals"][0]["id"]
        self.assertEqual(self.post(f"/approvals/{rid}", {"decision": "approve"})[0], 200)
        s = self.wait_for(lambda s: s["state"] == "completed", timeout=15)

        f_banner = next(f for f in s["findings"] if f["id"] == "f_banner")
        f_idor = next(f for f in s["findings"] if f["id"] == "f_idor")
        self.assertEqual(f_banner["verdict"], "proven")
        self.assertIsNotNone(f_banner["what_was_established"])
        self.assertEqual(f_idor["verdict"], "proven")
        self.assertIsNotNone(f_idor["what_was_established"])
        before_response = json.loads(f_idor["evidence"][-1]["content"])
        self.assertEqual(before_response["status"], 200)
        self.assertTrue(before_response["established"])
        self.assertEqual(before_response["response"]["confidential_marker"], "VULNIX_LAB_IDOR_PROVEN")

        # Now run post-patch defense verification (/verify-fix)
        code, s_after = self.post("/verify-fix", {"mode": "patched"})
        self.assertEqual(code, 200)
        dc = s_after["defense_comparison"]
        self.assertEqual(dc["lab_mode"], "patched")
        self.assertGreater(dc["before_score"], 0)
        self.assertEqual(dc["after_score"], 0)
        self.assertTrue(all(item["after_verdict"] == "not_reproduced" for item in dc["items"]))

        f_banner_after = next(f for f in s_after["findings"] if f["id"] == "f_banner")
        f_idor_after = next(f for f in s_after["findings"] if f["id"] == "f_idor")
        self.assertEqual(f_banner_after["verdict"], "not_reproduced")
        self.assertEqual(f_idor_after["verdict"], "not_reproduced")
        latest = json.loads(f_idor_after["evidence"][-1]["content"])
        self.assertEqual(latest["status"], 403)
        self.assertFalse(latest["established"])
        self.assertEqual(latest["verdict"], f_idor_after["verdict"])
        self.assertEqual(latest["response"]["caller_account"], "acct_A")
        self.assertEqual(latest["response"]["resource_owner"], "acct_B")
        self.assertNotIn("confidential_marker", latest["response"])
        report = self.get("/report")["markdown"]
        self.assertIn(f_idor_after["evidence"][-1]["evidence_id"], report)
        self.assertIn("HTTP 403", report)

    def test_failed_defense_switch_keeps_real_200_proof(self):
        self.login("appr", "appr-pw")
        self.post("/verify-finding", {"finding_id": "all"})
        with patch("aegis.assessment.set_lab_mode", return_value="patched"):
            code, after = self.post("/verify-fix")
        self.assertEqual(code, 200)
        finding = next(f for f in after["findings"] if f["id"] == "f_idor")
        latest = json.loads(finding["evidence"][-1]["content"])
        self.assertEqual(latest["status"], 200)
        self.assertEqual(finding["verdict"], "proven")
        self.assertIn("防御を確認できていません", finding["verdict_note"])
        self.assertGreater(after["risk"]["score"], 0)
        self.assertNotIn("すべての脆弱性が「再現せず」", self.get("/logs")["entries"][-2]["fields"].get("detail", ""))

    def test_failed_individual_recheck_does_not_keep_old_fixed_result(self):
        self.login("appr", "appr-pw")
        self.post("/verify-fix")
        with patch.object(self.svc, "_exec", return_value=(None, None)):
            code, after = self.post("/verify-finding", {"finding_id": "f_idor"})
        self.assertEqual(code, 200)
        finding = next(f for f in after["findings"] if f["id"] == "f_idor")
        self.assertEqual(finding["verdict"], "unverified")
        self.assertIn("修正確認できず", finding["verdict_note"])
        self.assertIsNone(finding["what_was_established"])

    def test_missing_worker_response_never_claims_fixed(self):
        self.login("appr", "appr-pw")
        with patch.object(self.svc, "_exec", return_value=(None, None)):
            code, after = self.post("/verify-fix")
        self.assertEqual(code, 200)
        self.assertEqual(after["state"], "failed")
        self.assertTrue(all(f["verdict"] == "unverified" for f in after["findings"]))
        self.assertTrue(all(it["latest_evidence_id"] is None for it in after["defense_comparison"]["items"]))

    def test_operator_registration_and_asset_registration(self):
        # 1. Self-registration is refused outside development mode ...
        registration = {
            "name": "sec-lead",
            "display": "セキュリティ責任者",
            "password": "strong-password-123",
            "roles": ["operator", "approver"],
        }
        self.assertEqual(self._req(f"{self.root}/auth/register", registration)[0], 403)
        self.assertNotIn("sec-lead", [o.name for o in self.ops.operators()])
        # ... and in development mode it creates an operator, never more
        with patch.dict("os.environ", {"AEGIS_ENV": "development"}):
            code, body = self._req(f"{self.root}/auth/register", registration)
        self.assertEqual(code, 200)
        self.assertEqual(body["session"]["operator"], "sec-lead")
        # self-registration never grants more than `operator`, whatever was asked for
        self.assertEqual(body["session"]["roles"], ["operator"])
        registered = [e for e in self.svc.audit.entries() if e["event"] == "auth.registered"][-1]["fields"]
        self.assertEqual(registered["requested_roles_ignored"], ["approver"])
        self.assertEqual(self.post("/verify-fix")[0], 403)

        # Duplicate username is rejected
        with patch.dict("os.environ", {"AEGIS_ENV": "development"}):
            dup_code, _ = self._req(f"{self.root}/auth/register", {
                "name": "sec-lead",
                "password": "strong-password-123",
            })
        self.assertEqual(dup_code, 400)
        self.login("appr", "appr-pw")        # the rest of this flow needs an approver

        # 2. Register an authorized target asset via POST /api/assets
        acode, abody = self._req(f"{self.root}/assets", {
            "name": "portal.example.com",
            "kind": "Webアプリケーション",
            "environment": "検証環境",
            "authorization_ref": "SOW-2026-999",
            "ownership_verified": True,
            "activate_workspace": True,
        })
        self.assertEqual(acode, 200)
        self.assertEqual(abody["asset"]["name"], "portal.example.com")
        self.assertEqual(abody["asset"]["status"], "未診断")
        self.assertEqual(abody["asset"]["assessment_id"], "scan_001")
        ids = [a["id"] for a in abody["assets"]]
        self.assertEqual(len(ids), len(set(ids)))

        # 3. Register an asset without SOW -> locked as 承認待ち
        ucode, ubody = self._req(f"{self.root}/assets", {
            "name": "unapproved.example.com",
            "kind": "API",
            "environment": "本番環境",
            "authorization_ref": "",
            "ownership_verified": False,
        })
        self.assertEqual(ucode, 200)
        self.assertEqual(ubody["asset"]["status"], "承認待ち")
        self.assertIsNone(ubody["asset"]["assessment_id"])

        # 4. Delete unapproved asset and active asset via POST /api/assets/delete
        dcode, dbody = self._req(f"{self.root}/assets/delete", {"id": ubody["asset"]["id"]})
        self.assertEqual(dcode, 200)
        self.assertNotIn(ubody["asset"]["id"], [a["id"] for a in dbody["assets"]])

        dcode2, dbody2 = self._req(f"{self.root}/assets/delete", {"id": abody["asset"]["id"]})
        self.assertEqual(dcode2, 200)
        self.assertNotIn(abody["asset"]["id"], [a["id"] for a in dbody2["assets"]])

        # 5. Live on-demand verification of individual findings and 'all' via real Gateway + Worker
        vcode, vsnap = self.post("/verify-finding", {"finding_id": "f_sqli"})
        self.assertEqual(vcode, 200)
        f_sqli = next(f for f in vsnap["findings"] if f["id"] == "f_sqli")
        self.assertEqual(f_sqli["verdict"], "proven")
        self.assertTrue(any(e.get("audit_hash") for e in f_sqli["evidence"]))

        acode2, asnap = self.post("/verify-finding", {"finding_id": "all"})
        self.assertEqual(acode2, 200)
        self.assertFalse(any(f.get("demo_fixture") for f in asnap["findings"]))

    def test_state_approvals_and_evidence_persist_across_restart(self):
        self.login("appr", "appr-pw")
        self.svc.set_verify_seconds(0.05)
        self._req(f"{self.root}/assets", {
            "name": "persisted.lab.test",
            "kind": "API",
            "environment": "検証環境",
            "authorization_ref": "SOW-PERSIST-001",
            "ownership_verified": True,
        })
        self.login("op", "op-pw")                   # the requester; a different person approves
        self.post("/start")
        pending = self.wait_for(lambda s: any(a["status"] == "pending" for a in s["approvals"]))
        self.login("appr", "appr-pw")
        for ap in pending["approvals"]:
            self.assertEqual(self.post(f"/approvals/{ap['id']}", {"decision": "approve"})[0], 200)
        completed = self.wait_for(lambda s: s["state"] == "completed", timeout=15)
        self.post("/chat", {"question": "なぜ検出されたのですか？", "finding_id": "f_idor"})

        # Simulate server restart by constructing a brand new AssessmentService on the same data_dir
        d = Path(self.tmp.name)
        self.assertTrue((d / "state.json").exists())
        restarted_svc = AssessmentService(d, LAB_PORT, verify_seconds=0.05)
        try:
            restored = restarted_svc.snapshot()
            self.assertEqual(restored["state"], "completed")
            self.assertEqual(restored["evidence_summary"], completed["evidence_summary"])
            self.assertEqual(len(restored["approvals"]), len(completed["approvals"]))
            self.assertEqual(restored["approvals"][0]["status"], "approved")
            self.assertEqual(len(restored["chat_messages"]), 2)
            f_idor_restored = next(f for f in restored["findings"] if f["id"] == "f_idor")
            self.assertEqual(f_idor_restored["verdict"], "proven")
            self.assertTrue(f_idor_restored["evidence"][-1]["audit_hash"])
            asset_names = [a["name"] for a in restarted_svc.assets()]
            self.assertIn("persisted.lab.test", asset_names)
        finally:
            restarted_svc.workers.kill_all()

    def test_interrupted_run_restores_as_failed_with_restart_available(self):
        for prior in ("paused", "running"):
            with self.subTest(prior=prior):
                self.svc._set_state(prior)
                reopened = AssessmentService(Path(self.tmp.name), LAB_PORT, verify_seconds=0.05)
                try:
                    snap = reopened.snapshot()
                    self.assertEqual(snap["state"], "failed")
                    self.assertEqual(snap["failure"]["kind"], "interrupted")
                    self.assertIn("再診断", snap["failure"]["reason"])
                    with self.assertRaises(ValueError):
                        reopened.resume("op")
                    self.assertEqual(reopened.snapshot()["state"], "failed")
                    if prior == "running":
                        reopened.restart("op")
                        reopened.emergency_stop("op")
                        if reopened._thread is not None:
                            reopened._thread.join(timeout=5)
                        self.assertEqual(reopened.snapshot()["state"], "stopped")
                finally:
                    reopened.workers.kill_all()

    def test_live_paused_runner_can_still_resume(self):
        self.login("appr", "appr-pw")
        self.assertEqual(self.post("/start")[0], 200)
        pending = self.wait_for(lambda s: any(a["status"] == "pending" for a in s["approvals"]))
        self.assertEqual(self.post("/pause")[0], 200)
        self.assertEqual(self.get()["state"], "paused")
        self.assertEqual(self.post("/resume")[0], 200)
        self.assertEqual(self.get()["state"], "running")
        self.post(f"/approvals/{pending['approvals'][0]['id']}", {"decision": "reject"})
        self.wait_for(lambda s: s["state"] == "completed")

    def test_artex_cli_and_abliteration_api_live_verification_endpoint(self):
        self.login("op", "op-pw")
        self.assertEqual(self._req(f"{self.root}/router/verify", {})[0], 403)    # spawns a CLI + model call
        self.assertEqual(self._req(f"{self.root}/cve/sync", {})[0], 403)         # replaces feed data
        self.login("appr", "appr-pw")
        # This public API route must not discover a configured paid endpoint.
        # External model evaluation has its own approval and budget boundary.
        with patch("aegis.router.AbliterationBackend.from_env",
                   side_effect=AssertionError("configured model must not be used")):
            code, rep = self._req(f"{self.root}/router/verify", {})
        self.assertEqual(code, 200)
        self.assertTrue(rep["all_verified"])
        self.assertTrue(rep["artex_cli"]["verified"])
        self.assertGreaterEqual(rep["artex_cli"]["proposals_count"], 2)
        self.assertTrue(rep["abliteration_api"]["verified"])
        self.assertTrue(rep["abliteration_api"]["chat_verified"])
        self.assertTrue(rep["proof_sha256"])

        st = self._req(f"{self.root}/router/status")[1]
        # No model is configured here: the check ran against a temporary loopback
        # stand-in, which proves the adapter works but is not a connection to a model.
        self.assertEqual(rep["abliteration_api"]["endpoint_mode"], "local_openai_server")
        self.assertFalse(st["connection_verified"])
        self.assertEqual(st["connection_state"], "unconfigured")
        self.assertTrue(st["artex_cli_verified"])

    def test_real_software_cve_before_after_verification_endpoint(self):
        self.login("op", "op-pw")
        self.assertEqual(self._req(f"{self.root}/cve/real-software-verify", {})[0], 403)
        self.assertEqual(self._req(f"{self.root}/cve/real-software-verify")[0], 405)
        self.login("appr", "appr-pw")
        code, rep = self._req(f"{self.root}/cve/real-software-verify", {})
        self.assertEqual(code, 200)
        self.assertTrue(rep["all_passed"])
        self.assertEqual(set(rep["before_remediation"]["matched_cves"]), {"CVE-2021-41773", "CVE-2021-42013"})
        self.assertEqual(rep["after_remediation"]["matched_cves"], [])
        for chk in ("cve_2021_41773", "sqli", "idor"):
            self.assertEqual(rep["before_remediation"]["checks"][chk]["verdict"], "proven")
            self.assertEqual(rep["after_remediation"]["checks"][chk]["verdict"], "not_reproduced")
        self.assertTrue(rep["audit_chain_valid"])

    def test_require_read_auth_enforces_login_on_get_endpoints(self):
        strict_srv = ThreadingHTTPServer(
            ("127.0.0.1", 0),
            make_handler(self.svc, self.ops, require_read_auth=True),
        )
        strict_srv.daemon_threads = True
        threading.Thread(target=strict_srv.serve_forever, daemon=True).start()
        try:
            strict_root = f"http://127.0.0.1:{strict_srv.server_port}/api"
            # Unauthenticated GET /api/auth/me is allowed, but management/assessment GETs return 401
            self.assertEqual(self._req(f"{strict_root}/auth/me")[0], 200)
            self.assertEqual(self._req(f"{strict_root}/assets")[0], 401)
            self.assertEqual(self._req(f"{strict_root}/assessments/scan_001")[0], 401)
            # After login, Cookie or Bearer token grants access
            self.login("op", "op-pw")
            self.assertEqual(self._req(f"{strict_root}/assets")[0], 200)
            self.assertEqual(self._req(f"{strict_root}/assessments/scan_001")[0], 200)
        finally:
            strict_srv.shutdown()
            strict_srv.server_close()


if __name__ == "__main__":
    unittest.main()

