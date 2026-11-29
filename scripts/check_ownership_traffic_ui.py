"""Offline browser acceptance for separately approved ownership traffic."""
from __future__ import annotations

import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import threading
import time
from http.server import ThreadingHTTPServer
from unittest.mock import patch

from playwright.sync_api import expect, sync_playwright

from aegis.assessment import AssessmentService
from aegis.operators import OperatorStore, hash_password
from aegis.server import make_handler
from aegis.tenancy import OrgStore, TenantRegistry, default_members_from

ROOT = Path(__file__).resolve().parents[1]
TARGET = "https://ownership.example.test/"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--preapproved", action="store_true")
    mode.add_argument("--managed", action="store_true")
    args = parser.parse_args()
    if args.evidence:
        args.evidence.mkdir(mode=0o700, parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory() as tmp, ExitStack() as cleanup:
        data = Path(tmp)
        password = secrets.token_urlsafe(18)
        seed = data / "operators.json"
        operators = [{"name": "owner" if args.preapproved else "reviewer",
                      "roles": ["admin", "operator", "approver"], "password_hash": hash_password(password)}]
        if not args.preapproved:
            operators.append({"name": "runner", "roles": ["operator"], "password_hash": hash_password(password)})
        seed.write_text(json.dumps({"operators": operators}))
        service = AssessmentService(data, 18081, real_site_read_only=True)
        cleanup.callback(service.close)
        initial_service = service
        environment = {"VULNIX_OWNERSHIP_TRAFFIC": "approved"}
        if args.preapproved:
            policy = data / "ownership-policy.json"
            now = int(time.time())
            policy.write_text(json.dumps([
                {"id": f"browser-{width}", "org": "default",
                 "url": TARGET.replace("ownership.", f"ownership-{width}."),
                 "method": "dns_txt", "not_before": now - 10, "expires_at": now + 300, "max_checks": 1}
                for width in (390, 1440)
            ]))
            policy.chmod(0o600)
            environment.update(VULNIX_OWNERSHIP_TRAFFIC="preapproved", VULNIX_OWNERSHIP_POLICY_FILE=str(policy))
        ops = OperatorStore(seed)
        registry = None
        personal_org = None
        if args.managed:
            store = OrgStore(data / "orgs.json", bootstrap_members=lambda: default_members_from(ops))
            registry = TenantRegistry(store, service, lambda path: AssessmentService(path, 18081), data)
            cleanup.callback(registry.close_all)
            personal_org = store.create_org("Browser acceptance", "runner")
            _, invitation = store.create_invite(personal_org, "runner", ["admin"])
            store.accept_invite(invitation, "reviewer")
            service = registry.service(personal_org)
            environment.update(VULNIX_OWNERSHIP_TRAFFIC="hybrid", VULNIX_PERSONAL_OWNERSHIP_ORGS=personal_org,
                               VULNIX_PERSONAL_OWNERSHIP_REQUESTS="1")
        cleanup.enter_context(patch.dict(os.environ, environment))
        cleanup.enter_context(patch.multiple("aegis.server", REAL_SITE_L1_ONLY=False, REAL_SERVICE_DIAGNOSIS=False))
        calls = cleanup.enter_context(patch("aegis.ownership.default_dns_txt_lookup"))
        backend = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(initial_service, ops, tenancy=registry))
        backend.daemon_threads = True
        cleanup.callback(backend.server_close)
        threading.Thread(target=backend.serve_forever, daemon=True).start()
        cleanup.callback(backend.shutdown)
        with socket.socket() as port_probe:
            port_probe.bind(("127.0.0.1", 0))
            port = port_probe.getsockname()[1]
        base = f"http://127.0.0.1:{port}"
        web = subprocess.Popen(
            [str(ROOT / "web/node_modules/.bin/next"), "start", "-H", "127.0.0.1", "-p", str(port)],
            cwd=ROOT / "web", env={**os.environ, "AEGIS_API": f"http://127.0.0.1:{backend.server_port}",
                                  "NEXT_TELEMETRY_DISABLED": "1"},
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        cleanup.callback(web.wait, 5)
        cleanup.callback(web.terminate)
        playwright = cleanup.enter_context(sync_playwright())
        override = os.environ.get("VULNIX_TEST_CHROMIUM")
        browser = playwright.chromium.launch(**({"executable_path": override} if override else
                                                  {} if os.environ.get("CI") else {"channel": "chrome"}))
        cleanup.callback(browser.close)
        import urllib.request
        for _ in range(50):
            try:
                with urllib.request.urlopen(base + "/api/health", timeout=1) as response:
                    if response.status == 200:
                        break
            except OSError:
                if web.poll() is not None:
                    raise RuntimeError("Web app exited during startup") from None
                time.sleep(.2)
        for width in (390, 1440):
            # A different registered target per flow preserves the previous proof and audit.
            target = TARGET.replace("ownership.", f"ownership-{width}.")
            calls.reset_mock()
            height = 844 if width == 390 else 900
            width_options = {"viewport": {"width": width, "height": height},
                             "permissions": ["clipboard-read", "clipboard-write"]}
            if args.evidence:
                width_options["record_video_dir"] = str(args.evidence)
            runner = browser.new_context(**width_options)
            reviewer = None if args.preapproved else browser.new_context(viewport={"width": width, "height": height})

            def sign_in(context, name):
                page = context.new_page()
                # The external service is never visited, even if the UI is miswired.
                context.route("**/*", lambda route: route.continue_() if route.request.url.startswith(base + "/") else route.abort())
                page.goto(base + "/login")
                page.get_by_label("ユーザー名", exact=True).fill(name)
                page.get_by_label("パスワード", exact=True).fill(password)
                page.get_by_role("button", name="ログイン", exact=True).click()
                page.wait_for_url("**/dashboard")
                if personal_org:
                    page.get_by_label("組織", exact=True).select_option(personal_org)
                    expect(page.get_by_label("組織", exact=True)).to_have_value(personal_org)
                return page

            def capture(page, label):
                if args.evidence:
                    dialog = page.get_by_role("dialog")
                    page.screenshot(path=args.evidence / f"{width}-{label}.png", mask=[dialog.locator("dd")])

            user_page = sign_in(runner, "owner" if args.preapproved else "runner")
            started = time.monotonic()
            user_page.get_by_role("button", name="＋ サイトを診断する").click()
            user_page.get_by_label("診断するサイトのURL").fill(target)
            user_page.get_by_role("button", name="所有確認へ").click()
            chooser = user_page.get_by_role("dialog")
            # Google is not configured here, so it is not offered at all
            expect(chooser.get_by_role("radio", name="Google", exact=True)).to_have_count(0)
            if args.preapproved:
                expect(chooser.get_by_role("radio", name="DNS", exact=True)).to_be_checked()
                expect(chooser.get_by_role("button", name="管理者に所有確認の許可を依頼する")).to_have_count(0)
                expect(chooser.get_by_role("radio", name="確認用ファイル", exact=True)).to_be_disabled()
                expect(chooser.get_by_text("この方法で確認できます。利用者からの通信申請は不要です。")).to_be_visible()
                asset = next(x for x in service.assets() if x.get("target_url") == target)
                capture(user_page, "preapproved")
                calls.return_value = [asset["challenge"]["dns_txt_value"]]
                chooser.get_by_role("button", name="確認する", exact=True).click()
                expect(chooser.get_by_text("所有確認が完了しました", exact=False)).to_be_visible()
                calls.assert_called_once_with(asset["challenge"]["dns_txt_name"])
                assert service._external_entry(asset["name"]) is None
                capture(user_page, "ownership-only")
                print(json.dumps({"width": width, "registration_to_proof_seconds": round(time.monotonic() - started, 3),
                                  "clicks": 3, "url_entries": 1, "operator_accounts": 1, "diagnosis_granted": False}))
                runner.close()
                continue
            expect(chooser.get_by_role("radio", name="確認用ファイル", exact=True)).to_be_checked()
            with user_page.expect_download() as downloaded:
                chooser.get_by_role("link", name="確認用ファイルをダウンロード").click()
            assert downloaded.value.suggested_filename == "vulnix-verify.txt"
            asset = next(x for x in service.assets() if x.get("target_url") == target)
            content = Path(downloaded.value.path()).read_text()
            assert content == asset["challenge"]["well_known_content"]
            chooser.get_by_role("radio", name="DNS", exact=True).check()
            chooser.get_by_role("button", name="名前と値をまとめてコピー").click()
            expect(chooser.get_by_role("button", name="名前と値をコピーしました")).to_be_visible()
            assert user_page.evaluate("navigator.clipboard.readText()") == (
                asset["challenge"]["dns_txt_name"] + "\t" + asset["challenge"]["dns_txt_value"])
            expect(chooser.get_by_role("button", name="確認する", exact=True)).to_be_disabled()
            assert user_page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            # The target remains visible while using the setup controls further down.
            expect(chooser.get_by_text(target, exact=True)).to_be_in_viewport()
            chooser.locator(".overflow-y-auto").evaluate("el => { el.scrollTop = 0; }")
            request_name = "運営者に確認通信の許可を申請する" if args.managed else "管理者に所有確認の許可を依頼する"
            expect(chooser.get_by_role("button", name=request_name)).to_be_in_viewport()
            capture(user_page, "before-request")
            chooser.get_by_role("button", name=request_name).click()
            expect(chooser.get_by_text("所有確認用の通信 申請中", exact=True)).to_be_visible()
            capture(user_page, "pending")
            calls.assert_not_called()

            admin_page = sign_in(reviewer, "reviewer")
            admin_page.get_by_role("button", name="所有確認を続ける", exact=False).click()
            admin_page.get_by_role("radio", name="DNS", exact=True).check()
            approve_name = "この方法を15分間・最大3回許可する" if args.managed else "この方法を15分間承認する"
            admin_page.get_by_role("button", name=approve_name).click()
            expect(chooser.get_by_text("所有確認用の通信 承認済み", exact=True)).to_be_visible(timeout=10000)
            capture(user_page, "approved")
            calls.assert_not_called()
            calls.return_value = [asset["challenge"]["dns_txt_value"]]
            chooser.get_by_role("button", name="確認する", exact=True).click()
            expect(chooser.get_by_text("所有確認が完了しました", exact=False)).to_be_visible()
            if not args.managed:
                expect(chooser.get_by_role("button", name="診断範囲を保存", exact=True)).to_be_disabled()
            calls.assert_called_once_with(asset["challenge"]["dns_txt_name"])
            assert service._external_entry(asset["name"]) is None
            capture(user_page, "ownership-only")
            if args.managed:
                admin_page.get_by_role("button", name="確認通信の許可を取り消す").click()
                expect(admin_page.get_by_text("所有確認用の通信 拒否", exact=True)).to_be_visible()
                print(json.dumps({"width": width, "registration_to_proof_seconds": round(time.monotonic() - started, 3),
                                  "diagnosis_granted": False}))
            runner.close()
            reviewer.close()
        print(json.dumps({"viewport_widths": [390, 1440], "ownership_verified": True,
                          "diagnosis_granted": False, "external_traffic": False}))


if __name__ == "__main__":
    main()
