"""Beginner path from a URL to a result, recorded at PC and phone widths.

Local measurement only: the target is the isolated owned .test fixture on
loopback, DNS is substituted inside this process, and no model is called.
Writes screenshots, a video per viewport and the counted user operations.

  python3 scripts/capture_site_check_ux.py --ui before --out <dir>
  python3 scripts/capture_site_check_ux.py --ui after  --out <dir>

Requires Chrome, Playwright and a production build in web/.next.
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import subprocess
import tempfile
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

os.environ["VULNIX_NO_ENV_LOCAL"] = "1"
os.environ["VULNIX_EXTERNAL_PROPOSALS"] = "0"
os.environ["VULNIX_REAL_SITE_SAFE_AI"] = "0"
os.environ["VULNIX_REAL_SERVICE_DIAGNOSIS"] = "l1"

from playwright.sync_api import sync_playwright  # noqa: E402

from aegis import assessment as assessment_module  # noqa: E402
from aegis.assessment import AssessmentService  # noqa: E402
from aegis.operators import OperatorStore, hash_password  # noqa: E402
from aegis.server import make_handler  # noqa: E402
from aegis.tenancy import OrgStore, TenantRegistry, default_members_from  # noqa: E402
from scripts.bench_browser_owned_flow import free_port, wait_for_web  # noqa: E402
from scripts.bench_status_exposure_after import HOST  # noqa: E402
from tests import TEST_CONFINEMENT  # noqa: E402
from tests.fixtures import status_exposure_lab  # noqa: E402
from tests.fixtures.status_exposure_lab import StatusExposureLab  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
VIEWPORTS = {"pc": {"width": 1280, "height": 800}, "phone": {"width": 390, "height": 844}}
_ORIGINAL_GET = status_exposure_lab._Handler.do_GET


def _slow_get(self):
    # a real site answers in tenths of a second; the loopback fixture answers at once,
    # which would hide the progress screen from the recording
    threading.Event().wait(2.5)
    return _ORIGINAL_GET(self)


status_exposure_lab._Handler.do_GET = _slow_get


class Recorder:
    def __init__(self, page, out: Path, prefix: str):
        self.page, self.out, self.prefix = page, out, prefix
        self.actions: list[str] = []
        self.shots = 0

    def act(self, name: str, fn) -> None:
        fn()
        self.actions.append(name)

    def shot(self, name: str) -> None:
        self.page.wait_for_timeout(350)          # let the entrance transition settle
        self.shots += 1
        self.page.screenshot(path=str(self.out / f"{self.prefix}-{self.shots:02d}-{name}.png"), full_page=False)


def first_visit_before(page, rec: Recorder, target: str, dns) -> None:
    rec.shot("home")
    rec.act("open_wizard", lambda: page.get_by_role("button", name="＋ サイトを診断する").click())
    rec.act("enter_url", lambda: page.get_by_label("診断するサイトのURL").fill(target))
    with page.expect_response(lambda r: r.url.endswith("/api/assets/challenge")) as issued:
        rec.act("issue_challenge", lambda: page.get_by_role("button", name="所有確認へ").click())
    dns[0] = issued.value.json()["challenge"]["dns_txt_value"]
    rec.shot("ownership")
    rec.act("verify_ownership", lambda: page.get_by_role("button", name="確認する", exact=True).click())
    page.get_by_text("所有確認が完了しました").wait_for(timeout=10000)
    rec.act("consent", lambda: page.get_by_label("このサイトの管理者として").check())
    rec.shot("scope")
    rec.act("save_scope", lambda: page.get_by_role("button", name="診断範囲を保存", exact=True).click())
    page.wait_for_url("**/assessments/**")
    page.get_by_role("button", name="診断を開始", exact=True).wait_for()
    rec.act("start", lambda: page.get_by_role("button", name="診断を開始", exact=True).click())
    page.get_by_text("診断中").first.wait_for(timeout=15000)
    rec.shot("progress")
    page.get_by_role("button", name="↻ 再診断を実行").wait_for(timeout=30000)
    rec.act("open_results", lambda: page.get_by_role("tab", name="結果").click())
    page.locator("main h3").first.wait_for(timeout=30000)
    rec.shot("results")


def repeat_visit_before(page, rec: Recorder, base: str) -> None:
    page.goto(base + "/dashboard")
    page.get_by_role("button", name="このサイトを開く →").first.wait_for()
    rec.shot("home-registered")
    rec.act("open_site", lambda: page.get_by_role("button", name="このサイトを開く →").first.click())
    page.wait_for_url("**/assessments/**")
    rec.act("restart", lambda: page.get_by_role("button", name="↻ 再診断を実行").click())
    page.get_by_role("button", name="↻ 再診断を実行").wait_for(timeout=30000)
    rec.act("open_results", lambda: page.get_by_role("tab", name="結果").click())
    page.locator("main h3").first.wait_for(timeout=30000)
    rec.shot("results-again")


def first_visit_after(page, rec: Recorder, target: str, dns) -> None:
    rec.shot("home")
    rec.act("enter_url", lambda: page.get_by_label("診断するサイトのURL").first.fill(target))
    with page.expect_response(lambda r: r.url.endswith("/api/assets/challenge")) as issued:
        rec.act("check", lambda: page.get_by_role("button", name="セキュリティをチェックする").click())
    dns[0] = issued.value.json()["challenge"]["dns_txt_value"]
    rec.shot("ownership")
    rec.act("verify_ownership", lambda: page.get_by_role("button", name="確認する", exact=True).click())
    page.get_by_text("所有確認が完了しました").wait_for(timeout=10000)
    rec.act("consent", lambda: page.get_by_label("このサイトの管理者として").check())
    rec.shot("scope")
    rec.act("start", lambda: page.get_by_role("button", name="同意して診断を開始", exact=True).click())
    page.wait_for_url("**/assessments/**")
    page.get_by_label("診断の進み具合").get_by_text("いま確認していること").wait_for(timeout=15000)
    rec.shot("progress")
    page.get_by_label("診断結果の流れ").wait_for(timeout=30000)
    page.locator("main h3").first.wait_for(timeout=30000)
    page.wait_for_timeout(900)              # the chart's entrance animation
    rec.shot("results")
    page.get_by_text("まず修正する項目").scroll_into_view_if_needed()
    rec.shot("results-finding")
    # not counted: the chart leads to the findings, and a finding to its fix
    page.get_by_label("診断結果の流れ").locator("svg text", has_text="優先して修正").first.click()
    page.wait_for_url("**action=priority**")
    page.get_by_text("絞り込み結果：1 件").wait_for()
    rec.shot("chart-filtered")
    page.get_by_role("link", name="原因と直し方 →").first.click()
    page.wait_for_url("**/findings/**")
    page.wait_for_timeout(600)
    rec.shot("finding-detail")


def repeat_visit_after(page, rec: Recorder, base: str, target: str) -> None:
    page.goto(base + "/dashboard")
    page.get_by_label("診断するサイトのURL").first.wait_for()
    rec.shot("home-registered")
    rec.act("enter_url", lambda: page.get_by_label("診断するサイトのURL").first.fill(target))
    rec.act("check", lambda: page.get_by_role("button", name="セキュリティをチェックする").click())
    page.wait_for_url("**/assessments/**")
    rec.act("restart", lambda: page.get_by_role("button", name="↻ 再診断を実行").click())
    page.get_by_label("診断結果の流れ").wait_for(timeout=30000)
    page.locator("main h3").first.wait_for(timeout=30000)
    rec.shot("results-again")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--ui", choices=("before", "after"), required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--web-dir", type=Path, default=ROOT / "web", help="a built web/ (e.g. a worktree of the old commit)")
    args = parser.parse_args()
    out = args.out.resolve() / args.ui
    out.mkdir(parents=True, exist_ok=False)
    summary: dict = {"ui": args.ui, "viewports": {}}

    for label, viewport in VIEWPORTS.items():
        site = StatusExposureLab("vulnerable")
        threading.Thread(target=site.serve_forever, daemon=True).start()
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp)
            svc = AssessmentService(data, 18081, l2_confinement=TEST_CONFINEMENT, real_site_read_only=True)
            svc._custom_resolver = lambda name: ["127.0.0.1"] if name == HOST else []
            dns: list[str | None] = [None]
            original_verify = assessment_module.verify_ownership_challenge
            original_confirm = svc.confirm_asset_scope

            def verify_with_lab_dns(*a, **kw):
                if kw.get("txt_lookup") is None:
                    kw["txt_lookup"] = lambda name: [f'{name} text = "{dns[0]}"'] if dns[0] else []
                return original_verify(*a, **kw)

            def confirm_loopback_fixture(**kw):
                kw["allow_loopback_test"] = True       # the fixture listens on loopback
                return original_confirm(**kw)

            svc.confirm_asset_scope = confirm_loopback_fixture
            password = secrets.token_urlsafe(18)
            seed = data / "operators.json"
            seed.write_text(json.dumps({"operators": [
                {"name": "qa", "display": "QA", "roles": ["operator", "approver"],
                 "password_hash": hash_password(password)}]}))
            ops = OperatorStore(seed)
            # the public beta's shape: organizations on, plain view
            store = OrgStore(data / "orgs.json", bootstrap_members=lambda: default_members_from(ops))
            registry = TenantRegistry(store, svc, lambda path: AssessmentService(
                path, 18081, l2_confinement=TEST_CONFINEMENT, real_site_read_only=True), data)
            backend = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(svc, ops, tenancy=registry))
            backend.daemon_threads = True
            threading.Thread(target=backend.serve_forever, daemon=True).start()
            port = free_port()
            base = f"http://127.0.0.1:{port}"
            web = subprocess.Popen([str(args.web_dir / "node_modules/.bin/next"), "start", "-H", "127.0.0.1", "-p", str(port)],
                                   cwd=args.web_dir, env={**os.environ, "AEGIS_API": f"http://127.0.0.1:{backend.server_port}"},
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                wait_for_web(base, web)
                with patch.object(assessment_module, "verify_ownership_challenge", side_effect=verify_with_lab_dns), \
                        sync_playwright() as pw:
                    browser = pw.chromium.launch(channel="chrome", headless=True)
                    video_dir = out / f"video-{label}"
                    context = browser.new_context(viewport=viewport, record_video_dir=str(video_dir),
                                                  record_video_size=viewport, color_scheme="light", locale="ja-JP")
                    page = context.new_page()
                    errors: list[str] = []
                    page.on("pageerror", lambda e: errors.append(str(e)))
                    page.goto(base + "/login")
                    page.get_by_label("ユーザー名", exact=True).fill("qa")
                    page.get_by_label("パスワード", exact=True).fill(password)
                    page.get_by_role("button", name="ログイン", exact=True).click()
                    page.wait_for_url("**/dashboard")
                    target = f"http://{HOST}:{site.server_port}"
                    first = Recorder(page, out, f"{label}-first")
                    (first_visit_before if args.ui == "before" else first_visit_after)(page, first, target, dns)
                    repeat = Recorder(page, out, f"{label}-repeat")
                    try:
                        if args.ui == "before":
                            repeat_visit_before(page, repeat, base)
                        else:
                            repeat_visit_after(page, repeat, base, target)
                    except Exception:
                        page.screenshot(path=str(out / f"{label}-FAILED.png"), full_page=True)
                        raise
                    overflow = page.evaluate("document.documentElement.scrollWidth > window.innerWidth")
                    context.close()
                    browser.close()
                    videos = sorted(video_dir.glob("*.webm"))
                    if videos:
                        videos[0].rename(out / f"{label}.webm")
                    shutil.rmtree(video_dir, ignore_errors=True)
                summary["viewports"][label] = {
                    "first_visit_operations": len(first.actions), "first_visit": first.actions,
                    "repeat_visit_operations": len(repeat.actions), "repeat_visit": repeat.actions,
                    "page_errors": errors, "horizontal_overflow": overflow,
                    "target_requests": len(site.seen),
                }
            finally:
                web.terminate()
                web.wait(10)
                backend.shutdown()
                site.shutdown()
    (out / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2))
    print(json.dumps(summary, ensure_ascii=False))


if __name__ == "__main__":
    main()
