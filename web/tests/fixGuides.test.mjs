import assert from "node:assert/strict";
import test from "node:test";
import { readFileSync } from "node:fs";
import ts from "typescript";
const source = readFileSync(new URL("../src/lib/fixGuides.ts", import.meta.url), "utf8");
const { outputText } = ts.transpileModule(source, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ES2022 } });
const { FIX_ENVS, fixGuide, fixGuideSupported, missingHeaders } = await import(`data:text/javascript;base64,${Buffer.from(outputText).toString("base64")}`);

const f = (id, title = "", steps = [], summary = "") => ({ id, title, summary, remediation: { steps } });
const ENVS = FIX_ENVS.map((e) => e.id);

test("an unknown environment never gets settings to paste", () => {
  for (const id of ["f_l1_no_tls", "f_l1_tls", "f_powered", "f_l1_cors", "f_l1_cookies", "f_l1_apache_mod_status"]) {
    const g = fixGuide(f(id), "unknown", "site.example");
    assert.ok(g, id);
    assert.equal(g.code, undefined, id);
    assert.match(g.steps.join(""), /管理担当者/);
  }
});

test("a finding without a guide shows nothing, in every environment", () => {
  assert.equal(fixGuideSupported(f("f_l1_unauth_api")), false);
  for (const env of ENVS) assert.equal(fixGuide(f("f_l1_unauth_api"), env, "a.example"), null);
});

test("headers: only the headers the finding names are added", () => {
  const finding = f("f_headers", "セキュリティヘッダーの未設定 (Content-Security-Policy (CSP), X-Content-Type-Options: nosniff)",
    ["Strict-Transport-Security: max-age=31536000; includeSubDomains を付与する"]);
  assert.deepEqual(missingHeaders(finding), ["Strict-Transport-Security", "Content-Security-Policy", "X-Content-Type-Options"]);
  const nginx = fixGuide(finding, "nginx", "a.example").code.text;
  assert.match(nginx, /add_header X-Content-Type-Options "nosniff" always;/);
  assert.doesNotMatch(nginx, /X-Frame-Options/);
  // HSTS on Cloudflare goes through its own HSTS setting, not a header rule
  assert.doesNotMatch(fixGuide(finding, "cloudflare", "a.example").code.text, /Strict-Transport-Security/);
  assert.equal(fixGuideSupported(f("f_headers", "その他")), false);
});

test("the site's own host name is used in server settings", () => {
  const g = fixGuide(f("f_l1_no_tls"), "nginx", "shop.example.jp");
  assert.match(g.code.text, /server_name shop\.example\.jp;/);
  assert.match(g.code.text, /return 301 https:\/\/\$host\$request_uri;/);
});

test("the CORS settings never reflect an arbitrary Origin", () => {
  for (const env of ["nginx", "apache"]) {
    const g = fixGuide(f("f_l1_cors"), env, "a.example");
    assert.match(g.code.text, /app\\?\.example\\?\.com/);
    assert.match(g.cautions.join(""), /そのまま返す設定/);
  }
});

test("every guided environment ends with how to confirm the fix", () => {
  for (const id of ["f_l1_no_tls", "f_l1_tls", "f_powered", "f_l1_cors", "f_l1_cookies"]) {
    for (const env of ENVS) {
      const g = fixGuide(f(id), env, "a.example");
      if (g) assert.match(g.steps.at(-1), /再診断を実行/, `${id}/${env}`);
    }
  }
});
