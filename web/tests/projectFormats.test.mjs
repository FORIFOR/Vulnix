import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import ts from "typescript";

function source(name, imports) {
  const file = readFileSync(new URL(`../src/lib/${name}.ts`, import.meta.url), "utf8");
  const input = Object.entries(imports).reduce((text, [before, after]) =>
    text.replace(`from "${before}"`, `from "${after}"`), file);
  const { outputText } = ts.transpileModule(input, {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ES2022 },
  });
  return `data:text/javascript;base64,${Buffer.from(outputText).toString("base64")}`;
}
const quick = source("quickDefense", {});
const packages = source("projectPackages", {
  "./quickDefense": quick, semver: import.meta.resolve("semver"),
  "@renovatebot/pep440": import.meta.resolve("@renovatebot/pep440"),
});
const flow = source("pythonFlow", {});
const pyAst = source("pyAst", {});
const pyGraph = source("pyGraph", { "./pyAst": pyAst });
const pyChecks = source("pyChecks", { "./pyAst": pyAst, "./pyGraph": pyGraph });
const { scanProject, limits, classifyPath } = await import(source("projectDefense", {
  "./quickDefense": quick, "./projectPackages": packages, "./runtimePlan": source("runtimePlan", {}), "./pythonFlow": flow, "./fixPatch": source("fixPatch", { "./pythonFlow": flow }), "./pythonApp": source("pythonApp", {}), "./pyAst": pyAst, "./pyGraph": pyGraph, "./pyChecks": pyChecks, "./pyTaint": source("pyTaint", { "./pyAst": pyAst }), "./pyRules": source("pyRules", { "./pyAst": pyAst }), "./security-graph/frontendAnalyzer": source("security-graph/frontendAnalyzer", { typescript: import.meta.resolve("typescript") }), "./security-graph/graph": source("security-graph/graph", {}), typescript: import.meta.resolve("typescript"),
  yaml: import.meta.resolve("yaml"),
}));
const fixture = (path, contents) => ({ path: `project/${path}`, file: new File([contents], path.split("/").at(-1)) });

test("bounded YAML rejects custom tags and aliases and accepts Kubernetes documents", async () => {
  const report = await scanProject([
    fixture("bad.yaml", "spec: !unsafe value"),
    fixture("alias.yaml", "first: &data hi\nsecond: *data"),
    fixture("network.yaml", "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nspec:\n  policyTypes: [Egress]\n  egress: [{}]\n"),
    fixture("main.tf.json", JSON.stringify({ resource: { aws_security_group: {
      admin: { ingress: [{ protocol: "tcp", from_port: 22, to_port: 22, cidr_blocks: ["0.0.0.0/0"] }] },
    } } })),
  ], { vulnerabilities: [], osv: [] });
  assert.equal(report.unsupported, 2);
  assert.ok(report.rows.some((row) => row.status === "action" && row.location?.path === "network.yaml"));
  assert.ok(report.rows.some((row) => row.status === "action" && row.location?.path === "main.tf.json"));
});

test("more than 100 results do not stop scanning later files", async () => {
  const highVolume = Array.from({ length: 105 }, (_, i) =>
    fixture(`.github/workflows/sample-${i}.yml`, "name: local\npermissions: write-all\njobs: {}\n"));
  const report = await scanProject([...highVolume, fixture("db.ts", "el.innerHTML = req.query.title;")], {});
  assert.equal(report.read, 106);
  assert.ok(report.rows.some((row) => row.location?.path === "db.ts"));
  assert.equal(report.skippedRules, 0);
});

test("flag the absence of an explicit runtime user only for a recognized default base", async () => {
  const report = await scanProject([
    fixture("Dockerfile.node", "FROM node:22-bookworm-slim\n"),
    fixture("Dockerfile.explicit", "FROM node:22-bookworm-slim\nUSER node\n"),
    fixture("Dockerfile.custom", "FROM custom.invalid/base:v1\n"),
    fixture("Dockerfile.python", "FROM python:3.13-slim\nCMD [\"uvicorn\"]\n"),
    fixture("Dockerfile.uid", "FROM python:3.12-slim\nUSER 10001\n"),
  ], {});
  const results = report.rows.filter((row) => row.title === "コンテナの既定ユーザー");
  const by = Object.fromEntries(results.map((row) => [row.location.path, row]));
  assert.deepEqual(["Dockerfile.node", "Dockerfile.explicit", "Dockerfile.custom", "Dockerfile.python", "Dockerfile.uid"]
    .map((f) => by[f].status), ["action", "unknown", "unknown", "action", "unknown"]);
  assert.equal(by["Dockerfile.node"].location.line, 1);
  assert.match(by["Dockerfile.uid"].evidence, /非root.*10001/);       // already set: said so, only the override is open
});

test("same CVE from NVD and OSV appears once and preserves the package match", async () => {
  const cve = "CVE-2099-10001";
  const nvd = { cve: { id: cve, configurations: [{ nodes: [{ operator: "OR", cpeMatch: [
    { vulnerable: true, criteria: "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*" },
  ] }] }] } };
  const osv = { id: "GHSA-abc-test-only", aliases: [cve], database_specific: { severity: "HIGH" },
    affected: [{ package: { ecosystem: "PyPI", name: "fixture" }, versions: ["1.0"] }] };
  const report = await scanProject([fixture("Dockerfile", "FROM httpd:2.4.49\n"),
    fixture("requirements.txt", "fixture==1.0\n")], { vulnerabilities: [nvd, nvd], osv: [osv] });
  const results = report.rows.filter((row) => row.title === cve);
  assert.equal(results.length, 1);
  assert.equal(results[0].location.path, "requirements.txt");
  assert.match(results[0].evidence, /NVDにも/);
  assert.equal(results[0].severity, "HIGH");
});

test("automatically scans later batches and reads a repeated path once", async () => {
  const inputs = Array.from({ length: 360 }, (_, i) => fixture(`src/sample-${i}.ts`, "const ready = true;"));
  const tail = fixture("src/final.ts", "el.innerHTML = req.query.title;");
  const progress = [];
  const report = await scanProject([...inputs, tail, tail], {}, (update) => progress.push(update));
  assert.equal(report.read, 361);
  assert.equal(report.pending, 0);
  assert.equal(report.skipped, 1);
  assert.equal(report.rows.filter((row) => row.location?.path === "src/final.ts").length, 1);
  assert.deepEqual(progress.map(({ batches, processed }) => [batches, processed]).filter(([, count]) =>
    [0, 180, 360, 361].includes(count)), [[0, 0], [2, 180], [3, 360], [3, 361]]);
});

test("rolls the read budget into another batch without lifting a single-file cap", async () => {
  const inputs = Array.from({ length: 50 }, (_, i) => ({ path: `project/src/sized-${i}.ts`, file: {
    name: `sized-${i}.ts`, size: limits.fileBytes, text: async () => "const ready = true;",
  } }));
  const unreadable = { path: "project/src/large.ts", file: {
    name: "large.ts", size: limits.fileBytes + 1, text: async () => assert.fail("file exceeded its read limit"),
  } };
  const report = await scanProject([...inputs, unreadable], {});
  assert.ok(report.scanProgress.batches >= 2);
  assert.equal(report.scanProgress.batches, Math.ceil(50 / Math.floor(limits.bytes / limits.fileBytes)));
  assert.equal(report.read, 50);
  assert.equal(report.omitted, 1);
  assert.equal(report.pending, 0);
});

test("a versionless platform qualifier needs an exact CPE in the same inventory", async () => {
  const device = "cpe:2.3:h:example:platform:-:*:*:*:*:*:*:*";
  const software = "cpe:2.3:a:example:software:1.0:*:*:*:*:*:*:*";
  const cve = "CVE-2099-10002";
  const feed = { vulnerabilities: [{ cve: { id: cve, configurations: [{ operator: "AND", nodes: [
    { operator: "OR", cpeMatch: [{ vulnerable: true, criteria: software }] },
    { operator: "OR", cpeMatch: [{ vulnerable: false, criteria: device }] },
  ] }] } }] };
  const sbom = (filename, ...cpes) => fixture(filename, JSON.stringify({ bomFormat: "CycloneDX",
    components: cpes.map((cpe) => ({ cpe })) }));
  for (const [inputs, evidence] of [
    [[sbom("app-sbom.json", software, device)], /組み合わせがあります/],
    [[sbom("app-sbom.json", software), sbom("other-sbom.json", device)], /一部を確認できません/],
    [[sbom("app-sbom.json", software, device.replace(":-:", ":1.0:"))], /一部を確認できません/],
  ]) {
    const report = await scanProject(inputs, feed);
    const row = report.rows.find((entry) => entry.title === cve);
    assert.equal(row?.status, "unknown");
    assert.match(row.evidence, evidence);
  }
});

test("defense planning uses technology and assertions without granting a verdict", async () => {
  const report = await scanProject([
    fixture("package.json", '{"dependencies":{"next":"16.0.0","@node-saml/node-saml":"1.0.0"}}'),
    fixture("Dockerfile", "FROM node:22-bookworm-slim"),
    fixture("tests/auth.test.ts", 'test("session policy", async () => { const response = await client.session(); expect(response.status).toBe(200); expect((await client.session()).status).toBe(401); });'),
    fixture("tests/lookalike.test.ts", 'test("saml rejects forged signatures", () => { expect(true).toBe(true); });'),
    fixture("tests/comments.test.ts", '// test("session", () => expect(response.status).toBe(401));'),
  ], {});
  assert.ok(report.runtimePlan.some(({ id }) => id === "saml"));
  assert.ok(report.runtimePlan.some(({ id, locations }) => id === "container" && locations.includes("Dockerfile")));
  const auth = report.runtimePlan.find(({ id }) => id === "authentication");
  assert.deepEqual(auth.candidates.map(({ path, permits, denies }) => [path, permits, denies]), [["tests/auth.test.ts", true, true]]);
  assert.deepEqual(report.runtimePlan.find(({ id }) => id === "saml").candidates, []);
  assert.ok(report.runtimePlan.every((row) => !("verdict" in row)));
});

test("an uploaded CycloneDX SBOM discovers fixed npm, PyPI and Go package identities", async () => {
  const sbom = JSON.stringify({ bomFormat: "CycloneDX", components: [
    { purl: "pkg:npm/%40fixture/pkg@1.2.3", version: "1.2.3" },
    { purl: "pkg:pypi/Python_Fixture@2.0.0" },
    { purl: "pkg:golang/example.invalid/fake@v1.2.3" },
    { purl: "pkg:npm/fake@2.0.0", version: "3.0.0" },
    { purl: "pkg:deb/debian/example@1" },
  ] });
  const report = await scanProject([fixture("inventory.sbom.json", sbom)], {});
  assert.equal(report.packageCount, 3);
  assert.equal(report.unsupported, 0);
  assert.ok(report.skippedRules);
});

test("Google Artifact Analysis SPDX 2.3 maps package references without trusting inconsistent versions", async () => {
  const reference = (referenceType, referenceLocator) => ({ referenceType, referenceLocator });
  const input = { spdxVersion: "SPDX-2.3", packages: [
    { versionInfo: "2.0.0", externalRefs: [reference("purl", "pkg:pypi/Python_Fixture@2.0.0")] },
    { versionInfo: "3.0.0", externalRefs: [reference("purl", "pkg:npm/fake@2.0.0")] },
    { externalRefs: [reference("purl", "pkg:npm/first@1.0.0"), reference("purl", "pkg:npm/second@1.0.0")] },
  ] };
  const report = await scanProject([fixture("inventory.sbom.json", JSON.stringify(input))], {});
  assert.equal(report.packageCount, 1);
  assert.ok(report.skippedRules);
});

test("folder inventory checks named SPDX and CycloneDX files and reports partial requirements coverage", async () => {
  const cve = "CVE-2099-12345";
  const feed = { osv: [{ id: cve, affected: [{ package: { ecosystem: "PyPI", name: "example-auth" },
    ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "2.0" }] }],
  }] }] };
  const inputs = (version) => [
    fixture("api/requirements-prod.txt", `Example_Auth[http,crypto]==${version}\nunresolved>=2\n`),
    fixture("deploy/api-sbom.json", JSON.stringify({ bomFormat: "CycloneDX",
      components: [{ purl: `pkg:pypi/example-auth@${version}`, version }] })),
    fixture("deploy/web.spdx.json", JSON.stringify({ spdxVersion: "SPDX-2.3",
      packages: [{ versionInfo: version, externalRefs: [{ referenceType: "purl",
        referenceLocator: `pkg:pypi/example-auth@${version}` }] }] })),
    fixture("src/service.py", "def ready(): return True"),
    fixture("config/broken.yaml", "spec: !unsupported value"),
    fixture("README.md", "# Example"),
  ];
  const affected = await scanProject(inputs("1.0"), feed);
  assert.deepEqual(affected.rows.find((row) => row.title === cve)?.locations?.map(({ path }) => path),
    ["api/requirements-prod.txt", "deploy/api-sbom.json", "deploy/web.spdx.json"]);
  assert.equal(affected.coverage.source, 1);          // src/service.py: single-function Python flow rules
  assert.equal(affected.coverage.pythonFlow, 1);
  assert.equal(affected.coverage.packageFiles, 3);
  assert.equal(affected.coverage.noSourceRules, 0);
  assert.equal(affected.coverage.parseFailed, 1);
  assert.equal(affected.coverage.unresolvedDependencies, 1);
  assert.equal(affected.coverage.osvAdvisories, 1);
  const repaired = await scanProject(inputs("2.0"), feed);
  assert.ok(!repaired.rows.some((row) => row.title === cve));
  assert.ok(repaired.rows.some((row) => row.status === "unknown"));
});

test("a large hand-written source file is read instead of omitted, and size limits still apply", async () => {
  const big = "x = 1\n".repeat(70_000);          // ~420 KB of Python
  const huge = "x = 1\n".repeat(200_000);        // ~1.2 MB stays outside the source limit
  const report = await scanProject([fixture("app/service.py", big), fixture("app/generated.py", huge)], {});
  assert.equal(report.scanProgress.read, 1);
  assert.equal(report.omitted, 1);
  assert.deepEqual(report.incomplete.filter((entry) => entry.reason === "ファイル上限").map((entry) => entry.path), ["app/generated.py"]);
});

test("Python sources get the single-function flow check instead of being listed as unanalysed", async () => {
  const report = await scanProject([
    fixture("app/routes.py", "def search(db):\n    q = request.args['q']\n    db.execute(f\"SELECT * FROM t WHERE a = '{q}'\")\n"),
    fixture("app/util.py", "def add(a, b):\n    return a + b\n"),
  ], {});
  const flow = report.rows.filter((row) => row.title === "外部入力からSQL実行");
  assert.equal(flow.length, 1);
  assert.deepEqual(flow[0].location, { path: "app/routes.py", line: 3 });
  assert.equal(flow[0].status, "action");
  assert.equal(report.coverage.pythonFlow, 2);
  assert.equal(report.incomplete.filter((entry) => /データフロー検査がない/.test(entry.reason)).length, 0);
  // no finding is not a pass
  assert.equal(report.rows.filter((row) => row.location?.path === "app/util.py" && row.status === "confirmed").length, 0);
});

test("a redirect finding carries a minimal fix diff; other findings carry none", async () => {
  const app = ["from flask import Flask, redirect, request", "", "app = Flask(__name__)", "",
    "@app.route('/cb')", "def cb():", "    to = request.args.get('return_to') or '/'", "    return redirect(to)", "",
    "@app.route('/f')", "def f():", "    return open(request.args['p']).read()", ""].join("\n");
  const report = await scanProject([fixture("app.py", app)]);
  const redirectRow = report.rows.find((r) => r.title.includes("リダイレクト"));
  const pathRow = report.rows.find((r) => r.title.includes("ファイルパス"));
  assert.ok(redirectRow?.patch, "redirect fix");
  assert.match(redirectRow.patch.diff, /^-    return redirect\(to\)$/m);
  assert.match(redirectRow.patch.diff, /^\+    return redirect\(_vulnix_safe_redirect\(to\)\)$/m);
  assert.equal(pathRow?.patch, undefined);
  // each patch names where and why, and keeps the sample-app check apart from this project
  assert.equal(redirectRow.patch.file, "app.py");
  assert.equal(redirectRow.patch.line, 8);
  assert.match(redirectRow.patch.reason, /相対パス/);
  assert.equal(redirectRow.patch.sampleVerified, true);
  assert.equal(redirectRow.patch.projectRecheck, "cleared");
});

test("a dependency CVE says whether scanned code imports the package, never more", async () => {
  const osv = [{ id: "GHSA-test-0001", aliases: ["CVE-2099-0001"], affected: [
    { package: { ecosystem: "PyPI", name: "fixture-used" }, versions: ["1.0"] },
    { package: { ecosystem: "PyPI", name: "fixture-other" }, versions: ["1.0"] }] }];
  const report = await scanProject([fixture("requirements.txt", "fixture-used==1.0\nfixture-other==1.0\n"),
    fixture("app/auth.py", "import fixture_used\nfrom os import path\n")], { vulnerabilities: [], osv });
  const where = Object.fromEntries(report.rows.filter((r) => r.title === "CVE-2099-0001")
    .flatMap((r) => r.locations ?? []).map((l) => [l.dependency, l.reachable ?? "not_determined"]));
  assert.equal(where["fixture-used"], "imported");
  // a distribution may be imported under another name: no match is not "unused"
  assert.equal(where["fixture-other"], "not_determined");
});

test("npm: an imported package is marked, one only in the manifest is not directly imported", async () => {
  const osv = [{ id: "GHSA-test-0002", aliases: ["CVE-2099-0002"], affected: [
    { package: { ecosystem: "npm", name: "left-pad" }, versions: ["1.3.0"] },
    { package: { ecosystem: "npm", name: "unused-lib" }, versions: ["1.0.0"] }] }];
  const entry = (name, version) => ({ version, resolved: `https://registry.npmjs.org/${name}/-/${name}-${version}.tgz`,
    integrity: "sha512-synthetic" });
  const lock = JSON.stringify({ name: "demo", lockfileVersion: 3, packages: { "": { name: "demo" },
    "node_modules/left-pad": entry("left-pad", "1.3.0"), "node_modules/unused-lib": entry("unused-lib", "1.0.0") } });
  const report = await scanProject([fixture("package-lock.json", lock),
    fixture("src/auth.js", "import pad from 'left-pad';\nexport default pad;\n")], { vulnerabilities: [], osv });
  const where = Object.fromEntries(report.rows.filter((r) => r.title === "CVE-2099-0002")
    .flatMap((r) => r.locations ?? []).map((l) => [l.dependency, l.reachable ?? "not_determined"]));
  assert.equal(where["left-pad"], "imported");
  assert.equal(where["unused-lib"], "not_imported_directly");
});

test("findings in test code are still reported, marked and listed after the product's own", async () => {
  const report = await scanProject([
    fixture("tests/fixtures/Dockerfile", "FROM python:3.13-slim\n"),
    fixture("backend/Dockerfile", "FROM python:3.13-slim\n"),
    fixture("web/src/app.test.ts", "el.innerHTML = location.hash;\n"),
  ], { vulnerabilities: [], osv: [] });
  const docker = report.rows.filter((row) => row.location?.path?.endsWith("Dockerfile"));
  assert.equal(docker.length, 2);                                     // nothing is dropped
  const testRow = docker.find((row) => row.location.path === "tests/fixtures/Dockerfile");
  const prodRow = docker.find((row) => row.location.path === "backend/Dockerfile");
  assert.equal(testRow.testCode, true);
  assert.equal(prodRow.testCode, undefined);
  assert.ok(report.rows.indexOf(prodRow) < report.rows.indexOf(testRow));
  assert.ok(report.rows.filter((row) => row.testCode).every((row, i, all) => report.rows.indexOf(row) >= report.rows.length - all.length));
});

test("many files the scan never reads do not stop it; too many readable ones still do", async () => {
  const media = Array.from({ length: limits.entries + 10 }, (_, i) => fixture(`docs/quality/shot-${i}.png`, ""));
  const report = await scanProject([...media, fixture("Dockerfile", "FROM python:3.13-slim\n")], { vulnerabilities: [], osv: [] });
  assert.ok(report.rows.some((row) => row.location?.path === "Dockerfile"));
  const code = Array.from({ length: limits.entries + 1 }, (_, i) => fixture(`src/m${i}.py`, ""));
  await assert.rejects(scanProject(code, { vulnerabilities: [], osv: [] }), /entry-limit/);
});

test("Claude Code: an allow-everything rule is reported as found, its real effect as unverified", async () => {
  const agent = async (settings) => (await scanProject([fixture(".claude/settings.json", JSON.stringify(settings, null, 2))]))
    .rows.find((row) => row.title === "エージェントのツール権限");
  for (const allow of [["Bash(*)"], ["Bash"], ["WebFetch(*)", "Read"]]) {
    const row = await agent({ permissions: { allow } });
    assert.equal(row.status, "action", allow.join());
    assert.match(row.evidence, /設定：範囲を限定しない許可/);
    assert.match(row.evidence, /実際の危険性：.*未確認/);
  }
  const withDeny = await agent({ permissions: { allow: ["Bash(*)"], deny: ["Bash(rm:*)"] } });
  assert.equal(withDeny.status, "action");
  assert.match(withDeny.evidence, /拒否・確認のルールもありますが/);
  assert.equal((await agent({ permissions: { defaultMode: "bypassPermissions" } })).status, "action");
  assert.equal((await agent({ permissions: { allow: ["Bash(npm run test:*)"] } })).status, "unknown");
});

test("reference copies of other code are not diagnosed as the product", () => {
  assert.equal(classifyPath("proj/docs/spec/_zip-source/app/api/routes.py"), null);
  assert.equal(classifyPath("proj/docs/spec/_zip-source/requirements.txt"), null);
  assert.equal(classifyPath("proj/vendored/lib/x.py"), null);
  assert.equal(classifyPath("proj/docs/example/requirements.txt"), null);
  assert.notEqual(classifyPath("proj/app/routes/tasks.py"), null);
  assert.notEqual(classifyPath("proj/requirements.txt"), null);
});

test("frontend and backend picked as two folders: paths keep each folder's name, and the screen links to the API it calls", async () => {
  const at = (top, path, contents) => ({ path: `${top}/${path}`, file: new File([contents], path.split("/").at(-1)) });
  const report = await scanProject([
    at("web", "app/admin/page.tsx", "export default function P() { useSWR('/admin/users', f); useSWR('/stats/daily', f); return null }"),
    at("api", "app/routes.py", "from fastapi import APIRouter, Depends\nrouter = APIRouter()\n\n@router.get('/admin/users')\ndef users(u=Depends(require_admin)):\n    return []\n\n@router.get('/stats/daily')\ndef daily():\n    return db.collection('sessions').get()\n"),
    at("api", "requirements.txt", "fastapi==0.110.0\n"),
  ], { vulnerabilities: [], osv: [] });
  assert.ok(report.rows.some((r) => r.location?.path === "api/app/routes.py"));
  const g = report.securityGraph;
  assert.equal(g.stats.matched, 2);
  const daily = g.a2b.find((a) => a.kind === "authentication" && a.endpoint === "/stats/daily");
  assert.equal(daily.status, "action");
  assert.deepEqual(daily.reachedFrom.map((r) => r.file), ["web/app/admin/page.tsx"]);
  // one folder: paths stay relative to it
  const single = await scanProject([fixture("app/main.py", "print(1)\n")], { vulnerabilities: [], osv: [] });
  assert.ok(!single.rows.some((r) => r.location?.path?.startsWith("project/")));
});
