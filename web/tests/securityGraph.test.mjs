import assert from "node:assert/strict";
import test from "node:test";
import { readFileSync } from "node:fs";
import ts from "typescript";
const tr = (name, map = {}) => {
  let s = readFileSync(new URL(`../src/lib/${name}.ts`, import.meta.url), "utf8");
  for (const [a, b] of Object.entries(map)) s = s.split(`from "${a}"`).join(`from "${b}"`);
  return `data:text/javascript;base64,${Buffer.from(ts.transpileModule(s, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ES2022 } }).outputText).toString("base64")}`;
};
const { analyzeFrontend, nextRoutePath } = await import(tr("security-graph/frontendAnalyzer", { typescript: import.meta.resolve("typescript") }));
const { buildSecurityGraph, matchCall, segments, applyRuntime, parseRuntimeReport, sourceManifest, checkRuntimeBinding, planCandidates } = await import(tr("security-graph/graph"));
const fe = (files) => analyzeFrontend(Object.entries(files).map(([path, text]) => ({ path, text })));
const route = (o) => ({ method: "GET", file: "app/r.py", line: 1, func: "f", auth: "依存関係（Depends）", admin: false, idParams: [], ownership: null, writes: false, idorFlagged: false, ...o });

test("calls through fetch, axios instances, a wrapper and SWR keys (incl. `cond ? url : null`) are extracted", () => {
  const r = fe({
    "web/lib/api.ts": "const BASE = process.env.NEXT_PUBLIC_API || 'http://localhost:8000';\nexport async function api(path: string, opts: RequestInit = {}) { return fetch(`${BASE}${path}`, opts); }\nexport const client = axios.create({ baseURL: '/v1' });",
    "web/app/m/[id]/page.tsx": "import { api, client } from '@/lib/api';\nconst fetcher = (u: string) => api(u);\nexport default function Page({ id }) {\n  const { data } = useSWR(id ? `/meetings/${id}` : null, fetcher);\n  client.post('/notes', {});\n  fetch('/health');\n  return null;\n}",
  });
  const got = r.calls.map((c) => `${c.method} ${segments(c.url).join("/")}`).sort();
  assert.deepEqual(got, ["GET health", "GET meetings/{}", "POST v1/notes"]);
});

test("a call matches its backend route by shape; an unknown base URL matches by suffix; unmatched calls are kept", () => {
  const routes = [route({ path: "/meetings/{meeting_id}", idParams: ["meeting_id"] }), route({ method: "POST", path: "/api/v1/notes" })];
  assert.equal(matchCall({ method: "GET", url: "http://x/meetings/{}", certainty: "resolved" }, routes).route.path, "/meetings/{meeting_id}");
  assert.equal(matchCall({ method: "POST", url: "{}/notes", certainty: "possible" }, routes), null); // one segment is not enough to guess
  assert.equal(matchCall({ method: "POST", url: "{env:API}/v1/notes", certainty: "possible" }, routes).route.path, "/api/v1/notes");
  assert.equal(matchCall({ method: "DELETE", url: "/meetings/{}", certainty: "resolved" }, routes), null);
});

test("A2B statuses: ownership proven / missing / not analysable are different, and nothing is 'verified' statically", () => {
  const g = buildSecurityGraph(null, [
    route({ path: "/a/{id}", idParams: ["id"], ownership: true }),
    route({ path: "/b/{id}", idParams: ["id"], ownership: false }),
    route({ path: "/c/{id}", idParams: ["id"], ownership: null }),
    route({ path: "/d/{id}", idParams: ["id"], auth: null }),
  ]);
  const st = Object.fromEntries(g.a2b.filter((a) => a.kind === "object_ownership").map((a) => [a.endpoint, a.status]));
  assert.deepEqual(st, { "/a/{id}": "static_ok", "/b/{id}": "action", "/c/{id}": "unverified", "/d/{id}": "action" });
  assert.ok(!g.a2b.some((a) => a.status === "verified"));
});

test("an admin screen that also reads from an unauthenticated API is flagged; a public page alone is only 'review'", () => {
  const front = fe({
    "admin/app/u/page.tsx": "export default function P() { useSWR('/admin/users', f); useSWR('/dashboard/stats', f); return null }",
    "site/app/page.tsx": "export default function H() { useSWR('/public/news', f); return null }",
  });
  const g = buildSecurityGraph(front, [route({ path: "/admin/users", admin: true }), route({ path: "/dashboard/stats", auth: null }), route({ path: "/public/news", auth: null })]);
  const auth = Object.fromEntries(g.a2b.filter((a) => a.kind === "authentication").map((a) => [a.endpoint, a.status]));
  assert.equal(auth["/dashboard/stats"], "action");
  assert.equal(auth["/public/news"], "review");
});

test("Server Actions / Route Handlers that change data without checking the caller; NEXT_PUBLIC secrets; client Firestore", () => {
  const r = fe({
    "web/app/actions.ts": "'use server'\nexport async function del(id: string) { await db.note.delete({ where: { id } }) }\nexport async function ok(id: string) { const s = await auth(); if (!s) throw new Error('x'); await db.note.delete({ where: { id } }) }",
    "web/app/api/notes/[id]/route.ts": "export async function DELETE(req: Request) { await db.note.delete({}) ; return Response.json({}) }",
    "web/lib/cfg.ts": "export const k = process.env.NEXT_PUBLIC_STRIPE_SECRET_KEY; export const f = process.env.NEXT_PUBLIC_FIREBASE_API_KEY;",
    "web/lib/fs.ts": "import { doc, setDoc, getDoc } from 'firebase/firestore';\nexport const w = (db, id) => setDoc(doc(db, 'notes', id), {});",
  });
  assert.deepEqual(r.entries.map((e) => `${e.kind}:${e.name}:${e.checksCaller}:${e.writes}`).sort(),
    ["route_handler:DELETE:false:true", "server_action:del:false:true", "server_action:ok:true:true"]);
  assert.equal(nextRoutePath("web/app/(app)/api/notes/[id]/route.ts"), "/api/notes/{}");
  assert.deepEqual(r.publicEnv.map((v) => v.name), ["NEXT_PUBLIC_STRIPE_SECRET_KEY"]);
  assert.deepEqual(r.clientDb.map((d) => `${d.op}:${d.collection}`), ["write:notes"]);
  const g = buildSecurityGraph(r, [], { firestoreRules: { path: "firestore.rules", text: "match /notes/{id} { allow read, write: if true; }" } });
  assert.equal(g.a2b.find((a) => a.kind === "client_database").status, "action");
  assert.equal(buildSecurityGraph(r, []).a2b.find((a) => a.kind === "client_database").status, "unverified");
});

test("review regressions: scoped constants, ternaries, unknown URLs, wrapper names, weak checks, header writes, long chains, credentials", () => {
  // a local `url` in one file never takes another file's `url`; a ternary is only 'possible'
  const a = fe({ "x.ts": "function g(){ const url = '/a'; fetch(url) }\nfunction h(adm){ fetch(adm ? '/admin/users' : '/users') }", "y.ts": "const url = '/b';" });
  assert.deepEqual(a.calls.map((c) => c.url), ["/a", "/admin/users"]);
  assert.equal(a.calls[1].certainty, "possible");
  // a URL with no literal segment is never linked to a route
  const routes = [route({ path: "/users" }), route({ path: "/a/b" })];
  assert.equal(matchCall({ method: "GET", url: "{}", certainty: "unknown" }, routes), null);
  assert.equal(matchCall({ method: "GET", url: "{}/{}", certainty: "possible" }, routes), null);
  // wrapper names: map.get is not an API call; a same-named function in another file keeps its own calls
  const w = fe({
    "lib/api.ts": "export function get(path: string) { return fetch(`/api${path}`) }",
    "app/p.tsx": "import { get } from '../lib/api';\nexport default function P(){ const m = new Map(); m.get('k'); get('/notes'); return null }",
    "other/q.ts": "function get(){ return fetch('/health') }",
  });
  assert.deepEqual(w.calls.map((c) => `${c.via} ${c.url}`).sort(), ["fetch /health", "get() /api/notes"]);
  // a throw that does not depend on a caller check is not a refusal; a header write is not a data change
  const e = fe({
    "app/api/u/route.ts": "export async function POST(req) { const u = await db.getUser(req.id); if (!u) throw new Error('nf'); await db.user.update({}); return Response.json({}) }",
    "app/api/h/route.ts": "export async function GET() { const r = new Response(); r.headers.set('x', '1'); cookies().set('a', 'b'); return r }",
    "app/api/ok/route.ts": "export async function DELETE() { const session = await auth(); if (!session) return new Response(null, { status: 401 }); await db.note.delete({}); return Response.json({}) }",
  });
  const by = Object.fromEntries(e.entries.map((x) => [x.path, x]));
  assert.equal(by["/api/u"].checksCaller, false);
  assert.equal(by["/api/h"].writes, false);
  assert.deepEqual([by["/api/ok"].checksCaller, by["/api/ok"].refuses, by["/api/ok"].writes], [true, true, true]);
  // doubling constant chains stay bounded; credentials and query strings are never kept
  const chain = Array.from({ length: 40 }, (_, i) => `const a${i + 1} = process.env.X || (a${i} + a${i});`).join("\n");
  const c = fe({ "c.ts": `const a0 = '/x';\n${chain}\nfetch(a40); fetch('https://user:pw@h.example/api/k?token=abc')` });
  assert.ok(c.calls.every((x) => x.url.length <= 300));
  assert.ok(!c.calls.some((x) => /pw@|token=/.test(x.url)));
});

test("runtime evidence: only a measured result makes an item defended or exploited; non-loopback reports are refused", () => {
  const g = buildSecurityGraph(null, [route({ path: "/s/{id}", idParams: ["id"], ownership: true }), route({ path: "/d/stats", auth: null }), route({ path: "/x/{id}", idParams: ["id"], ownership: false })]);
  const report = { kind: "vulnix.runtime_a2b.v1", plan_sha256: "p", report_sha256: "r", target: "http://127.0.0.1:8000", environment: "vm", finished_at: "2026-11-30T00:00:00Z", results: [
    { id: "a", kind: "object_ownership", method: "GET", path: "/s/{session_id}", verdict: "defended", roles: {} },
    { id: "b", kind: "authentication", method: "GET", path: "/d/stats", verdict: "exploited", roles: {} },
    { id: "c", kind: "object_ownership", method: "GET", path: "/x/{id}", verdict: "unverified", roles: {} },
    { id: "d", kind: "object_ownership", method: "GET", path: "/nowhere/{id}", verdict: "exploited", roles: {} },
  ] };
  const { graph, unmatched } = applyRuntime(g, parseRuntimeReport(report));
  const st = (k, e) => graph.a2b.find((a) => a.kind === k && a.endpoint === e);
  assert.equal(st("object_ownership", "/s/{id}").status, "verified");
  assert.equal(st("authentication", "/d/stats").status, "exploited");
  assert.equal(st("object_ownership", "/x/{id}").status, "action"); // runtime could not decide: the static result stays
  assert.equal(st("object_ownership", "/x/{id}").runtime.staticStatus, "action");
  assert.deepEqual(unmatched.map((u) => u.id), ["d"]);
  assert.throws(() => parseRuntimeReport({ ...report, target: "http://10.0.0.2:8000" }));
  assert.throws(() => parseRuntimeReport({ kind: "other" }));
});

test("runtime results are shown only for the same source code and an attested isolated environment", async () => {
  const file = (path, text) => ({ path, bytes: async () => new TextEncoder().encode(text).buffer });
  const files = [file("app/routes/b.py", "b = 1\n"), file("app/a-b/x.py", "x\n"), file("app/a/x.py", "y\n"), file("app/__pycache__/c.py", "junk"), file("web/page.tsx", "")];
  const m = await sourceManifest(files, "app/");
  assert.equal(m.files, 3);
  // the same algorithm as aegis.local_validation.attest.source_manifest (code-point order of the path string)
  const { createHash } = await import("node:crypto");
  const h = (s) => createHash("sha256").update(s).digest("hex");
  const lines = [["app/a-b/x.py", "x\n"], ["app/a/x.py", "y\n"], ["app/routes/b.py", "b = 1\n"]].map(([p, c]) => `${p}\t${h(c)}`).join("\n");
  assert.equal(m.sha256, h(lines));
  const report = { kind: "vulnix.runtime_a2b.v1", plan_sha256: "p", report_sha256: "r", target: "http://127.0.0.1:8000", environment: "vm", finished_at: "x", results: [],
    attestation: { ok: true }, bindings: { source: { sha256: m.sha256, files: 3, prefix: "app/" }, plan_sha256: "p", attestation_sha256: "a" } };
  await checkRuntimeBinding(report, files);
  await assert.rejects(checkRuntimeBinding(report, [...files.slice(0, 2), file("app/a/x.py", "changed\n")]), /一致しません/);
  await assert.rejects(checkRuntimeBinding({ ...report, bindings: undefined }, files), /ハッシュがありません/);
  await assert.rejects(checkRuntimeBinding({ ...report, attestation: { ok: false } }, files), /隔離/);
});

test("plan candidates: flagged items first, every candidate pairs an allowed baseline with refused roles, synthetic data needs are listed", () => {
  const g = buildSecurityGraph(null, [
    route({ path: "/ok/{id}", idParams: ["id"], ownership: true }),
    route({ method: "DELETE", path: "/bad/{doc_id}", idParams: ["doc_id"], ownership: false, writes: true }),
    route({ path: "/admin/stats", admin: true }),
    route({ path: "/open", auth: null }),
  ]);
  const c = planCandidates(g);
  assert.equal(c[0].from, "action");
  for (const x of c) {
    assert.ok(Object.values(x.expect).includes("allow") && Object.values(x.expect).includes("deny"), x.id);
  }
  const del = c.find((x) => x.method === "DELETE" && x.kind === "object_ownership");
  assert.deepEqual([del.changes, del.allowProof, del.needs], [true, "status", [{ param: "doc_id", owner: "subject" }]]);
  assert.ok(c.some((x) => x.kind === "function_level" && x.expect.admin === "allow"));
});
