/**
 * Security graph: links what the frontend calls to the backend route that answers it, the authentication and
 * authorization the route goes through, and the data it reads or writes. Built only from static facts; every
 * A2B item says how it was established and is never "防御確認済み" without runtime evidence.
 */
import type { BackendRoute } from "../pythonApp";
import type { ApiCall, Certainty, FrontendFacts } from "./frontendAnalyzer";

export type NodeKind = "screen" | "call" | "endpoint" | "authentication" | "authorization" | "database" | "server_action" | "external";
export type SecurityNode = { id: string; kind: NodeKind; label: string; file?: string; line?: number; status?: CheckStatus };
export type SecurityEdge = { from: string; to: string; relation: "calls" | "handled_by" | "checks" | "reads" | "writes" | "returns"; certainty: Certainty };
/** Static status of one A2B check. "verified" is reserved for runtime evidence and is never produced here. */
export type CheckStatus = "action" | "review" | "static_ok" | "unverified" | "not_applicable" | "verified" | "exploited" | "unauthorized";
/** What an isolated runtime check observed for one A2B item (synthetic data, loopback copy of the app). */
export type RuntimeObservation = {
  verdict: "defended" | "exploited" | "unauthorized_success" | "review" | "unverified";
  roles: Record<string, { expect: "allow" | "deny"; status: number | null; marker_seen: boolean; secret_seen?: boolean; same_as_missing?: boolean; state_changed?: boolean | null; own_changed?: boolean; reset?: boolean; verdict: string }>;
  checkId: string; planSha256: string; reportSha256: string; environment: string; finishedAt: string;
  /** the status the static analysis gave before the runtime result was applied */
  staticStatus: CheckStatus;
};
export type A2BKind = "authentication" | "object_ownership" | "function_level" | "client_database";
export type A2BItem = {
  id: string; endpoint: string; method: string; kind: A2BKind; status: CheckStatus;
  reason: string; code: { file: string; line: number }[]; reachedFrom: { file: string; line: number }[];
  /** a runtime check that would settle it (synthetic data, isolated copy) */
  runtimeCheck: string | null;
  runtime?: RuntimeObservation;
};
export type SecurityGraph = {
  nodes: SecurityNode[]; edges: SecurityEdge[]; a2b: A2BItem[];
  unmatchedCalls: ApiCall[];
  stats: { calls: number; matched: number; endpoints: number; reachable: number; frontendFiles: number; unparsedFrontend: number };
};

/** /api/v1/meetings/{meeting_id} -> ["api","v1","meetings","{}"] */
export function segments(path: string): string[] {
  const p = path.replace(/^https?:\/\/[^/]+/, "").replace(/^\{env:[^}]*\}/, "").replace(/[?#].*$/, "");
  return p.split("/").filter(Boolean).map((s) => /^\{.*\}$|^:\w+$|^<[^>]*>$/.test(s) || /\{\}/.test(s) || /\{param:/.test(s) ? "{}" : s.toLowerCase());
}
const sameShape = (a: string[], b: string[]) => a.length === b.length && a.every((s, i) => s === b[i] || s === "{}" || b[i] === "{}");

/** The backend route a frontend call reaches: exact shape first, then by suffix (unknown base URL / prefix). */
export function matchCall(call: ApiCall, routes: BackendRoute[]): { route: BackendRoute; certainty: Certainty } | null {
  const seg = segments(call.url);
  // a URL with no literal path segment (fetch(p), `${a}/${b}`) could be any route: never link it
  if (!seg.some((s) => s !== "{}")) return null;
  const methodOk = (r: BackendRoute) => call.method === "?" || r.method === "ANY" || r.method === call.method;
  const exact = routes.filter((r) => methodOk(r) && sameShape(seg, segments(r.path)));
  if (exact.length) {
    // prefer the route with the most literal segments in common
    const best = exact.sort((a, b) => literal(b, seg) - literal(a, seg))[0];
    return { route: best, certainty: call.certainty === "resolved" && exact.length === 1 ? "resolved" : "possible" };
  }
  // the call's base URL was unknown ({}/api/...), or the backend mounts a prefix the frontend's base already includes
  const lead = seg[0] === "{}" ? seg.slice(1) : seg;
  if (lead.filter((s) => s !== "{}").length < 2) return null;
  const suffix = routes.filter((r) => methodOk(r) && lead.length >= 2 && (() => { const rs = segments(r.path); return rs.length >= lead.length && sameShape(lead, rs.slice(rs.length - lead.length)); })());
  if (suffix.length === 1) return { route: suffix[0], certainty: "possible" };
  return null;
}
const literal = (r: BackendRoute, seg: string[]) => segments(r.path).filter((s, i) => s !== "{}" && s === seg[i]).length;

const ADMINISH = /(?:^|\/)(?:admin|internal|ops|staff|superuser|manage|management|console)(?:\/|$)/i;

export function buildSecurityGraph(fe: FrontendFacts | null, routes: BackendRoute[], opts: { firestoreRules?: { path: string; text: string } | null } = {}): SecurityGraph {
  const nodes = new Map<string, SecurityNode>();
  const edges: SecurityEdge[] = [];
  const add = (n: SecurityNode) => { if (!nodes.has(n.id)) nodes.set(n.id, n); return n.id; };
  const reached = new Map<BackendRoute, ApiCall[]>();
  const unmatched: ApiCall[] = [];
  for (const c of fe?.calls ?? []) {
    const m = matchCall(c, routes);
    if (!m) { unmatched.push(c); continue; }
    if (!reached.has(m.route)) reached.set(m.route, []);
    reached.get(m.route)!.push(c);
    const screen = add({ id: `screen:${c.file}`, kind: "screen", label: c.component ?? c.file.split("/").pop()!, file: c.file });
    const ep = add({ id: `ep:${m.route.method} ${m.route.path}`, kind: "endpoint", label: `${m.route.method} ${m.route.path}`, file: m.route.file, line: m.route.line });
    edges.push({ from: screen, to: ep, relation: "calls", certainty: m.certainty });
  }
  // per frontend app (top folder), does it also call admin-gated routes? then an unauthenticated route it calls
  // is the same screen's data with the gate missing (a mirror of admin data, a forgotten dependency, ...)
  const appOf = (file: string) => file.split("/")[0];
  const adminApps = new Set<string>();
  for (const [r, cs] of reached) if (r.admin) for (const c of cs) adminApps.add(appOf(c.file));
  const a2b: A2BItem[] = [];
  for (const r of routes) {
    const ep = add({ id: `ep:${r.method} ${r.path}`, kind: "endpoint", label: `${r.method} ${r.path}`, file: r.file, line: r.line });
    const from = (reached.get(r) ?? []).map((c) => ({ file: c.file, line: c.line }));
    const code = [{ file: r.file, line: r.line }];
    // authentication
    const adminScreens = (reached.get(r) ?? []).filter((c) => adminApps.has(appOf(c.file)));
    const authStatus: CheckStatus = r.auth ? "static_ok" : (r.writes || r.idParams.length || ADMINISH.test(r.path) || adminScreens.length) ? "action" : "review";
    const authNode = add({ id: `auth:${r.file}:${r.line}`, kind: "authentication", label: r.auth ? `認証: ${r.auth}` : "認証: 見つからない", file: r.file, line: r.line, status: authStatus });
    edges.push({ from: ep, to: authNode, relation: "checks", certainty: r.auth ? "resolved" : "possible" });
    a2b.push({ id: `a2b:auth:${r.method}:${r.path}`, endpoint: r.path, method: r.method, kind: "authentication", status: authStatus,
      reason: r.auth ? `認証を ${r.auth} で確認しました（静的解析。実行時は未検証）。`
        : adminScreens.length ? `管理者権限を確認するAPIを使う画面（${adminScreens[0].file}:${adminScreens[0].line}）が、認証のないこのAPIからもデータを取得しています。画面は管理者向けでも、APIは誰でも呼べます。`
        : "ルート・ルーター・ミドルウェア・処理内のどこにも認証が見つかりません。",
      code, reachedFrom: from, runtimeCheck: "未認証の要求が拒否され、応答に保護対象データが含まれないことを確認する" });
    // object-level authorization (BOLA / IDOR)
    if (r.idParams.length) {
      const st: CheckStatus = !r.auth ? "action" : r.admin ? "not_applicable" : r.ownership === true ? "static_ok" : r.ownership === false || r.idorFlagged ? "action" : "unverified";
      const az = add({ id: `authz:${r.file}:${r.line}`, kind: "authorization", label: r.ownership === true ? "所有者・組織の照合あり" : r.ownership === false ? "所有者の照合が見つからない" : "所有者の照合: 解析できない", file: r.file, line: r.line, status: st });
      edges.push({ from: authNode, to: az, relation: "checks", certainty: r.ownership === null ? "unknown" : "resolved" });
      const db = add({ id: `db:${r.file}:${r.func}`, kind: "database", label: r.writes ? "データの読み書き" : "データの読み取り", file: r.file, line: r.line });
      edges.push({ from: az, to: db, relation: r.writes ? "writes" : "reads", certainty: "possible" });
      a2b.push({ id: `a2b:bola:${r.method}:${r.path}`, endpoint: r.path, method: r.method, kind: "object_ownership", status: st,
        reason: !r.auth ? `認証がないまま ${r.idParams.join(", ")} でデータを指定できます。`
          : r.admin ? "管理者専用のルートとして扱いました（他人のデータを扱うのは仕様の可能性があります）。"
          : r.ownership === true ? `要求の ${r.idParams.join(", ")} で選んだデータを、呼び出し元と照合して拒否する処理を確認しました（静的解析。実行時は未検証）。`
          : r.ownership === false || r.idorFlagged ? `要求の ${r.idParams.join(", ")} でデータを選びますが、呼び出し元の所有・所属を照合して拒否する処理が見つかりません。`
          : "照合処理の有無を静的に判断できませんでした（呼び出し先が解析できない、など）。安全とは判定していません。",
        code, reachedFrom: from, runtimeCheck: "同じ組織の別利用者・別組織の利用者の試験アカウントで、対象データの取得・更新が拒否されることを確認する" });
    }
    // function-level authorization (BFLA): admin-looking paths without an admin gate
    if (ADMINISH.test(r.path)) {
      const st: CheckStatus = r.admin ? "static_ok" : r.auth ? "review" : "action";
      a2b.push({ id: `a2b:bfla:${r.method}:${r.path}`, endpoint: r.path, method: r.method, kind: "function_level", status: st,
        reason: r.admin ? "管理者権限の確認を依存関係で確認しました（静的解析。実行時は未検証）。" : r.auth ? "管理用に見えるルートですが、ログインの確認だけで管理者権限の確認が見つかりません。" : "管理用に見えるルートに認証がありません。",
        code, reachedFrom: from, runtimeCheck: "一般利用者の試験アカウントで管理操作が拒否されることを確認する" });
    }
  }
  // frontend server entry points (Next.js Route Handlers / Server Actions) are endpoints too
  for (const e of fe?.entries ?? []) {
    const label = e.kind === "server_action" ? `Server Action ${e.name}` : `${e.method} ${e.path}`;
    const ep = add({ id: `sa:${e.file}:${e.line}`, kind: e.kind === "server_action" ? "server_action" : "endpoint", label, file: e.file, line: e.line });
    const st: CheckStatus = e.checksCaller ? (e.refuses ? "static_ok" : "review") : e.writes ? "action" : "review";
    const authNode = add({ id: `auth:${e.file}:${e.line}`, kind: "authentication", label: e.checksCaller ? "利用者の確認あり" : "利用者の確認が見つからない", file: e.file, line: e.line, status: st });
    edges.push({ from: ep, to: authNode, relation: "checks", certainty: "possible" });
    a2b.push({ id: `a2b:fe:${e.file}:${e.line}`, endpoint: e.path ?? e.name, method: e.method, kind: "authentication", status: st,
      reason: e.checksCaller ? (e.refuses ? "呼び出し元の確認と拒否を確認しました（静的解析。実行時は未検証）。" : "呼び出し元を確認していますが、確認に失敗したときに拒否する処理が見つかりません。")
        : `${e.kind === "server_action" ? "Server Action は公開されたHTTPエンドポイントと同じく誰でも呼べます。" : "Route Handler は公開エンドポイントです。"}呼び出し元の確認が見つかりません${e.writes ? "。データを変更しています" : ""}。`,
      code: [{ file: e.file, line: e.line }], reachedFrom: [], runtimeCheck: "未認証・権限のない試験アカウントからの呼び出しが拒否されることを確認する" });
  }
  // direct database access from the browser: Firestore Security Rules are the only authorization
  const rules = opts.firestoreRules?.text ?? null;
  const openRules = rules ? /allow\s+(?:read|write|read\s*,\s*write|write\s*,\s*read)\s*:\s*if\s+true\s*;/.test(rules) : false;
  for (const d of fe?.clientDb ?? []) {
    const db = add({ id: `cdb:${d.collection ?? "?"}`, kind: "database", label: `Firestore ${d.collection ?? "(不明)"}`, file: d.file, line: d.line });
    const screen = add({ id: `screen:${d.file}`, kind: "screen", label: d.file.split("/").pop()!, file: d.file });
    edges.push({ from: screen, to: db, relation: d.op === "read" ? "reads" : "writes", certainty: d.collection ? "resolved" : "unknown" });
  }
  const cols = [...new Set((fe?.clientDb ?? []).map((d) => d.collection ?? "(不明)"))];
  for (const col of cols) {
    const sites = (fe?.clientDb ?? []).filter((d) => (d.collection ?? "(不明)") === col);
    const st: CheckStatus = !rules ? "unverified" : openRules ? "action" : "review";
    a2b.push({ id: `a2b:fs:${col}`, endpoint: `Firestore ${col}`, method: sites.some((s) => s.op === "write") ? "WRITE" : "READ", kind: "client_database", status: st,
      reason: !rules ? "ブラウザから直接 Firestore を読み書きしていますが、Security Rules のファイルが選択したフォルダにありません。"
        : openRules ? "Security Rules に無条件で許可する規則（if true）があります。"
        : "ブラウザからの直接アクセスは Security Rules だけが認可です。規則の条件が所有者・組織を照合しているかは、エミュレーターでの検証が必要です。",
      code: rules ? [{ file: opts.firestoreRules!.path, line: 1 }] : [], reachedFrom: sites.map((s) => ({ file: s.file, line: s.line })),
      runtimeCheck: "Firebase Emulator と @firebase/rules-unit-testing で、他人・未認証の読み書きが拒否されることを確認する" });
  }
  const matched = (fe?.calls.length ?? 0) - unmatched.length;
  return { nodes: [...nodes.values()], edges, a2b, unmatchedCalls: unmatched,
    stats: { calls: fe?.calls.length ?? 0, matched, endpoints: routes.length, reachable: reached.size, frontendFiles: fe?.files ?? 0, unparsedFrontend: fe?.unparsed.length ?? 0 } };
}

/** The runtime evidence file produced by `python3 -m aegis.local_validation.runner` in the isolated machine. */
export type RuntimeReport = {
  kind: "vulnix.runtime_a2b.v1"; state_reset?: "snapshot" | "none"; plan_sha256: string; report_sha256: string; target: string; environment: string; finished_at: string;
  attestation?: { ok: boolean; egress?: { ok: boolean }; application?: { ok: boolean; problems?: string[] } };
  bindings?: { source?: { sha256: string; files: number; prefix: string } | null; seed_sha256?: string | null; plan_sha256: string; attestation_sha256: string };
  results: { id: string; kind: string; method: string; path: string; verdict: RuntimeObservation["verdict"];
    roles: RuntimeObservation["roles"]; exposure?: "identity"; declared_auth?: boolean }[];
};
const RUNTIME_KIND: Record<string, A2BKind> = { authentication: "authentication", information_exposure: "authentication", object_ownership: "object_ownership",
  tenant_isolation: "object_ownership", function_level: "function_level", account_takeover: "object_ownership", privilege_escalation: "function_level" };

/** A result is shown only for the code it was measured on and from an environment that confirmed its isolation. */
export async function checkRuntimeBinding(report: RuntimeReport, files: { path: string; bytes: () => Promise<ArrayBuffer> }[]): Promise<void> {
  const src = report.bindings?.source;
  if (!src) throw new Error("この検証結果には対象コードのハッシュがありません。どのコードで測ったか確認できないため表示しません。");
  const here = await sourceManifest(files, src.prefix);
  if (!here.files) throw new Error(`選択したフォルダに検証対象のコード（${src.prefix || "ルート"} 以下の .py）がありません。`);
  if (here.sha256 !== src.sha256)
    throw new Error(`選択したコードと、検証したコードが一致しません（検証時 ${src.files}件・${src.sha256.slice(0, 12)}…／現在 ${here.files}件・${here.sha256.slice(0, 12)}…）。別のバージョンの結果は表示しません。`);
  if (!report.attestation?.ok) throw new Error("検証環境の隔離（外部通信の遮断・試験用DBへの接続）を確認できなかった結果です。防御の確認には使えません。");
}

export function parseRuntimeReport(raw: unknown): RuntimeReport {
  const r = raw as RuntimeReport;
  if (!r || r.kind !== "vulnix.runtime_a2b.v1" || !Array.isArray(r.results) || typeof r.plan_sha256 !== "string")
    throw new Error("隔離環境の検証結果（vulnix.runtime_a2b.v1）ではありません。");
  // only loopback targets are accepted by the runner; a report claiming anything else is not ours to show
  if (!/^https?:\/\/(?:127\.\d+\.\d+\.\d+|localhost|\[::1\])(?::\d+)?$/.test(r.target)) throw new Error("検証先がループバックではない結果は読み込めません。");
  if (r.results.length > 500) throw new Error("結果が多すぎます。");
  return r;
}

/**
 * Apply runtime results to the static A2B items. Only a measured result can make an item "防御確認済み" (defended)
 * or "攻撃成立" (exploited); "unverified" runtime results keep the static status. Results that match no item are returned.
 */
export function applyRuntime(graph: SecurityGraph, report: RuntimeReport): { graph: SecurityGraph; unmatched: RuntimeReport["results"] } {
  const items = graph.a2b.map((a) => ({ ...a }));
  const unmatched: RuntimeReport["results"] = [];
  for (const res of report.results) {
    const kind = RUNTIME_KIND[res.kind];
    const seg = segments(res.path).join("/");
    const hit = items.find((a) => a.kind === kind && (a.method === res.method || a.method === "ANY") && segments(a.endpoint).join("/") === seg);
    if (!hit) { unmatched.push(res); continue; }
    const staticStatus = hit.runtime?.staticStatus ?? hit.status;
    hit.runtime = { verdict: res.verdict, roles: res.roles, checkId: res.id, planSha256: report.plan_sha256, reportSha256: report.report_sha256,
      environment: report.environment, finishedAt: report.finished_at, staticStatus };
    hit.status = res.verdict === "defended" ? "verified" : res.verdict === "exploited" ? "exploited" : res.verdict === "unauthorized_success" ? "unauthorized"
      : res.verdict === "review" ? "review" : staticStatus;
  }
  return { graph: { ...graph, a2b: items }, unmatched };
}

/** Same value as aegis.local_validation.attest.source_manifest: SHA-256 of sorted "path\tsha256(content)" lines over the
 * code, template, rule and configuration files under `prefix`, with the same exclusions. */
export async function sourceManifest(files: { path: string; bytes: () => Promise<ArrayBuffer> }[], prefix: string): Promise<{ sha256: string; files: number }> {
  const hex = (b: ArrayBuffer) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
  // the same rules as aegis.local_validation.attest.included: code, templates, rules, configuration; secrets and data never
  const CODE = /\.(?:py|html?|jinja2?|j2|json|ya?ml|toml|rules|cfg|ini)$/i, EXCLUDED = /^(?:\.env.*|.*\.key|.*\.pem|.*credential.*|.*api-key.*)$/i;
  const picked = files.filter((f) => {
    if (!f.path.startsWith(prefix)) return false;
    const parts = f.path.slice(prefix.length).split("/");
    const name = parts[parts.length - 1];
    return CODE.test(name) && !EXCLUDED.test(name) && !parts.slice(0, -1).some((p) => p === "__pycache__" || p.startsWith(".") || /^data(?:[-_.].*)?$/i.test(p)) && !name.startsWith(".");
  });
  picked.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  const lines: string[] = [];
  for (const f of picked) lines.push(`${f.path}\t${hex(await crypto.subtle.digest("SHA-256", await f.bytes()))}`);
  return { sha256: hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(lines.join("\n")))), files: lines.length };
}

/** One runtime check proposed from a static A2B item. Values that need synthetic data are listed, never invented. */
export type PlanCandidate = {
  id: string; kind: "authentication" | "object_ownership" | "function_level"; method: string; path: string;
  expect: Record<string, "allow" | "deny">; allowProof: "marker" | "status";
  /** path parameters that need the id of a synthetic record (and who owns it) */
  needs: { param: string; owner: string }[];
  changes: boolean; reason: string; from: CheckStatus;
};
const CHANGING = new Set(["POST", "PUT", "PATCH", "DELETE"]);

/**
 * Candidates for the runtime plan, most important first: what static analysis flagged (対策が必要・要確認・未確認),
 * then what it believes is defended (静的に確認), so a runtime run can confirm both. Every candidate has an allowed
 * baseline and refused roles; a changing request also needs a disposable record and a database probe.
 */
export function planCandidates(graph: SecurityGraph, limit = 40): PlanCandidate[] {
  const order: Partial<Record<CheckStatus, number>> = { action: 0, review: 1, unverified: 2, static_ok: 3 };
  const items = graph.a2b.filter((a) => a.kind !== "client_database" && order[a.status] !== undefined && a.method !== "WEBSOCKET")
    .sort((a, b) => (order[a.status]! - order[b.status]!) || Number(b.reachedFrom.length > 0) - Number(a.reachedFrom.length > 0));
  const out: PlanCandidate[] = [];
  for (const a of items) {
    const method = a.method === "ANY" ? "GET" : a.method;
    const params = [...a.endpoint.matchAll(/\{([A-Za-z_]\w*)\}/g)].map((m) => m[1]);
    const changes = CHANGING.has(method);
    const base = { method, path: a.endpoint, changes, from: a.status };
    if (a.kind === "authentication") {
      out.push({ ...base, id: `auth:${method}:${a.endpoint}`, kind: "authentication", expect: { subject: "allow", anonymous: "deny" },
        allowProof: changes ? "status" : "marker", needs: params.map((p) => ({ param: p, owner: "subject" })), reason: a.reason });
    } else if (a.kind === "object_ownership") {
      out.push({ ...base, id: `own:${method}:${a.endpoint}`, kind: "object_ownership", expect: { subject: "allow", other_org: "deny", anonymous: "deny" },
        allowProof: changes ? "status" : "marker", needs: params.map((p) => ({ param: p, owner: "subject" })), reason: a.reason });
    } else if (a.kind === "function_level") {
      out.push({ ...base, id: `fl:${method}:${a.endpoint}`, kind: "function_level", expect: { admin: "allow", subject: "deny", anonymous: "deny" },
        allowProof: "status", needs: params.map((p) => ({ param: p, owner: "admin" })), reason: a.reason });
    }
    if (out.length >= limit) break;
  }
  return out;
}
