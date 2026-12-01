/**
 * Whole-project checks for Python web apps (FastAPI / Starlette, and Flask routes).
 *
 * Unlike pythonFlow (one function at a time), this reads every Python file of the
 * folder together: routers and their prefixes, `include_router(..., dependencies=...)`,
 * the dependencies each route declares, the auth helpers the project defines, and what
 * each handler body does. From that it reports
 *   - routes with no authentication of any kind (admin / internal / delete-like ones first),
 *   - auth helpers that are defined but never used,
 *   - handlers that load or change a record by an id from the request without any
 *     ownership / membership check (IDOR candidates),
 *   - signed URLs: a write URL handed out under a view-only check, long lifetimes,
 *   - URL allow-lists matched by prefix, secrets with a default value in the source,
 *     secret checks that are skipped when the secret is unset, non-constant-time
 *     secret comparison, CORS credentials with development origins, unrevoked tokens.
 * Everything is static and name-based: a finding is a reason to look, never proof that
 * the weakness can be exploited, and a route with no finding is not therefore safe.
 */

/** How bad the weakness would be if it is real (a guide for ordering; not proven). */
export const RULE_SEVERITY: Record<AppRule, "HIGH" | "MEDIUM" | "LOW"> = {
  unauth_route: "HIGH", webhook_unverified: "HIGH", idor: "HIGH", signed_url_write: "HIGH", prefix_allowlist: "HIGH",
  unused_auth: "MEDIUM", default_secret: "MEDIUM", fail_open_secret: "MEDIUM", cors_dev_origin: "MEDIUM",
  signed_url_long: "LOW", plain_compare: "LOW", token_not_revoked: "LOW",
};
export type AppFinding = {
  rule: AppRule; status: "action" | "unknown"; path: string; line: number;
  title: string; evidence: string; fix: string; fixCode?: string;
};
export type AppRule = "unauth_route" | "unused_auth" | "idor" | "signed_url_write" | "signed_url_long" | "prefix_allowlist"
  | "default_secret" | "fail_open_secret" | "plain_compare" | "cors_dev_origin" | "token_not_revoked" | "webhook_unverified";

type PyFile = { path: string; text: string };
type Route = { path: string; line: number; method: string; route: string; func: string; params: string; body: string;
  bodyStart: number; decorator: string; router: string };

const HTTP = /^\s*@([A-Za-z_][\w.]*)\.(get|post|put|patch|delete|api_route|route|websocket)\s*\(/;
const AUTH_NAME = /(current_?user|current_?admin|current_\w+|auth|admin|token|verif|require|session_user|api_?key|internal|secret|scheduler|cron|signature|permission|principal|member|owner|login|bearer|jwt|firebase|cloud_?tasks|oidc|guard|(?:^|_)user$|(?:^|_)account$|resolve_\w*(?:user|caller|identity|runner|device|principal|member)|identity)/i;
const AUTH_CALL = /\b(?:[\w.]*verify\w*|authenticate\w*|require_\w+|check_\w*(?:auth|token|secret|signature|admin|key|internal|origin)\w*|validate_\w*(?:token|signature|secret)\w*|compare_digest|construct_event|verify_id_token|jwt\.decode|decode_(?:jwt|token)\w*|protected_origin|is_internal\w*|_?internal_auth\w*)\s*\(/i;
const AUTH_RAISE = /HTTPException\s*\(\s*(?:status_code\s*=\s*)?(?:40[13]|status\.HTTP_40[13])/;
/** A comparison of an owner-like field with the caller, written in the route itself (no names of helpers). */
const OWN_COMPARE = /\b(?:owner\w*|uid|user_?id|account_?id|accountId|ownerId|ownerUid|ownerAccountId|created_?by|org_?id|tenant_?id)\b[^\n=!]{0,40}[!=]=|[!=]=\s*(?:current_)?user\w*\.(?:uid|id|account_?id)/i;
const OWN_CHECK = /\b(?:\w*own(?:ed|er|s)\w*|ensure_\w+|check_\w*(?:access|owner|member|permission|perm|role)\w*|authorize\w*|can_\w+|has_\w*(?:access|permission|role)\w*|is_(?:owner|member|admin)\w*|assert_\w*(?:owner|access|member)\w*|_?resolve_\w*(?:session|owned|access)\w*|require_\w*(?:owner|member|role|access)\w*)\s*\(|\b(?:owner\w*|uid|user_?id|account_?id|accountId|ownerId|ownerUid|ownerAccountId|created_?by|org_?id|tenant_?id)\b[^\n=!]{0,40}[!=]=|[!=]=\s*(?:current_)?user\w*\.(?:uid|id|account_?id)/i;
const PUBLIC_HINT = /^\/?(?:$|health|healthz|ready|readyz|live|livez|ping|metrics|version|status|docs|redoc|openapi|favicon|robots|sitemap|\.well-known|static|assets|public|webhooks?|callbacks?|oauth|auth|login|logout|signup|register|share|shares|s\/|p\/|invite|verify|apple-app-site-association)/i;
const SENSITIVE_WORDS = /^(?:internal|admin|tasks?|cron|jobs?|cleanup|purge|reconcile|migrat\w*|nuke\w*|wipe|delete\w*|destroy|release|debug|test|dashboard|ops|backfill|maintenance|reset|impersonat\w*|sudo|grant)$/i;
/** A path or function name that names an admin, internal or destructive operation (by whole word). */
const sensitive = (text: string) => text.split(/[^A-Za-z0-9]+/).some((word) => SENSITIVE_WORDS.test(word));
const WRITES = /\.(?:delete|update|set|create|remove|add|insert_one|insert_many|update_one|update_many|delete_one|delete_many|commit)\s*\(|\b(?:delete_user|revoke_\w+|batch\.|transaction\b)/;
const ID_NAME = /^(?:\w*_id|\w*Id|id|uid|token|code|key)$/;

/** Physical lines with comments and docstrings blanked (line numbers are kept). */
function cleaned(text: string): string[] {
  const lines = text.split("\n");
  let inDoc: string | null = null;
  return lines.map((raw) => {
    let line = raw;
    if (inDoc) {
      const end = line.indexOf(inDoc);
      if (end < 0) return "";
      line = line.slice(end + 3);
      inDoc = null;
    }
    const doc = /^\s*[rRbBuU]?("""|''')/.exec(line);
    if (doc) {
      const rest = line.slice(doc.index + doc[0].length);
      if (!rest.includes(doc[1])) { inDoc = doc[1]; return ""; }
      return "";
    }
    const hash = line.search(/(?<!["'][^"']*)#/);
    return hash >= 0 ? line.slice(0, hash) : line;
  });
}

const indentOf = (line: string) => line.length - line.trimStart().length;

/** Text from `start` until its brackets close (for multi-line calls and signatures). */
function balanced(lines: string[], start: number, from = 0): { text: string; end: number } {
  let depth = 0;
  let text = "";
  for (let i = start; i < lines.length && i < start + 60; i++) {
    const part = i === start ? lines[i].slice(from) : lines[i];
    text += part + "\n";
    for (const ch of part) {
      if (ch === "(" || ch === "[" || ch === "{") depth++;
      else if (ch === ")" || ch === "]" || ch === "}") depth--;
    }
    if (depth <= 0 && /[):]\s*$/.test(part.trimEnd())) return { text, end: i };
  }
  return { text, end: start };
}

function routesOf(file: PyFile, lines: string[]): Route[] {
  const routes: Route[] = [];
  for (let i = 0; i < lines.length; i++) {
    const m = HTTP.exec(lines[i]);
    if (!m) continue;
    const deco = balanced(lines, i);
    let j = deco.end + 1;
    while (j < lines.length && /^\s*@/.test(lines[j])) j = balanced(lines, j).end + 1;
    const def = /^(\s*)(?:async\s+)?def\s+(\w+)\s*\(/.exec(lines[j] ?? "");
    if (!def) continue;
    const sig = balanced(lines, j);
    const indent = def[1].length;
    let k = sig.end + 1;
    while (k < lines.length && (!lines[k].trim() || indentOf(lines[k]) > indent)) k++;
    const routeText = /\(\s*(?:path\s*=\s*)?f?["']([^"']*)["']/.exec(deco.text);
    routes.push({ path: file.path, line: i + 1, method: m[2] === "api_route" || m[2] === "route" ? "ANY" : m[2].toUpperCase(),
      route: routeText?.[1] ?? "", func: def[2], params: sig.text, body: lines.slice(sig.end + 1, k).join("\n"),
      bodyStart: sig.end + 2, decorator: deco.text, router: m[1] });
    i = j;
  }
  return routes;
}

/** Type aliases that carry an auth dependency: `CurrentUser = Annotated[User, Depends(get_current_user)]`. */
const authAliases = new Set<string>();
/** Names of project functions that refuse requests (401/403) after checking a credential; set per scan. */
const authBehavior = new Set<string>();
const hasAuthDependency = (text: string) =>
  [...text.matchAll(/\b(?:Depends|Security)\s*\(\s*([\w.]+)/g)].some((m) => AUTH_NAME.test(m[1]) || authBehavior.has(m[1].split(".").pop()!))
  || [...text.matchAll(/:\s*([A-Z]\w*)\b/g)].some((m) => authAliases.has(m[1]));

/** `<module>.<router>` / `<router>` names included with an auth dependency, plus router prefixes. */
function includes(files: PyFile[], cleanedFiles: Map<string, string[]>) {
  const protectedRouters = new Set<string>();
  const prefixes = new Map<string, string>();
  for (const file of files) {
    const lines = cleanedFiles.get(file.path)!;
    for (let i = 0; i < lines.length; i++) {
      const inc = /\binclude_router\s*\(\s*([\w.]+)/.exec(lines[i]);
      if (inc) {
        const call = balanced(lines, i, inc.index).text;
        const name = inc[1].split(".").slice(-2).join(".");
        if (hasAuthDependency(call)) protectedRouters.add(name);
        const prefix = /prefix\s*=\s*["']([^"']*)["']/.exec(call);
        if (prefix) prefixes.set(name, prefix[1]);
      }
    }
  }
  return { protectedRouters, prefixes };
}

function moduleName(path: string) {
  return path.replace(/\.py$/, "").split("/").at(-1) ?? "";
}

const lineAt = (text: string, index: number) => text.slice(0, index).split("\n").length;

/** Whether the route (or a project function it calls) proves an ownership / membership check,
 * from what the code does (pyGraph summaries). Undefined when the route is not in the graph. */
/** One backend route as the cross-layer analysis (security-graph) sees it. */
export type BackendRoute = {
  method: string; path: string; file: string; line: number; func: string;
  /** how authentication was established, or null when none was found */
  auth: string | null; admin: boolean;
  /** ids from the request that select a record */
  idParams: string[];
  /** true: the handler (or a callee) compares the record owner with the caller and refuses; false: no such check; null: not analysable */
  ownership: boolean | null; writes: boolean; idorFlagged: boolean;
};
export type OwnershipProof = (path: string, line: number) => boolean | undefined;
/** Whether the route (or project code it calls) verifies a signature: "verified", "opaque" (hands the request to code that could not be resolved), "none". */
export type VerifyProof = (path: string, line: number) => "verified" | "opaque" | "none" | undefined;

export function analyzePythonApp(files: PyFile[], proves?: OwnershipProof, verifies?: VerifyProof, authFunctions?: Set<string>): { findings: AppFinding[]; routes: number; unauthenticated: number; routeList: BackendRoute[] } {
  const findings: AppFinding[] = [];
  const routeList: BackendRoute[] = [];
  authBehavior.clear();
  for (const n of authFunctions ?? []) authBehavior.add(n);
  const cleanedFiles = new Map(files.map((f) => [f.path, cleaned(f.text)]));
  const all = files.map((f) => cleanedFiles.get(f.path)!.join("\n"));
  authAliases.clear();
  for (const text of all)
    for (const m of text.matchAll(/^([A-Z]\w*)\s*(?::\s*\w+\s*)?=\s*Annotated\s*\[[^\]]*?\b(?:Depends|Security)\s*\(\s*([\w.]+)/gm))
      if (AUTH_NAME.test(m[2]) || AUTH_NAME.test(m[1])) authAliases.add(m[1]);
  const { protectedRouters, prefixes } = includes(files, cleanedFiles);
  // auth enforced in an HTTP middleware: if path.startswith("/api/") and not auth(...): return 401
  const guarded: { prefix: string; except: string[] }[] = [];
  for (const file of files) {
    const lines = cleanedFiles.get(file.path)!;
    lines.forEach((line, i) => {
      if (!/@\w+\.middleware\s*\(\s*["']http["']|def\s+dispatch\s*\(\s*self\s*,\s*request/.test(line)) return;
      const indent = (lines[i + 1] ?? "").search(/\S/);
      const body: string[] = [];
      for (let j = i + 1; j < lines.length; j++) { const l = lines[j]; if (l.trim() && l.search(/\S/) < indent && j > i + 1) break; body.push(l); }
      for (const [k, l] of body.entries()) {
        const window = body.slice(k, k + 3).join("\n");
        if (!/startswith\s*\(/.test(l) || !/\b(?:401|403)\b|HTTP_401|HTTP_403|Unauthorized|Forbidden/.test(window)) continue;
        if (!/\bnot\s+\w*(?:auth|token|session|verify|valid|logged|check)\w*\s*\(|\bnot\s+\w+\s*\(\s*request\s*\)/i.test(window)) continue;
        for (const m of l.matchAll(/startswith\s*\(\s*["'](\/[^"']*)["']/g))
          guarded.push({ prefix: m[1], except: [...l.matchAll(/!=\s*["'](\/[^"']*)["']/g)].map((x) => x[1]) });
      }
    });
  }
  const middlewareAuth = (path: string) => guarded.some((gd) => path.startsWith(gd.prefix) && !gd.except.includes(path));

  // auth helpers the project defines, and how often each name is used anywhere else
  const helpers: { name: string; path: string; line: number }[] = [];
  for (const file of files) {
    cleanedFiles.get(file.path)!.forEach((line, i) => {
      const def = /^\s*(?:async\s+)?def\s+((?:verify|require|ensure|check|authenticate|authorize|validate)_\w*(?:request|token|auth|secret|signature|admin|internal|caller|task|origin|key|access|owner|member)\w*)\s*\(/.exec(line);
      if (def) helpers.push({ name: def[1], path: file.path, line: i + 1 });
    });
  }
  const unused = helpers.filter(({ name }) => {
    const pattern = new RegExp(String.raw`\b${name}\b`, "g");
    return all.reduce((sum, text) => sum + (text.match(pattern)?.length ?? 0), 0) <= 1;
  });
  for (const helper of unused.slice(0, 20)) {
    findings.push({ rule: "unused_auth", status: "unknown", path: helper.path, line: helper.line,
      title: "定義された認証チェックが使われていない",
      evidence: `関数 ${helper.name} は定義されていますが、プロジェクト内のどこからも呼ばれていません。守るはずだったルートが無防備になっている可能性があります（静的解析。実際の到達性は未確認）。`,
      fix: `${helper.name} を守るべきルート（またはルーター全体）の依存関係に加えるか、不要なら削除して意図を明確にする。`,
      fixCode: `router = APIRouter(dependencies=[Depends(${helper.name})])` });
  }

  let routeCount = 0;
  let unauthCount = 0;
  const unauthRows: AppFinding[] = [];
  for (const file of files) {
    const lines = cleanedFiles.get(file.path)!;
    const text = lines.join("\n");
    const routerAuth = new Map<string, boolean>();
    const routerAdmin = new Map<string, boolean>();
    for (const m of text.matchAll(/^(\w+)\s*=\s*APIRouter\s*\(/gm)) {
      const call = balanced(lines, lineAt(text, m.index!) - 1).text;
      routerAuth.set(m[1], hasAuthDependency(call));
      routerAdmin.set(m[1], /\b(?:Depends|Security)\s*\(\s*[\w.]*admin\w*/i.test(call));
      const prefix = /prefix\s*=\s*["']([^"']*)["']/.exec(call);
      if (prefix && !prefixes.has(`${moduleName(file.path)}.${m[1]}`)) prefixes.set(`${moduleName(file.path)}.${m[1]}`, prefix[1]);
    }
    const mod = moduleName(file.path);
    for (const route of routesOf(file, lines)) {
      routeCount++;
      const full = `${prefixes.get(`${mod}.${route.router}`) ?? ""}${route.route}`;
      const authBasis = hasAuthDependency(route.decorator) || hasAuthDependency(route.params) ? "依存関係（Depends）"
        : middlewareAuth(full) ? "ミドルウェア" : routerAuth.get(route.router) === true || protectedRouters.has(`${mod}.${route.router}`) || protectedRouters.has(route.router) ? "ルーター全体の依存関係"
        : AUTH_CALL.test(route.body) ? "処理内の認証呼び出し" : null;
      const authed = hasAuthDependency(route.decorator) || hasAuthDependency(route.params) || middlewareAuth(full)
        || routerAuth.get(route.router) === true || protectedRouters.has(`${mod}.${route.router}`)
        || protectedRouters.has(route.router) || AUTH_CALL.test(route.body)
        || (AUTH_RAISE.test(route.body) && /headers|authorization|cookies|query_params|Header\s*\(/i.test(route.body + route.params))
        // a WebSocket checks its token itself and closes the connection when it is wrong
        || (route.method === "WEBSOCKET" && /(?:headers|query_params)\.get\(\s*["'](?:authorization|token|access_token)["']/i.test(route.body)
            && /\.close\s*\(|verify|decode/i.test(route.body));
      const loc = { path: route.path, line: route.line };
      if (!authed) {
        unauthCount++;
        // sign-in, sign-up and recovery endpoints must be reachable without a session
        const authFlow = /(?:^|[/_-])(?:login|logout|signin|sign-in|signup|sign-up|register|password[-_]?reset|reset[-_]?password|forgot|verify[-_]?email|confirm|activate|token|refresh|oauth|callback|sso|magic[-_]?link|invite|accept)(?:$|[/_-])/i.test(full + " " + route.func);
        const isSensitive = !authFlow && (sensitive(full) || sensitive(route.func));
        const writes = route.method !== "GET" && WRITES.test(route.body);
        const isHook = /webhook|callback|notify|notification|events?\b|rtdn|ipn/i.test(full + " " + route.func);
        // the credential is a token the request carries (pairing, exchange, invite, unlock ...)
        const selfToken = /\b(?:req|body|payload|data)\.\w*(?:[Tt]oken|[Cc]ode)\b|\b\w*(?:token|code)\s*:\s*str\b/.test(route.params + route.body)
          && /hash|sha256|digest|lookup|\.where\(|\.get\(|verify|decode/i.test(route.body);
        // an OAuth / OIDC redirect back from the provider: the authorization code is exchanged with
        // the provider over the server's own connection, which authenticates the result
        const oauthReturn = /\bcode\b/.test(route.params) && /exchange\w*\(|token_endpoint|TOKEN_URL|oauth2?\/token|\/auth\/token|fetch_token\(|authorization_code/i.test(route.body);
        const verifiedBy = verifies?.(route.path, route.line);
        if (isHook && route.method !== "GET" && !oauthReturn && verifiedBy !== "verified") {
          unauthRows.push({ rule: "webhook_unverified", status: verifiedBy === "opaque" ? "unknown" : "action", ...loc,
            title: "署名・送信元の検証が見つからない受信口（Webhook・コールバック）",
            evidence: `${route.method} ${full || route.route}（関数 ${route.func}）は認証の依存関係がなく、本文にも署名・共有秘密・送信元の検証が見つかりません。第三者が偽の通知を送れる可能性があります（静的解析。実証していません）。`,
            fix: "提供元の署名（HMAC・JWS・OIDC）を定数時間比較で検証し、検証に失敗したら処理せず 401 を返す。再送防止にイベントIDの重複を記録する。",
            fixCode: `@router.post("${full || route.route}")\nasync def ${route.func}(request: Request):\n    body = await request.body()\n    if not verify_signature(request.headers, body):  # 提供元の方式で実装\n        raise HTTPException(status_code=401)` });
        } else if (selfToken && !isSensitive) {
          unauthRows.push({ rule: "unauth_route", status: "unknown", ...loc,
            title: "要求内のトークンで認証する公開ルート（試行制限・使い捨てを確認）",
            evidence: `${route.method} ${full || route.route}（関数 ${route.func}）は、ログインの代わりに要求に含まれるトークンを確かめる作りです。推測・総当たり・再利用への対策（十分な長さ、試行回数の制限、1回限りの使用）は、この解析では判断できません（静的解析）。`,
            fix: "トークンは十分な長さの乱数にし、試行回数の制限と、交換・使用を1回に限る処理（トランザクション）を確認する。" });
        } else if (isSensitive || writes) {
          unauthRows.push({ rule: "unauth_route", status: "action", ...loc,
            title: isSensitive ? "認証のない管理・内部向けルート" : "認証のない更新・削除ルート",
            evidence: `${route.method} ${full || route.route}（関数 ${route.func}）には、ルート・ルーター・登録時のどこにも認証の依存関係がなく、本文にも認証の検証が見つかりません。${writes ? "本文でデータの更新・削除を行っています。" : ""}インフラ側（Cloud Run の IAM、ロードバランサーなど）で守られていなければ誰でも呼べます（静的解析。実際の到達性は未確認）。`,
            fix: "ルーター全体またはこのルートに認証の依存関係を付ける。内部用（Cloud Tasks・スケジューラー）なら、送信元の OIDC トークンを検証する。",
            fixCode: unused.length
              ? `router = APIRouter(dependencies=[Depends(${unused[0].name})])  # 定義済みで未使用の検証関数`
              : `@router.${route.method === "ANY" ? "post" : route.method.toLowerCase()}("${route.route}", dependencies=[Depends(get_current_admin_user)])` });
        } else if (!PUBLIC_HINT.test(full.replace(/^\/v\d+/, "")) && !PUBLIC_HINT.test(route.route)) {
          unauthRows.push({ rule: "unauth_route", status: "unknown", ...loc, title: "認証のない公開ルート（意図した公開か確認）",
            evidence: `${route.method} ${full || route.route}（関数 ${route.func}）は認証の依存関係も本文の検証も見つかりません。公開を意図したものか確認してください（静的解析）。`,
            fix: "公開が意図どおりなら返すデータに個人情報や内部情報が含まれないことを確認し、そうでなければ認証の依存関係を付ける。" });
        }
      }

      // IDOR: an id from the request selects a record, and nothing compares it with the caller
      // an admin-only route may read anyone's record by design
      const adminOnly = /\b(?:Depends|Security)\s*\(\s*[\w.]*admin\w*/i.test(route.decorator + route.params)
        || /\b(?:Depends|Security)\s*\(\s*[\w.]*(?:role|permission|perm)\w*\s*\([^)]{0,200}?\b\w{0,40}(?:admin|superuser|root|platform)/i.test(route.decorator + route.params)
        || routerAdmin.get(route.router) === true;
      if (authed && !adminOnly) {
        const ids = [...route.params.matchAll(/(\w+)\s*:\s*(?:str|int|UUID|uuid\.UUID)\b/g)].map((m) => m[1]).filter((n) => ID_NAME.test(n))
          // a link token is the access right itself (unguessable capability), not a record id to protect
          .filter((n) => !/token|secret/i.test(n));
        const bodyIds = [...route.body.matchAll(/\b(?:body|payload|req|data|request_body)\.(\w*(?:_id|Id))\b/g)].map((m) => `${m[0]}`);
        for (const id of [...new Set([...ids, ...bodyIds])]) {
          const esc = id.replace(/\./g, "\\.");
          const access = new RegExp(String.raw`\.(?:document|doc|get|child)\s*\(\s*(?:f["'][^"']*\{)?${esc}\b|find_one\s*\(\s*\{[^}]*\b${esc}\b|filter(?:_by)?\s*\([^)]*\b${esc}\b|get_object_or_404\s*\([^)]*\b${esc}\b|\.where\s*\([^)]*\b${esc}\b`);
          const hit = access.exec(route.body);
          if (!hit) continue;
          // with the call graph: a check counts only if the code really compares and refuses;
          // without it (graph unavailable for this route) fall back to the textual comparison only
          const proven = proves?.(route.path, route.line);
          if (proven === true || (proven === undefined && OWN_COMPARE.test(route.body))) continue;
          // the record is looked up inside the caller's own account / user scope
          const hitLine = route.body.slice(route.body.lastIndexOf("\n", hit.index) + 1, route.body.indexOf("\n", hit.index) >>> 0);
          if (/\b(?:current_user|user|caller|identity|me)\.(?:uid|id|account_?id|accountId|org_?id)\b|\b(?:account_?id|uid|org_?id|tenant_?id)\s*[),]/.test(hitLine)) continue;
          const line = route.bodyStart + lineAt(route.body, hit.index) - 1;
          const writes = WRITES.test(route.body);
          findings.push({ rule: "idor", status: "action", path: route.path, line,
            title: writes ? "所有者確認のないID指定の更新（IDOR候補）" : "所有者確認のないID指定の取得（IDOR候補）",
            evidence: `${route.method} ${full || route.route}（関数 ${route.func}）は、要求の ${id} でデータを${writes ? "読み書き" : "取得"}していますが、そのデータが呼び出した利用者（または所属組織）のものかを確かめる処理が関数内に見つかりません。ログインしていれば他人のデータに触れる可能性があります（静的解析。別の関数での確認は追っていないため、実証はしていません）。`,
            fix: "データを読んだ直後に、所有者・所属組織・メンバー権限が呼び出し元と一致するかを確認し、一致しなければ 404 を返す。",
            fixCode: `doc = repo.get(${id})\nif doc is None or doc.owner_account_id != current_user.account_id:\n    raise HTTPException(status_code=404)` });
          break;
        }
      }

      {
        const idParams = [...route.params.matchAll(/(\w+)\s*:\s*(?:str|int|UUID|uuid\.UUID)\b/g)].map((m) => m[1]).filter((n) => ID_NAME.test(n) && !/token|secret/i.test(n));
        const proven = proves?.(route.path, route.line);
        routeList.push({ method: route.method, path: full || route.route, file: route.path, line: route.line, func: route.func,
          auth: authed ? (authBasis ?? "本文の検証") : null, admin: adminOnly, idParams,
          // without the call graph a textual comparison is not proof of a refusal: leave it undecided
          ownership: proven === undefined ? null : proven, writes: WRITES.test(route.body),
          idorFlagged: findings.some((f) => f.rule === "idor" && f.path === route.path && f.line >= route.line && f.line < route.bodyStart + route.body.split("\n").length) });
      }
      // signed URLs: a write URL under a view-only check
      if (/generate_signed_url\s*\(/.test(route.body) && /method\s*=\s*["']PUT["']/.test(route.body)
          && /\b\w*(?:can_view|view\w*_access|ensure_\w*view\w*)\s*\(/.test(route.body)
          && !/\b\w*(?:is_owner|can_edit|can_write|ensure_\w*(?:owner|edit|write)\w*)\s*\(/.test(route.body)) {
        const at = route.body.search(/method\s*=\s*["']PUT["']/);
        findings.push({ rule: "signed_url_write", status: "action", path: route.path, line: route.bodyStart + lineAt(route.body, at) - 1,
          title: "閲覧権限だけで書き込み用の署名付きURLを発行",
          evidence: `${route.method} ${full || route.route}（関数 ${route.func}）は、閲覧権限の確認だけで PUT（書き込み）用の署名付きURLを返しています。閲覧のみのメンバーがファイルを上書きできる可能性があります（静的解析。実証していません）。`,
          fix: "書き込み用URLは所有者・編集権限の確認後にだけ発行し、閲覧者には GET 用URLを返す。",
          fixCode: `if method == "PUT":\n    ensure_is_owner(session, current_user)  # 編集権限の確認\nurl = blob.generate_signed_url(version="v4", method=method, expiration=timedelta(minutes=15))` });
      }
    }
  }

  // file-level patterns
  for (const file of files) {
    const lines = cleanedFiles.get(file.path)!;
    const raw = file.text.split("\n");
    const secretNames = new Set<string>();
    lines.forEach((line, i) => {
      const loc = { path: file.path, line: i + 1 };
      let exp = /generate_signed_url\s*\(/.test(line) ? balanced(lines, i).text : "";
      // `expiration=expires` with `expires = now + timedelta(days=7)` a few lines above
      const named = /expiration\s*=\s*([A-Za-z_]\w*)\s*[,)]/.exec(exp);
      if (named) {
        const before = lines.slice(Math.max(0, i - 25), i).join("\n");
        const assigned = new RegExp(String.raw`\b${named[1]}\s*=\s*[^\n]*(timedelta\s*\([^)]*\))`).exec(before);
        if (assigned) exp += `\nexpiration=${assigned[1]}`;
      }
      const long = /expiration\s*=\s*(?:[\w.]*\s*\+\s*)?(?:timedelta\s*\(\s*(days|hours|minutes|seconds)\s*=\s*(\d+)|(\d{5,}))/.exec(exp);
      if (long) {
        const seconds = long[3] ? Number(long[3]) : Number(long[2]) * ({ days: 86400, hours: 3600, minutes: 60, seconds: 1 } as Record<string, number>)[long[1]];
        if (seconds >= 86400) findings.push({ rule: "signed_url_long", status: "action", ...loc,
          title: "署名付きURLの有効期間が長い",
          evidence: `署名付きURLの有効期間が約${Math.round(seconds / 3600)}時間です。URLが漏れると、その間は権限を取り消しても誰でも読めます（静的解析）。`,
          fix: "有効期間を15〜60分程度にし、必要になるたびに発行し直す。", fixCode: "expiration=timedelta(minutes=15)" });
      }
      const secret = /os\.(?:environ\.get|getenv)\s*\(\s*["'](\w*(?:SECRET|TOKEN|PASSWORD|PRIVATE_KEY|API_KEY|SIGNING_KEY)\w*)["']\s*,\s*["']([^"']{4,})["']/.exec(raw[i] ?? "");
      if (secret && /(?:^|_)(?:SECRET|TOKEN|PASSWORD|PRIVATE_KEY|API_KEY|SIGNING_KEY)(?:_|$)/.test(secret[1])
          && !/(?:^|_)(?:MAX|MIN|LIMIT|PRICE|COST|TTL|EXPIR\w*|COUNT|LENGTH|LEN|SIZE|URL|URI|HOST|PORT|PATH|FILE|DIR|NAME|HEADER|TYPE|MODE)(?:_|$)/.test(secret[1])
          && !/^[\d.]+$/.test(secret[2])) findings.push({ rule: "default_secret", status: "action", ...loc,
        title: "秘密値の既定値がソースに固定",
        evidence: `環境変数 ${secret[1]} が未設定のとき、ソースに書かれた固定の値が使われます（値は表示しません）。本番で設定漏れがあると、誰でも同じ値で署名・認証できます（静的解析）。`,
        fix: "既定値を持たせず、未設定なら起動を止める。",
        fixCode: `${secret[1].toLowerCase()} = os.environ["${secret[1]}"]  # 未設定なら起動時に失敗させる` });
      const envSecret = /^\s*([A-Za-z_]\w*)\s*=\s*os\.(?:environ\.get|getenv)\s*\(\s*["']\w*(?:TOKEN|SECRET|KEY|PASSWORD)\w*["']/.exec(line);
      if (envSecret) secretNames.add(envSecret[1]);
      const failOpenName = /^\s*if\s+not\s+([\w.]+)\s*:/.exec(line)?.[1];
      const failOpen = failOpenName && (/(?:TOKEN|SECRET|KEY|token|secret)$/.test(failOpenName) || secretNames.has(failOpenName))
        ? [line, failOpenName] : null;
      if (failOpen) {
        // the `if not SECRET:` block only (until the indentation drops back)
        const own = indentOf(line);
        const blockLines: string[] = [];
        for (let j = i + 1; j < lines.length && j < i + 12; j++) {
          if (lines[j].trim() && indentOf(lines[j]) <= own) break;
          blockLines.push(lines[j]);
        }
        const block = blockLines.join("\n");
        // fails open only when it warns and then carries on: a return / raise stops the work
        if (/logger\.\w*warn|logging\.warn|print\(/.test(block) && !/\b(?:raise|return|abort|continue|break|sys\.exit)\b/.test(block))
          findings.push({ rule: "fail_open_secret", status: "action", ...loc,
            title: "秘密値が未設定のとき検証を省略（失敗時に開く）",
            evidence: `${failOpen[1]} が未設定の場合、警告を出すだけで処理を続けています。設定漏れがあると検証なしで受け付けます（静的解析。本番の設定は未確認）。`,
            fix: "未設定なら 503 などで処理を止める（fail closed）。",
            fixCode: `if not ${failOpen[1]}:\n    raise HTTPException(status_code=503, detail="not configured")` });
      }
      const cmp = /\b([\w.]*(?:token|secret|signature|api_key)\w*)\s*(?:==|!=)\s*([\w.\[\]"'()]*(?:header|token|secret|signature|key)[\w.\[\]"'()]*)/i.exec(line)
        ?? (() => {
          const m = /\b([A-Za-z_]\w*)\s*(?:==|!=)\s*([A-Za-z_]\w*)\b/.exec(line);
          return m && (secretNames.has(m[1]) || secretNames.has(m[2])) ? m : null;
        })();
      if (cmp && !/is None|compare_digest|==\s*None|!=\s*None/.test(line) && /if\b/.test(line))
        findings.push({ rule: "plain_compare", status: "unknown", ...loc, title: "秘密値を定数時間でない比較で検証",
          evidence: `秘密値（${cmp[1]}）を == / != で比較しています。応答時間の差から値を推測される可能性があります（静的解析。影響は環境次第）。`,
          fix: "hmac.compare_digest で比較する。", fixCode: `if not hmac.compare_digest(${cmp[1]}, ${cmp[2]}):\n    raise HTTPException(status_code=401)` });
      if (/check_revoked\s*=\s*False/.test(line))
        findings.push({ rule: "token_not_revoked", status: "unknown", ...loc, title: "失効したトークンを拒否していない",
          evidence: "ID トークンの検証で check_revoked=False です。ログアウトやパスワード変更の後も、有効期限まで古いトークンが使えます（静的解析）。",
          fix: "重要な操作では check_revoked=True で検証する。", fixCode: "auth.verify_id_token(token, check_revoked=True)" });
      if (/\.startswith\s*\(/.test(line)) {
        const ctx = lines.slice(Math.max(0, i - 6), i + 1).join("\n");
        if (/(?:ALLOW|allow|safe|trusted|whitelist)\w*/.test(ctx) && /(?:redirect|url|origin|return_to|next)\b/i.test(ctx)
            && !/\.startswith\s*\(\s*\(?\s*["']\/(?!\/)/.test(line)
            && !/urlparse|urlsplit|\.netloc|\.hostname/.test(ctx))
          findings.push({ rule: "prefix_allowlist", status: "action", ...loc, title: "前方一致によるURL・オリジンの許可",
            evidence: "URL を許可リストと startswith（前方一致）で比べています。「許可したドメイン.攻撃者ドメイン」や「許可したホスト@攻撃者」のような URL も通る可能性があります（静的解析。実証していません）。",
            fix: "URL を解析し、スキーム・ホスト・ポートを許可リストと完全一致で比べる。",
            fixCode: "from urllib.parse import urlsplit\nu = urlsplit(url)\nallowed = (u.scheme, u.hostname, u.port) in ALLOWED_ORIGINS  # (scheme, host, port) の組で比較" });
      }
      if (/CORSMiddleware/.test(line)) {
        const block = balanced(lines, i).text + raw.slice(Math.max(0, i - 30), i + 30).join("\n");
        if (/allow_credentials\s*=\s*True/.test(block) && /["'](?:https?:\/\/(?:localhost|127\.0\.0\.1)[^"']*|tauri:\/\/[^"']*|\*)["']/.test(block))
          findings.push({ rule: "cors_dev_origin", status: "action", ...loc, title: "認証情報付きCORSに開発用・全許可のオリジン",
            evidence: "allow_credentials=True と一緒に、localhost などの開発用オリジン（または *）が許可されています。本番でも有効なら、利用者の端末で動く別のアプリから認証付きでAPIを呼べる可能性があります（静的解析。本番の設定は未確認）。",
            fix: "許可するオリジンを環境ごとに分け、本番では実際のフロントエンドのオリジンだけにする。",
            fixCode: "allow_origins = PROD_ORIGINS if ENV == \"production\" else PROD_ORIGINS + DEV_ORIGINS" });
      }
    });
  }

  // keep the most important unauthenticated routes first, and the list bounded
  // one root cause: the application has no authentication at all. Then every "public route, check
  // the intent" row says the same thing; report it once instead of once per route.
  const publicRows = unauthRows.filter((r) => r.title === "認証のない公開ルート（意図した公開か確認）");
  if (routeCount > 0 && unauthCount === routeCount && publicRows.length > 1) {
    const first = publicRows[0];
    const rest = unauthRows.filter((r) => !publicRows.includes(r));
    unauthRows.length = 0;
    unauthRows.push(...rest, { ...first, title: "アプリにログイン・認証の仕組みが見当たらない（すべてのルートが公開）",
      evidence: `${routeCount}件のルートのどれにも認証の依存関係・検証が見つかりません（${publicRows.slice(0, 5).map((r) => `${r.path}:${r.line}`).join("、")} など）。公開を意図したアプリでなければ、ログインと権限の確認を追加してください（静的解析）。`,
      fix: "ログイン（セッション・トークン）を導入し、公開する必要のないルートに認証の依存関係を付ける。" });
  }
  unauthRows.sort((a, b) => (a.status === b.status ? 0 : a.status === "action" ? -1 : 1));
  findings.push(...unauthRows.slice(0, 80));
  return { findings: findings.slice(0, 200), routes: routeCount, unauthenticated: unauthCount, routeList };
}
