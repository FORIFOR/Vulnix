/**
 * Frontend analysis for the security graph, on the TypeScript compiler's syntax tree (no type checker: the
 * project is never built or executed). Extracts:
 *   - HTTP calls (fetch, axios and axios.create instances, SWR keys, and project wrapper functions around them),
 *   - Next.js Route Handlers (app/**\/route.ts) and Server Actions ("use server"), with whether they check the caller,
 *   - NEXT_PUBLIC_* environment variables that look like secrets,
 *   - direct Firestore access from client code.
 * Anything that cannot be resolved statically is kept with certainty "unknown"; it is never treated as safe.
 */
import ts from "typescript";

export type Certainty = "resolved" | "possible" | "unknown";
export type ApiCall = { file: string; line: number; method: string; url: string; certainty: Certainty; via: string; component: string | null };
export type ServerEntry = { kind: "route_handler" | "server_action"; file: string; line: number; name: string; method: string; path: string | null;
  checksCaller: boolean; refuses: boolean; writes: boolean };
export type PublicEnv = { file: string; line: number; name: string };
export type ClientDb = { file: string; line: number; op: "read" | "write"; collection: string | null; call: string };
export type FrontendFacts = { calls: ApiCall[]; entries: ServerEntry[]; publicEnv: PublicEnv[]; clientDb: ClientDb[]; files: number; unparsed: string[] };

const METHODS = ["get", "post", "put", "patch", "delete", "head", "options"];
const AUTH_CALL = /^(?:auth|getServerSession|getSession|currentUser|getUser|requireUser|requireAuth|requireAdmin|verifyIdToken|verifySession|getToken|validateRequest|checkAuth|ensureAuth\w*|assert\w*Auth\w*|withAuth|isAdmin|verifyAuth\w*)$/;
const DB_WRITE = /^(?:setDoc|updateDoc|deleteDoc|addDoc|writeBatch|runTransaction|set|update|delete|insert|upsert|create|createMany|updateMany|deleteMany|save|destroy)$/;
const SECRETISH = /SECRET|PRIVATE|PASSWORD|PASSWD|SERVICE_ROLE|ADMIN|_TOKEN$|API_KEY$|ACCESS_KEY/i;
// public by design (sent to every browser anyway)
const PUBLIC_OK = /FIREBASE_(?:API_KEY|AUTH_DOMAIN|PROJECT_ID|STORAGE_BUCKET|MESSAGING_SENDER_ID|APP_ID|MEASUREMENT_ID)|SUPABASE_ANON_KEY|RECAPTCHA_SITE_KEY|STRIPE_PUBLISHABLE_KEY|PUBLISHABLE/i;

const lineOf = (sf: ts.SourceFile, n: ts.Node) => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1;
const callee = (e: ts.Expression): string => ts.isIdentifier(e) ? e.text : ts.isPropertyAccessExpression(e) ? `${callee(e.expression)}.${e.name.text}` : "";

/** A string the expression evaluates to, with unknown parts as {}. */
const MAX_URL = 300;
type Scope = { get(name: string): string | undefined; has(name: string): boolean };
function urlOf(e: ts.Expression | undefined, consts: Scope, params: Map<string, string>): { url: string; certainty: Certainty } | null {
  const r = urlOfRaw(e, consts, params);
  return r && r.url.length > MAX_URL ? { url: r.url.slice(0, MAX_URL), certainty: "possible" } : r;
}
function urlOfRaw(e: ts.Expression | undefined, consts: Scope, params: Map<string, string>): { url: string; certainty: Certainty } | null {
  if (!e) return null;
  if (ts.isStringLiteral(e) || ts.isNoSubstitutionTemplateLiteral(e)) return { url: e.text, certainty: "resolved" };
  if (ts.isParenthesizedExpression(e) || ts.isAsExpression(e) || ts.isNonNullExpression(e)) return urlOf(e.expression, consts, params);
  // `id ? \`/api/x/${id}\` : null` (SWR keys): the URL branch
  if (ts.isConditionalExpression(e)) {
    const u = urlOf(e.whenTrue, consts, params) ?? urlOf(e.whenFalse, consts, params);
    return u && { url: u.url, certainty: u.certainty === "unknown" ? "unknown" : "possible" };
  }
  if (ts.isIdentifier(e)) {
    if (params.has(e.text)) return { url: params.get(e.text)!, certainty: "possible" };
    if (consts.has(e.text)) return { url: consts.get(e.text)!, certainty: "possible" };
    return null;
  }
  if (ts.isTemplateExpression(e)) {
    let s = e.head.text; let cert: Certainty = "resolved";
    for (const span of e.templateSpans) {
      const inner = urlOf(span.expression, consts, params);
      // a known base URL or a wrapper's parameter keeps its text; any other value is an unknown path part
      if (inner && (s === "" || /^\{param:/.test(inner.url))) { s += inner.url; if (inner.certainty !== "resolved") cert = "possible"; }
      else { s += "{}"; cert = "possible"; }
      s += span.literal.text;
    }
    return { url: s, certainty: cert };
  }
  if (ts.isBinaryExpression(e) && e.operatorToken.kind === ts.SyntaxKind.PlusToken) {
    const a = urlOf(e.left, consts, params), b = urlOf(e.right, consts, params);
    if (!a && !b) return null;
    return { url: `${a?.url ?? "{}"}${b?.url ?? "{}"}`, certainty: a && b && a.certainty === "resolved" && b.certainty === "resolved" ? "resolved" : "possible" };
  }
  if (ts.isPropertyAccessExpression(e) && /^process\.env\./.test(callee(e))) return { url: `{env:${e.name.text}}`, certainty: "possible" };
  // a project helper that builds the URL: buildQuery(filter) -> "/admin/events?{}"
  if (ts.isCallExpression(e) && ts.isIdentifier(e.expression) && consts.has(`${e.expression.text}()`)) return { url: consts.get(`${e.expression.text}()`)!, certainty: "possible" };
  return null;
}

function methodOf(opts: ts.Expression | undefined): string | null {
  if (!opts || !ts.isObjectLiteralExpression(opts)) return null;
  for (const p of opts.properties)
    if (ts.isPropertyAssignment(p) && p.name.getText() === "method") {
      const v = p.initializer;
      if (ts.isStringLiteral(v) || ts.isNoSubstitutionTemplateLiteral(v)) return v.text.toUpperCase();
      return "?";
    }
  return null;
}

/** Next.js app router path of app/(group)/meetings/[id]/route.ts -> /meetings/{} */
export function nextRoutePath(file: string): string | null {
  const m = /(?:^|\/)app\/(.*?)\/?route\.[cm]?[jt]sx?$/.exec(file);
  if (!m) return null;
  return "/" + m[1].split("/").filter((s) => s && !/^\(.*\)$/.test(s) && !s.startsWith("@")).map((s) => /^\[.*\]$/.test(s) ? "{}" : s).join("/");
}

/** A caller check: a sign-in helper called directly (auth(), getServerSession(), currentUser() ...) or through an auth client. */
const isAuthCall = (c: string) => (!c.includes(".") && AUTH_CALL.test(c)) || /(?:^|\.)auth\.(?:getUser|getSession|currentUser|verifyIdToken|verifySessionCookie)$/.test(c) || /(?:^|\.)verifyIdToken$|(?:^|\.)verifySessionCookie$/.test(c);
const DB_RECEIVER = /(?:^|\.)(?:db|prisma|supabase|firestore|admin|collection|doc|model|models|repo|repository|knex|sql|mongoose|drizzle|kysely|store|table|orm)(?:\.|$)/i;
const NOT_DATA = /(?:^|\.)(?:headers|cookies|searchParams|params|url|map|cache|response|res|req|request|formData|state|ref|current|style|classList|dataset)(?:\.|$)/i;
/** What a server entry point does: checks the caller, refuses on failure (tied to that check), changes stored data. */
function entryFacts(body: ts.Node): { checks: boolean; refuses: boolean; writes: boolean } {
  let checks = false, refuses = false, writes = false;
  const authVars = new Set<string>();
  const unwrap = (e: ts.Expression): ts.Expression => ts.isAwaitExpression(e) || ts.isParenthesizedExpression(e) ? unwrap(e.expression) : e;
  const mentionsAuth = (x: ts.Node): boolean => {
    let hit = false;
    (function f(y: ts.Node): void { if (hit) return; if (ts.isIdentifier(y) && authVars.has(y.text)) hit = true; else if (ts.isCallExpression(y) && isAuthCall(callee(y.expression))) hit = true; else ts.forEachChild(y, f); })(x);
    return hit;
  };
  const stops = (x: ts.Node): boolean => {
    let hit = false;
    (function f(y: ts.Node): void { if (hit) return; if (ts.isThrowStatement(y) || ts.isReturnStatement(y) || (ts.isCallExpression(y) && /^(?:redirect|notFound|unauthorized|forbidden)$/.test(callee(y.expression)))) hit = true; else ts.forEachChild(y, f); })(x);
    return hit;
  };
  (function scan(x: ts.Node): void {
    if (ts.isVariableDeclaration(x) && x.initializer) {
      const init = unwrap(x.initializer);
      if (ts.isCallExpression(init) && isAuthCall(callee(init.expression))) {
        if (ts.isIdentifier(x.name)) authVars.add(x.name.text);
        else if (ts.isObjectBindingPattern(x.name)) for (const el of x.name.elements) if (ts.isIdentifier(el.name)) authVars.add(el.name.text);
      }
    }
    if (ts.isCallExpression(x)) {
      const c = callee(x.expression); const last = c.split(".").pop() ?? "";
      if (isAuthCall(c)) checks = true;
      if (/^(?:setDoc|updateDoc|deleteDoc|addDoc)$/.test(c)
        || (DB_WRITE.test(last) && c.includes(".") && DB_RECEIVER.test(c.slice(0, -last.length - 1)) && !NOT_DATA.test(c.slice(0, -last.length - 1)))
        || /^axios\.(?:post|put|patch|delete)$/.test(c) || (c === "fetch" && /POST|PUT|PATCH|DELETE/.test(methodOf(x.arguments[1]) ?? ""))) writes = true;
      // a guard helper that refuses by itself (requireAuth(), requireAdmin(), withAuth ...)
      if (/^(?:require\w*|ensure\w*|assert\w*)$/.test(c) && isAuthCall(c)) refuses = true;
    }
    // a refusal counts only when it depends on the caller check: if (!session) return / throw / redirect / 401
    if (ts.isIfStatement(x) && mentionsAuth(x.expression) && stops(x.thenStatement)) refuses = true;
    ts.forEachChild(x, scan);
  })(body);
  return { checks, refuses: checks && refuses, writes };
}

export function analyzeFrontend(files: { path: string; text: string }[]): FrontendFacts {
  const out: FrontendFacts = { calls: [], entries: [], publicEnv: [], clientDb: [], files: 0, unparsed: [] };
  const parsed: { path: string; sf: ts.SourceFile }[] = [];
  for (const f of files) {
    if (!/\.[cm]?[jt]sx?$/.test(f.path) || /(?:^|\/)(?:node_modules|\.next|dist|build|out)\//.test(f.path) || /\.d\.ts$/.test(f.path)) continue;
    try {
      const sf = ts.createSourceFile(f.path, f.text, ts.ScriptTarget.Latest, true, /x$/.test(f.path) ? ts.ScriptKind.TSX : ts.ScriptKind.TS);
      if ((sf as unknown as { parseDiagnostics?: unknown[] }).parseDiagnostics?.length) out.unparsed.push(f.path);
      parsed.push({ path: f.path, sf }); out.files++;
    } catch { out.unparsed.push(f.path); }
  }
  // string constants (API base URLs ...), URL-building helpers, axios instances and wrapper functions are known
  // per file (top level) and through named imports; locals are scoped to their function
  const isExported = (n: ts.Node) => !!(ts.canHaveModifiers(n) && ts.getModifiers(n)?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword));
  const fileConsts = new Map<string, Map<string, string>>();
  const exportedConsts = new Map<string, Map<string, string>>(); // module path -> exported name -> value
  const instancesOf = new Map<string, Map<string, string>>();    // file -> axios instance name -> baseURL
  type Wrapper = { urlParam: number; method: string | null; methodParam: number | null; prefix: string };
  const wrappersOf = new Map<string, Map<string, Wrapper>>();      // file -> function name -> wrapper
  const importsOf = new Map<string, Map<string, { from: string; name: string }>>(); // file -> local -> (module file, exported name)
  const byStem = new Map<string, string>();
  for (const { path } of parsed) byStem.set(path.replace(/\.[cm]?[jt]sx?$/, "").replace(/\/index$/, ""), path);
  const resolveModule = (from: string, spec: string): string | null => {
    if (spec.startsWith(".")) {
      const parts = from.split("/").slice(0, -1);
      for (const s of spec.split("/")) { if (s === "..") parts.pop(); else if (s !== ".") parts.push(s); }
      return byStem.get(parts.join("/")) ?? null;
    }
    // path aliases (@/lib/api, ~/lib/api): the one project file whose path ends with the rest
    const rest = spec.replace(/^[@~]\//, "");
    if (rest === spec && !spec.startsWith("@/")) return null;
    const hits = [...byStem.keys()].filter((k) => k === rest || k.endsWith(`/${rest}`));
    return hits.length === 1 ? byStem.get(hits[0])! : null;
  };
  for (const { path, sf } of parsed) {
    const imp = new Map<string, { from: string; name: string }>();
    for (const st of sf.statements)
      if (ts.isImportDeclaration(st) && ts.isStringLiteral(st.moduleSpecifier) && st.importClause?.namedBindings && ts.isNamedImports(st.importClause.namedBindings)) {
        const mod = resolveModule(path, st.moduleSpecifier.text);
        if (mod) for (const el of st.importClause.namedBindings.elements) imp.set(el.name.text, { from: mod, name: (el.propertyName ?? el.name).text });
      }
    importsOf.set(path, imp);
  }
  const fileScope = (path: string): Scope => {
    const own = fileConsts.get(path) ?? new Map<string, string>(); const imp = importsOf.get(path)!;
    // "buildQuery()" (a URL-building helper) is imported as "buildQuery"
    const via = (name: string) => { const call = name.endsWith("()"); const i = imp.get(call ? name.slice(0, -2) : name);
      return i ? exportedConsts.get(i.from)?.get(call ? `${i.name}()` : i.name) : undefined; };
    return { get: (n) => own.get(n) ?? via(n), has: (n) => own.has(n) || via(n) !== undefined };
  };
  const withLocals = (base: Scope, locals: Map<string, string>[]): Scope => ({
    get: (n) => { for (let i = locals.length - 1; i >= 0; i--) if (locals[i].has(n)) return locals[i].get(n); return base.get(n); },
    has: (n) => locals.some((l) => l.has(n)) || base.has(n),
  });
  // URL helpers ("name()") and constants, top level only; two passes so a constant may use an imported one
  const urlBuilder = (scope: Scope, body: ts.Node): string | null => {
    const rets: ts.Expression[] = ts.isBlock(body) ? [] : [body as ts.Expression];
    if (ts.isBlock(body)) (function find(x: ts.Node): void { if (ts.isReturnStatement(x) && x.expression) rets.push(x.expression); if (!ts.isFunctionLike(x)) ts.forEachChild(x, find); })(body);
    for (const r of rets) { const u = urlOf(r, scope, new Map()); if (u && /^\/[\w-]/.test(u.url)) return u.url; }
    return null;
  };
  for (let pass = 0; pass < 2; pass++) for (const { path, sf } of parsed) {
    const own = fileConsts.get(path) ?? new Map<string, string>(); fileConsts.set(path, own);
    const exp = exportedConsts.get(path) ?? new Map<string, string>(); exportedConsts.set(path, exp);
    const inst = instancesOf.get(path) ?? new Map<string, string>(); instancesOf.set(path, inst);
    const scope = fileScope(path);
    const keep = (name: string, value: string, exported: boolean) => { own.set(name, value); if (exported) exp.set(name, value); };
    for (const st of sf.statements) {
      const exported = isExported(st);
      if (ts.isFunctionDeclaration(st) && st.name && st.body) { const u = urlBuilder(scope, st.body); if (u) keep(`${st.name.text}()`, u, exported); }
      if (!ts.isVariableStatement(st)) continue;
      for (const n of st.declarationList.declarations) {
        if (!ts.isIdentifier(n.name) || !n.initializer) continue;
        const init = n.initializer;
        const u = urlOf(init, scope, new Map());
        if (u && u.certainty !== "unknown" && /^(?:https?:\/\/|\/)/.test(u.url)) keep(n.name.text, u.url, exported);
        else if (ts.isBinaryExpression(init) && (init.operatorToken.kind === ts.SyntaxKind.BarBarToken || init.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken)) {
          const fallback = urlOf(init.right, scope, new Map());
          if (fallback && /^(?:https?:\/\/|\/)/.test(fallback.url)) keep(n.name.text, fallback.url, exported);
        }
        if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) { const b = urlBuilder(scope, init.body); if (b) keep(`${n.name.text}()`, b, exported); }
        if (ts.isCallExpression(init) && /^axios\.create$/.test(callee(init.expression))) {
          const cfg = init.arguments[0]; let base = "";
          if (cfg && ts.isObjectLiteralExpression(cfg))
            for (const p of cfg.properties) if (ts.isPropertyAssignment(p) && p.name.getText() === "baseURL") base = urlOf(p.initializer, scope, new Map())?.url ?? "{}";
          inst.set(n.name.text, base);
        }
      }
    }
  }
  const instanceBase = (path: string, name: string): string | undefined => {
    const own = instancesOf.get(path)?.get(name); if (own !== undefined) return own;
    const i = importsOf.get(path)?.get(name); return i ? instancesOf.get(i.from)?.get(i.name) : undefined;
  };
  // a call to a project wrapper: a plain identifier defined in this file or imported by name
  const wrapperFor = (path: string, c: ts.CallExpression): { w: Wrapper; name: string } | null => {
    if (!ts.isIdentifier(c.expression)) return null;
    const n = c.expression.text;
    const own = wrappersOf.get(path)?.get(n); if (own) return { w: own, name: n };
    const i = importsOf.get(path)?.get(n); const w = i ? wrappersOf.get(i.from)?.get(i.name) : undefined;
    return w ? { w, name: n } : null;
  };
  const directCall = (path: string, c: ts.CallExpression, scope: Scope, params: Map<string, string>): { method: string; url: { url: string; certainty: Certainty } | null; via: string } | null => {
    const name = callee(c.expression);
    if (name === "fetch" || name === "window.fetch" || name === "globalThis.fetch") return { method: methodOf(c.arguments[1]) ?? "GET", url: urlOf(c.arguments[0], scope, params), via: "fetch" };
    const m = /^(axios|\w+)\.(get|post|put|patch|delete|head|options|request)$/.exec(name);
    const base = m ? (m[1] === "axios" ? "" : instanceBase(path, m[1])) : undefined;
    if (m && base !== undefined) {
      const u = urlOf(c.arguments[0], scope, params);
      return { method: m[2] === "request" ? "?" : m[2].toUpperCase(), url: u ? { url: base + u.url, certainty: u.certainty } : null, via: m[1] === "axios" ? "axios" : `axios(${m[1]})` };
    }
    if (/^(?:useSWR|useSWRImmutable|useSWRMutation)$/.test(name)) {
      const u = urlOf(c.arguments[0], scope, params);
      if (u && /^\//.test(u.url)) return { method: name === "useSWRMutation" ? "?" : "GET", url: u, via: "SWR" };
    }
    return null;
  };
  // wrapper functions (top-level functions whose parameter becomes the URL), to a fixed point over forwarding wrappers
  for (let pass = 0; pass < 3; pass++) for (const { path, sf } of parsed) {
    const mine = wrappersOf.get(path) ?? new Map<string, Wrapper>(); wrappersOf.set(path, mine);
    const scope = fileScope(path);
    for (const st of sf.statements) {
      const fns: { name: string; params: ts.NodeArray<ts.ParameterDeclaration>; body: ts.Node | undefined }[] = [];
      if (ts.isFunctionDeclaration(st) && st.name) fns.push({ name: st.name.text, params: st.parameters, body: st.body });
      if (ts.isVariableStatement(st)) for (const d of st.declarationList.declarations)
        if (ts.isIdentifier(d.name) && d.initializer && (ts.isArrowFunction(d.initializer) || ts.isFunctionExpression(d.initializer)))
          fns.push({ name: d.name.text, params: d.initializer.parameters, body: d.initializer.body });
      for (const fn of fns) {
        if (!fn.body || mine.has(fn.name)) continue;
        const pnames = fn.params.map((p) => ts.isIdentifier(p.name) ? p.name.text : "");
        const params = new Map(pnames.filter(Boolean).map((p) => [p, `{param:${p}}`]));
        (function inner(x: ts.Node): void {
          if (mine.has(fn.name)) return;
          if (ts.isCallExpression(x)) {
            const fw = wrapperFor(path, x);
            if (fw) {
              const a = x.arguments[fw.w.urlParam];
              if (a && ts.isIdentifier(a) && pnames.includes(a.text)) { mine.set(fn.name, { ...fw.w, urlParam: pnames.indexOf(a.text), methodParam: null }); return; }
            }
            const d = directCall(path, x, scope, params);
            const pm = d?.url ? /\{param:(\w+)\}/.exec(d.url.url) : null;
            if (d?.url && pm) {
              const methodArg = x.arguments[1] && ts.isObjectLiteralExpression(x.arguments[1]) ? x.arguments[1].properties.find((p) => p.name?.getText() === "method") : undefined;
              const methodParam = methodArg && ts.isPropertyAssignment(methodArg) && ts.isPropertyAccessExpression(methodArg.initializer) ? pnames.indexOf(methodArg.initializer.expression.getText()) : -1;
              const spread = x.arguments[1] && ts.isIdentifier(x.arguments[1]) ? pnames.indexOf(x.arguments[1].text) : -1;
              mine.set(fn.name, { urlParam: pnames.indexOf(pm[1]), method: d.method === "?" ? null : d.method === "GET" && (methodParam >= 0 || spread >= 0) ? null : d.method,
                methodParam: methodParam >= 0 ? methodParam : spread >= 0 ? spread : null, prefix: d.url.url.slice(0, pm.index) });
              return;
            }
          }
          ts.forEachChild(x, inner);
        })(fn.body);
      }
    }
  }
  const clean = (u: string) => u.replace(/^(https?:\/\/)[^/@]*@/, "$1").replace(/[?#].*$/, ""); // never keep credentials or query strings
  for (const { path, sf } of parsed) {
    const text = sf.text;
    const useServerFile = sf.statements.length > 0 && ts.isExpressionStatement(sf.statements[0]) && ts.isStringLiteral(sf.statements[0].expression) && sf.statements[0].expression.text === "use server";
    const routePath = nextRoutePath(path);
    const mine = wrappersOf.get(path)!;
    const base = fileScope(path);
    const enclosing: string[] = [];
    const locals: Map<string, string>[] = [];
    const visit = (n: ts.Node): void => {
      let pushed = false;
      if ((ts.isFunctionDeclaration(n) || ts.isMethodDeclaration(n)) && n.name) { enclosing.push(n.name.getText()); pushed = true; }
      else if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer && (ts.isArrowFunction(n.initializer) || ts.isFunctionExpression(n.initializer))) { enclosing.push(n.name.text); pushed = true; }
      if (pushed) locals.push(new Map());
      const scope = withLocals(base, locals);
      // a local constant inside a function: const url = "/api/x"
      if (locals.length && ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer && ts.isVariableDeclarationList(n.parent) && (n.parent.flags & ts.NodeFlags.Const)) {
        const u = urlOf(n.initializer, scope, new Map());
        if (u && u.certainty !== "unknown" && /^(?:https?:\/\/|\/)/.test(u.url)) locals[locals.length - 1].set(n.name.text, u.url);
      }
      if (ts.isCallExpression(n)) {
        const here = enclosing[enclosing.length - 1];
        const insideWrapper = enclosing.length === 1 && !!here && mine.has(here);
        const d = directCall(path, n, scope, new Map());
        const name = callee(n.expression);
        const fw = d ? null : wrapperFor(path, n);
        if (d && !insideWrapper) {
          out.calls.push({ file: path, line: lineOf(sf, n), method: d.method, url: d.url ? clean(d.url.url) : "{}", certainty: d.url ? d.url.certainty : "unknown", via: d.via, component: enclosing[0] ?? null });
        } else if (fw && !insideWrapper) {
          const u = urlOf(n.arguments[fw.w.urlParam], scope, new Map());
          const method = fw.w.method ?? (fw.w.methodParam !== null ? methodOf(n.arguments[fw.w.methodParam]) ?? "GET" : "GET");
          out.calls.push({ file: path, line: lineOf(sf, n), method, url: clean(u ? fw.w.prefix + u.url : `${fw.w.prefix}{}`), certainty: u ? (u.certainty === "resolved" ? "possible" : u.certainty) : "unknown",
            via: `${fw.name}()`, component: enclosing[0] ?? null });
        }
        // direct Firestore from the browser
        if (/^(?:getDoc|getDocs|onSnapshot|setDoc|updateDoc|deleteDoc|addDoc|query)$/.test(name) && /firebase\/firestore/.test(text)) {
          let col: string | null = null;
          const find = (x: ts.Node): void => {
            if (col) return;
            if (ts.isCallExpression(x) && /^(?:collection|doc)$/.test(callee(x.expression))) {
              const lit = x.arguments.find((y) => ts.isStringLiteral(y) || ts.isNoSubstitutionTemplateLiteral(y));
              if (lit) { col = (lit as ts.StringLiteral).text.split("/")[0]; return; }
            }
            ts.forEachChild(x, find);
          };
          for (const a of n.arguments) find(a);
          out.clientDb.push({ file: path, line: lineOf(sf, n), op: /^(?:getDoc|getDocs|onSnapshot|query)$/.test(name) ? "read" : "write", collection: col, call: name });
        }
      }
      if (ts.isPropertyAccessExpression(n) && /^process\.env\.NEXT_PUBLIC_/.test(callee(n)) && SECRETISH.test(n.name.text) && !PUBLIC_OK.test(n.name.text))
        out.publicEnv.push({ file: path, line: lineOf(sf, n), name: n.name.text });
      // server entry points: exported GET/POST... in a route file, exported async functions of a "use server" file
      const exported = (ts.isFunctionDeclaration(n) && isExported(n) && n.name) || (ts.isVariableStatement(n) && isExported(n));
      if (exported && (routePath || useServerFile)) {
        const decls: { name: string; body: ts.Node | undefined; at: ts.Node }[] = ts.isFunctionDeclaration(n)
          ? [{ name: n.name!.text, body: n.body, at: n }]
          : (n as ts.VariableStatement).declarationList.declarations.filter((d) => ts.isIdentifier(d.name) && d.initializer && (ts.isArrowFunction(d.initializer) || ts.isFunctionExpression(d.initializer)))
            .map((d) => ({ name: (d.name as ts.Identifier).text, body: (d.initializer as ts.ArrowFunction).body, at: d }));
        for (const d of decls) {
          if (routePath && !METHODS.includes(d.name.toLowerCase())) continue;
          const e = d.body ? entryFacts(d.body) : { checks: false, refuses: false, writes: false };
          out.entries.push({ kind: routePath ? "route_handler" : "server_action", file: path, line: lineOf(sf, d.at), name: d.name,
            method: routePath ? d.name.toUpperCase() : "POST", path: routePath, checksCaller: e.checks, refuses: e.refuses, writes: e.writes });
        }
      }
      ts.forEachChild(n, visit);
      if (pushed) { enclosing.pop(); locals.pop(); }
    };
    visit(sf);
  }
  return out;
}
