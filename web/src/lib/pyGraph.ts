/**
 * Layer 2 of the source engine: the call graph and function summaries of a Python project.
 *
 * Every module is parsed (pyAst) and its functions, classes, imports and module-level
 * string constants are recorded. Calls are resolved to project functions through local
 * definitions, `from x import y [as z]`, `import x [as y]` and `self.method`. Each function
 * gets a summary that is computed bottom-up over the call graph (a few rounds, so mutual
 * recursion settles):
 *   - which parameters reach its return value,
 *   - whether every `return` returns a tuple (a caller that tests the result directly
 *     always sees "true"),
 *   - which parameters reach a dangerous sink (HTML response, redirect, SQL, command,
 *     signed URL), directly or through a callee,
 *   - whether it really performs an ownership / membership check: an `if` that compares
 *     something derived from the caller's identity with a field of a loaded record and
 *     raises or returns on mismatch (by what the code does, never by the function's name),
 *   - which collections it reads, writes and queries, and with which fields.
 * Everything is static and approximate; a summary that cannot be computed is "unknown",
 * which callers treat as "no check proven", never as "safe".
 */
import { dotted, parsePython, walkExprs, walkStmts, type Expr, type Module, type Param, type Stmt } from "./pyAst";

export type SinkKind = "html" | "redirect" | "sql" | "command" | "signed_url" | "integration";
export type Fn = {
  id: string; module: string; path: string; name: string; cls: string | null; def: Extract<Stmt, { k: "Def" }>;
  params: Param[];
};
export type Summary = {
  returnsFrom: Set<number>;            // parameter indexes that reach the return value
  tupleReturn: boolean;                // every return returns a tuple of 2+ items
  sinks: Map<number, Set<SinkKind>>;   // parameter index -> sinks it reaches
  checksOwner: Set<number>;            // parameter indexes the function compares against an identity and refuses on
  checksAnyOwner: boolean;             // some identity-vs-record comparison that refuses, whatever it compares
  writes: { collection: string; fields: string[]; line: number }[];
  queries: { collection: string; field: string; line: number }[];
  writesState: boolean;                // changes stored data (directly or through a callee)
};
export type Graph = {
  modules: Map<string, { path: string; ast: Module; consts: Map<string, string> }>;
  fns: Map<string, Fn>;
  byPath: Map<string, Fn[]>;
  summaries: Map<string, Summary>;
  /** the project function a call goes to, if it can be resolved */
  resolve(fn: Fn | null, path: string, call: Extract<Expr, { k: "Call" }>): Fn | null;
  constOf(path: string, e: Expr | null | undefined): string | null;
  unparsed: number;
  /** where statements could not be parsed (the analyses saw nothing there) */
  unparsedAt: { path: string; line: number }[];
  /** every file with at least one statement that could not be parsed */
  unparsedFiles: Set<string>;
};

const SINKS: [RegExp, SinkKind][] = [
  [/^(?:[\w.]*\.)?(?:HTMLResponse|HttpResponse|make_response|render_template_string|Markup)$/, "html"],
  [/^(?:[\w.]*\.)?(?:RedirectResponse|redirect|HttpResponseRedirect)$/, "redirect"],
  [/^(?:[\w.]*\.)?(?:execute|executemany|raw|text)$/, "sql"],
  [/^(?:os\.system|os\.popen|subprocess\.(?:run|call|check_output|check_call|Popen))$/, "command"],
  [/(?:^|\.)generate_signed_url$/, "signed_url"],
  // sending through an installed integration (bot token / webhook) chosen by an id
  [/(?:^|\.)(?:post_message|chat_postMessage|push_message|push|send_message|get_bot_token|get_installation\w*|bot_token_for\w*)$/, "integration"],
];
const IDENTITY_PARAM = /^(?:(?:current_|session_|admin_|auth_)?(?:user|uid|caller|identity|principal|account|viewer|requester|member|claims)(?:_or_\w+|_id)?|me|admin|auth)$/i;
const IDENTITY_TYPE = /(?:User|Principal|Identity|Account|Claims|Caller)\b/;
const RECORD_FIELD = /^(?:owner\w*|uid|user_?id|userId|account_?id|accountId|\w+(?:Uid|_uid|UserId|_user_id|AccountId|_account_id)|ownerId|ownerUid|ownerAccountId|created_?by|createdBy|org_?id|orgId|tenant_?id|tenantId|team_?id|teamId|members?|participants?|sharedWith|role)$/;

function moduleName(path: string) {
  return path.replace(/\.py$/, "").replace(/\/__init__$/, "").split("/").join(".");
}

/** Names bound in a function body that come from the given parameter indexes (simple def-use). */
const taintMemo = new WeakMap<Fn, Map<string, Set<string>>>();
function taintedNames(fn: Fn, seed: Set<number>): Set<string> {
  // depends only on the function body and the seed: computed once
  const key = [...seed].sort().join(",");
  let memo = taintMemo.get(fn);
  if (!memo) { memo = new Map(); taintMemo.set(fn, memo); }
  const hit = memo.get(key);
  if (hit) return hit;
  const result = taintedNamesUncached(fn, seed);
  memo.set(key, result);
  return result;
}
function taintedNamesUncached(fn: Fn, seed: Set<number>): Set<string> {
  const names = new Set([...seed].map((i) => fn.params[i]?.name).filter(Boolean) as string[]);
  const killed = new Set<string>();
  for (let round = 0; round < 4; round++) {
    const before = names.size;
    for (const s of walkStmts(fn.def.body)) {
      // x = html.escape(x) / quote(x) / int(x): the value no longer carries raw input
      // x = int(x): no longer raw input for any sink (html.escape is handled per sink, see escapedNames)
      if (s.k === "Assign" && s.value.k === "Call" && /^(?:int|float|bool|len|uuid\.UUID|UUID)$/.test(dotted(s.value.func) ?? "")) {
        for (const t of s.targets) for (const n of boundNames(t)) { names.delete(n); killed.add(n); }
        continue;
      }
      if (s.k === "Assign" && mentions(s.value, names)) for (const t of s.targets) for (const n of boundNames(t)) { killed.delete(n); names.add(n); }
      if (s.k === "For" && mentions(s.iter, names)) for (const n of boundNames(s.target)) names.add(n);
      if (s.k === "With") for (const it of s.items) if (it.as && mentions(it.expr, names)) for (const n of boundNames(it.as)) names.add(n);
    }
    if (names.size === before) break;
  }
  return names;
}
export function boundNames(t: Expr): string[] {
  if (t.k === "Name") return [t.id];
  if (t.k === "Seq") return t.elts.flatMap(boundNames);
  if (t.k === "Star") return boundNames(t.value);
  return [];
}
export function mentions(e: Expr | null | undefined, names: Set<string>): boolean {
  if (!e || !names.size) return false;
  for (const x of walkExprs(e)) if (x.k === "Name" && names.has(x.id)) return true;
  return false;
}
const isRefusal = (body: Stmt[]) => body.some((s) =>
  s.k === "Raise" || (s.k === "Return" && (!s.value || (s.value.k === "Const" && (s.value.value === false || s.value.value === null))
    || (s.value.k === "Call" && /(?:Response|abort|error)$/i.test(dotted(s.value.func) ?? "")))));

export function buildGraph(files: { path: string; text: string }[]): Graph {
  const modules = new Map<string, { path: string; ast: Module; consts: Map<string, string> }>();
  const fns = new Map<string, Fn>();
  const byPath = new Map<string, Fn[]>();
  const instances = new Map<string, string>();   // "module:var" -> class name
  let unparsed = 0;
  const unparsedAt: { path: string; line: number }[] = [];
  const unparsedFiles = new Set<string>();
  for (const f of files) {
    const ast = parsePython(f.text);
    unparsed += ast.errors;
    if (ast.errors) unparsedFiles.add(f.path);
    if (ast.errors) for (const st of walkStmts(ast.body, true)) if (st.k === "Unparsed" && unparsedAt.length < 200) unparsedAt.push({ path: f.path, line: st.line });
    const consts = new Map<string, string>();
    for (const s of ast.body) if (s.k === "Assign" && s.targets.length === 1 && s.targets[0].k === "Name" && s.value.k === "Const" && typeof s.value.value === "string")
      consts.set(s.targets[0].id, s.value.value);
    // module-level instances of this module's classes: limiter = RateLimiter()
    const classes = new Set(ast.body.filter((x) => x.k === "Class").map((x) => (x as { name: string }).name));
    for (const s of ast.body) if (s.k === "Assign" && s.targets.length === 1 && s.targets[0].k === "Name" && s.value.k === "Call"
        && s.value.func.k === "Name" && classes.has(s.value.func.id)) instances.set(`${moduleName(f.path)}:${s.targets[0].id}`, s.value.func.id);
    const mod = moduleName(f.path);
    modules.set(mod, { path: f.path, ast, consts });
    const list: Fn[] = [];
    const add = (def: Extract<Stmt, { k: "Def" }>, cls: string | null, outer?: string) => {
      const id = `${mod}:${outer ? outer + "." : cls ? cls + "." : ""}${def.name}`;
      const fn: Fn = { id, module: mod, path: f.path, name: def.name, cls, def, params: def.params };
      if (!fns.has(id)) { fns.set(id, fn); list.push(fn); }
    };
    for (const s of ast.body) {
      if (s.k === "Def") {
        add(s, null);
        // handlers registered inside an app factory: def create_app(): ... @app.get(...) def handler(...)
        for (const inner of walkStmts(s.body, false)) if (inner.k === "Def" && inner.decorators.length) add(inner, null, s.name);
      }
      if (s.k === "Class") for (const m of s.body) if (m.k === "Def") add(m, s.name);
    }
    byPath.set(f.path, list);
  }
  // import tables: alias -> "module:name" or "module"
  const imports = new Map<string, Map<string, string>>();
  for (const [mod, m] of modules) {
    const table = new Map<string, string>();
    const pkg = mod.split(".").slice(0, -1);
    for (const s of walkStmts(m.ast.body, true)) {
      if (s.k === "Import") for (const n of s.names) table.set(n.as ?? n.name.split(".")[0], n.as ? n.name : n.name.split(".")[0]);
      if (s.k === "From") {
        const base = s.level ? [...pkg.slice(0, pkg.length - (s.level - 1)), ...(s.module ? s.module.split(".") : [])].join(".") : s.module;
        for (const n of s.names) table.set(n.as ?? n.name, modules.has(`${base}.${n.name}`) ? `${base}.${n.name}` : `${base}:${n.name}`);
      }
    }
    // `import libuser` in an app run from its own folder: the module is a sibling (bad.libuser), or unique by name
    const fix = (target: string) => {
      const [m, n] = target.split(":");
      if (modules.has(m)) return target;
      const sibling = [...pkg, m].join(".");
      const found = modules.has(sibling) ? sibling : (() => { const c = [...modules.keys()].filter((k) => k === m || k.endsWith(`.${m}`)); return c.length === 1 ? c[0] : null; })();
      return found ? (n !== undefined ? `${found}:${n}` : found) : target;
    };
    for (const [k, v] of table) table.set(k, fix(v));
    imports.set(mod, table);
  }
  const constOf = (path: string, e: Expr | null | undefined): string | null => {
    if (!e) return null;
    if (e.k === "Const" && typeof e.value === "string") return e.value;
    const mod = moduleName(path);
    if (e.k === "Name") {
      const local = modules.get(mod)?.consts.get(e.id);
      if (local) return local;
      const target = imports.get(mod)?.get(e.id);
      if (target?.includes(":")) { const [m, n] = target.split(":"); return modules.get(m)?.consts.get(n) ?? null; }
    }
    if (e.k === "Attr" && e.value.k === "Name") {
      const target = imports.get(mod)?.get(e.value.id);
      if (target && !target.includes(":")) return modules.get(target)?.consts.get(e.attr) ?? null;
    }
    return null;
  };
  const resolve = (fn: Fn | null, path: string, call: Extract<Expr, { k: "Call" }>): Fn | null => {
    const mod = moduleName(path);
    const f = call.func;
    if (f.k === "Name") {
      const local = fns.get(`${mod}:${f.id}`);
      if (local) return local;
      const target = imports.get(mod)?.get(f.id);
      if (target?.includes(":")) return fns.get(target) ?? null;
      return null;
    }
    if (f.k === "Attr") {
      if (f.value.k === "Name" && (f.value.id === "self" || f.value.id === "cls") && fn?.cls) return fns.get(`${mod}:${fn.cls}.${f.attr}`) ?? null;
      if (f.value.k === "Name") {
        const target = imports.get(mod)?.get(f.value.id);
        if (target && !target.includes(":")) return fns.get(`${target}:${f.attr}`) ?? null;
        // a method of a module-level instance, imported or local
        const inst = target?.includes(":") ? target : `${mod}:${f.value.id}`;
        const cls = instances.get(inst);
        if (cls) return fns.get(`${inst.split(":")[0]}:${cls}.${f.attr}`) ?? null;
        // ClassName.method(...) on a class of this module or an imported one
        const [cm, cn] = inst.split(":");
        const method = fns.get(`${cm}:${cn}.${f.attr}`);
        if (method) return method;
      }
    }
    return null;
  };

  const callInfo = new WeakMap<Fn, { kinds: SinkKind[]; argNames: Set<string>[]; allNames: Set<string>; callee: Fn | null; offset: number }[]>();
  // summaries, bottom-up with a few rounds for recursion
  const summaries = new Map<string, Summary>();
  for (const fn of fns.values()) summaries.set(fn.id, { returnsFrom: new Set(), tupleReturn: false, sinks: new Map(), checksOwner: new Set(),
    checksAnyOwner: false, writes: [], queries: [], writesState: false });
  for (let round = 0; round < 3; round++) {
    for (const fn of fns.values()) summarize(fn);
  }
  function summarize(fn: Fn) {
    const sum = summaries.get(fn.id)!;
    const identity = new Set(fn.params.map((p, i) => (IDENTITY_PARAM.test(p.name) || (p.annotation && IDENTITY_TYPE.test(dotted(p.annotation) ?? "")) ? i : -1)).filter((i) => i >= 0));
    const identityNames = taintedNames(fn, identity);
    const returns = [...walkStmts(fn.def.body)].filter((s): s is Extract<Stmt, { k: "Return" }> => s.k === "Return");
    // a tuple returned directly, or through a project function / a function defined inside this one
    const nested = new Map([...walkStmts(fn.def.body, false)].filter((x): x is Extract<Stmt, { k: "Def" }> => x.k === "Def").map((d) => [d.name, d]));
    const isTuple = (v: Expr | null | undefined, depth = 0): boolean => {
      if (!v || depth > 4) return false;
      if (v.k === "Await") return isTuple(v.value, depth + 1);
      if (v.k === "Seq" && v.kind === "tuple" && v.elts.length >= 2) return true;
      if (v.k === "Call") {
        const callee = resolve(fn, fn.path, v);
        if (callee) return summaries.get(callee.id)!.tupleReturn;
        const inner = v.func.k === "Name" ? nested.get(v.func.id) : undefined;
        if (inner) {
          const rs = [...walkStmts(inner.body)].filter((x): x is Extract<Stmt, { k: "Return" }> => x.k === "Return");
          return rs.length > 0 && rs.every((r) => isTuple(r.value, depth + 1));
        }
      }
      return false;
    };
    sum.tupleReturn = returns.length > 0 && returns.every((r) => isTuple(r.value));
    // per call, computed once: which sink kinds its name matches, the names in each argument, the callee
    let info = callInfo.get(fn);
    if (!info) {
      info = [];
      for (const e of walkExprs(fn.def.body)) {
        if (e.k !== "Call") continue;
        const name = dotted(e.func) ?? "";
        const kinds = SINKS.filter(([re]) => re.test(name)).map(([, k]) => k);
        const argNames = e.args.map((a) => new Set([...walkExprs(a)].filter((x) => x.k === "Name").map((x) => (x as { id: string }).id)));
        const allNames = new Set([...argNames.flatMap((x) => [...x]), ...e.kw.flatMap((k) => [...walkExprs(k.value)].filter((x) => x.k === "Name").map((x) => (x as { id: string }).id))]);
        const callee = resolve(fn, fn.path, e);
        info.push({ kinds, argNames, allNames, callee, offset: callee && callee.cls && callee.params[0]?.name === "self" ? 1 : 0 });
      }
      callInfo.set(fn, info);
    }
    const retNames = returns.map((r) => new Set([...walkExprs(r.value)].filter((x) => x.k === "Name").map((x) => (x as { id: string }).id)));
    const meets = (a: Set<string>, b: Set<string>) => { for (const x of a) if (b.has(x)) return true; return false; };
    // names re-assigned from an HTML escape: safe for the html sink only
    const escaped = new Set<string>();
    for (const st of walkStmts(fn.def.body)) if (st.k === "Assign" && st.value.k === "Call" && /(?:^|\.)(?:escape|escape_html|conditional_escape|xhtml_escape|clean)$/.test(dotted(st.value.func) ?? ""))
      for (const t of st.targets) for (const n of boundNames(t)) escaped.add(n);
    for (let i = 0; i < fn.params.length; i++) {
      const names = taintedNames(fn, new Set([i]));
      if (retNames.some((r) => meets(r, names))) sum.returnsFrom.add(i);
      // sinks reached directly or through a callee
      for (const ci of info) {
        if (ci.kinds.length && meets(ci.allNames, names)) for (const k of ci.kinds) if (k !== "html" || meets(ci.allNames, new Set([...names].filter((n) => !escaped.has(n))))) addSink(sum, i, k);
        if (ci.callee) {
          const cs = summaries.get(ci.callee.id)!;
          if (cs.sinks.size) ci.argNames.forEach((a, j) => { if (meets(a, names)) for (const k of cs.sinks.get(j + ci.offset) ?? []) addSink(sum, i, k); });
        }
      }
    }
    // ownership check: if <identity-derived> <cmp> <record field> (either side) then refuse.
    // A record field may be read into a variable first: owner = doc.get("ownerUid").
    const recordVars = new Set<string>();
    for (const s of walkStmts(fn.def.body))
      if (s.k === "Assign" && [...walkExprs(s.value)].some((x) => recordField(x))) for (const t of s.targets) for (const n of boundNames(t)) recordVars.add(n);
    // "allow on match, refuse at the end": if owner == uid: return ... raise
    const laterRaise = (line: number) => [...walkStmts(fn.def.body)].some((x) => x.k === "Raise" && x.line > line);
    for (const s of walkStmts(fn.def.body)) {
      if (s.k !== "If") continue;
      const cmps = [...walkExprs(s.test)].filter((e): e is Extract<Expr, { k: "Cmp" }> => e.k === "Cmp");
      const allowsThenRefuses = s.body.some((x) => x.k === "Return") && laterRaise(s.line);
      for (const c of cmps) {
        const equal = c.ops.every((o) => o === "==" || o === "in" || o === "is");
        const refuses = (!equal && (isRefusal(s.body) || (s.orelse.length > 0 && isRefusal(s.orelse))))
          || (equal && (allowsThenRefuses || (s.orelse.length > 0 && isRefusal(s.orelse))))
          || (!equal && allowsThenRefuses === false && isRefusal(s.body));
        const sides = [c.left, ...c.rights];
        const hasIdentity = sides.some((x) => mentions(x, identityNames) || /\b(?:current_user|user|caller|identity)\.(?:uid|id|account_?id|accountId|org_?id)\b/.test(exprText(x)));
        // the record side: an owner-like field, a value read from a record, or the requested id itself
        // (if region_id not in allowed_regions_of(user): raise)
        const paramNames = new Set(fn.params.filter((_, i) => !identity.has(i)).map((p) => p.name));
        const hasRecord = sides.some((x) => recordField(x) || mentions(x, recordVars) || (mentions(x, paramNames) && !mentions(x, identityNames)));
        if (hasIdentity && hasRecord && refuses) {
          sum.checksAnyOwner = true;
          fn.params.forEach((p, i) => { if (sides.some((x) => mentions(x, taintedNames(fn, new Set([i])))) && !identity.has(i)) sum.checksOwner.add(i); });
        }
      }
    }
    // a query narrowed to the caller: .filter(Model.owner_id == user.id) / .filter_by(user=current_user) / .where(...)
    if (identityNames.size) for (const e of walkExprs(fn.def.body))
      if (e.k === "Call" && e.func.k === "Attr" && /^(?:filter|filter_by|where|get_object_or_404|get_or_404|in_)$/.test(e.func.attr)
          && [...e.args, ...e.kw.map((k) => k.value)].some((a) => mentions(a, identityNames) || /\b(?:current_user|request\.user|self\.request\.user|user)\.(?:id|pk|uid|account_id|org_id|organization_id|tenant_id|company_id)\b/.test(exprText(a)))) sum.checksAnyOwner = true;
    // a callee that proves the check counts too
    for (const e of walkExprs(fn.def.body)) {
      if (e.k !== "Call") continue;
      const callee = resolve(fn, fn.path, e);
      if (!callee) continue;
      const cs = summaries.get(callee.id)!;
      if (cs.checksAnyOwner && e.args.concat(e.kw.map((k) => k.value)).some((a) => mentions(a, identityNames) || /user|identity|caller/i.test(exprText(a)))) sum.checksAnyOwner = true;
      if (cs.writesState) sum.writesState = true;
    }
    // data access: collections written / queried, with field names
    sum.writes = []; sum.queries = [];
    for (const e of walkExprs(fn.def.body)) {
      if (e.k !== "Call" || e.func.k !== "Attr") continue;
      const method = e.func.attr;
      const coll = collectionOf(fn.path, e.func.value);
      if (["set", "update", "add", "create"].includes(method)) {
        sum.writesState = true;
        if (coll) sum.writes.push({ collection: coll, fields: dictKeys(e.args[0]), line: e.line });
      }
      if (["delete", "insert_one", "update_one", "update_many", "delete_one", "delete_many", "commit"].includes(method)) sum.writesState = true;
      if (method === "where" && coll) {
        const field = constOf(fn.path, e.args[0]) ?? (e.kw.find((k) => k.name === "field_path") ? constOf(fn.path, e.kw.find((k) => k.name === "field_path")!.value) : null);
        if (field) sum.queries.push({ collection: coll, field, line: e.line });
      }
    }
    // state-changing operations by name, called directly or handed to a runner: run_sync(service.apply_callback, ev)
    for (const e of walkExprs(fn.def.body))
      if (e.k === "Attr" && /^(?:apply|grant|activate|deactivate|revoke|upgrade|downgrade|set_plan|assign_role|delete_user|nuke)\w*$/.test(e.attr)) sum.writesState = true;
  }
  function addSink(sum: Summary, i: number, kind: SinkKind) {
    const set = sum.sinks.get(i) ?? new Set<SinkKind>();
    set.add(kind);
    sum.sinks.set(i, set);
  }
  /** The collection a chain like db.collection("x").document(id).collection("y") ends in. */
  function collectionOf(path: string, e: Expr): string | null {
    let cur: Expr | null = e;
    while (cur) {
      if (cur.k === "Call" && cur.func.k === "Attr" && cur.func.attr === "collection") return constOf(path, cur.args[0]);
      if (cur.k === "Call" && cur.func.k === "Attr") { cur = cur.func.value; continue; }
      if (cur.k === "Attr") { cur = cur.value; continue; }
      return null;
    }
    return null;
  }
  return { modules, fns, byPath, summaries, resolve, constOf, unparsed, unparsedAt, unparsedFiles };
}

/** A compact source-like text of an expression (names and attributes only), for patterns. */
export function exprText(e: Expr | null | undefined): string {
  if (!e) return "";
  switch (e.k) {
    case "Name": return e.id;
    case "Attr": return `${exprText(e.value)}.${e.attr}`;
    case "Call": return `${exprText(e.func)}(${e.args.map(exprText).join(",")})`;
    case "Sub": return `${exprText(e.value)}[${exprText(e.slice)}]`;
    case "Const": return typeof e.value === "string" ? JSON.stringify(e.value) : String(e.value);
    default: return e.k;
  }
}

/** A field of a loaded record: x.owner_id, x["ownerUid"], x.get("accountId"), x.to_dict().get("uid"). */
export function recordField(e: Expr): boolean {
  if (e.k === "Attr") return RECORD_FIELD.test(e.attr) && e.value.k !== "Name" || (RECORD_FIELD.test(e.attr) && e.value.k === "Name" && !IDENTITY_PARAM.test(e.value.id));
  if (e.k === "Sub" && e.slice.k === "Const" && typeof e.slice.value === "string") return RECORD_FIELD.test(e.slice.value);
  if (e.k === "Call" && e.func.k === "Attr" && e.func.attr === "get" && e.args[0]?.k === "Const" && typeof e.args[0].value === "string") return RECORD_FIELD.test(e.args[0].value);
  if (e.k === "Bool" || e.k === "Unary") return [...walkExprs(e)].some((x) => x !== e && recordField(x));
  return false;
}

function dictKeys(e: Expr | undefined): string[] {
  if (!e || e.k !== "Dict") return [];
  return e.keys.flatMap((k) => (k && k.k === "Const" && typeof k.value === "string" ? [k.value.split(".")[0]] : []));
}
