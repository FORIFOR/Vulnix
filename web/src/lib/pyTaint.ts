/**
 * Inter-procedural taint analysis on the pyAst tree and the pyGraph call graph.
 *
 * Request data (Flask, Django, FastAPI/Starlette, Tornado, aiohttp, http.server, GraphQL
 * resolvers, and route parameters) is followed through assignments, containers (literal
 * keys are tracked separately), string operations and calls. Calls to project functions use
 * per-function summaries: which parameter reaches which sink, and which parameters reach
 * the return value. Summaries are computed for every function and refined to a fixed point.
 *
 * A value passed to a call the analysis cannot see (a third-party function that is not a
 * known string or path helper) is not assumed to carry the data on: that keeps findings
 * precise, and it means "no finding" is never "safe".
 */
import { dotted, walkExprs, type Expr, type Stmt } from "./pyAst";
import type { Fn, Graph } from "./pyGraph";

export type TaintKind = "sql" | "command" | "argument" | "code" | "template" | "xss" | "path" | "ssrf" | "deserialize" | "redirect"
  | "xxe" | "nosql" | "ldap" | "xpath" | "trust";
export const TAINT_KINDS: TaintKind[] = ["sql", "command", "argument", "code", "template", "xss", "path", "ssrf", "deserialize", "redirect", "xxe", "nosql", "ldap", "xpath", "trust"];
/** path/line: where the data reaches the dangerous call. entry: where request data entered (when different). */
export type TaintFinding = { kind: TaintKind; path: string; line: number; func: string; sink: string; via: string[]; entry?: { path: string; line: number; func: string } };

/** origin ("S" = request data, "p3" = the function's 4th parameter) -> kinds still dangerous */
type Taint = Map<string, Set<TaintKind>>;
type Summary = { ret: Map<number, Set<TaintKind>>; sinks: Map<number, Map<TaintKind, { sink: string; line: number; path: string; via: string[]; func: string }>> };

const ALL = () => new Set<TaintKind>(TAINT_KINDS);
const REQUEST_ATTR = /^(?:args|form|values|json|files|cookies|headers|data|GET|POST|COOKIES|META|FILES|body|query_params|path_params|query|match_info|url|full_path|query_string|environ|stream|params|content|raw_post_data|arguments|body_arguments|query_arguments|uri|path|get_json|get_data|post|text|read|view_args|remote_addr|referrer)$/;
const TORNADO_GETTER = /^(?:get_argument|get_arguments|get_body_argument|get_body_arguments|get_query_argument|get_query_arguments|get_cookie|get_secure_cookie)$/;
// functions that hand back their input transformed but not checked
const PASS_FUNCS = /^(?:str|bytes|repr|format|list|tuple|set|frozenset|dict|sorted|reversed|Path|PurePath|PosixPath|PurePosixPath|open_text|join|normpath|normcase|abspath|realpath|relpath|dirname|expanduser|expandvars|fspath|unquote|unquote_plus|urljoin|b64decode|b64encode|urlsafe_b64decode|loads|dumps|decode|encode|getattr|next|iter|map|filter|zip|enumerate|max|min|lstrip|rstrip|strip|parse_qs|parse_qsl|urlparse|urlsplit|urlunparse|copy|deepcopy|textwrap\.\w+|dedent|finditer|findall|search|match|fullmatch|sub|subn|split)$/;
const PASS_METHODS = /^(?:group|groups|groupdict|get|getlist|get_all|pop|setdefault|items|values|keys|copy|strip|lstrip|rstrip|lower|upper|title|capitalize|casefold|swapcase|replace|format|format_map|decode|encode|split|rsplit|splitlines|partition|rpartition|join|joinpath|zfill|center|ljust|rjust|expandtabs|translate|removeprefix|removesuffix|read|readline|readlines|getvalue|to_dict|dict|model_dump|json|resolve|absolute|with_name|with_suffix|as_posix|cleaned_data|__getitem__|first|one|scalar)$/;
// clear every kind
const CONVERT = /^(?:int|float|bool|len|abs|round|hash|id|ord|UUID|uuid\.UUID|uuid4|Decimal|datetime\.\w+|date\.\w+|isdigit|isnumeric|isalnum|isalpha|startswith|endswith|count|index|find|rfind|isinstance|callable|hasattr)$/;
const SANITIZE: [RegExp, TaintKind[]][] = [
  [/(?:^|\.)(?:escape|escape_html|html_escape|conditional_escape|xhtml_escape|clean|quoteattr|strip_tags)$/, ["xss", "template"]],
  [/(?:^|\.)(?:secure_filename|basename|safe_join|safe_path\w*|get_valid_filename)$/, ["path"]],
  [/(?:^|\.)(?:quote|shlex\.quote|pipes\.quote)$/, ["command", "argument"]],
  [/(?:^|\.)(?:escape_filter_chars|escape_rdn)$/, ["ldap"]],
  [/(?:^|\.)(?:url_has_allowed_host_and_scheme|is_safe_url|safe_redirect\w*)$/, ["redirect"]],
  [/(?:^|\.)(?:literal_eval|safe_load|safe_load_all)$/, ["code", "deserialize"]],
  [/(?:^|\.)(?:quote_plus|urlencode)$/, ["redirect", "ssrf", "command", "argument", "sql"]],
];

type Sink = { kind: TaintKind; name: RegExp; args: number[] | "all"; kw?: string[]; context?: "xxe"; requires?: (c: Extract<Expr, { k: "Call" }>) => boolean; unless?: (c: Extract<Expr, { k: "Call" }>) => boolean; receiver?: RegExp };
const kwIs = (c: Extract<Expr, { k: "Call" }>, name: string, re: RegExp) => c.kw.some((k) => k.name === name && re.test(exprStr(k.value)));
const SINKS: Sink[] = [
  { kind: "sql", name: /(?:^|\.)(?:execute|executemany|executescript|mogrify|raw|extra|exec_driver_sql)$/, args: [0] },
  { kind: "sql", name: /(?:^|\.)(?:text|RawSQL|literal_column)$/, args: [0] },
  { kind: "command", name: /^(?:os\.)?(?:system|popen|popen2|popen3|execl|execlp|execle|execv|execvp|execvpe|spawnl|spawnlp|spawnv|spawnvp)$|^commands\.get\w*$|^(?:asyncio\.)?create_subprocess_shell$|\.exec_command$|^pty\.spawn$/, args: [0] },
  { kind: "command", name: /^(?:subprocess\.)?(?:run|call|check_call|check_output|Popen|getoutput|getstatusoutput)$/, args: [0], requires: (c) => kwIs(c, "shell", /^True$/) || /getoutput|getstatusoutput/.test(dotted(c.func) ?? "") },
  { kind: "argument", name: /^(?:subprocess\.)?(?:run|call|check_call|check_output|Popen)$|^(?:asyncio\.)?create_subprocess_exec$/, args: "all", unless: (c) => kwIs(c, "shell", /^True$/) },
  { kind: "code", name: /^(?:eval|exec|execfile|compile|__import__)$|^importlib\.import_module$/, args: [0] },
  { kind: "template", name: /(?:^|\.)(?:render_template_string|from_string|Markup|mark_safe|SafeString|SafeText)$|^(?:jinja2\.|mako\.template\.|django\.template\.)?Template$/, args: [0] },
  { kind: "xss", name: /(?:^|\.)(?:make_response|HttpResponse|HTMLResponse|HttpResponseBadRequest|HttpResponseNotFound)$|^(?:self\.)?write$|^self\.finish$/, args: [0] },
  { kind: "xss", name: /^(?:flask\.)?Response$/, args: [0], unless: (c) => c.kw.some((k) => (k.name === "mimetype" || k.name === "content_type" || k.name === "media_type") && !/html/.test(exprStr(k.value))) },
  { kind: "path", name: /^(?:open|file|io\.open|codecs\.open|os\.open|send_file|FileResponse|FileWrapper|os\.remove|os\.unlink|os\.rmdir|os\.removedirs|os\.makedirs|os\.mkdir|os\.listdir|os\.scandir|os\.rename|os\.chmod|shutil\.\w+|aiofiles\.open|tarfile\.open|zipfile\.ZipFile|ZipFile|static_file)$/, args: [0] },
  { kind: "path", name: /\.(?:save)$/, args: [0], receiver: /./ },
  { kind: "path", name: /\.(?:write_text|write_bytes|read_text|read_bytes|unlink|rmdir|touch|iterdir|symlink_to)$/, args: "receiver" as unknown as number[] },
  { kind: "ssrf", name: /^(?:requests|httpx|urllib3|session|client)\.(?:get|post|put|patch|delete|head|options|request|stream)$|(?:^|\.)urlopen$|^urllib\.request\.Request$|^(?:urllib2|urllib)\.(?:urlopen|Request)$|^http\.client\.HTTPS?Connection$|^pycurl\.\w+$/, args: [0, 1] },
  { kind: "deserialize", name: /^(?:pickle|cPickle|_pickle|marshal|dill|shelve|jsonpickle|joblib)\.(?:loads?|decode|open)$|^(?:torch|numpy|np)\.load$/, args: [0] },
  { kind: "deserialize", name: /^(?:yaml\.)?(?:load|load_all|unsafe_load|full_load)$/, args: [0], requires: (c) => /yaml/.test(dotted(c.func) ?? ""), unless: (c) => c.kw.some((k) => /SafeLoader|CSafeLoader/.test(exprStr(k.value))) || c.args.slice(1).some((a) => /SafeLoader/.test(exprStr(a))) },
  { kind: "redirect", name: /(?:^|\.)(?:redirect|HttpResponseRedirect|HttpResponsePermanentRedirect|RedirectResponse|HTTPFound|HTTPSeeOther|HTTPMovedPermanently)$/, args: [0] },
  { kind: "xxe", name: /(?:^|\.)(?:etree\.)?(?:fromstring|XML|parse|iterparse|XMLID|fromstringlist)$|(?:^|\.)(?:parseString|make_parser)$|^xmltodict\.parse$/, args: [0],
    requires: (c) => !/^(?:json|ast|urllib|html|email|dateutil|date|defusedxml)\b/.test(dotted(c.func) ?? ""), context: "xxe" },
  { kind: "nosql", name: /\.(?:find|find_one|find_one_and_update|find_one_and_delete|update_one|update_many|delete_one|delete_many|aggregate|count_documents|distinct)$/, args: [0], receiver: /(?:db|coll|collection|mongo|users|col)\w*/i },
  { kind: "ldap", name: /\.(?:search_s|search_st|search_ext_s|search)$/, args: [1, 2], receiver: /ldap|conn|connection|directory/i },
  { kind: "xpath", name: /(?:^|\.)(?:xpath|XPath|evaluate|select)$/, args: [0], receiver: /tree|root|doc|etree|xml|elementpath|dom/i },
];

/** The function turns on external entities / DTD loading: setFeature(feature_external_ges, True),
 * XMLParser(resolve_entities=True | load_dtd=True | no_network=False), or xmltodict with entities. */
const xxeMemo = new WeakMap<Fn, boolean>();
function xxeEnabled(fn: Fn): boolean {
  if (xxeMemo.has(fn)) return xxeMemo.get(fn)!;
  let on = false;
  for (const e of walkExprs(fn.def.body)) {
    if (e.k !== "Call") continue;
    if (e.func.k === "Attr" && e.func.attr === "setFeature" && /external_(?:ges|pes)|feature_external/.test(exprStr(e.args[0])) && e.args[1]?.k === "Const" && e.args[1].value === true) on = true;
    if (e.kw.some((k) => (k.name === "resolve_entities" || k.name === "load_dtd") && k.value.k === "Const" && k.value.value === true)) on = true;
    if (e.kw.some((k) => k.name === "no_network" && k.value.k === "Const" && k.value.value === false)) on = true;
  }
  xxeMemo.set(fn, on);
  return on;
}

const SHELL = /^(?:\/(?:usr\/)?bin\/)?(?:ba|z|da)?sh$|^cmd(?:\.exe)?$|^powershell(?:\.exe)?$|^-c$|^\/c$/i;
function shellList(arg: Expr | undefined, c: Ctx): boolean {
  if (!arg) return false;
  if (arg.k === "Seq") return arg.elts.some((x) => x.k === "Const" && SHELL.test(String(x.value)));
  if (arg.k !== "Name") return false;
  for (const e of walkExprs(c.fn.def.body))
    if (e.k === "Call" && e.func.k === "Attr" && /^(?:append|extend|insert)$/.test(e.func.attr) && dotted(e.func.value) === arg.id
        && [...walkExprs(e.args)].some((x) => x.k === "Const" && SHELL.test(String(x.value)))) return true;
  return false;
}

function leftmost(e: Expr): Expr { return e.k === "Bin" && e.op === "+" ? leftmost(e.left) : e; }
function fixedHost(first: Expr, whole: Expr): boolean {
  if (first.k === "Const" && typeof first.value === "string") return /^(?:https?:\/\/[^/{}\s]+\/|\/(?!\/))/.test(first.value);
  if (whole.k === "FStr") {
    // f-strings keep literal text in .text; the first part is a constant module name like API_BASE
    if (/^(?:https?:\/\/[^/{}\s]+\/|\/(?!\/))/.test(whole.text)) return true;
    return (first.k === "Name" && /^[A-Z][A-Z0-9_]{2,}$/.test(first.id) || first.k === "Attr" && /^[A-Z][A-Z0-9_]{2,}$/.test(first.attr)) && whole.text.startsWith("{");
  }
  return (first.k === "Name" && /^[A-Z][A-Z0-9_]{2,}$/.test(first.id)) || (first.k === "Attr" && /^[A-Z][A-Z0-9_]{2,}$/.test(first.attr));
}

const exprStr = (e: Expr | null | undefined): string => (e ? (dotted(e) ?? (e.k === "Const" ? String(e.value) : e.k)) : "");

function isSource(e: Expr, fnCtx: Ctx): boolean {
  if (e.k === "Attr") {
    const base = dotted(e.value) ?? "";
    if (/^(?:request|req|self\.request|flask\.request|bottle\.request)$/.test(base) && REQUEST_ATTR.test(e.attr)) return true;
    if (fnCtx.httpServer && base === "self" && /^(?:path|headers|rfile|requestline)$/.test(e.attr)) return true;
  }
  if (e.k === "Call" && e.func.k === "Attr") {
    if (TORNADO_GETTER.test(e.func.attr) && /^self$/.test(dotted(e.func.value) ?? "")) return true;
    if (/^(?:request|req|self\.request)$/.test(dotted(e.func.value) ?? "") && /^(?:get_json|get_data|json|text|post|form|read|body|content)$/.test(e.func.attr)) return true;
  }
  return false;
}

type Ctx = { fn: Fn; httpServer: boolean; env: Map<string, Taint>; ret: Taint; out: TaintFinding[]; summary: Summary; g: Graph; summaries: Map<string, Summary>; changed: { v: boolean };
  consts: Map<string, string | number | boolean>; parsed: Map<string, string>; flaskRoute: boolean };

/** Value of an expression made only of literals and local constants, or undefined. */
function constValue(e: Expr | null | undefined, c: Ctx): string | number | boolean | undefined {
  if (!e) return undefined;
  switch (e.k) {
    case "Const": return typeof e.value === "string" || typeof e.value === "number" || typeof e.value === "boolean" ? e.value : undefined;
    case "Name": return c.consts.get(e.id);
    case "Unary": { const v = constValue(e.operand, c); if (v === undefined) return undefined; return e.op === "not" ? !v : e.op === "-" && typeof v === "number" ? -v : undefined; }
    case "Bin": {
      const a = constValue(e.left, c), b = constValue(e.right, c);
      if (a === undefined || b === undefined) return undefined;
      if (typeof a === "number" && typeof b === "number") return e.op === "+" ? a + b : e.op === "-" ? a - b : e.op === "*" ? a * b : e.op === "//" ? Math.floor(a / b) : e.op === "%" ? a % b : e.op === "/" ? a / b : undefined;
      if (typeof a === "string" && typeof b === "string" && e.op === "+") return a.length + b.length > 2000 ? undefined : a + b;
      return undefined;
    }
    case "Sub": {
      const v = constValue(e.value, c), i = constValue(e.slice, c);
      if (typeof v === "string" && typeof i === "number") return v.at(i);
      return undefined;
    }
    case "Cmp": {
      let left = constValue(e.left, c);
      if (left === undefined) return undefined;
      for (let i = 0; i < e.ops.length; i++) {
        const right = constValue(e.rights[i], c);
        if (right === undefined) return undefined;
        const op = e.ops[i];
        const ok = op === "==" ? left === right : op === "!=" ? left !== right : op === "<" ? left < right : op === ">" ? left > right : op === "<=" ? left <= right : op === ">=" ? left >= right
          : op === "in" ? typeof right === "string" && String(right).includes(String(left)) : op === "not in" ? typeof right === "string" && !String(right).includes(String(left)) : undefined;
        if (ok === undefined || !ok) return ok === undefined ? undefined : false;
        left = right;
      }
      return true;
    }
    case "Bool": {
      const vs = e.values.map((x) => constValue(x, c));
      if (e.op === "and") { for (const v of vs) { if (v === undefined) return undefined; if (!v) return false; } return true; }
      for (const v of vs) { if (v === undefined) return undefined; if (v) return true; } return false;
    }
    default: return undefined;
  }
}

const union = (a: Taint, b: Taint | undefined): Taint => {
  if (!b) return a;
  for (const [o, ks] of b) { const s = a.get(o) ?? new Set<TaintKind>(); for (const k of ks) s.add(k); if (s.size) a.set(o, s); }
  return a;
};
const minus = (t: Taint, kinds: TaintKind[] | "all"): Taint => {
  const out: Taint = new Map();
  if (kinds === "all") return out;
  for (const [o, ks] of t) { const s = new Set([...ks].filter((k) => !kinds.includes(k))); if (s.size) out.set(o, s); }
  return out;
};
const restrict = (t: Taint, kinds: Set<TaintKind>): Taint => {
  const out: Taint = new Map();
  for (const [o, ks] of t) { const s = new Set([...ks].filter((k) => kinds.has(k))); if (s.size) out.set(o, s); }
  return out;
};

function evalExpr(e: Expr | null | undefined, c: Ctx): Taint {
  const t: Taint = new Map();
  if (!e) return t;
  if (isSource(e, c)) { t.set("S", ALL()); return t; }
  switch (e.k) {
    case "Name": return union(t, c.env.get(e.id));
    case "Const": return t;
    case "Attr": {
      // obj.field: the whole object, or the field stored on it
      const name = dotted(e);
      if (name && c.env.has(name)) return union(t, c.env.get(name));
      return evalExpr(e.value, c);
    }
    case "Sub": {
      const base = dotted(e.value);
      if (base && e.slice.k === "Const" && c.env.has(`${base}[${String(e.slice.value)}]`)) return union(t, c.env.get(`${base}[${String(e.slice.value)}]`));
      if (base && e.slice.k === "Const" && !c.env.has(base) && [...c.env.keys()].some((k) => k.startsWith(`${base}[`))) return t;
      return evalExpr(e.value, c);
    }
    case "Call": return evalCall(e, c);
    case "Await": return evalExpr(e.value, c);
    case "Lambda": return t;
    case "Cmp": return t;
    case "IfExp": {
      const v = constValue(e.test, c);
      if (v !== undefined) return evalExpr(v ? e.body : e.orelse, c);
      return union(evalExpr(e.body, c), evalExpr(e.orelse, c));
    }
    default: {
      for (const x of children(e)) union(t, evalExpr(x, c));
      // "https://fixed.host/..." + x, f"{API_BASE}/{x}", "/local/" + x: the destination's host is fixed
      const first = e.k === "FStr" ? e.parts[0] : e.k === "Bin" && e.op === "+" ? leftmost(e) : undefined;
      if (first && fixedHost(first, e)) return minus(t, ["ssrf", "redirect"]);
      return t;
    }
  }
}

function children(e: Expr): Expr[] {
  const out: Expr[] = [];
  if (e.k === "Comp") { out.push(e.elt); if (e.value) out.push(e.value); for (const g of e.gens) { out.push(g.iter); } return out; }
  const r = e as unknown as Record<string, unknown>;
  for (const v of Object.values(r)) {
    if (v && typeof v === "object" && "k" in (v as object) && typeof (v as { k: unknown }).k === "string" && "line" in (v as object)) out.push(v as Expr);
    else if (Array.isArray(v)) for (const x of v) {
      if (x && typeof x === "object" && "k" in x && "line" in x) out.push(x as Expr);
      else if (x && typeof x === "object" && "value" in x && (x as { value: unknown }).value && typeof (x as { value: { k?: unknown } }).value === "object") out.push((x as { value: Expr }).value);
    }
  }
  return out.filter((x) => x && typeof (x as { k?: unknown }).k === "string" && !["Def", "Class"].includes((x as { k: string }).k));
}

function report(c: Ctx, kind: TaintKind, line: number, sink: string, origin: string, via: string[], path = c.fn.path, sinkLine?: number, sinkFunc?: string) {
  if (origin === "S") {
    // reported where the data reaches the sink; the entry point is kept for the explanation
    const at = sinkLine !== undefined ? { path, line: sinkLine, func: sinkFunc ?? c.fn.name } : { path: c.fn.path, line, func: c.fn.name };
    if (!c.out.some((f) => f.kind === kind && f.line === at.line && f.path === at.path))
      c.out.push({ kind, path: at.path, line: at.line, func: at.func, sink, via, ...(sinkLine !== undefined ? { entry: { path: c.fn.path, line, func: c.fn.name } } : {}) });
    return;
  }
  const idx = Number(origin.slice(1));
  const m = c.summary.sinks.get(idx) ?? new Map();
  if (!m.has(kind)) { m.set(kind, { sink, line: sinkLine ?? line, path, via, func: sinkFunc ?? c.fn.name }); c.summary.sinks.set(idx, m); c.changed.v = true; }
}

/** `import os as _os` / `from subprocess import call` / `from os import system as run`: the real dotted name */
const aliasMemo = new WeakMap<Fn, Map<string, string>>();
function aliases(c: Ctx): Map<string, string> {
  let m = aliasMemo.get(c.fn);
  if (m) return m;
  m = new Map();
  const mod = c.g.modules.get(c.fn.module);
  const stmts = [...(mod ? walkStmtsShallow(mod.ast.body) : []), ...walkStmtsShallow(c.fn.def.body)];
  for (const s of stmts) {
    if (s.k === "Import") for (const n of s.names) if (n.as) m.set(n.as, n.name);
    if (s.k === "From" && !s.level && s.module) for (const n of s.names) m.set(n.as ?? n.name, `${s.module}.${n.name}`);
  }
  aliasMemo.set(c.fn, m);
  return m;
}
function walkStmtsShallow(body: Stmt[]): Stmt[] {
  const out: Stmt[] = [];
  const visit = (b: Stmt[]) => { for (const s of b) { out.push(s); if (s.k === "If" || s.k === "Try" || s.k === "With") { visit(s.body); if (s.k === "If") visit(s.orelse); if (s.k === "Try") { s.handlers.forEach((h) => visit(h.body)); visit(s.orelse); visit(s.finalbody); } } } };
  visit(body);
  return out;
}
const STD = /^(?:os|subprocess|pickle|cPickle|marshal|yaml|jinja2|flask|django|requests|httpx|urllib|urllib2|urllib3|lxml|xml|sqlite3|shlex|hashlib|random|codecs|io|shutil|tarfile|zipfile|ldap|ldap3|asyncio|commands|pty|dill|shelve|jsonpickle|mako|markupsafe|werkzeug|http|json|base64|tempfile)\b/;
function realName(e: Expr, c: Ctx): string | null {
  const d = dotted(e);
  if (!d) return null;
  const [head, ...rest] = d.split(".");
  const full = aliases(c).get(head);
  if (!full || !STD.test(full)) return d;
  // keep the short form for names matched without a module (Template, redirect, ...) and add the module
  return [full, ...rest].join(".");
}

function evalCall(e: Extract<Expr, { k: "Call" }>, c: Ctx): Taint {
  const name = realName(e.func, c) ?? (e.func.k === "Attr" ? `?.${e.func.attr}` : "");
  const short = e.func.k === "Attr" ? e.func.attr : e.func.k === "Name" ? e.func.id : "";
  // the receiver is always evaluated: a sink can sit inside it (Template(x).render())
  const recvT = e.func.k === "Attr" ? evalExpr(e.func.value, c) : new Map() as Taint;
  // a literal argument list: each element evaluated once (the argument sink needs them one by one)
  const listElts = e.args[0]?.k === "Seq" ? e.args[0].elts.map((x) => evalExpr(x, c)) : null;
  const argT = e.args.map((a, i) => (i === 0 && listElts ? listElts.reduce((acc, t) => union(acc, t), new Map() as Taint) : evalExpr(a.k === "Star" ? a.value : a, c)));
  const kwT = e.kw.map((k) => evalExpr(k.value, c));
  // sinks
  for (const s of SINKS) {
    if (!s.name.test(name) && !(name.startsWith("?.") && s.name.test(short))) continue;
    if (s.receiver && !(e.func.k === "Attr" && s.receiver.test([...walkExprs(e.func.value)].map((x) => x.k === "Name" ? x.id : x.k === "Attr" ? x.attr : "").join(" ")))) continue;
    if (s.requires && !s.requires(e)) continue;
    if (s.unless && s.unless(e)) continue;
    if (s.context === "xxe" && !xxeEnabled(c.fn)) continue;
    const onReceiver = (s.args as unknown) === "receiver";
    const idxs = s.args === "all" ? argT.map((_, i) => i) : onReceiver ? [] : s.args;
    const hits: Taint = new Map();
    for (const i of idxs) union(hits, argT[i]);
    if (onReceiver) union(hits, recvT);
    if (s.args === "all") for (const t of kwT) union(hits, t);
    // a list of arguments: only elements after the program name are the attacker's
    if (s.kind === "argument" && listElts) { hits.clear(); for (const t of listElts.slice(1)) union(hits, t); }
    // ["sh", "-c", cmd] (literal or built with append): the list runs a shell, so it is command injection
    const shell = s.kind === "argument" && shellList(e.args[0], c);
    for (const [o, ks] of hits) if (ks.has(s.kind)) report(c, shell ? "command" : s.kind, e.line, name.replace(/^\?\./, ""), o, []);
  }
  // project function: apply its summary
  const callee = c.g.resolve(c.fn, c.fn.path, e);
  if (callee && callee.id !== c.fn.id) {
    const sum = c.summaries.get(callee.id);
    const off = callee.cls && (callee.params[0]?.name === "self" || callee.params[0]?.name === "cls") && e.func.k === "Attr" ? 1 : 0;
    const result: Taint = new Map();
    const pairs: [number, Taint][] = argT.map((t, j) => [j + off, t]);
    e.kw.forEach((k, j) => { const idx = callee.params.findIndex((p) => p.name === k.name); if (idx >= 0) pairs.push([idx, kwT[j]]); });
    for (const [idx, t] of pairs) {
      if (!sum) continue;
      const retKinds = sum.ret.get(idx);
      if (retKinds) union(result, restrict(t, retKinds));
      const sinks = sum.sinks.get(idx);
      if (sinks) for (const [o, ks] of t) for (const [kind, info] of sinks) if (ks.has(kind)) report(c, kind, e.line, info.sink, o, [callee.name, ...info.via], info.path, info.line, info.func);
    }
    // a helper that returns request data itself (def param(): return request.args["x"])
    const fromRequest = sum?.ret.get(-1);
    if (fromRequest) union(result, new Map([["S", new Set(fromRequest)]]));
    // a method on a tainted object (self.data) returns tainted data
    if (e.func.k === "Attr" && !sum) union(result, recvT);
    return result;
  }
  // known helpers
  for (const [re, kinds] of SANITIZE) if (re.test(name) || re.test(short)) {
    const all: Taint = new Map(); argT.forEach((t) => union(all, t)); kwT.forEach((t) => union(all, t));
    if (e.func.k === "Attr" && !/^(?:html|markupsafe|bleach|cgi|shlex|pipes|os\.path|werkzeug\.utils|urllib\.parse|ast|yaml|django\.utils\.html|xml\.sax\.saxutils)$/.test(dotted(e.func.value) ?? "")) union(all, recvT);
    return minus(all, kinds);
  }
  if (CONVERT.test(short) || CONVERT.test(name)) return new Map();
  const out: Taint = new Map();
  if (PASS_FUNCS.test(short) || PASS_FUNCS.test(name) || /^os\.path\.\w+$|^posixpath\.\w+$|^"".join$|^urllib\.parse\.\w+$|^base64\.\w+$|^json\.loads$|^codecs\.decode$/.test(name)) {
    argT.forEach((t) => union(out, t)); kwT.forEach((t) => union(out, t));
  }
  // methods on a tainted receiver pass the data on (x.strip(), body.get("a"), conf.get(...))
  if (e.func.k === "Attr" && (PASS_METHODS.test(e.func.attr) || !callee)) {
    const recv = e.func.value;
    const base = dotted(recv);
    // dict.get("key") / conf.get("section", "key"): the literal key's own taint when tracked
    if (base && /^(?:get|pop|getlist)$/.test(e.func.attr)) {
      const key = e.args.length >= 2 && e.args[0].k === "Const" && e.args[1].k === "Const" && c.env.has(`${base}[${String(e.args[1].value)}]`) ? String(e.args[1].value)
        : e.args[0]?.k === "Const" ? String(e.args[0].value) : null;
      if (key !== null && c.env.has(`${base}[${key}]`)) { union(out, c.env.get(`${base}[${key}]`)); if (e.args[1] && e.args[0].k === "Const" && !c.env.has(`${base}[${String(e.args[1]?.k === "Const" ? e.args[1].value : "")}]`)) union(out, argT[1]); return out; }
      if (key !== null && !c.env.has(base) && [...c.env.keys()].some((k) => k.startsWith(`${base}[`))) return union(out, argT[1]);
    }
    if (PASS_METHODS.test(e.func.attr)) { union(out, recvT); if (/^(?:join|format|format_map|replace|get|joinpath)$/.test(e.func.attr)) argT.forEach((t) => union(out, t)), kwT.forEach((t) => union(out, t)); }
  }
  return out;
}

/** Bind a value to an assignment target. `strong` replaces the old taint (straight-line code). */
function bind(target: Expr, value: Taint, c: Ctx, strong: boolean, valueExpr?: Expr) {
  const set = (key: string, t: Taint) => {
    if (strong || !c.env.has(key)) { if (t.size) c.env.set(key, new Map(t)); else c.env.delete(key); }
    else union(c.env.get(key)!, t);
  };
  if (target.k === "Name") {
    // a dict literal with literal keys keeps each key's taint; only values without a literal key taint the whole
    if (valueExpr?.k === "Dict" && valueExpr.keys.some((k) => k?.k === "Const")) {
      const whole: Taint = new Map();
      valueExpr.keys.forEach((k, i) => {
        const t = evalExpr(valueExpr.values[i], c);
        if (k?.k === "Const") { if (strong || !c.env.has(`${target.id}[${String(k.value)}]`)) c.env.set(`${target.id}[${String(k.value)}]`, new Map(t)); else union(c.env.get(`${target.id}[${String(k.value)}]`)!, t); }
        else union(whole, t);
      });
      set(target.id, whole);
      return;
    }
    set(target.id, value);
    return;
  }
  if (target.k === "Seq") {
    const elts = target.elts;
    if (valueExpr?.k === "Seq" && valueExpr.elts.length === elts.length) elts.forEach((t, i) => bind(t, evalExpr(valueExpr.elts[i], c), c, strong, valueExpr.elts[i]));
    else for (const t of elts) bind(t.k === "Star" ? t.value : t, value, c, strong);
    return;
  }
  if (target.k === "Sub") {
    const base = dotted(target.value);
    if (!base) return;
    if (target.slice.k === "Const") { set(`${base}[${String(target.slice.value)}]`, value); return; }
    const t = c.env.get(base) ?? new Map(); union(t, value); if (t.size) c.env.set(base, t);
    return;
  }
  if (target.k === "Attr") {
    const name = dotted(target);
    if (name) set(name, value);
    const base = dotted(target.value);
    if (base && value.size) { const t = c.env.get(base) ?? new Map(); union(t, value); c.env.set(base, t); }
  }
}

function runBody(body: Stmt[], c: Ctx, conditional: boolean) {
  for (const s of body) runStmt(s, c, conditional);
}

function runStmt(s: Stmt, c: Ctx, conditional: boolean) {
  switch (s.k) {
    case "Assign": {
      const v = evalExpr(s.value, c);
      for (const t of s.targets) if (t.k !== "Name") for (const x of walkExprs(t)) { if (x.k === "Name") c.consts.delete(x.id); }
      for (const t of s.targets) if (t.k === "Name") {
        const cv = constValue(s.value, c);
        if (cv !== undefined && !conditional && !s.op) c.consts.set(t.id, cv); else c.consts.delete(t.id);
        // u = urlparse(x): a later check on u.netloc / u.hostname validates x
        if (s.value.k === "Call" && /(?:^|\.)(?:urlparse|urlsplit)$/.test(dotted(s.value.func) ?? "") && s.value.args[0]?.k === "Name") c.parsed.set(t.id, s.value.args[0].id);
      }
      for (const t of s.targets) {
        if (s.op && s.op !== "=") continue;   // x += y adds to x (below)
        bind(t, v, c, !conditional, s.value);
        // Flask session / Django request.session stores request data: trust boundary
        if (t.k === "Sub" && /^(?:session|flask\.session|request\.session|self\.session|self\.request\.session)$/.test(dotted(t.value) ?? "")) {
          const kt = union(new Map(v), evalExpr(t.slice, c));   // the key chosen by the request counts too
          for (const [o, ks] of kt) if (ks.has("trust")) report(c, "trust", s.line, "session[...]", o, []);
        }
      }
      if (s.op && s.op !== "=") for (const t of s.targets) { const name = t.k === "Name" ? t.id : dotted(t); if (name) union(c.env.get(name) ?? (c.env.set(name, new Map()), c.env.get(name)!), v); }
      return;
    }
    case "Expr": {
      evalExpr(s.value, c);
      // conf.set("section", "key", value) / d.update(...) / list.append(value)
      const e = s.value;
      if (e.k === "Call" && e.func.k === "Attr") {
        const base = dotted(e.func.value);
        if (base) {
          if (e.func.attr === "set" && e.args.length === 3 && e.args[1].k === "Const") bind({ k: "Sub", value: e.func.value, slice: e.args[1], line: e.line } as Expr, evalExpr(e.args[2], c), c, true);
          else if (/^(?:append|extend|insert|add|update|appendleft|put|write|setdefault|__setitem__)$/.test(e.func.attr)) {
            const t: Taint = new Map(); for (const a of e.args) union(t, evalExpr(a, c)); for (const k of e.kw) union(t, evalExpr(k.value, c));
            if (t.size) { const old = c.env.get(base) ?? new Map(); union(old, t); c.env.set(base, old); }
          }
          if (e.func.attr === "__setitem__" || e.func.attr === "setdefault") {/* covered above */}
        }
      }
      return;
    }
    case "Return": {
      if (!s.value) return;
      const v = evalExpr(s.value, c);
      union(c.ret, v);
      // Flask sends a returned str as an HTML page
      if (c.flaskRoute && !(s.value.k === "Call" && /(?:^|\.)(?:jsonify|json\.dumps|redirect|send_file|send_from_directory|abort|make_response|Response|render_template|url_for|dumps)$/.test(dotted(s.value.func) ?? ""))
          && !(s.value.k === "Seq" || s.value.k === "Dict" || s.value.k === "Const"))
        for (const [o, ks] of v) if (ks.has("xss")) report(c, "xss", s.line, "return（Flask は文字列をHTMLとして返す）", o, []);
      return;
    }
    case "If": {
      evalExpr(s.test, c);
      const known = constValue(s.test, c);
      if (known !== undefined) { runBody(known ? s.body : s.orelse, c, conditional); return; }
      // guards that end the function for values outside an allowlist
      // the block ends the function (whatever it logs or builds first)
      const last = s.body[s.body.length - 1];
      const refuses = !!last && (last.k === "Return" || last.k === "Raise" || (last.k === "Expr" && last.value.k === "Call" && /abort|redirect/.test(dotted(last.value.func) ?? "")));
      if (refuses && s.test.k === "Cmp" && s.test.left.k === "Name" && s.test.ops[0] === "not in") {
        const t = c.env.get(s.test.left.id);
        if (t && !s.test.rights.some((r) => evalExpr(r, c).size)) c.env.set(s.test.left.id, minus(t, ["redirect", "ssrf", "path", "command", "argument", "sql", "code", "xss", "template", "ldap", "xpath", "nosql"]));
      }
      if (refuses && s.test.k === "Cmp" && s.test.ops[0] === "in" && s.test.left.k === "Const" && /\.\./.test(String(s.test.left.value)) && s.test.rights[0]?.k === "Name") {
        const t = c.env.get(s.test.rights[0].id); if (t) c.env.set(s.test.rights[0].id, minus(t, ["path"]));
      }
      if (refuses) {
        for (const x of walkExprs(s.test)) {
          if (x.k === "Call" && x.func.k === "Attr" && /^(?:is_relative_to|startswith)$/.test(x.func.attr) && x.func.value.k === "Name"
              && (x.func.attr === "is_relative_to" || /(?:real|abs|resolved|full|safe)|path/i.test(x.func.value.id))) {
            const t = c.env.get(x.func.value.id); if (t) c.env.set(x.func.value.id, minus(t, ["path"]));
          }
          if (x.k !== "Cmp") continue;
          // if u.netloc not in [...] / u.hostname != "...": return  -> the parsed URL's source is checked
          const sides = [x.left, ...x.rights];
          for (const side of sides) if (side.k === "Attr" && /^(?:netloc|hostname|host)$/.test(side.attr) && side.value.k === "Name") {
            const src = c.parsed.get(side.value.id) ?? side.value.id;
            const t = c.env.get(src); if (t) c.env.set(src, minus(t, ["redirect", "ssrf"]));
          }
          // containment after resolving: if base not in p.parents / not p.is_relative_to(base) / not real.startswith(base): refuse
          if (sides.some((side) => side.k === "Attr" && side.attr === "parents"))
            for (const side of sides) if (side.k === "Attr" && side.attr === "parents" && side.value.k === "Name") { const t = c.env.get(side.value.id); if (t) c.env.set(side.value.id, minus(t, ["path"])); }
          // if "'" in x: return  -> x cannot leave a quoted literal
          if (x.left.k === "Const" && /^\\?['"]$/.test(String(x.left.value)) && x.ops[0] === "in" && x.rights[0]?.k === "Name") {
            const t = c.env.get(x.rights[0].id); if (t) c.env.set(x.rights[0].id, minus(t, ["sql", "xpath", "ldap", "nosql"]));
          }
        }
      }
      runBody(s.body, c, true); runBody(s.orelse, c, true);
      return;
    }
    case "For": {
      const it = evalExpr(s.iter, c);
      bind(s.target, it, c, false);
      for (const x of walkExprs(s.target)) if (x.k === "Name") c.consts.delete(x.id);
      runBody(s.body, c, true); runBody(s.orelse, c, true);
      return;
    }
    case "While": { evalExpr(s.test, c); runBody(s.body, c, true); runBody(s.orelse, c, true); return; }
    case "With": {
      for (const it of s.items) { const v = evalExpr(it.expr, c); if (it.as) { bind(it.as, v, c, !conditional); for (const x of walkExprs(it.as)) if (x.k === "Name") c.consts.delete(x.id); } }
      runBody(s.body, c, conditional); return;
    }
    case "Try": {
      runBody(s.body, c, true);
      for (const h of s.handlers) runBody(h.body, c, true);
      runBody(s.orelse, c, true); runBody(s.finalbody, c, conditional);
      return;
    }
    case "Match": { evalExpr(s.subject, c); for (const cs of s.cases) runBody(cs, c, true); return; }
    case "Raise": case "Del": case "Pass": case "Break": case "Continue": case "Import": case "From": case "Global": case "Unparsed": case "Assert":
      if (s.k === "Assert") evalExpr(s.test, c);
      return;
    case "Def": case "Class": return;
    default: return;
  }
}

const ROUTE_DECORATOR = /(?:^|\.)(?:route|get|post|put|patch|delete|api_route|websocket|view|endpoint|api_view|action)$/;
function entryParams(fn: Fn, httpServer: boolean): Set<number> {
  const out = new Set<number>();
  const decos = fn.def.decorators.map((d) => dotted(d.k === "Call" ? d.func : d) ?? "");
  const isRoute = decos.some((d) => ROUTE_DECORATOR.test(d) && !/^(?:property|staticmethod|classmethod|pytest)/.test(d));
  const djangoView = fn.params[0]?.name === "request" || (fn.cls && fn.params[1]?.name === "request");
  const tornado = fn.cls && /^(?:get|post|put|patch|delete)$/.test(fn.name) && !httpServer;
  const resolver = /^(?:resolve_\w+|mutate)$/.test(fn.name);
  fn.params.forEach((p, i) => {
    if (/^(?:self|cls|request|req|info|root|parent|db|session|response|background_tasks|current_user|user)$/.test(p.name)) return;
    if (p.default && p.default.k === "Call" && /(?:Depends|Security)$/.test(dotted(p.default.func) ?? "")) return;
    if (p.annotation && /(?:Session|Request|Response|BackgroundTasks|WebSocket|AsyncSession)$/.test(dotted(p.annotation) ?? "")) return;
    if (isRoute || djangoView || tornado || resolver) out.add(i);
  });
  return out;
}

/** converged=false: the summaries were still changing when the pass limit was reached (results may be incomplete) */
export function analyzeTaint(g: Graph, opts: { maxPasses?: number } = {}): { findings: TaintFinding[]; converged: boolean } {
  const summaries = new Map<string, Summary>();
  for (const fn of g.fns.values()) summaries.set(fn.id, { ret: new Map(), sinks: new Map() });
  const httpServerClass = (fn: Fn) => {
    if (!fn.cls) return false;
    const mod = g.modules.get(fn.module);
    const cls = mod?.ast.body.find((s) => s.k === "Class" && s.name === fn.cls) as Extract<Stmt, { k: "Class" }> | undefined;
    return !!cls && cls.bases.some((b) => /BaseHTTPRequestHandler|SimpleHTTPRequestHandler|StreamRequestHandler|BaseRequestHandler/.test(dotted(b) ?? ""));
  };
  let findings: TaintFinding[] = [];
  const passes = opts.maxPasses ?? 10;
  let converged = false;
  for (let pass = 0; pass < passes; pass++) {
    const changed = { v: false };
    findings = [];
    for (const fn of g.fns.values()) {
      const httpServer = httpServerClass(fn);
      const env = new Map<string, Taint>();
      const entry = entryParams(fn, httpServer);
      fn.params.forEach((p, i) => {
        const t: Taint = new Map([[`p${i}`, ALL()]]);
        if (entry.has(i)) t.set("S", ALL());
        env.set(p.name, t);
      });
      const summary = summaries.get(fn.id)!;
      const c: Ctx = { fn, httpServer, env, ret: new Map(), out: findings, summary, g, summaries, changed, consts: new Map(), parsed: new Map(),
        flaskRoute: fn.def.decorators.some((d) => /(?:^|\.)route$/.test(dotted(d.k === "Call" ? d.func : d) ?? "")) };
      runBody(fn.def.body, c, false);
      // the return value: which parameters reach it, with which kinds left
      for (const [o, ks] of c.ret) {
        if (!o.startsWith("p")) continue;
        const idx = Number(o.slice(1));
        const old = summary.ret.get(idx) ?? new Set<TaintKind>();
        const before = old.size;
        for (const k of ks) old.add(k);
        if (old.size !== before) { summary.ret.set(idx, old); changed.v = true; }
      }
      // request data returned by a helper (def get_param(): return request.args["x"]) acts as a source for callers
      if (c.ret.has("S") && !summary.ret.has(-1)) { summary.ret.set(-1, c.ret.get("S")!); changed.v = true; }
    }
    if (!changed.v) { converged = true; break; }
  }
  return { findings, converged };
}

/** A helper that returns request data (summary.ret[-1]) makes its call a source; applied in evalCall via summaries. */
export const _internal = { evalExpr, SINKS };
