/**
 * A Python parser for analysis (layer 1 of the source engine), written for this
 * project so the browser needs no extra download and no code leaves the machine.
 *
 * It builds a syntax tree close to Python's own `ast` for the constructs analysis
 * needs: modules, functions (decorators, parameters, annotations, defaults), classes,
 * assignments, control flow, try / with, imports, and full expressions (calls,
 * attributes, subscripts, operators, comparisons, f-strings, comprehensions,
 * lambdas, await). It is error tolerant: a statement it cannot parse becomes an
 * `Unparsed` node and parsing continues with the next statement. It does not check
 * that the program is valid Python and does not evaluate anything.
 */

export type Pos = { line: number };
export type Expr =
  | ({ k: "Name"; id: string } & Pos)
  | ({ k: "Const"; value: string | number | boolean | null; kind: "str" | "bytes" | "num" | "bool" | "none" | "ellipsis" } & Pos)
  | ({ k: "FStr"; parts: Expr[]; text: string } & Pos)
  | ({ k: "Attr"; value: Expr; attr: string } & Pos)
  | ({ k: "Call"; func: Expr; args: Expr[]; kw: { name: string | null; value: Expr }[] } & Pos)
  | ({ k: "Sub"; value: Expr; slice: Expr } & Pos)
  | ({ k: "Bin"; op: string; left: Expr; right: Expr } & Pos)
  | ({ k: "Bool"; op: "and" | "or"; values: Expr[] } & Pos)
  | ({ k: "Cmp"; left: Expr; ops: string[]; rights: Expr[] } & Pos)
  | ({ k: "Unary"; op: string; operand: Expr } & Pos)
  | ({ k: "IfExp"; test: Expr; body: Expr; orelse: Expr } & Pos)
  | ({ k: "Lambda"; params: Param[]; body: Expr } & Pos)
  | ({ k: "Seq"; kind: "list" | "tuple" | "set"; elts: Expr[] } & Pos)
  | ({ k: "Dict"; keys: (Expr | null)[]; values: Expr[] } & Pos)
  | ({ k: "Comp"; kind: "list" | "set" | "dict" | "gen"; elt: Expr; value?: Expr; gens: { target: Expr; iter: Expr; ifs: Expr[] }[] } & Pos)
  | ({ k: "Await"; value: Expr } & Pos)
  | ({ k: "Yield"; value: Expr | null } & Pos)
  | ({ k: "Star"; value: Expr; double: boolean } & Pos)
  | ({ k: "Walrus"; target: Expr; value: Expr } & Pos)
  | ({ k: "Slice"; parts: (Expr | null)[] } & Pos);
export type Param = { name: string; annotation: Expr | null; default: Expr | null; kind: "pos" | "var" | "kwonly" | "kwvar" };
export type Stmt =
  | ({ k: "Def"; name: string; params: Param[]; returns: Expr | null; decorators: Expr[]; body: Stmt[]; async: boolean; end: number } & Pos)
  | ({ k: "Class"; name: string; bases: Expr[]; decorators: Expr[]; body: Stmt[]; end: number } & Pos)
  | ({ k: "Assign"; targets: Expr[]; value: Expr; op: string | null; annotation: Expr | null } & Pos)
  | ({ k: "Return"; value: Expr | null } & Pos)
  | ({ k: "Raise"; exc: Expr | null } & Pos)
  | ({ k: "If"; test: Expr; body: Stmt[]; orelse: Stmt[] } & Pos)
  | ({ k: "For"; target: Expr; iter: Expr; body: Stmt[]; orelse: Stmt[]; async: boolean } & Pos)
  | ({ k: "While"; test: Expr; body: Stmt[]; orelse: Stmt[] } & Pos)
  | ({ k: "Try"; body: Stmt[]; handlers: { type: Expr | null; name: string | null; body: Stmt[]; line: number }[]; orelse: Stmt[]; finalbody: Stmt[] } & Pos)
  | ({ k: "With"; items: { expr: Expr; as: Expr | null }[]; body: Stmt[]; async: boolean } & Pos)
  | ({ k: "Import"; names: { name: string; as: string | null }[] } & Pos)
  | ({ k: "From"; module: string; level: number; names: { name: string; as: string | null }[] } & Pos)
  | ({ k: "Expr"; value: Expr } & Pos)
  | ({ k: "Del" | "Global"; targets: Expr[] } & Pos)
  | ({ k: "Pass" | "Break" | "Continue" } & Pos)
  | ({ k: "Assert"; test: Expr; msg: Expr | null } & Pos)
  | ({ k: "Match"; subject: Expr; cases: Stmt[][] } & Pos)
  | ({ k: "Unparsed"; text: string } & Pos);
export type Module = { body: Stmt[]; errors: number };

// ---- tokenizer -------------------------------------------------------------------
type Tok = { t: "name" | "num" | "str" | "op" | "nl" | "indent" | "dedent" | "eof"; v: string; line: number; prefix?: string };

const OPS = ["**=", "//=", ">>=", "<<=", "...", "->", ":=", "**", "//", "<<", ">>", "<=", ">=", "==", "!=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "@=",
  "+", "-", "*", "/", "%", "@", "&", "|", "^", "~", "<", ">", "(", ")", "[", "]", "{", "}", ",", ":", ".", ";", "=", "!"];

export function tokenize(src: string): Tok[] {
  const out: Tok[] = [];
  const indents = [0];
  let i = 0, line = 1, depth = 0, atStart = true;
  const n = src.length;
  while (i < n) {
    if (atStart && depth === 0) {
      let width = 0, j = i;
      while (j < n && (src[j] === " " || src[j] === "\t" || src[j] === "\f")) { width += src[j] === "\t" ? 8 - (width % 8) : 1; j++; }
      if (j >= n || src[j] === "\n" || src[j] === "#" || (src[j] === "\r" && src[j + 1] === "\n")) {
        while (j < n && src[j] !== "\n") j++;
        i = j + 1; line++; continue;                    // blank or comment-only line
      }
      if (width > indents[indents.length - 1]) { indents.push(width); out.push({ t: "indent", v: "", line }); }
      while (width < indents[indents.length - 1]) { indents.pop(); out.push({ t: "dedent", v: "", line }); }
      i = j; atStart = false;
    }
    const c = src[i];
    if (c === "\n") {
      // recovery for an unclosed bracket: a new top-level definition starts a new statement
      if (depth > 0 && /^(?:def |class |async def |@|from \S+ import |import )/.test(src.slice(i + 1, i + 40))) depth = 0;
      if (depth === 0 && out.length && out[out.length - 1].t !== "nl") out.push({ t: "nl", v: "", line });
      line++; i++; atStart = depth === 0; continue;
    }
    if (c === " " || c === "\t" || c === "\r" || c === "\f") { i++; continue; }
    if (c === "#") { while (i < n && src[i] !== "\n") i++; continue; }
    if (c === "\\" && (src[i + 1] === "\n" || (src[i + 1] === "\r" && src[i + 2] === "\n"))) { i += src[i + 1] === "\r" ? 3 : 2; line++; continue; }
    // string, with an optional prefix (r, b, u, f and their combinations)
    const pm = /^([rRbBuUfF]{0,2})(['"])/.exec(src.slice(i, i + 3));
    if (pm && (pm[1] === "" || /^[rRbBuUfF]+$/.test(pm[1])) && (pm[1].length === 0 || !/\w/.test(src[i - 1] ?? ""))) {
      const prefix = pm[1].toLowerCase();
      const q = pm[2];
      let j = i + pm[1].length;
      const triple = src.startsWith(q.repeat(3), j);
      const close = triple ? q.repeat(3) : q;
      j += close.length;
      const startLine = line;
      let value = "";
      const isF = prefix.includes("f");
      let depth = 0;   // inside {...} of an f-string, quotes may repeat the outer quote (PEP 701)
      while (j < n && (depth > 0 || !src.startsWith(close, j))) {
        if (isF) {
          const ch = src[j];
          if (depth === 0 && ch === "{" && src[j + 1] === "{") { value += "{{"; j += 2; continue; }
          if (depth === 0 && ch === "}" && src[j + 1] === "}") { value += "}}"; j += 2; continue; }
          if (ch === "{") { depth++; value += ch; j++; continue; }
          if (ch === "}" && depth > 0) { depth--; value += ch; j++; continue; }
          if (depth > 0 && (ch === "'" || ch === '"')) {
            // a string inside the replacement field: copy it whole
            const iq = src.startsWith(ch.repeat(3), j) ? ch.repeat(3) : ch;
            let k = j + iq.length;
            while (k < n && !src.startsWith(iq, k)) { if (src[k] === "\\") k++; if (src[k] === "\n") { if (iq.length === 1) break; line++; } k++; }
            value += src.slice(j, k + iq.length); j = k + iq.length; continue;
          }
          if (depth > 0 && ch === "\n") { if (!triple) { /* unterminated */ } line++; value += ch; j++; continue; }
        }
        if (src[j] === "\\" && !prefix.includes("r")) { value += src[j] + (src[j + 1] ?? ""); if (src[j + 1] === "\n") line++; j += 2; continue; }
        if (src[j] === "\\" && prefix.includes("r")) { value += src[j] + (src[j + 1] ?? ""); if (src[j + 1] === "\n") line++; j += 2; continue; }
        if (src[j] === "\n") { if (!triple) break; line++; }
        value += src[j]; j++;
      }
      j += close.length;
      out.push({ t: "str", v: value, line: startLine, prefix });
      i = j; continue;
    }
    const id = /^[A-Za-z_\u0080-￿][\w\u0080-￿]*/.exec(src.slice(i, i + 200));
    if (id) { out.push({ t: "name", v: id[0], line }); i += id[0].length; continue; }
    const num = /^(?:0[xXoObB][\w_]+|\d[\d_]*(?:\.[\d_]*)?(?:[eE][+-]?\d+)?[jJ]?|\.\d[\d_]*(?:[eE][+-]?\d+)?)/.exec(src.slice(i, i + 80));
    if (num) { out.push({ t: "num", v: num[0], line }); i += num[0].length; continue; }
    const op = OPS.find((o) => src.startsWith(o, i));
    if (op) {
      if (op === "(" || op === "[" || op === "{") depth++;
      else if ((op === ")" || op === "]" || op === "}") && depth > 0) depth--;
      out.push({ t: "op", v: op, line }); i += op.length; continue;
    }
    i++;                                                  // anything else is skipped
  }
  if (out.length && out[out.length - 1].t !== "nl") out.push({ t: "nl", v: "", line });
  while (indents.length > 1) { indents.pop(); out.push({ t: "dedent", v: "", line }); }
  out.push({ t: "eof", v: "", line });
  return out;
}

// ---- parser ----------------------------------------------------------------------
class ParseError extends Error {}
const KEYWORDS = new Set(["if", "else", "elif", "for", "while", "in", "not", "and", "or", "is", "lambda", "return", "def", "class", "import", "from",
  "as", "with", "try", "except", "finally", "raise", "pass", "break", "continue", "del", "global", "nonlocal", "assert", "yield", "await", "async"]);

export function parsePython(src: string): Module {
  const toks = tokenize(src);
  let p = 0;
  let errors = 0;
  const peek = (o = 0) => toks[Math.min(p + o, toks.length - 1)];
  const at = (v: string, o = 0) => { const t = peek(o); return (t.t === "op" || t.t === "name") && t.v === v; };
  const eat = (v: string) => { if (at(v)) { p++; return true; } return false; };
  const expect = (v: string) => { if (!eat(v)) throw new ParseError(`expected ${v}`); };
  const name = () => { const t = peek(); if (t.t !== "name") throw new ParseError("name"); p++; return t.v; };
  const lineNo = () => peek().line;

  // expressions (precedence climbing)
  function test(): Expr {
    const line = lineNo();
    if (at("lambda")) {
      p++;
      const params = paramList(":", true);
      expect(":");
      return { k: "Lambda", params, body: test(), line };
    }
    const body = orTest();
    if (at("if") && !at("else", 1)) {
      const save = p; p++;
      try {
        const cond = orTest();
        if (eat("else")) return { k: "IfExp", test: cond, body, orelse: test(), line };
      } catch { /* not a conditional expression */ }
      p = save;
    }
    if (at(":=") && body.k === "Name") { p++; return { k: "Walrus", target: body, value: test(), line }; }
    return body;
  }
  function orTest(): Expr {
    const line = lineNo();
    const first = andTest();
    if (!at("or")) return first;
    const values = [first];
    while (eat("or")) values.push(andTest());
    return { k: "Bool", op: "or", values, line };
  }
  function andTest(): Expr {
    const line = lineNo();
    const first = notTest();
    if (!at("and")) return first;
    const values = [first];
    while (eat("and")) values.push(notTest());
    return { k: "Bool", op: "and", values, line };
  }
  function notTest(): Expr {
    const line = lineNo();
    if (eat("not")) return { k: "Unary", op: "not", operand: notTest(), line };
    return comparison();
  }
  const CMP = ["<", ">", "==", ">=", "<=", "!="];
  function comparison(): Expr {
    const line = lineNo();
    const left = binary(0);
    const ops: string[] = [], rights: Expr[] = [];
    for (;;) {
      if (CMP.some((o) => at(o))) ops.push(toks[p++].v);
      else if (at("in")) { p++; ops.push("in"); }
      else if (at("not") && at("in", 1)) { p += 2; ops.push("not in"); }
      else if (at("is")) { p++; ops.push(eat("not") ? "is not" : "is"); }
      else break;
      rights.push(binary(0));
    }
    return ops.length ? { k: "Cmp", left, ops, rights, line } : left;
  }
  const LEVELS = [["|"], ["^"], ["&"], ["<<", ">>"], ["+", "-"], ["*", "/", "//", "%", "@"]];
  function binary(level: number): Expr {
    if (level === LEVELS.length) return unary();
    const line = lineNo();
    let left = binary(level + 1);
    while (peek().t === "op" && LEVELS[level].includes(peek().v)) {
      const op = toks[p++].v;
      left = { k: "Bin", op, left, right: binary(level + 1), line };
    }
    return left;
  }
  function unary(): Expr {
    const line = lineNo();
    if (peek().t === "op" && ["-", "+", "~"].includes(peek().v)) { const op = toks[p++].v; return { k: "Unary", op, operand: unary(), line }; }
    return power();
  }
  function power(): Expr {
    const line = lineNo();
    let base: Expr;
    if (at("await")) { p++; const start = lineNo(); base = { k: "Await", value: postfix(atom(), start), line }; }
    else base = postfix(atom(), line);
    if (eat("**")) return { k: "Bin", op: "**", left: base, right: unary(), line };
    return base;
  }
  function postfix(e: Expr, start: number): Expr {
    for (;;) {
      // like CPython, a chained attribute / call / subscript starts where the whole expression
      // starts, including an opening parenthesis: `(a or b).strip()`
      const line = start;
      if (eat(".")) { e = { k: "Attr", value: e, attr: name(), line }; continue; }
      if (at("(")) { p++; const { args, kw } = callArgs(); e = { k: "Call", func: e, args, kw, line }; continue; }
      if (at("[")) { p++; const slice = subscript(); expect("]"); e = { k: "Sub", value: e, slice, line }; continue; }
      return e;
    }
  }
  function subscript(): Expr {
    const line = lineNo();
    const items: Expr[] = [];
    do {
      if (at("]")) break;
      if (at(":") || (!at("]") && slicePart())) {
        const parts: (Expr | null)[] = [];
        let cur: Expr | null = at(":") ? null : test();
        while (eat(":")) { parts.push(cur); cur = at(":") || at("]") || at(",") ? null : test(); }
        parts.push(cur);
        items.push({ k: "Slice", parts, line });
      } else items.push(at("*") ? starred() : test());
    } while (eat(","));
    return items.length === 1 ? items[0] : { k: "Seq", kind: "tuple", elts: items, line };
  }
  function slicePart() {
    // a slice starts with an expression followed by ':' at depth 0
    let d = 0;
    for (let o = 0; o < 400; o++) {
      const t = peek(o);
      if (t.t === "eof" || t.t === "nl") return false;
      if (t.t === "op") {
        if (["(", "[", "{"].includes(t.v)) d++;
        else if ([")", "]", "}"].includes(t.v)) { if (d === 0) return false; d--; }
        else if (d === 0 && t.v === ":") return true;
        else if (d === 0 && t.v === ",") return false;
      }
    }
    return false;
  }
  function starred(): Expr {
    const line = lineNo();
    const dbl = toks[p].v === "**"; p++;
    return { k: "Star", value: dbl ? binary(0) : orTest(), double: dbl, line };
  }
  function callArgs() {
    const args: Expr[] = [];
    const kw: { name: string | null; value: Expr }[] = [];
    while (!at(")")) {
      if (at("**")) { p++; kw.push({ name: null, value: test() }); }
      else if (at("*")) args.push(starred());
      else if (peek().t === "name" && at("=", 1) && !at("==", 1)) { const n = name(); p++; kw.push({ name: n, value: test() }); }
      else {
        const e = test();
        if (at("for") || (at("async") && at("for", 1))) args.push(comprehension("gen", e, e.line));
        else args.push(e);
      }
      if (!eat(",")) break;
    }
    expect(")");
    return { args, kw };
  }
  function comprehension(kind: "list" | "set" | "dict" | "gen", elt: Expr, line: number, value?: Expr): Expr {
    const gens: { target: Expr; iter: Expr; ifs: Expr[] }[] = [];
    while (at("for") || (at("async") && at("for", 1))) {
      if (at("async")) p++;
      p++;
      const target = targetList();
      expect("in");
      const iter = orTest();
      const ifs: Expr[] = [];
      while (at("if")) { p++; ifs.push(orTestNoCond()); }
      gens.push({ target, iter, ifs });
    }
    return { k: "Comp", kind, elt, value, gens, line };
  }
  function orTestNoCond(): Expr { return orTest(); }
  function targetList(): Expr {
    const line = lineNo();
    const items: Expr[] = [];
    // `for a, *rest in xs`: the starred target must stop before `in`, so it takes no comparison
    do { if (at("in") || at("=")) break; if (at("*")) { const sl = lineNo(); p++; items.push({ k: "Star", value: binary(0), double: false, line: sl }); } else items.push(binary(0)); } while (eat(","));
    return items.length === 1 ? items[0] : { k: "Seq", kind: "tuple", elts: items, line };
  }
  function atom(): Expr {
    const t = peek();
    const line = t.line;
    if (t.t === "name" && !KEYWORDS.has(t.v)) {
      p++;
      if (t.v === "True" || t.v === "False") return { k: "Const", value: t.v === "True", kind: "bool", line };
      if (t.v === "None") return { k: "Const", value: null, kind: "none", line };
      return { k: "Name", id: t.v, line };
    }
    if (t.t === "num") { p++; return { k: "Const", value: Number(t.v.replace(/_/g, "")) || 0, kind: "num", line }; }
    if (t.t === "str") {
      // adjacent literals concatenate; an f-string keeps its embedded expressions
      let text = "", fparts: Expr[] = [], isF = false, isBytes = false;
      while (peek().t === "str") {
        const s = toks[p++];
        if (s.prefix?.includes("f")) { isF = true; fparts = fparts.concat(fExprs(s.v, s.line)); }
        if (s.prefix?.includes("b")) isBytes = true;
        text += s.v;
      }
      return isF ? { k: "FStr", parts: fparts, text, line } : { k: "Const", value: text, kind: isBytes ? "bytes" : "str", line };
    }
    if (t.t === "op") {
      if (t.v === "...") { p++; return { k: "Const", value: null, kind: "ellipsis", line }; }
      if (t.v === "(") {
        p++;
        if (eat(")")) return { k: "Seq", kind: "tuple", elts: [], line };
        if (at("yield")) { const y = yieldExpr(); expect(")"); return y; }
        const first = at("*") ? starred() : test();
        if (at("for") || (at("async") && at("for", 1))) { const c = comprehension("gen", first, line); expect(")"); return c; }
        if (eat(")")) return first;
        const elts = [first];
        while (eat(",")) { if (at(")")) break; elts.push(at("*") ? starred() : test()); }
        expect(")");
        return { k: "Seq", kind: "tuple", elts, line };
      }
      if (t.v === "[") {
        p++;
        if (eat("]")) return { k: "Seq", kind: "list", elts: [], line };
        const first = at("*") ? starred() : test();
        if (at("for") || (at("async") && at("for", 1))) { const c = comprehension("list", first, line); expect("]"); return c; }
        const elts = [first];
        while (eat(",")) { if (at("]")) break; elts.push(at("*") ? starred() : test()); }
        expect("]");
        return { k: "Seq", kind: "list", elts, line };
      }
      if (t.v === "{") {
        p++;
        if (eat("}")) return { k: "Dict", keys: [], values: [], line };
        if (at("**")) {
          p++;
          const keys: (Expr | null)[] = [null], values: Expr[] = [binary(0)];
          while (eat(",")) { if (at("}")) break; dictItem(keys, values); }
          expect("}");
          return { k: "Dict", keys, values, line };
        }
        const first = at("*") ? starred() : test();
        if (eat(":")) {
          const v = test();
          if (at("for") || (at("async") && at("for", 1))) { const c = comprehension("dict", first, line, v); expect("}"); return c; }
          const keys: (Expr | null)[] = [first], values: Expr[] = [v];
          while (eat(",")) { if (at("}")) break; dictItem(keys, values); }
          expect("}");
          return { k: "Dict", keys, values, line };
        }
        if (at("for") || (at("async") && at("for", 1))) { const c = comprehension("set", first, line); expect("}"); return c; }
        const elts = [first];
        while (eat(",")) { if (at("}")) break; elts.push(at("*") ? starred() : test()); }
        expect("}");
        return { k: "Seq", kind: "set", elts, line };
      }
      if (t.v === "*" || t.v === "**") return starred();
    }
    if (at("yield")) return yieldExpr();
    throw new ParseError(`unexpected ${t.t} ${t.v}`);
  }
  function dictItem(keys: (Expr | null)[], values: Expr[]) {
    if (eat("**")) { keys.push(null); values.push(binary(0)); return; }
    keys.push(test()); expect(":"); values.push(test());
  }
  function yieldExpr(): Expr {
    const line = lineNo();
    p++;
    if (eat("from")) return { k: "Yield", value: test(), line };
    if (at(")") || peek().t === "nl" || at("]") || at("}")) return { k: "Yield", value: null, line };
    return { k: "Yield", value: testList(), line };
  }
  function testList(): Expr {
    const line = lineNo();
    const first = at("*") ? starred() : test();
    if (!at(",")) return first;
    const elts = [first];
    while (eat(",")) { if (peek().t === "nl" || at("=") || at(")") || at(":")) break; elts.push(at("*") ? starred() : test()); }
    return { k: "Seq", kind: "tuple", elts, line };
  }
  /** Expressions inside an f-string's {...} parts, parsed on their own. */
  function fExprs(text: string, line: number): Expr[] {
    const out: Expr[] = [];
    for (let i = 0; i < text.length; i++) {
      if (text[i] === "{" && text[i + 1] === "{") { i++; continue; }
      if (text[i] !== "{") continue;
      let d = 1, j = i + 1;
      for (; j < text.length && d > 0; j++) { if (text[j] === "{") d++; else if (text[j] === "}") d--; }
      let inner = text.slice(i + 1, j - 1);
      // drop a conversion (!r) or format spec (:>10) at depth 0
      let cut = inner.length, dd = 0;
      for (let k = 0; k < inner.length; k++) {
        const c = inner[k];
        if ("([{".includes(c)) dd++; else if (")]}".includes(c)) dd--;
        else if (dd === 0 && (c === ":" || (c === "!" && inner[k + 1] !== "="))) { cut = k; break; }
      }
      inner = inner.slice(0, cut).replace(/=\s*$/, "");
      try {
        const m = parsePython(inner);
        const s = m.body[0];
        // the line of this {...} part inside a multi-line string
        if (s && s.k === "Expr") out.push(relocate(s.value, line + (text.slice(0, i).match(/\n/g)?.length ?? 0)));
      } catch { /* ignore an unreadable part */ }
      i = j - 1;
    }
    return out;
  }

  // statements
  function paramList(stop: string, lambda = false): Param[] {
    const params: Param[] = [];
    let kind: Param["kind"] = "pos";
    while (!at(stop)) {
      if (eat("/")) { if (!eat(",")) break; continue; }
      if (at("*") && (at(",", 1) || at(stop, 1))) { p++; kind = "kwonly"; if (!eat(",")) break; continue; }
      let k: Param["kind"] = kind;
      if (eat("**")) k = "kwvar"; else if (eat("*")) { k = "var"; kind = "kwonly"; }
      const n = name();
      const annotation = !lambda && eat(":") ? test() : null;
      const def = eat("=") ? test() : null;
      params.push({ name: n, annotation, default: def, kind: k });
      if (!eat(",")) break;
    }
    return params;
  }
  function block(): Stmt[] {
    if (peek().t !== "nl") { const s = simpleLine(); return s; }   // `if x: return y`
    p++;
    if (peek().t !== "indent") return [];
    p++;
    const body: Stmt[] = [];
    while (peek().t !== "dedent" && peek().t !== "eof") body.push(...statement());
    if (peek().t === "dedent") p++;
    return body;
  }
  function endLine(): number { return toks[Math.max(0, p - 1)].line; }
  function statement(): Stmt[] {
    const start = p;
    const line = lineNo();
    try {
      if (peek().t === "nl") { p++; return []; }
      if (peek().t === "indent") { p++; const inner: Stmt[] = []; while (peek().t !== "dedent" && peek().t !== "eof") inner.push(...statement()); eat(""); if (peek().t === "dedent") p++; return inner; }
      const decorators: Expr[] = [];
      while (eat("@")) { decorators.push(test()); if (peek().t === "nl") p++; }
      const isAsync = at("async") && (at("def", 1) || at("for", 1) || at("with", 1));
      if (isAsync) p++;
      if (eat("def")) {
        const n = name(); expect("(");
        const params = paramList(")"); expect(")");
        const returns = eat("->") ? test() : null;
        expect(":");
        const body = block();
        return [{ k: "Def", name: n, params, returns, decorators, body, async: isAsync, line: decorators.length ? decorators[0].line : line, end: endLine() }];
      }
      if (eat("class")) {
        const n = name();
        let bases: Expr[] = [];
        if (eat("(")) { bases = callArgs().args; }
        expect(":");
        const body = block();
        return [{ k: "Class", name: n, bases, decorators, body, line, end: endLine() }];
      }
      if (eat("if")) return [ifRest(line)];
      if (eat("while")) {
        const t = test(); expect(":");
        const body = block();
        const orelse = at("else") && at(":", 1) ? (p += 2, block()) : [];
        return [{ k: "While", test: t, body, orelse, line }];
      }
      if (eat("for")) {
        const target = targetList(); expect("in");
        const iter = testList(); expect(":");
        const body = block();
        const orelse = at("else") && at(":", 1) ? (p += 2, block()) : [];
        return [{ k: "For", target, iter, body, orelse, async: isAsync, line }];
      }
      if (eat("try")) {
        expect(":");
        const body = block();
        const handlers: { type: Expr | null; name: string | null; body: Stmt[]; line: number }[] = [];
        let orelse: Stmt[] = [], finalbody: Stmt[] = [];
        while (at("except")) {
          const hl = lineNo(); p++; eat("*");
          let type: Expr | null = null, hname: string | null = null;
          if (!at(":")) { type = test(); if (eat(",")) { const more = [type, test()]; while (eat(",")) more.push(test()); type = { k: "Seq", kind: "tuple", elts: more, line: hl }; } if (eat("as")) hname = name(); }
          expect(":");
          handlers.push({ type, name: hname, body: block(), line: hl });
        }
        if (at("else") && at(":", 1)) { p += 2; orelse = block(); }
        if (at("finally") && at(":", 1)) { p += 2; finalbody = block(); }
        return [{ k: "Try", body, handlers, orelse, finalbody, line }];
      }
      if (eat("with")) {
        const items: { expr: Expr; as: Expr | null }[] = [];
        const paren = at("(") && !simpleWithParen();
        if (paren) p++;
        do { if (paren && at(")")) break; const expr = test(); items.push({ expr, as: eat("as") ? binary(0) : null }); } while (eat(","));
        if (paren) expect(")");
        expect(":");
        return [{ k: "With", items, body: block(), async: isAsync, line }];
      }
      if (at("match") && peek(1).t !== "op" || (at("match") && at("(", 1) && matchLooksLikeStatement())) {
        p++;
        const subject = testList(); expect(":");
        const cases: Stmt[][] = [];
        if (peek().t === "nl") { p++; if (peek().t === "indent") { p++;
          while (at("case")) { while (!at(":") || !(peek(1).t === "nl")) { if (peek().t === "eof") break; p++; } p++; cases.push(block()); }
          if (peek().t === "dedent") p++; } }
        return [{ k: "Match", subject, cases, line }];
      }
      return simpleLine();
    } catch {
      errors++;
      p = start;
      // skip this logical line (and its indented block, if any)
      let text = "";
      while (peek().t !== "nl" && peek().t !== "eof") { text += peek().v + " "; p++; }
      if (peek().t === "nl") p++;
      if (peek().t === "indent") {
        let d = 0;
        do { if (peek().t === "indent") d++; else if (peek().t === "dedent") d--; p++; } while (d > 0 && peek().t !== "eof");
      }
      return [{ k: "Unparsed", text: text.slice(0, 200), line }];
    }
  }
  function simpleWithParen() {
    // `with (a, b):` vs `with (expr).method() as x:`; a parenthesised group of items ends with `):`
    let d = 0;
    for (let o = 0; o < 600; o++) {
      const t = peek(o);
      if (t.t === "eof" || t.t === "nl") return true;
      if (t.t === "op" && t.v === "(") d++;
      if (t.t === "op" && t.v === ")") { d--; if (d === 0) return !(peek(o + 1).t === "op" && peek(o + 1).v === ":"); }
    }
    return true;
  }
  function matchLooksLikeStatement() {
    for (let o = 1; o < 300; o++) { const t = peek(o); if (t.t === "nl" || t.t === "eof") return toks[p + o - 1]?.v === ":"; }
    return false;
  }
  function ifRest(line: number): Stmt {
    const t = test(); expect(":");
    const body = block();
    let orelse: Stmt[] = [];
    if (at("elif")) { const l = lineNo(); p++; orelse = [ifRest(l)]; }
    else if (at("else") && at(":", 1)) { p += 2; orelse = block(); }
    return { k: "If", test: t, body, orelse, line };
  }
  function simpleLine(): Stmt[] {
    const out: Stmt[] = [];
    do {
      if (peek().t === "nl" || peek().t === "eof") break;
      out.push(small());
    } while (eat(";"));
    if (peek().t === "nl") p++;
    else if (peek().t !== "eof" && peek().t !== "dedent") throw new ParseError("end of statement");
    return out;
  }
  function small(): Stmt {
    const line = lineNo();
    if (eat("pass")) return { k: "Pass", line };
    if (eat("break")) return { k: "Break", line };
    if (eat("continue")) return { k: "Continue", line };
    if (eat("return")) return { k: "Return", value: peek().t === "nl" || at(";") ? null : testList(), line };
    if (eat("raise")) { const exc = peek().t === "nl" || at(";") ? null : test(); if (eat("from")) test(); return { k: "Raise", exc, line }; }
    if (eat("del")) { const t = testList(); return { k: "Del", targets: t.k === "Seq" ? t.elts : [t], line }; }
    if (eat("global") || eat("nonlocal")) { const names: Expr[] = [{ k: "Name", id: name(), line }]; while (eat(",")) names.push({ k: "Name", id: name(), line }); return { k: "Global", targets: names, line }; }
    if (eat("assert")) { const t = test(); return { k: "Assert", test: t, msg: eat(",") ? test() : null, line }; }
    if (eat("import")) {
      const names: { name: string; as: string | null }[] = [];
      do { let n = name(); while (eat(".")) n += "." + name(); names.push({ name: n, as: eat("as") ? name() : null }); } while (eat(","));
      return { k: "Import", names, line };
    }
    if (eat("from")) {
      let level = 0;
      while (at(".") || at("...")) { level += toks[p].v.length; p++; }
      let mod = "";
      if (!at("import")) { mod = name(); while (eat(".")) mod += "." + name(); }
      expect("import");
      const names: { name: string; as: string | null }[] = [];
      const paren = eat("(");
      do { if (paren && at(")")) break; if (eat("*")) { names.push({ name: "*", as: null }); continue; } names.push({ name: name(), as: eat("as") ? name() : null }); } while (eat(","));
      if (paren) expect(")");
      return { k: "From", module: mod, level, names, line };
    }
    // expression, assignment, augmented / annotated assignment
    const first = testList();
    if (eat(":")) {
      const annotation = test();
      const value = eat("=") ? testList() : null;
      return value ? { k: "Assign", targets: [first], value, op: null, annotation, line } : { k: "Expr", value: first, line };
    }
    const aug = ["+=", "-=", "*=", "/=", "//=", "%=", "**=", ">>=", "<<=", "&=", "|=", "^=", "@="].find((o) => at(o));
    if (aug) { p++; return { k: "Assign", targets: [first], value: testList(), op: aug, annotation: null, line }; }
    if (at("=")) {
      const targets = [first];
      let value: Expr = first;
      while (eat("=")) { value = at("yield") ? yieldExpr() : testList(); targets.push(value); }
      targets.pop();
      return { k: "Assign", targets, value, op: null, annotation: null, line };
    }
    return { k: "Expr", value: first, line };
  }

  const body: Stmt[] = [];
  while (peek().t !== "eof") {
    if (peek().t === "dedent" || peek().t === "indent") { p++; continue; }
    body.push(...statement());
  }
  return { body, errors };
}

/** Give expressions parsed from an f-string the line of the string itself. */
function relocate(e: Expr, line: number): Expr {
  const walk = (x: unknown) => {
    if (x && typeof x === "object") {
      if ("line" in (x as object) && typeof (x as Pos).line === "number") (x as Pos).line = line;
      for (const v of Object.values(x as object)) walk(v);
    }
  };
  walk(e);
  return e;
}

// ---- helpers for the analyses ---------------------------------------------------
/** `a.b.c` for a Name/Attr chain, or null. */
export function dotted(e: Expr | null | undefined): string | null {
  if (!e) return null;
  if (e.k === "Name") return e.id;
  if (e.k === "Attr") { const base = dotted(e.value); return base ? `${base}.${e.attr}` : null; }
  return null;
}

/** Every expression node under a statement or expression, depth first. */
export function* walkExprs(node: Stmt | Expr | Stmt[] | Expr[] | null | undefined): Generator<Expr> {
  if (!node) return;
  if (Array.isArray(node)) { for (const n of node) yield* walkExprs(n as Stmt); return; }
  const isExpr = (x: unknown): x is Expr => !!x && typeof x === "object" && "k" in (x as object)
    && !["Def", "Class", "Assign", "Return", "Raise", "If", "For", "While", "Try", "With", "Import", "From", "Expr", "Del", "Global",
      "Pass", "Break", "Continue", "Assert", "Match", "Unparsed"].includes((x as { k: string }).k);
  if (isExpr(node)) yield node;
  for (const [key, value] of Object.entries(node)) {
    if (key === "k" || key === "line" || key === "end") continue;
    if (Array.isArray(value)) for (const v of value) {
      if (v && typeof v === "object" && "k" in v) yield* walkExprs(v as Stmt);
      else if (v && typeof v === "object") for (const inner of Object.values(v)) if (inner && typeof inner === "object") yield* walkExprs(inner as Stmt);
    } else if (value && typeof value === "object" && "k" in value) yield* walkExprs(value as Stmt);
  }
}

/** Every statement in a body, including nested blocks (not nested functions or classes). */
export function* walkStmts(body: Stmt[], intoDefs = false): Generator<Stmt> {
  for (const s of body) {
    yield s;
    if ((s.k === "Def" || s.k === "Class") && !intoDefs) continue;
    for (const key of ["body", "orelse", "finalbody"] as const) {
      const inner = (s as Record<string, unknown>)[key];
      if (Array.isArray(inner)) yield* walkStmts(inner as Stmt[], intoDefs);
    }
    if (s.k === "Try") for (const h of s.handlers) yield* walkStmts(h.body, intoDefs);
    if (s.k === "Match") for (const c of s.cases) yield* walkStmts(c, intoDefs);
  }
}
