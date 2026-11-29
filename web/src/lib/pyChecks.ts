/**
 * Layer 3 of the source engine: checks that need the call graph and function summaries
 * (pyGraph), not just one function or one line. Each check looks at what the code does:
 *   - tuple_truthiness: a function that always returns a tuple is tested directly as a
 *     condition, so the test is always true (a limit or permission check never blocks),
 *   - html_via_helper: request data reaches an HTML response through a project helper,
 *   - check_then_act: a "used / exchanged" flag is read, then set, outside a transaction,
 *   - write_before_check: a plan / role / ownership field is written before the check that
 *     should allow it,
 *   - field_mismatch: a collection is queried on a field that no code ever writes to it,
 *   - cross_tenant_target: an integration target (team / workspace / channel / group id)
 *     taken from the request is used without comparing it with the caller's own links,
 *   - stored_path_signed_url: a storage path from the request is saved without a prefix
 *     check and a signed URL is later made from that saved field,
 *   - verify_bypass: a path that changes data returns before the verification call,
 *   - oauth_state / oauth_token_in_query: authorization requests without state (or nonce),
 *     or a bearer token taken from the URL,
 *   - firestore_rules: recursive wildcard reads granted to non-owners,
 *   - google_api_key: Google API keys written in the source (the value is never shown).
 * Findings are static. "action" is used only where the code alone establishes the
 * weakness; anything that depends on configuration or data is "unknown".
 */
import { dotted, walkExprs, walkStmts, type Expr, type Stmt } from "./pyAst";
import { boundNames, exprText, mentions, type Fn, type Graph } from "./pyGraph";

export type CheckRule = "tuple_truthiness" | "html_via_helper" | "check_then_act" | "write_before_check" | "field_mismatch"
  | "cross_tenant_target" | "stored_path_signed_url" | "verify_bypass" | "oauth_state" | "oauth_token_in_query" | "firestore_rules" | "google_api_key";
export type CheckFinding = { rule: CheckRule; status: "action" | "unknown"; path: string; line: number; title: string; evidence: string; fix: string; fixCode?: string };

const PRIVILEGED_FIELD = /^(?:plan|tier|role|roles|isAdmin|is_admin|admin|entitlements?|subscription\w*|accountId|account_id|ownerAccountId|ownerUid|credits|quota|license\w*|membership\w*|status)$/;
const USED_FLAG = /^(?:exchanged|used|redeemed|consumed|claimed|processed|isUsed|is_used|usedAt|used_at|exchangedAt|exchanged_at|redeemedAt)$/;
const TARGET_ID = /^(?:\w*(?:team|workspace|channel|group|org|tenant|guild|installation)_?[Ii]d|\w*(?:Team|Workspace|Channel|Group|Org|Tenant)Id)$/;
const STORAGE_KEY = /(?:path|blob|object|key|uri|storage)/i;

function requestNames(fn: Fn): Set<string> {
  // parameters that carry request data: everything but identity, Depends(...) and framework objects
  const names = new Set<string>();
  for (const p of fn.params) {
    if (/^(?:self|cls|request|req|response|background_tasks|db|session)$/.test(p.name)) continue;
    if (p.default && p.default.k === "Call" && /(?:Depends|Security)$/.test(dotted(p.default.func) ?? "")) continue;
    if (/user|caller|identity|principal|admin|claims/i.test(p.name)) continue;
    names.add(p.name);
  }
  return names;
}
const isRoute = (fn: Fn) => fn.def.decorators.some((d) => /\.(?:get|post|put|patch|delete|api_route|route|websocket)$/.test(dotted(d.k === "Call" ? d.func : d) ?? ""));
const words = (e: Expr | null | undefined) => [...walkExprs(e)].map((x) => (x.k === "Name" ? x.id : x.k === "Attr" ? x.attr : x.k === "Const" ? String(x.value) : "")).join(" ");
/** Names in a function bound (directly or through other assignments) from expressions that `seed` accepts. */
function taintFrom(fn: Fn, seed: (e: Expr) => boolean): Set<string> {
  const names = new Set<string>();
  for (let round = 0; round < 5; round++) {
    const before = names.size;
    for (const s of walkStmts(fn.def.body)) {
      if (s.k !== "Assign") continue;
      if ([...walkExprs(s.value)].some((e) => seed(e)) || mentions(s.value, names))
        for (const t of s.targets) { for (const n of boundNames(t)); if (t.k === "Name") names.add(t.id); if (t.k === "Seq") for (const n of boundNames(t)) names.add(n); if (t.k === "Sub" && t.value.k === "Name") names.add(t.value.id); }
    }
    if (names.size === before) break;
  }
  return names;
}
const refusal = (body: Stmt[]) => body.some((s) => s.k === "Raise" || s.k === "Return");
const inTransaction = (fn: Fn) => fn.def.decorators.some((d) => /transactional|atomic/.test(exprText(d)))
  || [...walkExprs(fn.def.body)].some((e) => e.k === "Call" && /(?:transaction|run_transaction|transactional|atomic|begin)\b/i.test(dotted(e.func) ?? ""))
  || [...walkStmts(fn.def.body)].some((s) => s.k === "With" && s.items.some((it) => /transaction|atomic/i.test(exprText(it.expr))));

export function runChecks(g: Graph, files: { path: string; text: string }[]): CheckFinding[] {
  const out: CheckFinding[] = [];
  const push = (f: CheckFinding) => { if (out.length < 300) out.push(f); };

  for (const fn of g.fns.values()) {
    const body = fn.def.body;
    const stmts = [...walkStmts(body)];
    const calls = [...walkExprs(body)].filter((e): e is Extract<Expr, { k: "Call" }> => e.k === "Call");

    // tuple_truthiness: x = [await] f() where f always returns a tuple, then `if x` / `if not x`
    for (const s of stmts) {
      if (s.k === "Assign" && s.targets.length === 1 && s.targets[0].k === "Name") {
        const v = s.value.k === "Await" ? s.value.value : s.value;
        if (v.k !== "Call") continue;
        const callee = g.resolve(fn, fn.path, v);
        if (!callee || !g.summaries.get(callee.id)!.tupleReturn) continue;
        const name = s.targets[0].id;
        const test = stmts.find((t) => t.k === "If" && t.line > s.line && (exprText(t.test) === name || (t.test.k === "Unary" && t.test.op === "not" && exprText(t.test.operand) === name)));
        if (test) push({ rule: "tuple_truthiness", status: "action", path: fn.path, line: test.line,
          title: "常に「真」になる判定（タプルを条件に使用）",
          evidence: `${callee.name}() はすべての経路で (結果, 詳細) のタプルを返しますが、${fn.name}() は戻り値 ${name} をそのまま条件に使っています。空でないタプルは常に真なので、この判定で処理が止まることはありません（静的解析で、戻り値の形を関数をまたいで確認）。`,
          fix: "タプルを分解して、真偽の要素で判定する。",
          fixCode: `${name}, detail = ${v.k === "Call" && s.value.k === "Await" ? "await " : ""}${dotted(v.func)}(...)\nif not ${name}:\n    ...` });
      }
    }

    // html_via_helper: request data -> project helper whose parameter reaches an HTML response
    if (isRoute(fn)) {
      const req = requestNames(fn);
      for (const c of calls) {
        const callee = g.resolve(fn, fn.path, c);
        if (!callee) continue;
        const cs = g.summaries.get(callee.id)!;
        const offset = callee.cls && callee.params[0]?.name === "self" ? 1 : 0;
        // a value first looked up on the server, with failure refused, is no longer free-form input:
        // try: tokens.resolve(token) except ...: raise HTTPException(...)
        const validated = new Set([...req].filter((n) => stmts.some((st) => st.k === "Try" && st.line < c.line
          && st.handlers.some((h) => h.body.some((x) => x.k === "Raise"))
          && [...walkExprs(st.body)].some((x) => x.k === "Call" && x.args.some((a) => a.k === "Name" && a.id === n)))));
        const free = new Set([...req].filter((n) => !validated.has(n)));
        const hit = c.args.findIndex((a, j) => mentions(a, free) && cs.sinks.get(j + offset)?.has("html"))
          + 1 || c.kw.findIndex((k) => mentions(k.value, free) && cs.sinks.get(callee.params.findIndex((p) => p.name === k.name))?.has("html")) + 1;
        if (hit) push({ rule: "html_via_helper", status: "action", path: fn.path, line: c.line,
          title: "外部入力が補助関数を経由してHTMLに出力される（反射型XSS）",
          evidence: `${fn.name}() は要求の値を ${callee.name}() に渡し、${callee.name}() はその引数をエスケープせずに HTML 応答に入れています（${callee.path}:${callee.def.line}）。関数をまたいだデータの流れを静的に確認しました（実証はしていません）。`,
          fix: "HTML に入れる前に html.escape で処理する（補助関数の中で行えば、呼び出し元すべてに効く）。",
          fixCode: "import html\nbody = f\"<p>{html.escape(message)}</p>\"" });
      }
    }

    // check_then_act: read a used-flag, refuse if set, then set it - outside a transaction
    if (!inTransaction(fn)) {
      const flagTest = stmts.find((s) => s.k === "If" && refusal(s.body)
        && [...walkExprs(s.test)].some((e) => (e.k === "Call" && e.func.k === "Attr" && e.func.attr === "get" && e.args[0]?.k === "Const" && USED_FLAG.test(String(e.args[0].value)))
          || (e.k === "Sub" && e.slice.k === "Const" && USED_FLAG.test(String(e.slice.value)))));
      if (flagTest) {
        const write = calls.find((c) => c.line > flagTest.line && c.func.k === "Attr" && ["update", "set"].includes(c.func.attr)
          && c.args[0]?.k === "Dict" && c.args[0].keys.some((k) => k?.k === "Const" && USED_FLAG.test(String(k.value))));
        if (write) push({ rule: "check_then_act", status: "action", path: fn.path, line: flagTest.line,
          title: "使用済みかの確認と更新がトランザクション外（同時要求で二重に使える）",
          evidence: `${fn.name}() は ${flagTest.line}行目で使用済みかを確認し、${write.line}行目で使用済みにしていますが、2つの処理が1つのトランザクションにまとまっていません。同時に2回要求すると、両方が確認を通る可能性があります（静的解析）。`,
          fix: "確認と更新を1つのトランザクション（または条件付き更新）で行う。",
          fixCode: "@firestore.transactional\ndef consume(tx, ref):\n    snap = ref.get(transaction=tx)\n    if snap.get(\"exchanged\"):\n        raise HTTPException(409)\n    tx.update(ref, {\"exchanged\": True})" });
      }
    }

    // write_before_check: a privileged field is written, and only later a check refuses
    const writes = calls.filter((c) => c.func.k === "Attr" && ["update", "set"].includes(c.func.attr) && c.args.some((a) => a.k === "Dict"
      && a.keys.some((k) => k?.k === "Const" && PRIVILEGED_FIELD.test(String(k.value).split(".")[0]))));
    // inside a transaction a refusal rolls the earlier write back, so the order is harmless there
    if (writes.length && !inTransaction(fn)) {
      const first = writes[0];
      const later = stmts.find((s) => s.k === "If" && s.line > first.line && s.body.some((x) => x.k === "Raise")
        && [...walkExprs(s.test)].some((e) => e.k === "Cmp" && e.ops.some((o) => o === "!=" || o === "is not"))
        && /owner|account|uid|user/i.test(words(s.test)));
      if (later) push({ rule: "write_before_check", status: "action", path: fn.path, line: first.line,
        title: "所有・権限の確認より前に、プラン・権限を書き込んでいる",
        evidence: `${fn.name}() は ${first.line}行目でプラン・権限などの項目を書き込み、その後の ${later.line}行目で所有者の確認をして拒否しています。拒否されても、書き込みは残ります（処理の順序を静的に確認）。`,
        fix: "所有・権限の確認をすべて済ませてから書き込む。複数の書き込みは1つのトランザクションにまとめる。" });
    }

    // cross_tenant_target: a team / channel / group id from the request reaches an integration send
    // (directly or through a project function), and nothing compares it with the caller's links
    // only where request data enters (routes and action executors), and not in receivers that
    // verified the sender's signature (their ids come from the signed provider event)
    const signed = calls.some((c) => /(?:^|\.)(?:verify\w*|check_signature|validate_signature|compare_digest)$/i.test(dotted(c.func) ?? ""));
    if ((isRoute(fn) || /^_?(?:exec|execute|confirm)\w*/.test(fn.name)) && !signed) {
      const req = requestNames(fn);
      const fromRequestKey = (e: Expr) => (e.k === "Call" && e.func.k === "Attr" && e.func.attr === "get" && e.args[0]?.k === "Const"
          && TARGET_ID.test(String(e.args[0].value)) && (mentions(e.func.value, req) || /payload|body|params|args|data|destination/i.test(exprText(e.func.value))))
        || (e.k === "Attr" && TARGET_ID.test(e.attr) && (mentions(e.value, req) || /^(?:body|payload|req|data|params)$/.test(exprText(e.value))));
      const tainted = taintFrom(fn, fromRequestKey);
      const reaches = (a: Expr) => mentions(a, tainted) || [...walkExprs(a)].some(fromRequestKey);
      const use = tainted.size || calls.some((c) => [...c.args, ...c.kw.map((k) => k.value)].some((a) => [...walkExprs(a)].some(fromRequestKey)))
        ? calls.find((c) => {
          const args = [...c.args, ...c.kw.map((k) => k.value)];
          if (!args.some(reaches)) return false;
          if (/(?:^|\.)(?:post_message|chat_postMessage|push_message|push|send_message|get_bot_token)$/.test(dotted(c.func) ?? "")) return true;
          const callee = g.resolve(fn, fn.path, c);
          if (!callee) return false;
          const cs = g.summaries.get(callee.id)!;
          const off = callee.cls && callee.params[0]?.name === "self" ? 1 : 0;
          return c.args.some((a, j) => reaches(a) && cs.sinks.get(j + off)?.has("integration"))
            || c.kw.some((k) => reaches(k.value) && cs.sinks.get(callee.params.findIndex((p) => p.name === k.name))?.has("integration"));
        }) : undefined;
      // a real membership check: the requested target is compared with the caller's own links /
      // organization, and the request is refused when it does not match
      const compared = stmts.some((st) => st.k === "If" && refusal(st.body)
        && [...walkExprs(st.test)].some((e) => e.k === "Cmp" && [e.left, ...e.rights].some((x) => mentions(x, tainted) || [...walkExprs(x)].some(fromRequestKey))
          && /current_user|user\b|account|linked|links|install|allowed|owner|member|org/i.test(words(e))));
      if (use && !compared) push({ rule: "cross_tenant_target", status: "action", path: fn.path, line: use.line,
        title: "要求で指定された連携先（チーム・チャンネル等）を所属確認なしで使用",
        evidence: `${fn.name}() は要求に含まれる連携先のID（チーム・チャンネル・グループ）を、${dotted(use.func)}() に渡して送信に使っています。その連携先が呼び出し元の組織に属するかを比べる処理が見つかりません。他の組織の連携（ボットのトークン）で送信できる可能性があります（関数をまたいだデータの流れの静的解析。実証はしていません）。`,
        fix: "連携先は、呼び出し元のアカウントに登録済みの連携の一覧から選ぶ。要求で指定された値は、その一覧に含まれる場合だけ受け付ける。",
        fixCode: "linked = {l.team_id for l in links_of(current_user.account_id)}\nif team_id not in linked:\n    raise HTTPException(status_code=403)" });
    }

    // verify_bypass: before the verification call, the route already calls something that changes
    // data (directly, or through project functions) and can return with its result
    const verify = calls.find((c) => /(?:^|\.)(?:verify\w*|check_signature|validate_signature|compare_digest|protected_origin)$/i.test(dotted(c.func) ?? "")
      || (/(?:^|\.)\w*(?:verify|signature)\w*$/i.test(dotted(c.func) ?? "") && !/token|password/i.test(dotted(c.func) ?? "")));
    if (verify && (isRoute(fn) || /callback|webhook|notify/i.test(fn.name))) {
      const early = calls.find((c) => c.line < verify.line && c !== verify && (() => {
        const callee = g.resolve(fn, fn.path, c);
        return !!callee && g.summaries.get(callee.id)!.writesState && !/verify|signature|check|auth/i.test(callee.name);
      })());
      const returnsEarly = early && stmts.some((st) => st.k === "Return" && st.line < verify.line && st.line >= early.line);
      if (early && returnsEarly) push({ rule: "verify_bypass", status: "action", path: fn.path, line: early.line,
        title: "検証より前に、データを変更しうる処理を実行して返す経路がある",
        evidence: `${fn.name}() は ${verify.line}行目で ${dotted(verify.func)}() による検証をしますが、その前の ${early.line}行目で ${dotted(early.func)}() を呼び、結果によってはそのまま返します。${dotted(early.func)}() の先ではデータを変更する処理が呼ばれており、この経路では検証が行われません（関数をまたいだ制御の流れの静的解析。条件が本番で成り立つかは未確認）。`,
        fix: "すべての経路で、最初に送信元・署名の検証を行ってから処理する。",
        fixCode: `@router.post("/webhooks/provider")\nasync def provider_webhook(request: Request):\n    await verify_callback(request)   # 先に検証\n    ...` });
    }
  }

  // field_mismatch: collection fields queried but never written
  const written = new Map<string, Set<string>>(), literalWrites = new Map<string, number>();
  const queried: { collection: string; field: string; path: string; line: number }[] = [];
  for (const fn of g.fns.values()) {
    const s = g.summaries.get(fn.id)!;
    for (const w of s.writes) {
      const set = written.get(w.collection) ?? new Set<string>();
      w.fields.forEach((f) => set.add(f));
      written.set(w.collection, set);
      if (w.fields.length) literalWrites.set(w.collection, (literalWrites.get(w.collection) ?? 0) + 1);
    }
    for (const q of s.queries) queried.push({ ...q, path: fn.path });
  }
  const reported = new Set<string>();
  for (const q of queried) {
    const set = written.get(q.collection);
    if (!set || (literalWrites.get(q.collection) ?? 0) < 1 || set.has(q.field) || reported.has(`${q.collection}.${q.field}`)) continue;
    reported.add(`${q.collection}.${q.field}`);
    push({ rule: "field_mismatch", status: "unknown", path: q.path, line: q.line,
      title: "書き込まれていない項目名で検索している（検索が空振りする）",
      evidence: `コレクション ${q.collection} を項目 ${q.field} で検索していますが、このプロジェクト内でこのコレクションに書き込む処理（${[...set].slice(0, 6).join("・")} など）に ${q.field} はありません。削除・失効などの処理が対象を見つけられない可能性があります（静的解析。他のシステムからの書き込みは未確認）。`,
      fix: "書き込み側と同じ項目名で検索する（例：作成時の所有者の項目名に合わせる）。" });
  }

  // stored_path_signed_url: request path saved without prefix check, later signed from the saved field
  const signedFrom = new Set<string>();
  for (const fn of g.fns.values()) for (const e of walkExprs(fn.def.body)) {
    if (e.k === "Call" && e.func.k === "Attr" && e.func.attr === "get" && e.args[0]?.k === "Const" && STORAGE_KEY.test(String(e.args[0].value))
        && [...walkExprs(fn.def.body)].some((x) => x.k === "Call" && /generate_signed_url$/.test(dotted(x.func) ?? ""))) signedFrom.add(String(e.args[0].value));
  }
  for (const fn of g.fns.values()) {
    if (!isRoute(fn)) continue;
    const req = requestNames(fn);
    const prefixCheckedAny = [...walkExprs(fn.def.body)].some((x) => x.k === "Call" && x.func.k === "Attr" && x.func.attr === "startswith");
    // update_data["filePath"] = body.filePath, then the dict is saved
    for (const st of walkStmts(fn.def.body)) {
      if (st.k !== "Assign" || prefixCheckedAny) continue;
      for (const t of st.targets) {
        if (t.k !== "Sub" || t.slice.k !== "Const" || !signedFrom.has(String(t.slice.value))) continue;
        if (!(mentions(st.value, req) || /\b(?:body|payload|req|data)\.\w+/.test(exprText(st.value)))) continue;
        push({ rule: "stored_path_signed_url", status: "action", path: fn.path, line: st.line,
          title: "利用者が指定した保存先を確認せずに保存し、後で署名付きURLに使用",
          evidence: `${fn.name}() は要求の値を ${String(t.slice.value)} として保存しますが、その値が自分のデータの場所の下にあるかを確かめていません。別の処理がこの項目から署名付きURLを作るため、他人のファイルを読める可能性があります（関数・要求をまたいだ静的解析。実証はしていません）。`,
          fix: "保存する前に、パスが自分のデータの場所の下にあることを確認する（../ を含むものは拒否）。",
          fixCode: "if not path.startswith(f\"sessions/{session_id}/\") or \"..\" in path:\n    raise HTTPException(status_code=400)" });
      }
    }
    for (const e of walkExprs(fn.def.body)) {
      if (e.k !== "Call" || e.func.k !== "Attr" || !["update", "set"].includes(e.func.attr) || e.args[0]?.k !== "Dict") continue;
      const d = e.args[0];
      d.keys.forEach((k, i) => {
        if (!k || k.k !== "Const" || !signedFrom.has(String(k.value))) return;
        const v = d.values[i];
        const fromRequest = mentions(v, req) || /\b(?:body|payload|req|data)\.\w+/.test(exprText(v));
        const prefixChecked = [...walkExprs(fn.def.body)].some((x) => x.k === "Call" && x.func.k === "Attr" && x.func.attr === "startswith");
        if (fromRequest && !prefixChecked) push({ rule: "stored_path_signed_url", status: "action", path: fn.path, line: e.line,
          title: "利用者が指定した保存先を確認せずに保存し、後で署名付きURLに使用",
          evidence: `${fn.name}() は要求の値を ${String(k.value)} に保存していますが、その値が自分のデータの場所（例：sessions/{id}/ の下）かを確かめていません。別の処理がこの項目から署名付きURLを作るため、他人のファイルを読める可能性があります（関数・要求をまたいだ静的解析。実証はしていません）。`,
          fix: "保存する前に、パスが自分のデータの場所の下にあることを確認する（../ を含むものは拒否）。",
          fixCode: `if not path.startswith(f"sessions/{session_id}/") or ".." in path:\n    raise HTTPException(status_code=400)` });
      });
    }
  }

  // OAuth: authorization requests without state / nonce; bearer token in the query string
  for (const fn of g.fns.values()) {
    for (const e of walkExprs(fn.def.body)) {
      if (e.k !== "Dict") continue;
      const keys = e.keys.map((k) => (k?.k === "Const" ? String(k.value) : ""));
      if (!(keys.includes("response_type") && keys.includes("client_id"))) continue;
      if (!keys.includes("state")) push({ rule: "oauth_state", status: "action", path: fn.path, line: e.line,
        title: "OAuth の認可要求に state がない（ログインCSRF）",
        evidence: `${fn.name}() が作る認可要求に state パラメーターがありません。攻撃者が自分のアカウントでのログイン結果を利用者のブラウザで完了させられる可能性があります（静的解析）。`,
        fix: "推測できない state を発行してブラウザ（Cookie）に結び付け、コールバックで一致を確認する。",
        fixCode: "state = secrets.token_urlsafe(32)\nresponse.set_cookie(\"oauth_state\", state, httponly=True, secure=True, samesite=\"lax\")" });
      else {
        const sv = e.values[keys.indexOf("state")];
        if (sv && sv.k !== "Call" && /url|redirect|return|next/i.test(exprText(sv))) push({ rule: "oauth_state", status: "action", path: fn.path, line: e.line,
          title: "OAuth の state に推測できる値（戻り先URLなど）を使用",
          evidence: `${fn.name}() は state に ${exprText(sv)} を使っています。乱数でないため、CSRF 対策として機能しません（静的解析）。`,
          fix: "state は乱数にし、戻り先は state と結び付けてサーバー側に保存する。" });
      }
      const scope = e.values[keys.indexOf("scope")];
      if (scope && /openid/.test(exprText(scope)) && !keys.includes("nonce")) push({ rule: "oauth_state", status: "unknown", path: fn.path, line: e.line,
        title: "OpenID Connect の要求に nonce がない",
        evidence: `${fn.name}() の認可要求（scope に openid）に nonce がありません。ID トークンの再利用を防げない可能性があります（静的解析）。`,
        fix: "nonce を発行してセッションに保存し、ID トークンの nonce と照合する。" });
    }
    if (isRoute(fn) && /oauth|authorize|connect|link|start/i.test(fn.name)) {
      const verifiedAsAuth = (name: string) => [...walkExprs(fn.def.body)].some((e) => e.k === "Call"
        && /(?:verify_id_token|verify_token|verify_firebase\w*|decode_token|get_user_from_token|auth\.verify\w*|_?verify\w*_token)$/i.test(dotted(e.func) ?? "")
        && e.args.some((a) => mentions(a, new Set([name]))));
      const tokenParam = fn.params.find((p) => /^(?:token|id_token|access_token|idToken)$/.test(p.name) && !(p.default && p.default.k === "Call" && /Depends|Header/.test(dotted(p.default.func) ?? ""))
        && verifiedAsAuth(p.name));
      if (tokenParam) push({ rule: "oauth_token_in_query", status: "action", path: fn.path, line: fn.def.line,
        title: "認証トークンをURLのクエリで受け取っている",
        evidence: `${fn.name}() は認証用のトークンを URL のパラメーター ${tokenParam.name} で受け取ります。ブラウザの履歴・サーバーやプロキシのログに残ります（静的解析）。`,
        fix: "トークンは Authorization ヘッダーで送るか、短時間有効な使い捨てのコードに置き換える。" });
    }
  }

  // Firestore rules and Google API keys, from the raw files
  for (const f of files) {
    if (/firestore\.rules$/.test(f.path)) {
      const lines = f.text.split("\n");
      lines.forEach((line, i) => {
        if (!/match\s+\/\{\w+=\*\*\}/.test(line)) return;
        const block = lines.slice(i, i + 6).join("\n");
        if (/allow\s+(?:read|get|list)[^;]*:\s*if[^;]*(?:participant|member|shared|viewer|collaborator)/i.test(block))
          push({ rule: "firestore_rules", status: "action", path: f.path, line: i + 1,
            title: "Firestore ルールで、参加者に配下の全サブコレクションの読み取りを許可",
            evidence: "再帰的なワイルドカード（{x=**}）の下で、所有者以外（参加者・メンバー等）に読み取りを許可しています。サーバー側で所有者だけに絞ったデータも、クライアントSDKから直接読める可能性があります（ルールの静的解析）。",
            fix: "サブコレクションごとに読み取りを許可するものを列挙し、再帰的なワイルドカードでの一括許可をやめる。" });
      });
    }
    if (/\.(?:py|ts|js|json|ya?ml|sh)$/.test(f.path)) {
      const m = /AIza[0-9A-Za-z_-]{35}/.exec(f.text);
      if (m) push({ rule: "google_api_key", status: "unknown", path: f.path, line: f.text.slice(0, m.index).split("\n").length,
        title: "Google API キーがソースに固定（値は表示しません）",
        evidence: "Google（Firebase など）の API キーがソースに書かれています。公開前提のキーでも、API の制限（利用できる API・参照元）がないと悪用される可能性があります（静的解析）。",
        fix: "環境変数から読み込み、Cloud Console でキーの利用 API と参照元を制限する。" });
    }
  }
  return out;
}
