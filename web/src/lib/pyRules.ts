/**
 * Layer 3b: configuration, cryptography and request-handling rules read from the AST.
 * These do not need data flow: the weakness is in how an API is called or configured.
 * "action" is used where the code alone establishes the weakness; where the danger depends
 * on what a value is used for, or on infrastructure the code does not show, it is "unknown".
 */
import { dotted, walkExprs, walkStmts, type Expr, type Stmt } from "./pyAst";
import type { Fn, Graph } from "./pyGraph";

export type RuleFinding = { rule: string; status: "action" | "unknown"; path: string; line: number; title: string; evidence: string; fix: string; fixCode?: string };
type Call = Extract<Expr, { k: "Call" }>;

const SECURITY_WORD = /pass(?:word|wd)?|pwd|secret|token|session|sid|auth|credential|otp|nonce|salt|key|sign|reset|verif|csrf|cookie|api_?key|code|pin|captcha|invite/i;
const SECRET_NAME = /(?:^|_)(?:secret(?:_key)?|password|passwd|pwd|api_?key|apikey|access_?key|private_?key|client_?secret|jwt_?secret|signing_?key|encryption_?key|aes_?key|hmac_?key|auth_?token|access_?token|token|secret_token)(?:_\d+)?$|^(?:SECRET|PASSWORD|TOKEN)_|_SECRET_|SECRET_KEY_/i;
const NOT_SECRET_NAME = /(?:^|_)(?:url|uri|path|file|dir|name|header|field|param|type|algorithm|algo|prefix|length|len|expire\w*|timeout|ttl|endpoint|label|hint|regex|pattern|policy|validators?|hashers?|reset_timeout|min|max|lifetime|age|format|template|key_name|message|msg|error|placeholder|help_text|class)$/i;
const ROUTE = /(?:^|\.)(?:route|get|post|put|patch|delete|api_route|websocket|api_view|action)$/;

const isRouteFn = (fn: Fn) => fn.def.decorators.some((d) => ROUTE.test(dotted(d.k === "Call" ? d.func : d) ?? ""))
  || fn.params[0]?.name === "request" || (!!fn.cls && fn.params[1]?.name === "request") || (!!fn.cls && /^(?:get|post|put|patch|delete)$/.test(fn.name));
const name = (e: Expr | null | undefined) => (e ? dotted(e) ?? "" : "");
const constStr = (e: Expr | null | undefined): string | null => (e && e.k === "Const" && typeof e.value === "string" ? e.value : null);
const kw = (c: Call, k: string) => c.kw.find((x) => x.name === k)?.value;
const isFalse = (e: Expr | undefined) => !!e && e.k === "Const" && e.value === false;
const isTrue = (e: Expr | undefined) => !!e && e.k === "Const" && e.value === true;
const text = (e: Expr | null | undefined): string => [...walkExprs(e)].map((x) => (x.k === "Name" ? x.id : x.k === "Attr" ? x.attr : x.k === "Const" ? String(x.value) : "")).join(" ");
const REQUEST_SRC = /^(?:request|req|self\.request)\.(?:args|form|values|json|headers|cookies|GET|POST|COOKIES|META|query_params|data)$/;
const fromRequest = (e: Expr | null | undefined) => [...walkExprs(e)].some((x) => (x.k === "Attr" && REQUEST_SRC.test(name(x))) || (x.k === "Call" && /^(?:request|req|self\.request)\.(?:get_json|json)$/.test(name(x.func))) || (x.k === "Call" && x.func.k === "Attr" && /^get_(?:argument|cookie|secure_cookie|query_argument|body_argument)$/.test(x.func.attr)));

export function runRules(g: Graph, files: { path: string; text: string }[]): RuleFinding[] {
  const out: RuleFinding[] = [];
  const push = (f: RuleFinding) => { if (!out.some((o) => o.rule === f.rule && o.path === f.path && o.line === f.line)) out.push(f); };
  const allText = files.map((f) => f.text).join("\n");
  const fileText = new Map(files.map((f) => [f.path, f.text]));
  // a rate limiter actually wired in: an import of a limiter library, its decorator, or throttling settings
  const hasLimiter = /^[ \t]*(?:from|import)\s+(?:flask_limiter|slowapi|django_ratelimit|ratelimit|fastapi_limiter|axes|rest_framework\.throttling|limits)\b|@\w*(?:limiter|ratelimit)\w*(?:\.limit)?\b|throttle_classes\s*=|DEFAULT_THROTTLE_RATES|AXES_FAILURE_LIMIT/im.test(allText);
  const hasCsrfProtect = /CSRFProtect|csrf\.init_app|CsrfViewMiddleware|WTF_CSRF|csrf_token|fastapi_csrf|CSRFMiddleware/i.test(allText);

  // module-level code (settings, constants) is visited as a pseudo function body
  const scopes: { fn: Fn | null; path: string; body: Stmt[] }[] = [];
  const secretAt: { value: string; path: string; line: number; name: string }[] = [];
  for (const m of g.modules.values()) scopes.push({ fn: null, path: m.path, body: m.ast.body.filter((s) => s.k !== "Def" && s.k !== "Class") });
  for (const fn of g.fns.values()) scopes.push({ fn, path: fn.path, body: fn.def.body });

  for (const { fn, path, body } of scopes) {
    if (/(?:^|\/)(?:tests?|testing|spec)(?:\/|_)|(?:^|\/)tests?\.py$|test_\w+\.py$|_test\.py$|conftest\.py$/.test(path)) continue;
    const route = fn ? isRouteFn(fn) : false;
    const ctxWords = `${fn?.name ?? ""} ${path}`;
    const stmts = [...walkStmts(body)];
    const calls = [...walkExprs(body)].filter((e): e is Call => e.k === "Call");
    // names holding request data in this function (payload = await request.json(); amount = int(payload["amount"]))
    const reqNames = new Set<string>();
    for (let pass = 0; pass < 3; pass++) for (const st of stmts)
      if (st.k === "Assign" && (fromRequest(st.value) || [...walkExprs(st.value)].some((x) => x.k === "Name" && reqNames.has(x.id))))
        for (const t of st.targets) for (const x of walkExprs(t)) if (x.k === "Name") reqNames.add(x.id);
    const fromReq = (e: Expr | null | undefined) => fromRequest(e) || [...walkExprs(e)].some((x) => x.k === "Name" && reqNames.has(x.id));
    const bodyWords = [...walkExprs(body)].map((x) => (x.k === "Name" ? x.id : x.k === "Attr" ? x.attr : x.k === "Const" ? String(x.value) : "")).join(" ");

    // the assignment target each call's value goes to (computed once per scope)
    const targetOf = new Map<Call, string>();
    for (const st of stmts) if (st.k === "Assign") { const tt = st.targets.map(text).join(" "); for (const x of walkExprs(st.value)) if (x.k === "Call") targetOf.set(x, tt); }
    for (const c of calls) {
      const n = name(c.func);
      const short = c.func.k === "Attr" ? c.func.attr : c.func.k === "Name" ? c.func.id : "";
      const target = targetOf.get(c) ?? "";
      const securityUse = SECURITY_WORD.test(`${ctxWords} ${target} ${text(c)}`);

      // weak hash (md5 / sha1) unless explicitly not for security
      const algo = /^(?:hashlib\.)?(md5|sha1)$/.exec(n)?.[1] ?? (/^hashlib\.new$/.test(n) ? /^(md5|sha1)$/i.exec(constStr(c.args[0]) ?? "")?.[1] : undefined)
        ?? (/(?:^|\.)(?:MD5|SHA1|SHA)\.new$/.test(n) ? "md5/sha1" : undefined);
      if (algo && !isFalse(kw(c, "usedforsecurity")) && (securityUse || route))
        push({ rule: "weak_hash", status: securityUse ? "action" : "unknown", path, line: c.line, title: "弱いハッシュ関数（MD5・SHA-1）の使用",
          evidence: `${n}() を使っています。${securityUse ? "パスワード・トークンなど安全性が必要な値に使われている可能性が高く、" : ""}MD5・SHA-1 は衝突や総当たりに弱く、パスワードや署名には使えません（静的解析）。`,
          fix: "パスワードは bcrypt・argon2・PBKDF2 などの低速なハッシュ、改ざん検知は SHA-256 以上か HMAC を使う。安全性が不要な用途なら usedforsecurity=False を付けて明示する。",
          fixCode: "hashlib.sha256(data).hexdigest()  # パスワードは generate_password_hash(...)" });

      // predictable random for security values
      if ((/^random\.(?:random|randint|randrange|choice|choices|getrandbits|randbytes|uniform|sample|shuffle|normalvariate|gauss|triangular|betavariate|expovariate)$/.test(n)
          || (c.func.k === "Name" && /^(?:randint|randrange|choice|choices|getrandbits|randbytes)$/.test(c.func.id) && /from\s+random\s+import/.test(fileText.get(path) ?? "")))
          && (securityUse || route))
        push({ rule: "weak_random", status: securityUse ? "action" : "unknown", path, line: c.line, title: "予測可能な乱数（random モジュール）の使用",
          evidence: `${n || short}() は暗号用の乱数ではなく、出力から次の値を推測できます。${securityUse ? "トークン・パスワード・セッションなどに使うと推測されます" : "要求を処理するコードで使われており、用途によっては推測されます"}（静的解析）。`,
          fix: "secrets モジュール（secrets.token_urlsafe・secrets.randbelow）か random.SystemRandom を使う。", fixCode: "token = secrets.token_urlsafe(32)" });

      // cookies
      if (/(?:^|\.)set_cookie$/.test(n)) {
        const sec = kw(c, "secure"), http = kw(c, "httponly");
        const cname = constStr(c.args[0]) ?? constStr(kw(c, "key")) ?? "";
        if (isFalse(sec) || isFalse(http))
          push({ rule: "insecure_cookie", status: "action", path, line: c.line, title: "Cookie の Secure属性・HttpOnly属性を無効化",
            evidence: `set_cookie(${cname ? `"${cname}"` : "..."}) で ${isFalse(sec) ? "secure=False" : ""}${isFalse(sec) && isFalse(http) ? "・" : ""}${isFalse(http) ? "httponly=False" : ""} を指定しています。HTTP で送信されたりスクリプトから読まれたりします（静的解析）。`,
            fix: "secure=True, httponly=True, samesite=\"Lax\" を指定する。", fixCode: `response.set_cookie(${cname ? `"${cname}"` : "name"}, value, secure=True, httponly=True, samesite="Lax")` });
        else if (!sec || !http)
          push({ rule: "insecure_cookie", status: "unknown", path, line: c.line, title: "Cookie に Secure属性・HttpOnly属性の指定がない",
            evidence: `Cookie（${cname || "名前は変数"}）を ${!sec ? "secure" : ""}${!sec && !http ? "・" : ""}${!http ? "httponly" : ""} の指定なしで発行しています。${/session|token|auth|jwt|sid|remember|login/i.test(cname) ? "認証に関わる Cookie のため、盗まれると乗っ取りにつながります。" : ""}（静的解析。前段のプロキシでの付与は未確認）`,
            fix: "secure=True, httponly=True, samesite=\"Lax\" を指定する。" });
      }

      // weak ciphers / ECB / short RSA keys
      if (/(?:^|\.)(?:DES|DES3|ARC4|ARC2|Blowfish|RC4|TripleDES|CAST5|IDEA)(?:\.new)?$/.test(n) || /(?:^|\.)modes\.ECB$/.test(n)
          || c.args.concat(c.kw.map((k) => k.value)).some((a) => /(?:^|\.)MODE_ECB$/.test(name(a))))
        push({ rule: "weak_crypto", status: "action", path, line: c.line, title: "弱い暗号方式（DES・RC4・ECBモードなど）の使用",
          evidence: `${n}() で、解読やパターンの漏えいが知られている暗号方式・モードを使っています（静的解析）。`,
          fix: "AES-GCM（cryptography の AESGCM）や ChaCha20-Poly1305 など認証付き暗号を使う。" });
      if (/(?:^|\.)(?:generate_private_key|generate)$/.test(n) && /rsa|RSA/.test(n + text(c)) && [kw(c, "key_size"), c.args[0], c.args[1]].some((a) => a?.k === "Const" && typeof a.value === "number" && a.value < 2048 && a.value >= 256))
        push({ rule: "weak_crypto", status: "action", path, line: c.line, title: "短すぎるRSA鍵（2048ビット未満）による暗号化",
          evidence: "2048 ビット未満の RSA 鍵を生成しています（静的解析）。", fix: "3072 ビット以上の鍵を使う。" });

      // debug mode
      if (/(?:^|\.)run$/.test(n) && isTrue(kw(c, "debug")))
        push({ rule: "debug", status: "action", path, line: c.line, title: "デバッグモードで起動（スタックトレース・デバッガーの公開）",
          evidence: `${n}(debug=True) で起動しています。エラー時に内部情報が表示され、Werkzeug のデバッガーからコードを実行される可能性があります（静的解析）。`,
          fix: "debug は環境変数で切り替え、本番では必ず False にする。", fixCode: "app.run(debug=os.environ.get(\"FLASK_DEBUG\") == \"1\")" });

      // TLS verification disabled
      if ((/^(?:requests|httpx|session|client|s)\.(?:get|post|put|patch|delete|head|request|Client|AsyncClient|Session)$/.test(n) && isFalse(kw(c, "verify")))
          || /(?:^|\.)_create_unverified_context$/.test(n) || /(?:^|\.)disable_warnings$/.test(n) && /InsecureRequestWarning/.test(text(c)))
        push({ rule: "tls_verify", status: "action", path, line: c.line, title: "通信先の証明書の検証を無効化",
          evidence: `${n}() で TLS の証明書検証を無効にしています。通信を傍受・改ざんされても気付けません（静的解析）。`,
          fix: "verify=False を外し、社内CAが必要なら verify にCA証明書のパスを指定する。" });

      // JWT without signature verification
      if (/(?:^|\.)jwt\.decode$|^decode$/.test(n) && /jwt/i.test(n + (fileText.get(path)?.slice(0, 3000) ?? ""))) {
        const opts = kw(c, "options");
        const noVerify = isFalse(kw(c, "verify")) || (opts?.k === "Dict" && opts.keys.some((k, i) => constStr(k) === "verify_signature" && isFalse(opts.values[i])))
          || [...walkExprs(kw(c, "algorithms"))].some((x) => x.k === "Const" && String(x.value).toLowerCase() === "none");
        if (noVerify) push({ rule: "jwt", status: "action", path, line: c.line, title: "JWT の署名を検証せずに読み取り",
          evidence: "jwt.decode で署名の検証を無効にしています（verify=False・verify_signature: False・アルゴリズム none）。改ざんしたトークンが受け入れられます（静的解析）。",
          fix: "署名を検証し、algorithms に使用するアルゴリズム（例：[\"HS256\"]）を明示する。", fixCode: "jwt.decode(token, key, algorithms=[\"HS256\"])" });
      }

      // mass assignment: Model(**request_data) / obj.__dict__.update(request_data)
      if (route && (c.args.some((a) => a.k === "Star" && a.double && fromReq(a.value)) || c.kw.some((k) => k.name === null && fromReq(k.value))
          || (/(?:^|\.)update$/.test(n) && c.args.length === 1 && c.args[0].k === "Name" && reqNames.has(c.args[0].id) && c.func.k === "Attr" && !reqNames.has(name(c.func.value)))
          || (n === "setattr" && c.args.length === 3 && fromReq(c.args[1]) && fromReq(c.args[2]))))
        push({ rule: "mass_assignment", status: "action", path, line: c.line, title: "要求の項目をそのまま一括代入（Mass Assignment）",
          evidence: `${n}(**...) に要求の値をそのまま展開しています。role・is_admin など、利用者が変えてはいけない項目も書き換えられます（静的解析）。`,
          fix: "受け付ける項目を明示的に列挙して代入する（スキーマで許可した項目だけ）。" });

      // sensitive values written to logs
      if (/^(?:logging|logger|log|_logger|LOGGER|app\.logger|current_app\.logger|self\.logger)\.(?:debug|info|warning|warn|error|exception|critical)$|^print$/.test(n)) {
        const leaked = [...walkExprs({ k: "Seq", kind: "list", elts: c.args, line: c.line } as Expr)].find((x) => x.k === "Name" && /^(?:password|passwd|pwd|raw_password|new_password|token|reset_token|access_token|refresh_token|secret|api_key|otp|card_number|ssn|cvv)$/i.test(x.id)
          || (x.k === "Attr" && /^(?:password|token|reset_token|secret|api_key|otp)$/i.test(x.attr)));
        const reqLeak = c.args.slice(1).concat(c.args.length === 1 && c.args[0].k === "FStr" ? c.args[0].parts : []).find((a) => fromReq(a)
          && /authorization|cookie|token|password|passwd|secret|body|headers|api_?key|session|card|ssn/i.test(text(a) + " " + stmts.filter((st) => st.k === "Assign" && [...walkExprs(a)].some((x) => x.k === "Name" && st.targets.some((t) => t.k === "Name" && t.id === x.id))).map((st) => text((st as { value: Expr }).value)).join(" ")));
        if ((leaked || reqLeak) && n !== "print") push({ rule: "sensitive_log", status: "action", path, line: c.line, title: "パスワード・トークンをログに出力",
          evidence: `${n}() に ${leaked ? (leaked.k === "Name" ? leaked.id : (leaked as { attr: string }).attr) : "要求の本文・ヘッダー"} を渡しています。ログを読める人（運用者・ログ基盤）に秘密情報が漏れます（静的解析）。`,
          fix: "秘密情報はログに出さないか、伏せ字にしてから出力する。" });
      }

      // CSV export without formula neutralization
      if (/(?:^|\.)writerows?$/.test(n) && /csv/.test(fileText.get(path) ?? "") && !/startswith\(\s*\(?["'][=+\-@]|lstrip\(\s*["'][=+\-@]|sanitize|escape_csv|csv_safe|formula/i.test(fileText.get(path) ?? ""))
        push({ rule: "csv_injection", status: "unknown", path, line: c.line, title: "CSV 出力で数式の無害化をしていない（CSVインジェクション）",
          evidence: "CSV に値を書き出していますが、= + - @ で始まる値を無害化する処理が見当たりません。表計算ソフトで開くと数式として実行される可能性があります（静的解析）。",
          fix: "= + - @ タブ・改行で始まるセルの先頭に ' を付ける。" });

      // uploaded file saved without checking its type
      if (route && /\.save$/.test(n) && c.func.k === "Attr") {
        const recv = name(c.func.value);
        const fromFiles = stmts.some((s) => s.k === "Assign" && s.targets.some((t) => name(t) === recv) && /files/.test(text(s.value))) || /files/.test(recv);
        const checked = /allowed_file|ALLOWED_EXTENSIONS|allowed_ext|splitext|suffix|mimetype|content_type|imghdr|magic|filetype|endswith|guess_type|validate_\w*file/i.test(bodyWords);
        if (fromFiles && !checked) push({ rule: "upload", status: "action", path, line: c.line, title: "アップロードされたファイルの種類・内容を確認せずに保存",
          evidence: `${fn?.name}() はアップロードされたファイルを、拡張子・形式・サイズを確かめずに保存しています。スクリプトや実行ファイルを置かれる可能性があります（静的解析）。`,
          fix: "許可する拡張子と内容（マジックバイト）を確認し、保存名はサーバー側で生成する。ファイルは公開ディレクトリの外に保存する。" });
      }

      // an inline template that disables escaping, rendered with request data
      if (/(?:^|\.)render$/.test(n) && c.func.k === "Attr" && c.func.value.k === "Call" && /(?:^|\.)Template$/.test(name(c.func.value.func))
          && /\|\s*safe\b|autoescape\s+false|\{%\s*autoescape\s+off/i.test(constStr(c.func.value.args[0]) ?? "") && (c.kw.some((k) => fromReq(k.value)) || c.args.some((a) => fromReq(a))))
        push({ rule: "template_safe", status: "action", path, line: c.line, title: "外部入力をエスケープせずにHTML出力（テンプレートの safe・自動エスケープ無効）",
          evidence: "テンプレートで |safe（または自動エスケープの無効化）を使い、要求の値をそのまま HTML に出力しています（静的解析）。", fix: "|safe を外し、HTML を許可する必要があるなら bleach などで許可したタグだけに絞る。" });
      if ((/(?:^|\.)(?:getenv|get)$/.test(n) && /environ|getenv/.test(n)) && /^(?:\w*COOKIE_SECURE|SESSION_COOKIE_SECURE|SECURE_COOKIES?)$/.test(constStr(c.args[0]) ?? "") && /^(?:false|0|no|off|)$/i.test(constStr(c.args[1]) ?? "x"))
        push({ rule: "insecure_cookie", status: "unknown", path, line: c.line, title: "Cookie の Secure属性が既定で無効（環境変数が未設定のとき）",
          evidence: `${constStr(c.args[0])} が未設定のとき、Cookie は Secure なしで発行されます（静的解析。本番の環境変数は未確認）。`, fix: "既定値を true にし、開発環境だけ明示的に false にする。" });
      if (route && c.kw.some((k) => k.name !== null && /^(?:password|passwd|pwd)$/i.test(k.name) && fromReq(k.value) && !/hash|bcrypt|argon|pbkdf|make_password|encrypt/i.test(text(k.value)))
          && /(?:^|\.)(?:create|create_user|insert|save|add|update|User|Account|Member)$/.test(n) && !/create_user|create_superuser/.test(n)
          && !calls.some((x) => /hash|bcrypt|argon|pbkdf|scrypt|make_password|set_password|encrypt/i.test(name(x.func))))
        push({ rule: "plaintext_password", status: "action", path, line: c.line, title: "パスワードを平文で保存",
          evidence: `${n}() に要求のパスワードをハッシュ化せずに渡しています（静的解析）。`, fix: "make_password・generate_password_hash・bcrypt などでハッシュ化して保存する（Django では create_user / set_password を使う）。" });
      // security headers removed or weakened
      if (/(?:^|\.)(?:pop|__delitem__|remove)$/.test(n) && /X-Frame-Options|Content-Security-Policy|X-Content-Type-Options|Strict-Transport-Security/i.test(text(c)))
        push({ rule: "headers", status: "action", path, line: c.line, title: "セキュリティヘッダーを削除・無効化（クリックジャッキング等）",
          evidence: "応答から X-Frame-Options などのセキュリティヘッダーを取り除いています（静的解析）。", fix: "セキュリティヘッダーを削除せず、必要なら frame-ancestors で許可する相手を限定する。" });
    }

    for (const s of stmts) {
      if (s.k === "Assign") {
        const tgt = s.targets[0];
        const tname = tgt.k === "Name" ? tgt.id : tgt.k === "Attr" ? tgt.attr : tgt.k === "Sub" ? constStr(tgt.slice) ?? "" : "";
        const val = s.value;
        // hardcoded secrets
        const lit = constStr(val);
        if (lit !== null && lit.length >= 4 && SECRET_NAME.test(tname) && !NOT_SECRET_NAME.test(tname)
            && !/(?:^|_)(?:HEADER|HEADERS|ENV|ENV_VAR|VAR|NAME|FIELD|PARAM|COOKIE_NAME|KEY_NAME|CANONICAL|LEGACY)(?:_|$)/i.test(tname)
            && !/^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$/.test(lit) && !/^X-[\w-]+$/i.test(lit) && !/^(?:https?:|\/|\.\/|\$\{|\{\{|%\(|<|None$|null$|true$|false$)/i.test(lit) && !/\s{2,}|^\w+ \w+ \w+ \w+/.test(lit))
          secretAt.push({ value: lit, path, line: s.line, name: tname });
        // DEBUG = True (Django settings), app.debug = True, app.config["DEBUG"] = True
        if (isTrue(val) && /^(?:DEBUG|debug|TEMPLATE_DEBUG|PROPAGATE_EXCEPTIONS)$/.test(tname) && (fn === null || /config|settings|app/i.test(text(tgt))))
          push({ rule: "debug", status: "action", path, line: s.line, title: "デバッグモードが有効（エラー時に内部情報を表示）",
            evidence: `${tname} = True です。エラー時にスタックトレース・設定値・SQL などが利用者に表示されます（静的解析。本番で上書きされるかは未確認）。`,
            fix: "環境変数で切り替え、既定値は False にする。", fixCode: `${tname} = os.environ.get("DEBUG") == "1"` });
        // cookie / CSRF flags in settings
        if (isFalse(val) && /^(?:SESSION_COOKIE_SECURE|SESSION_COOKIE_HTTPONLY|CSRF_COOKIE_SECURE|CSRF_COOKIE_HTTPONLY|REMEMBER_COOKIE_SECURE|REMEMBER_COOKIE_HTTPONLY)$/.test(tname))
          push({ rule: "insecure_cookie", status: "action", path, line: s.line, title: `Cookie の${/HTTPONLY/.test(tname) ? "HttpOnly属性" : "Secure属性"}を無効化（${tname}）`,
            evidence: `${tname} = False です（静的解析）。`, fix: `${tname} = True にする。` });
        if (isFalse(val) && /^(?:WTF_CSRF_ENABLED|CSRF_ENABLED|WTF_CSRF_CHECK_DEFAULT)$/.test(tname))
          push({ rule: "csrf", status: "action", path, line: s.line, title: "CSRF 対策を無効化", evidence: `${tname} = False です。他サイトから利用者の操作を偽造されます（静的解析）。`, fix: `${tname} = True にする。` });
        if (/^(?:SESSION_COOKIE_SAMESITE|CSRF_COOKIE_SAMESITE)$/.test(tname) && (lit === "None" || val.k === "Const" && val.value === null))
          push({ rule: "insecure_cookie", status: "unknown", path, line: s.line, title: "Cookie の SameSite を None に設定", evidence: `${tname} が None です（静的解析）。`, fix: "Lax か Strict にする。" });
        if (/^X_FRAME_OPTIONS$/.test(tname) && lit && !/^(?:DENY|SAMEORIGIN)$/i.test(lit))
          push({ rule: "headers", status: "action", path, line: s.line, title: "クリックジャッキング対策（X-Frame-Options）を緩めている", evidence: `X_FRAME_OPTIONS = "${lit}" です（静的解析）。`, fix: "DENY か SAMEORIGIN にする。" });
        // Django MIDDLEWARE without CSRF protection
        if (/^(?:MIDDLEWARE|MIDDLEWARE_CLASSES)$/.test(tname) && val.k === "Seq" && val.elts.some((e) => /django\.middleware/.test(constStr(e) ?? "")) && !val.elts.some((e) => /CsrfViewMiddleware/.test(constStr(e) ?? "")))
          push({ rule: "csrf", status: "action", path, line: s.line, title: "CSRF 対策のミドルウェアが無効", evidence: "MIDDLEWARE に CsrfViewMiddleware がありません（静的解析）。", fix: "django.middleware.csrf.CsrfViewMiddleware を追加する。" });
        // CORS reflecting the request Origin with credentials
        if (tgt.k === "Sub" && /Access-Control-Allow-Origin/i.test(constStr(tgt.slice) ?? "") && fromReq(val)
            && stmts.some((x) => x.k === "Assign" && x.targets.some((t) => t.k === "Sub" && /Allow-Credentials/i.test(constStr(t.slice) ?? "")) && /true/i.test(text(x.value))))
          push({ rule: "cors", status: "action", path, line: s.line, title: "要求の Origin をそのまま許可（認証情報付きCORS）",
            evidence: "Access-Control-Allow-Origin に要求の Origin をそのまま返し、Allow-Credentials を true にしています。任意のサイトから利用者の権限でデータを読まれます（静的解析）。",
            fix: "許可するオリジンを一覧で持ち、一致した場合だけ返す。" });
        if (tgt.k === "Sub" && /X-Frame-Options|Content-Security-Policy/i.test(constStr(tgt.slice) ?? "") && (lit === "" || /ALLOWALL|ALLOW-FROM \*|frame-ancestors \*/i.test(lit ?? "")))
          push({ rule: "headers", status: "action", path, line: s.line, title: "セキュリティヘッダーを削除・無効化（クリックジャッキング等）", evidence: `${constStr(tgt.slice)} を無効な値にしています（静的解析）。`, fix: "DENY・SAMEORIGIN か frame-ancestors 'self' にする。" });
        // plaintext password stored from the request
        if (route && /^password$/i.test(tname) && tgt.k === "Attr" && fromRequest(val) && !calls.some((x) => /hash|bcrypt|argon|pbkdf|scrypt|make_password|set_password|encrypt/i.test(name(x.func))))
          push({ rule: "plaintext_password", status: "action", path, line: s.line, title: "パスワードを平文で保存",
            evidence: `${fn?.name}() は要求のパスワードをハッシュ化せずに ${text(tgt)} に保存しています（静的解析）。`, fix: "generate_password_hash・make_password・bcrypt などでハッシュ化して保存する。" });
      }
      if (s.k === "Assign" && route && s.op && /^[-+]=$/.test(s.op) && fromReq(s.value)
          && /balance|amount|credit|limit|total|stock|qty|quantity|points|wallet|fund|ledger|price/i.test(text(s.targets[0]) + " " + text(s.value))) {
        const names = [...walkExprs(s.value)].filter((x) => x.k === "Name" && reqNames.has(x.id)).map((x) => (x as { id: string }).id);
        const bounded = stmts.some((x) => x.k === "If" && [...walkExprs(x.test)].some((y) => y.k === "Cmp" && y.ops.some((o) => /[<>]/.test(o)) && [y.left, ...y.rights].some((z) => z.k === "Name" && names.includes(z.id))))
          || calls.some((x) => /^(?:max|min|clamp|conint|validate\w*)$/.test(name(x.func)) && x.args.some((a) => a.k === "Name" && names.includes(a.id)));
        if (!bounded) push({ rule: "business_logic", status: "unknown", path, line: s.line, title: "利用者が指定した金額・数量を範囲確認せずに計算（負の値などの業務ロジックの不備）",
          evidence: `${fn?.name}() は要求の値（${names.join("・") || "金額"}）を残高・数量の計算にそのまま使い、正の値か・上限内かを確認していません。負の値で残高を増やすなどの操作ができる可能性があります（静的解析）。`,
          fix: "金額・数量は 0 より大きく上限以下であることを確認し、残高の更新はサーバー側の状態と照合してから行う。" });
      }
      if (s.k === "Assign" && route && s.targets.some((t) => t.k === "Sub" && /^(?:state|status|approved|is_approved|role|tier|verified|is_admin|paid|plan)$/.test(constStr(t.slice) ?? "")
          || t.k === "Attr" && /^(?:state|status|approved|is_approved|role|tier|verified|is_admin|is_staff|is_superuser|paid|plan)$/.test(t.attr)) && fromReq(s.value))
        push({ rule: "business_logic", status: "action", path, line: s.line, title: "状態・権限の項目を利用者の指定どおりに設定（業務ロジックの不備）",
          evidence: `${fn?.name}() は承認状態・権限などの項目（${s.targets.map(text).join("")}）に、要求の値をそのまま入れています（静的解析）。`,
          fix: "状態の遷移はサーバー側で決め、利用者が指定できる値を許可した遷移だけに限る。" });
      if (s.k === "If" && fn) {
        // plaintext password comparison
        if ([...walkExprs(s.test)].some((x) => x.k === "Cmp" && (x.ops.includes("==") || x.ops.includes("!=")) && [x.left, ...x.rights].some((y) => y.k === "Attr" && /^(?:password|passwd|pwd)$/i.test(y.attr))
            && [x.left, ...x.rights].some((y) => /password|passwd|pwd/i.test(text(y)) && !(y.k === "Attr" && /^(?:password|passwd|pwd)$/i.test(y.attr)) || fromRequest(y))))
          push({ rule: "plaintext_password", status: "action", path, line: s.line, title: "パスワードを平文で比較（平文で保存されている）",
            evidence: "保存されたパスワードと入力をそのまま == で比べています。パスワードが平文で保存されていることを示します（静的解析）。",
            fix: "保存時にハッシュ化し、check_password_hash・check_password などで照合する。" });
        // authorization decided by a request-supplied marker
        const t = s.test;
        if (route && [...walkExprs(t)].some((x) => x.k === "Cmp" && [x.left, ...x.rights].some((y) => fromReq(y)) && /role|admin|badge|tier|level|staff|internal|bypass|trusted|privilege|superuser|is_?admin|access|debug|override|elevat/i.test(text(x)))
            // a grant, not a validation: the branch does not end in a refusal, and the request value is not
            // compared with a server-side secret (that is token authentication)
            && s.body.length > 0 && !(() => { const last = s.body[s.body.length - 1]; return last.k === "Raise" || (last.k === "Return" && /40[0-9]|Forbidden|error|Error|deny|denied/.test(text(last.value))); })()
            && ![...walkExprs(t)].some((x) => x.k === "Call" && /environ|getenv/.test(name(x.func)) || x.k === "Attr" && /(?:^|_)(?:TOKEN|SECRET|KEY|PASSWORD)(?:_|$)/.test(x.attr) || x.k === "Name" && /(?:token|secret|gate|expected|valid)_?(?:value|token|key)?$/i.test(x.id) && !reqNames.has(x.id)))
          push({ rule: "client_authz", status: "action", path, line: s.line, title: "要求の値（ヘッダー・Cookie・パラメーター）で権限を判定",
            evidence: `${fn.name}() は、利用者が自由に設定できる要求の値を比べて、権限のある処理・情報への分岐を決めています（静的解析）。`,
            fix: "権限はサーバー側のセッション・トークンに結び付いた利用者情報から判定する。" });
      }
      if (s.k === "Return" && s.value && (route || [...walkExprs(s.value)].some((x) => x.k === "Call" && /(?:^|\.)format_exc$/.test(name(x.func))))) {
        // exception details / tracebacks / environment returned to the client
        const ex = [...walkExprs(s.value)].some((x) => x.k === "Call" && (/(?:^|\.)format_exc$|(?:^|\.)format_exception$|(?:^|\.)print_exc$/.test(name(x.func))
          || (/^(?:str|repr)$/.test(name(x.func)) && x.args[0]?.k === "Name" && /^(?:e|ex|exc|err|error|exception)$/.test(x.args[0].id))))
          || [...walkExprs(s.value)].some((x) => x.k === "FStr" && x.parts.some((p) => p.k === "Name" && /^(?:e|ex|exc|err|error|exception)$/.test(p.id)));
        const trace = [...walkExprs(s.value)].some((x) => x.k === "Call" && /(?:^|\.)(?:format_exc|format_exception|print_exc)$/.test(name(x.func)));
        if (ex && (stmts.some((x) => x.k === "Try") || trace))
          push({ rule: "error_detail", status: trace ? "action" : "unknown", path, line: s.line, title: "例外の内容・スタックトレースを応答に含める（エラーの詳細の露出）",
            evidence: `${fn?.name}() は例外の内容をそのまま利用者に返しています。内部構造・SQL・ファイルパスが漏れます（静的解析）。`,
            fix: "利用者には一般的なメッセージと問い合わせ用IDだけを返し、詳細はサーバーのログに記録する。" });
        if ([...walkExprs(s.value)].some((x) => x.k === "Attr" && name(x) === "os.environ") || [...walkExprs(s.value)].some((x) => x.k === "Call" && /^(?:dict)$/.test(name(x.func)) && name(x.args[0]) === "os.environ"))
          push({ rule: "debug", status: "action", path, line: s.line, title: "環境変数などのデバッグ情報を応答に含める",
            evidence: `${fn?.name}() は os.environ（環境変数）を応答に含めています。秘密鍵や接続情報が漏れます（静的解析）。`, fix: "デバッグ用の情報を返す処理を削除するか、管理者だけに限定する。" });
      }
    }
    // csrf_exempt / xframe_options_exempt decorators
    if (fn) for (const d of fn.def.decorators) {
      const dn = name(d.k === "Call" ? d.func : d);
      if (/(?:^|\.)csrf_exempt$/.test(dn) || (/(?:^|\.)exempt$/.test(dn) && /csrf/.test(dn)))
        push({ rule: "csrf", status: "action", path, line: d.line, title: "CSRF 対策を無効化（csrf_exempt）", evidence: `${fn.name}() は CSRF の検証を除外しています。他サイトから利用者の操作を偽造されます（静的解析）。`, fix: "csrf_exempt を外し、API ならトークン認証に限定する。" });
      if (/(?:^|\.)xframe_options_exempt$/.test(dn))
        push({ rule: "headers", status: "action", path, line: d.line, title: "クリックジャッキング対策（X-Frame-Options）を除外", evidence: `${fn.name}() は X-Frame-Options を付けません（静的解析）。`, fix: "xframe_options_exempt を外す。" });
    }
    // login that tells "no such user" apart from "wrong password"
    if (fn && route && /login|signin|auth|reset|forgot/i.test(fn.name)) {
      const msgs = [...walkExprs(body)].filter((x) => x.k === "Const" && typeof x.value === "string").map((x) => String((x as { value: string }).value));
      const noUser = msgs.find((m) => /(?:user|account|email|username)[^.]{0,30}(?:not\s+(?:found|exist)|does\s*n[o']t\s+exist|unknown|invalid\s+user)|no\s+(?:such\s+)?(?:user|account)|存在しません|登録されていません/i.test(m));
      const badPw = msgs.find((m) => /(?:wrong|incorrect|invalid|bad)\s+password|password\s+(?:is\s+)?(?:wrong|incorrect|invalid)|パスワードが(?:違|間違)/i.test(m));
      void 0;
      if (noUser && badPw) push({ rule: "user_enum", status: "unknown", path, line: fn.def.line, title: "ログインの応答で利用者の存在が分かる（ユーザー列挙）",
        evidence: `${fn.name}() は「利用者が存在しない」場合と「パスワードが違う」場合で異なるメッセージを返します。登録済みのメールアドレス・ユーザー名を調べられます（静的解析）。`,
        fix: "どちらの場合も同じメッセージ（例：メールアドレスまたはパスワードが正しくありません）と同じ応答時間にする。" });
    }
    if (fn && route) {
      const refusals = stmts.filter((x): x is Extract<Stmt, { k: "If" }> => x.k === "If" && x.body.length > 0 && (() => { const l = x.body[x.body.length - 1]; return l.k === "Return" || l.k === "Raise"; })());
      const answer = (x: Extract<Stmt, { k: "If" }>) => text(x.body[x.body.length - 1] as unknown as Expr) + [...walkExprs(x.body)].map((y) => (y.k === "Const" ? String(y.value) : "")).join(" ");
      const exists = refusals.find((x) => [...walkExprs(x.test)].some((y) => (y.k === "Cmp" && (y.ops.includes("not in") || y.ops.includes("is"))) || y.k === "Unary" && y.op === "not"));
      const secret = refusals.find((x) => x !== exists && [...walkExprs(x.test)].some((y) => y.k === "Cmp" && y.ops.some((o) => o === "!=" || o === "==") && /pass(?:word)?|pwd|verifier|pin|otp|code|secret|token|answer|check_password|verify/i.test(text(y))));
      if (exists && secret && exists.line < secret.line && answer(exists) !== answer(secret))
        push({ rule: "user_enum", status: "unknown", path, line: exists.line, title: "応答の違いで利用者・識別子の存在が分かる（ユーザー列挙）",
          evidence: `${fn.name}() は、識別子が存在しない場合（${exists.line}行目）と、秘密の値が違う場合（${secret.line}行目）で異なる応答を返します。登録済みの利用者・識別子を調べられます（静的解析）。`,
          fix: "どちらの場合も同じ応答（同じステータスコードとメッセージ）にする。" });
    }
    // sensitive records written to local files without encryption
    for (const c of calls) {
      const n = name(c.func);
      if (!/(?:^|\.)(?:write_text|write|dump|dumps_to_file|to_csv)$/.test(n) || /^(?:logger|logging|sys\.std|response|self\.response|resp)/.test(n)) continue;
      const words = [...walkExprs(c.args)].map((x) => (x.k === "Const" ? String(x.value) : x.k === "Name" ? x.id : x.k === "Attr" ? x.attr : "")).join(" ");
      if (/\b(?:ssn|card|card_number|cvv|password|passwd|secret|bank_account|account_number|routing|tax_id|salary|dob|national_id|passport)\b/i.test(words) && !/encrypt|fernet|cipher|kms|seal/i.test(bodyWords))
        push({ rule: "plaintext_storage", status: "unknown", path, line: c.line, title: "機密情報を暗号化せずにファイルへ保存（平文での保存）",
          evidence: `${fn?.name ?? "モジュール"} の ${n}() で、カード番号・パスワードなどの機密項目を暗号化せずにファイルへ書き出しています（静的解析）。`,
          fix: "機密項目は保存しないか、暗号化（Fernet・KMS など）してから保存し、保存先のアクセス権を絞る。" });
    }
    // a GET route that changes data (state change reachable by a link: CSRF)
    if (fn && route && fn.def.decorators.some((d) => /(?:^|\.)(?:get|route)$/.test(name(d.k === "Call" ? d.func : d)) && !/POST|PUT|DELETE|PATCH|post|put|delete|patch/.test(text(d)))
        && calls.some((x) => /(?:^|\.)(?:commit|save|delete|insert|insert_one|update_one|executescript)$/.test(name(x.func)) || (/(?:^|\.)execute$/.test(name(x.func)) && /\b(?:INSERT|UPDATE|DELETE)\b/i.test(constStr(x.args[0]) ?? text(x.args[0]))))
        && /delete|remove|transfer|update|change|approve|grant|promote|withdraw|pay|send|reset|destroy|toggle|follow|vote|like|buy|purchase|cancel|add|create|edit|set_|move/i.test(fn.name) && !/^(?:get|list|show|view|index|search|logout|health|export|download)/i.test(fn.name))
      push({ rule: "csrf_get", status: "unknown", path, line: fn.def.line, title: "GET の要求でデータを変更（CSRF）",
        evidence: `${fn.name}() は GET で呼べるのに、データを書き込み・削除しています。画像やリンクを開かせるだけで、利用者の権限で操作されます（静的解析）。`,
        fix: "データを変える操作は POST などに限り、CSRF トークンで検証する。" });
    // login / password reset / registration without any rate limiting
    if (fn && route && !hasLimiter) {
      const routePath = fn.def.decorators.map((d) => (d.k === "Call" ? constStr(d.args[0]) ?? "" : "")).join(" ");
      if (/login|signin|sign_in|token|password|passwd|reset|forgot|register|signup|sign_up|otp|verify|2fa|mfa/i.test(`${fn.name} ${routePath}`) && /post|POST|login|signin|register|reset|token/i.test(fn.def.decorators.map((d) => text(d)).join(" ") + fn.name))
        push({ rule: "rate_limit", status: "unknown", path, line: fn.def.line, title: "ログイン・パスワード再設定などに試行回数の制限がない",
          evidence: `${fn.name}() は認証に関わる処理ですが、プロジェクト内に試行回数を制限する仕組み（Flask-Limiter・django-ratelimit・DRF のスロットルなど）が見当たりません。総当たりや大量送信を止められません（静的解析。前段の WAF などは未確認）。`,
          fix: "IP・アカウント単位の試行回数制限を入れる（例：Flask-Limiter の @limiter.limit(\"5/minute\")）。" });
    }
  }
  void hasCsrfProtect;
  // one root cause per secret value: the same key copied into several files is reported once
  const byValue = new Map<string, { value: string; path: string; line: number; name: string }[]>();
  for (const sct of secretAt) byValue.set(sct.value, [...(byValue.get(sct.value) ?? []), sct]);
  for (const group of byValue.values()) {
    const first = group[0];
    push({ rule: "hardcoded_secret", status: "action", path: first.path, line: first.line, title: "秘密値がソースに固定（値は表示しません）",
      evidence: `${first.name} に文字列が直接書かれています${group.length > 1 ? `。同じ値が他に${group.length - 1}か所あります（${group.slice(1, 6).map((g) => `${g.path}:${g.line}`).join("、")}${group.length > 6 ? " ほか" : ""}）` : ""}。ソースを読める人や公開リポジトリから知られ、署名の偽造や不正ログインに使われます（静的解析）。`,
      fix: "環境変数やシークレット管理サービスから読み込み、既に公開された値は無効化して作り直す。", fixCode: `${first.name} = os.environ["${first.name.toUpperCase()}"]` });
  }
  return out;
}
