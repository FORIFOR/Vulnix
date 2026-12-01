"use client";

import { useId, useMemo, useState, type KeyboardEvent, type ReactNode } from "react";
import type { RuntimeReport } from "@/lib/security-graph/graph";
import { proveFixes, type Run as ProofRun } from "@/lib/runtime/fixProof";

/** A finished runtime run, as the host recomputed it (verdicts never come from the isolated machine itself). */
export type RuntimeRun = RuntimeReport & { unplanned?: { method: string; path: string; reason: string }[] };
type Result = RuntimeRun["results"][number];
type Obs = Result["roles"][string];
export type CodeLocation = { file: string; line: number };

// ---- vocabulary ---------------------------------------------------------------------------------------------------

const VERDICT: Record<string, { label: string; chip: string; dot: string }> = {
  exploited: { label: "攻撃成立", chip: "bg-red-50 text-red-700 ring-red-200 dark:bg-red-950/50 dark:text-red-200 dark:ring-red-900", dot: "#dc2626" },
  unauthorized_success: { label: "権限外の要求が成功", chip: "bg-orange-50 text-orange-700 ring-orange-200 dark:bg-orange-950/40 dark:text-orange-200 dark:ring-orange-900", dot: "#ea580c" },
  defended: { label: "防御確認済み", chip: "bg-emerald-50 text-emerald-700 ring-emerald-200 dark:bg-emerald-950/40 dark:text-emerald-200 dark:ring-emerald-900", dot: "#059669" },
  review: { label: "要確認", chip: "bg-amber-50 text-amber-800 ring-amber-200 dark:bg-amber-950/40 dark:text-amber-200 dark:ring-amber-900", dot: "#d97706" },
  unverified: { label: "未検証", chip: "bg-zinc-100 text-zinc-600 ring-zinc-200 dark:bg-zinc-800 dark:text-zinc-300 dark:ring-zinc-700", dot: "#a1a1aa" },
};
const ORDER = ["exploited", "unauthorized_success", "review", "defended", "unverified"];
const ROLE: Record<string, string> = { subject: "本人", other_org: "他人のアカウント", same_org: "同じ組織の別アカウント", anonymous: "未ログイン", admin: "管理者", member: "メンバー" };
const ROLE_ORDER = ["subject", "admin", "same_org", "member", "other_org", "anonymous"];
const KIND: Record<string, string> = { object_ownership: "他人のデータ", authentication: "ログインの確認", function_level: "管理機能の権限",
  information_exposure: "一覧・応答からの漏えい", tenant_isolation: "組織の分離", account_takeover: "アカウントの乗っ取り", privilege_escalation: "権限の昇格" };
const ROLE_RESULT: Record<string, string> = { allowed: "成功（正常）", defended: "拒否された", unaffected: "要求は成功・本人の記録は変化なし",
  exploited: "突破された", succeeded: "要求が成功", review: "要確認", inconclusive: "判定できず", baseline_failed: "本人でも失敗" };

/** What kind of proof the check is: reading, changing, deleting, writing, or a privilege change. */
function operation(r: Result): string {
  if (r.kind === "privilege_escalation") return "権限変更";
  if (r.kind === "account_takeover") return "パスワード変更";
  if (r.method === "DELETE") return "削除";
  if (r.method === "GET" || r.method === "HEAD") return "取得";
  if (r.id.includes(".write.")) return "書き込み";
  return "更新";
}
/** Where the problem belongs, for the priority list. */
function category(r: Result): string {
  const denied = Object.values(r.roles ?? {}).filter((o) => o.expect === "deny");
  if (denied.some((o) => o.secret_seen) || r.kind === "information_exposure") return "情報漏えい";
  if (r.kind === "privilege_escalation" || r.kind === "function_level") return "権限管理";
  if (r.kind === "account_takeover") return "アカウント保護";
  if (r.kind === "authentication") return "認証";
  return "アクセス制御";
}
function severity(r: Result): { label: string; rank: number } {
  const denied = Object.values(r.roles ?? {}).filter((o) => o.expect === "deny");
  if (r.verdict !== "exploited") return { label: "中", rank: 3 };
  if (r.kind === "privilege_escalation" || r.kind === "account_takeover" || denied.some((o) => o.secret_seen)) return { label: "重大", rank: 0 };
  if (operation(r) !== "取得") return { label: "高", rank: 1 };
  return { label: "高", rank: 2 };
}
/** What a refused caller achieved, from the measured evidence (never from the status alone). */
function effectOf(r: Result): string {
  const denied = Object.values(r.roles ?? {}).filter((o) => o.expect === "deny");
  if (denied.some((o) => o.secret_seen)) return "本人のパスワードを平文で取得できた";
  if (r.kind === "account_takeover" && denied.some((o) => o.state_changed)) return "本人のパスワードを書き換え、新しいパスワードでログインできた";
  if (r.kind === "privilege_escalation" && denied.some((o) => o.state_changed))
    return r.id.endsWith(".signup") ? "登録時に自分へ管理者権限を付与できた" : "自分の権限を引き上げられた（読み戻しで確認）";
  if (r.id.startsWith("account.update") && denied.some((o) => o.state_changed)) return "本人のアカウント情報を書き換えられた";
  if (denied.some((o) => o.state_changed))
    return r.method === "DELETE" ? "本人の記録を削除できた" : operation(r) === "書き込み" ? "本人の記録に書き込めた" : "本人の記録を書き換えられた";
  if (denied.some((o) => o.marker_seen)) return "本人の合成データを取得できた";
  return "拒否されるべき要求が成功した（データ取得は未実証）";
}
function target(r: Result): string {
  if (r.kind === "account_takeover" || r.kind === "privilege_escalation" || r.exposure === "identity" || r.id.startsWith("account.")) return "本人のアカウント";
  if (r.kind === "function_level" || r.kind === "authentication") return "管理機能・保護されたAPI";
  return "本人の記録";
}
function attackersOf(r: Result): string[] {
  return Object.entries(r.roles ?? {}).filter(([, o]) => o.expect === "deny" && (o.verdict === "exploited" || o.verdict === "succeeded")).map(([role]) => role);
}

const FIX: Record<string, { text: string; diff: string }> = {
  object_ownership: { text: "記録を取り出す・変更する処理で、ログイン中の利用者が所有者であることを条件に含めます。所有者でなければ 404 を返し、存在も明かしません。",
    diff: "- item = db.get(Item, item_id)\n+ item = db.get(Item, item_id)\n+ if item is None or item.owner_id != current_user.id:\n+     raise HTTPException(status_code=404)" },
  account_update: { text: "変更するアカウントを本文の username ではなく、ログイン中の利用者から決めます。",
    diff: "- user = get_user_by_username(db, body.username)\n+ user = current_user  # 本文の username で対象を選ばない" },
  information_exposure: { text: "一覧・プロフィール・デバッグ用の応答から、他人の個人情報や秘密の項目を除きます。デバッグ用のエンドポイントは本番の構成で無効にします。",
    diff: "- return users\n+ return [UserPublic.model_validate(u) for u in users]  # 公開してよい項目だけ" },
  secret: { text: "応答からパスワード（ハッシュ値も含む）を除き、デバッグ用のエンドポイントは本番で無効にします。パスワードは平文で保存せず bcrypt などで保存します。",
    diff: "- return {\"users\": [u.json_debug() for u in users]}\n+ if not settings.DEBUG_ENDPOINTS:\n+     raise HTTPException(status_code=404)\n+ return {\"users\": [u.json() for u in users]}  # password を含めない" },
  authentication: { text: "このルートにログイン必須の確認を付け、未ログインには 401 を返します。",
    diff: "- def handler(...):\n+ def handler(..., current_user: User = Depends(get_current_user)):" },
  function_level: { text: "管理者ロールの確認を画面ではなく API 側で行い、一般の利用者には 403 を返します。",
    diff: "- def admin_handler(...):\n+ def admin_handler(..., admin: User = Depends(require_admin)):" },
  tenant_isolation: { text: "検索条件に組織 ID を必ず含め、他の組織の記録には 404 を返します。",
    diff: "- q = select(Item).where(Item.id == item_id)\n+ q = select(Item).where(Item.id == item_id, Item.org_id == current_user.org_id)" },
  account_takeover: { text: "パスワード変更では、対象をURLの値ではなくログイン中の利用者から決め、現在のパスワードの再入力を求めます。",
    diff: "- user = get_user(db, username)\n+ user = current_user\n+ if not verify_password(body.current_password, user.password_hash):\n+     raise HTTPException(status_code=403)" },
  privilege_escalation: { text: "利用者の入力から権限の項目（admin、role など）を受け付けず、権限の変更は管理者だけが行える別の処理に分けます。",
    diff: "- user.role = body.role\n+ if not current_user.is_admin:\n+     raise HTTPException(status_code=403)\n+ user.role = body.role" },
};
function fixOf(r: Result) {
  if (Object.values(r.roles ?? {}).some((o) => o.expect === "deny" && o.secret_seen)) return FIX.secret;
  if (r.id.startsWith("account.update")) return FIX.account_update;
  return FIX[r.kind] ?? { text: "期待どおりに拒否するよう、API側で呼び出し元の権限を確認します。", diff: "" };
}
/** Why a check is "review" rather than an attack or a defence. */
function reviewReason(r: Result): string | null {
  if (r.verdict !== "review") return null;
  const sawIdentity = Object.values(r.roles ?? {}).some((o) => o.expect === "deny" && o.marker_seen);
  if (r.exposure === "identity" && sawIdentity) return r.declared_auth
    ? "ログイン済みの他人に本人のメールアドレスが見えました。API仕様は認証を求めていますが、他人に見せてよいかは書かれていないため、攻撃成立とも安全とも判定していません。"
    : "本人のメールアドレスが見えました。API仕様にこの操作の公開範囲の記載がないため、攻撃成立とは断定せず要確認としています。仕様で非公開なら修正が必要です。";
  return "拒否されるべき呼び出し元の要求が成功しましたが、本人のデータの取得や記録の変化は観測していません。";
}
function unverifiedReason(r: Result): string {
  const roles = Object.values(r.roles ?? {});
  if (!roles.length) return "合成データ（記録）を用意できなかった";
  const own = roles.find((o) => o.expect === "allow");
  if (own && own.verdict === "baseline_failed")
    return own.status === null ? "本人の要求に応答がなかった" : own.status >= 200 && own.status < 300 ? "本人の応答に合成データが現れず、取得できたかを判定できない"
      : `本人でも失敗した（応答 ${own.status}）：前提のデータ・権限・外部サービスが不足`;
  return "応答から判定できなかった（タイムアウト・認証情報の不受理など）";
}
const cx = (...c: (string | false | null | undefined)[]) => c.filter(Boolean).join(" ");
const opKey = (m: string, p: string) => `${m} ${p}`;

/** The hunks of a patch that change the file a finding's handler lives in. */
function patchFor(patch: string | undefined, code: CodeLocation[]): string | null {
  if (!patch || !code.length) return null;
  const parts = patch.split(/^(?=--- a\/)/m);
  const hit = parts.filter((p) => { const m = /^\+\+\+ b\/(\S+)$/m.exec(p); return !!m && code.some((c) => c.file === m[1] || c.file.endsWith("/" + m[1])); });
  return hit.length ? hit.join("").split("\n").filter((l) => !l.startsWith("--- ") && !l.startsWith("+++ ")).join("\n").trim() : null;
}

// ---- small parts ----------------------------------------------------------------------------------------------------

function Chip({ v }: { v: string }) {
  const t = VERDICT[v] ?? VERDICT.unverified;
  return <span className={cx("inline-flex shrink-0 items-center gap-1.5 rounded-full px-2.5 py-0.5 text-xs font-medium ring-1 ring-inset", t.chip)}>
    <span aria-hidden className="h-1.5 w-1.5 rounded-full" style={{ background: t.dot }} />{t.label}</span>;
}
function Tag({ children }: { children: ReactNode }) {
  return <span className="inline-flex items-center rounded-md bg-zinc-100 px-2 py-0.5 text-xs text-zinc-700 dark:bg-zinc-800 dark:text-zinc-300">{children}</span>;
}
function Section({ id, title, note, children, aside }: { id?: string; title: string; note?: string; children: ReactNode; aside?: ReactNode }) {
  return (
    <section id={id} aria-label={title} className="scroll-mt-6 rounded-2xl border border-zinc-200/80 bg-white p-5 shadow-[0_1px_2px_rgba(0,0,0,0.04)] sm:p-7 dark:border-zinc-800 dark:bg-zinc-950">
      <div className="mb-5 flex flex-wrap items-end justify-between gap-2">
        <div><h2 className="text-lg font-semibold tracking-tight text-zinc-900 dark:text-zinc-50">{title}</h2>
          {note && <p className="mt-1 text-sm text-zinc-500">{note}</p>}</div>{aside}
      </div>
      {children}
    </section>
  );
}

// ---- attack path graph ----------------------------------------------------------------------------------------------

function AttackGraph({ attacks, onPick }: { attacks: Result[]; onPick: (id: string) => void }) {
  const arrow = `vx-arrow-${useId().replace(/[^A-Za-z0-9_-]/g, "")}`;
  if (!attacks.length) return <p className="text-[15px] text-zinc-600 dark:text-zinc-300">成立した攻撃はありません。拒否されるべき呼び出し元は、本人のデータの取得・変更ができませんでした。</p>;
  const cols: string[][] = [[], [], [], []];
  const ids = new Map<string, string>();
  const edges: { a: [number, string]; b: [number, string]; red: boolean }[] = [];
  const add = (i: number, v: string) => { if (!cols[i].includes(v)) cols[i].push(v); };
  for (const r of attacks) {
    const req = `${r.method} ${r.path}`, eff = effectOf(r), tgt = target(r), red = r.verdict === "exploited";
    ids.set(req, r.id);
    for (const role of attackersOf(r)) { add(0, ROLE[role] ?? role); edges.push({ a: [0, ROLE[role] ?? role], b: [1, req], red }); }
    add(1, req); add(2, eff); add(3, tgt);
    edges.push({ a: [1, req], b: [2, eff], red }, { a: [2, eff], b: [3, tgt], red });
  }
  const W = 1000, rowH = 64, boxH = 44, H = Math.max(...cols.map((c) => c.length)) * rowH + 40;
  const colX = [0, 190, 520, 820], boxW = [150, 290, 260, 180];
  const y = (i: number, v: string) => 36 + cols[i].indexOf(v) * rowH + (H - 36 - cols[i].length * rowH) / 2;
  const seen = new Set<string>();
  return (
    <>
      {/* phones: one card per attack, read top to bottom */}
      <ol className="space-y-3 md:hidden">{attacks.map((r) => (
        <li key={r.id}><button type="button" onClick={() => onPick(r.id)} className="w-full rounded-xl border border-zinc-200 p-3 text-left dark:border-zinc-800">
          {[attackersOf(r).map((x) => ROLE[x] ?? x).join("・"), `${r.method} ${r.path}`, effectOf(r), target(r)].map((v, i) => <div key={i}>
            {i > 0 && <div aria-hidden className="py-0.5 pl-4 text-sm leading-none text-red-500">↓</div>}
            <div className={cx("rounded-lg px-3 py-2 text-[15px]", i === 1 && "break-all font-mono text-sm", i === 2 ? "bg-red-50 font-medium text-red-800 dark:bg-red-950 dark:text-red-200" : "bg-zinc-50 dark:bg-zinc-900")}>{v}</div>
          </div>)}
        </button></li>))}</ol>
      <div className="hidden md:block">
        <svg viewBox={`0 0 ${W} ${H}`} role="group" aria-label="攻撃経路グラフ" className="w-full">
          <defs><marker id={arrow} viewBox="0 0 8 8" refX="7" refY="4" markerWidth="8" markerHeight="8" orient="auto"><path d="M0,0 L8,4 L0,8 z" fill="#dc2626" /></marker></defs>
          {["攻撃者", "要求", "観測された影響", "被害を受けたもの"].map((t, i) => <text key={t} x={colX[i]} y={16} fontSize={13} className="fill-zinc-400">{t}</text>)}
          {edges.map((e) => {
            const k = `${e.a.join()}>${e.b.join()}`; if (seen.has(k)) return null; seen.add(k);
            const x0 = colX[e.a[0]] + boxW[e.a[0]], y0 = y(e.a[0], e.a[1]) + boxH / 2, x1 = colX[e.b[0]] - 3, y1 = y(e.b[0], e.b[1]) + boxH / 2, mx = (x0 + x1) / 2;
            return <path key={k} d={`M${x0},${y0} C${mx},${y0} ${mx},${y1} ${x1},${y1}`} fill="none" stroke={e.red ? "#dc2626" : "#ea580c"} strokeWidth={2} markerEnd={`url(#${arrow})`} />;
          })}
          {cols.map((c, i) => c.map((v) => {
            const pick = i === 1 ? ids.get(v) : undefined;
            return <g key={`${i}${v}`} className={pick ? "cursor-pointer" : undefined} onClick={pick ? () => onPick(pick) : undefined}
              {...(pick ? { role: "button", tabIndex: 0, "aria-label": `${v} の検出結果を開く`,
                onKeyDown: (e: KeyboardEvent) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); onPick(pick); } } } : {})}>
              <rect x={colX[i]} y={y(i, v)} width={boxW[i]} height={boxH} rx={10}
                className={i === 2 ? "fill-red-50 stroke-red-300 dark:fill-red-950 dark:stroke-red-800" : "fill-white stroke-zinc-300 dark:fill-zinc-900 dark:stroke-zinc-700"} />
              <foreignObject x={colX[i] + 8} y={y(i, v) + 2} width={boxW[i] - 16} height={boxH - 4}>
                <div className={cx("flex h-full items-center text-[13px] leading-tight", i === 1 && "font-mono", i === 2 ? "font-medium text-red-800 dark:text-red-200" : "text-zinc-800 dark:text-zinc-100", pick && "underline decoration-zinc-300 underline-offset-2")}
                  style={{ overflow: "hidden", wordBreak: "break-all" }}>{v}</div>
              </foreignObject></g>;
          }))}
        </svg>
      </div>
    </>
  );
}

// ---- Sankey: refused callers → kind of check → measured outcome --------------------------------------------------------

function outcomeOf(v: string, check?: string): string {
  // "unaffected" (the request succeeded, the subject's record did not change) is a defence only in a defended check
  if (v === "unaffected") return check === "defended" ? "拒否された" : "判定できず";
  return v === "exploited" ? "突破された" : v === "succeeded" ? "要求が成功（未実証）" : v === "defended" ? "拒否された" : "判定できず";
}
const OUTCOME_COLOR: Record<string, string> = { "突破された": "#dc2626", "要求が成功（未実証）": "#ea580c", "拒否された": "#059669", "判定できず": "#a1a1aa" };

function Sankey({ results, onPick, picked }: { results: Result[]; onPick: (f: { col: number; name: string } | null) => void; picked: { col: number; name: string } | null }) {
  const flows: [string, string, string][] = [];
  for (const r of results) for (const [role, o] of Object.entries(r.roles ?? {}))
    if (o.expect === "deny") flows.push([ROLE[role] ?? role, KIND[r.kind] ?? r.kind, outcomeOf(o.verdict, r.verdict)]);
  if (!flows.length) return null;
  const cols = [0, 1, 2].map((i) => {
    const m = new Map<string, number>();
    for (const f of flows) m.set(f[i], (m.get(f[i]) ?? 0) + 1);
    return [...m.entries()];
  });
  const W = 1000, H = Math.min(520, Math.max(260, flows.length * 14)), colX = [0, 440, 790], nodeW = 12, gap = 34;
  const maxNodes = Math.max(...cols.map((c) => c.length));
  const unit = (H - 30 - gap * (maxNodes - 1)) / flows.length;
  const pos = cols.map((col) => {
    let y = 24; const out = new Map<string, { y: number; h: number; off: number; offIn: number }>();
    for (const [name, n] of col) { out.set(name, { y, h: Math.max(3, n * unit), off: 0, offIn: 0 }); y += n * unit + gap; }
    return out;
  });
  const links: { d: string; color: string; w: number; key: string; from: [number, string]; to: [number, string] }[] = [];
  for (let s = 0; s < 2; s++) {
    const pairs = new Map<string, number>();
    for (const f of flows) { const k = `${f[s]}\u0000${f[s + 1]}\u0000${f[2]}`; pairs.set(k, (pairs.get(k) ?? 0) + 1); }
    for (const [k, n] of [...pairs.entries()].sort()) {
      const [a, b, outcome] = k.split("\u0000");
      const A = pos[s].get(a)!, B = pos[s + 1].get(b)!, w = n * unit;
      const y0 = A.y + A.off + w / 2, y1 = B.y + B.offIn + w / 2; A.off += w; B.offIn += w;
      const x0 = colX[s] + nodeW, x1 = colX[s + 1], mx = (x0 + x1) / 2;
      links.push({ d: `M${x0},${y0} C${mx},${y0} ${mx},${y1} ${x1},${y1}`, color: OUTCOME_COLOR[outcome], w, key: `${s}-${k}`, from: [s, a], to: [s + 1, b] });
    }
  }
  const on = (c: number, n: string) => picked?.col === c && picked.name === n;
  const dim = (l: (typeof links)[number]) => picked && !((l.from[0] === picked.col && l.from[1] === picked.name) || (l.to[0] === picked.col && l.to[1] === picked.name));
  return (
    <figure className="space-y-3">
      <div className="overflow-x-auto">
        <svg viewBox={`0 0 ${W} ${H}`} role="group" aria-label="攻撃の流れ" className="w-full min-w-[640px]">
          {links.map((l) => <path key={l.key} d={l.d} stroke={l.color} strokeOpacity={dim(l) ? 0.08 : 0.3} strokeWidth={Math.max(1.5, l.w)} fill="none" />)}
          {pos.map((col, i) => [...col.entries()].map(([name, p]) => {
            const n = cols[i].find((c) => c[0] === name)?.[1];
            return <g key={`${i}-${name}`} className="cursor-pointer" role="button" tabIndex={0} aria-label={`${name}で絞り込む`}
              onClick={() => onPick(on(i, name) ? null : { col: i, name })} onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); onPick(on(i, name) ? null : { col: i, name }); } }}>
              <rect x={colX[i]} y={p.y} width={nodeW} height={p.h} rx={3} fill={i === 2 ? OUTCOME_COLOR[name] : "#3f3f46"} opacity={picked && !on(i, name) ? 0.4 : 1} />
              <text x={colX[i] + nodeW + 10} y={p.y + p.h / 2} dominantBaseline="middle" fontSize={14} strokeWidth={5} strokeLinejoin="round" style={{ paintOrder: "stroke" }}
                className={cx("fill-zinc-800 stroke-white dark:fill-zinc-100 dark:stroke-zinc-950", on(i, name) && "font-semibold")}>{name}（{n}）</text>
            </g>;
          }))}
        </svg>
      </div>
      <figcaption className="text-sm text-zinc-500">線の太さは<strong className="font-medium text-zinc-700 dark:text-zinc-300">試行数</strong>（拒否されるべき呼び出し元 × 検証項目）です。ノードを押すと下の検出結果を絞り込みます。</figcaption>
    </figure>
  );
}

// ---- permission matrix ----------------------------------------------------------------------------------------------

const CELL: Record<string, { label: string; cls: string }> = {
  allowed: { label: "許可", cls: "bg-sky-50 text-sky-800 dark:bg-sky-950/50 dark:text-sky-200" },
  defended: { label: "拒否", cls: "bg-emerald-50 text-emerald-800 dark:bg-emerald-950/50 dark:text-emerald-200" },
  unaffected: { label: "成功・影響なし", cls: "bg-emerald-50 text-emerald-800 dark:bg-emerald-950/50 dark:text-emerald-200" },
  exploited: { label: "突破", cls: "bg-red-600 font-semibold text-white" },
  succeeded: { label: "成功", cls: "bg-orange-500 font-semibold text-white" },
  review: { label: "要確認", cls: "bg-amber-50 text-amber-800 dark:bg-amber-950/50 dark:text-amber-200" },
  inconclusive: { label: "判定不可", cls: "bg-zinc-100 text-zinc-600 dark:bg-zinc-800 dark:text-zinc-300" },
  baseline_failed: { label: "本人も失敗", cls: "bg-zinc-100 text-zinc-600 dark:bg-zinc-800 dark:text-zinc-300" },
};
const LIMIT = 12;

function Matrix({ results: every, onPick }: { results: Result[]; onPick: (id: string) => void }) {
  const [all, setAll] = useState(false);
  const focus = every.filter((x) => x.verdict !== "defended");
  const results = all ? every : (focus.length ? focus : every).slice(0, LIMIT);
  const roles = ROLE_ORDER.filter((r) => every.some((x) => x.roles && r in x.roles));
  if (!roles.length) return null;
  const cell = (o: Obs | undefined, check: string) => {
    if (!o) return <span className="text-zinc-300 dark:text-zinc-700">—</span>;
    const c = o.verdict === "unaffected" && check !== "defended" ? CELL.inconclusive : CELL[o.verdict] ?? CELL.inconclusive;
    return <span title={`${o.expect === "allow" ? "期待：許可" : "期待：拒否"}／応答 ${o.status ?? "なし"}`}
      className={cx("inline-flex min-w-16 justify-center rounded-md px-2 py-1 text-[13px]", c.cls, o.expect === "deny" && "ring-1 ring-inset ring-zinc-300 dark:ring-zinc-600")}>{c.label}</span>;
  };
  return (
    <div className="space-y-3">
      <div className="hidden md:block">
        <table className="w-full border-separate border-spacing-y-1 text-[14px]">
          <thead><tr className="text-left text-[13px] text-zinc-500"><th className="pb-1 pr-3 font-normal">API 操作</th><th className="pb-1 pr-3 font-normal">内容</th>
            {roles.map((r) => <th key={r} className="px-1 pb-1 text-center font-normal">{ROLE[r] ?? r}</th>)}</tr></thead>
          <tbody>{results.map((x) => <tr key={x.id} className="cursor-pointer hover:bg-zinc-50 dark:hover:bg-zinc-900" onClick={() => onPick(x.id)}>
            <td className="max-w-[340px] truncate py-1 pr-3 font-mono text-[13px]" title={`${x.method} ${x.path}`}>
              <button type="button" className="max-w-full truncate text-left hover:underline" onClick={(e) => { e.stopPropagation(); onPick(x.id); }}>{x.method} {x.path}</button></td>
            <td className="pr-3"><Tag>{operation(x)}</Tag></td>
            {roles.map((r) => <td key={r} className="px-1 text-center">{cell(x.roles?.[r], x.verdict)}</td>)}
          </tr>)}</tbody>
        </table>
      </div>
      {/* phones: one card per API operation */}
      <ul className="space-y-2 md:hidden">{results.map((x) => <li key={x.id}>
        <button type="button" onClick={() => onPick(x.id)} className="w-full rounded-xl border border-zinc-200 p-3 text-left dark:border-zinc-800">
          <div className="flex items-center justify-between gap-2"><code className="min-w-0 break-all text-[13px]">{x.method} {x.path}</code><Tag>{operation(x)}</Tag></div>
          <dl className="mt-2 grid grid-cols-2 gap-1.5">{roles.filter((r) => x.roles?.[r]).map((r) =>
            <div key={r} className="flex items-center justify-between gap-1 rounded-lg bg-zinc-50 px-2 py-1 dark:bg-zinc-900"><dt className="text-xs text-zinc-500">{ROLE[r] ?? r}</dt><dd>{cell(x.roles?.[r], x.verdict)}</dd></div>)}</dl>
        </button></li>)}</ul>
      <p className="text-sm text-zinc-500">枠線のあるマスは、本来は拒否されるべき呼び出し元です。{!all && every.length > results.length && " 防御を確認した操作は省略しています。"}</p>
      {every.length > results.length || all ? <button type="button" onClick={() => setAll(!all)} className="text-sm font-medium text-zinc-700 underline underline-offset-4 dark:text-zinc-200">
        {all ? "問題のある操作だけ表示" : `すべての操作を表示（${every.length}件）`}</button> : null}
    </div>
  );
}

// ---- one finding ----------------------------------------------------------------------------------------------------

function Evidence({ r }: { r: Result }) {
  const roles = ROLE_ORDER.map((k) => [k, r.roles?.[k]] as const).filter((x): x is readonly [string, Obs] => !!x[1]);
  if (!roles.length) return <p className="text-sm text-zinc-500">この項目の合成データを用意できず、実行していません。</p>;
  const observed = (o: Obs) => [o.status === null ? "応答なし" : `応答 ${o.status}`,
    o.marker_seen ? "本人の合成データを含む" : o.same_as_missing ? "存在しないIDと同じ応答" : null,
    o.secret_seen ? "本人のパスワード（平文）を含む" : null].filter(Boolean).join("・");
  const impact = (o: Obs) => o.state_changed === true ? (o.expect === "allow" ? "本人の操作が反映された"
      : r.kind === "privilege_escalation" ? "権限が上がった（読み戻しで確認）" : r.kind === "account_takeover" ? "新しいパスワードでログインできた"
      : r.method === "DELETE" ? "本人の記録が削除された" : "本人の記録・アカウントが書き換わった")
    : o.state_changed === false ? "本人の記録は変わらなかった" : o.marker_seen && o.expect === "deny" ? "本人のデータが渡った" : "—";
  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[560px] text-[14px]">
        <thead className="text-left text-[13px] text-zinc-500"><tr><th className="py-1.5 pr-3 font-normal">呼び出し元</th><th className="pr-3 font-normal">期待結果</th>
          <th className="pr-3 font-normal">実測結果</th><th className="pr-3 font-normal">観測された影響</th><th className="font-normal">判定</th></tr></thead>
        <tbody>{roles.map(([role, o]) => <tr key={role} className="border-t border-zinc-100 dark:border-zinc-800">
          <td className="py-2 pr-3">{ROLE[role] ?? role}</td>
          <td className="pr-3">{o.expect === "allow" ? "成功する" : "拒否される"}</td>
          <td className="pr-3 text-zinc-700 dark:text-zinc-300">{observed(o)}</td>
          <td className={cx("pr-3", o.expect === "deny" && (o.state_changed || o.marker_seen || o.secret_seen) && "font-medium text-red-700 dark:text-red-300")}>{impact(o)}</td>
          <td className={cx(o.verdict === "exploited" ? "font-semibold text-red-700 dark:text-red-300" : o.verdict === "succeeded" ? "font-medium text-orange-700 dark:text-orange-300" : "")}>{ROLE_RESULT[o.verdict] ?? o.verdict}</td>
        </tr>)}</tbody>
      </table>
    </div>
  );
}

function Finding({ r, before, locate, onReverify, reverifyBusy, reverifyNote, open, setOpen, patch }: {
  r: Result; before?: Result; patch?: string; locate?: (method: string, path: string) => CodeLocation[]; onReverify?: () => void; reverifyBusy?: boolean; reverifyNote?: string;
  open: boolean; setOpen: (v: boolean) => void;
}) {
  const attack = r.verdict === "exploited" || r.verdict === "unauthorized_success";
  const code = locate?.(r.method, r.path) ?? [];
  const real = patchFor(patch, code);
  const fix = real ? { ...fixOf(r), diff: real } : fixOf(r);
  const fixed = !!real;
  const sev = severity(r);
  return (
    <li id={`finding-${r.id}`} className={cx("scroll-mt-6 rounded-xl border bg-white dark:bg-zinc-950", attack ? "border-zinc-200 dark:border-zinc-800" : "border-zinc-100 dark:border-zinc-900")}>
      <button type="button" aria-expanded={open} onClick={() => setOpen(!open)} className="flex w-full flex-wrap items-center gap-x-3 gap-y-1.5 p-4 text-left">
        <Chip v={r.verdict} />
        {attack && <span className={cx("text-xs font-semibold", sev.rank === 0 ? "text-red-700 dark:text-red-300" : "text-zinc-600 dark:text-zinc-300")}>深刻度 {sev.label}</span>}
        <code className="min-w-0 basis-full break-all text-[14px] text-zinc-900 sm:basis-0 sm:flex-1 dark:text-zinc-100">{r.method} {r.path}</code>
        <span className="flex gap-1.5"><Tag>{operation(r)}</Tag><Tag>{KIND[r.kind] ?? r.kind}</Tag></span>
      </button>
      {open && <div className="space-y-5 border-t border-zinc-100 px-4 pb-5 pt-4 dark:border-zinc-800">
        {attack && <p className="text-[16px] font-medium text-zinc-900 dark:text-zinc-50">{attackersOf(r).map((x) => ROLE[x] ?? x).join("・")}が{effectOf(r)}。</p>}
        {reviewReason(r) && <p className="rounded-lg bg-amber-50 px-3 py-2 text-[14px] text-amber-900 dark:bg-amber-950/40 dark:text-amber-200">{reviewReason(r)}</p>}
        {r.verdict === "unverified" && <p className="rounded-lg bg-zinc-50 px-3 py-2 text-[14px] text-zinc-700 dark:bg-zinc-900 dark:text-zinc-300">未検証の理由：{unverifiedReason(r)}。安全とは判定していません。</p>}
        <div><h5 className="mb-2 text-[13px] font-medium text-zinc-500">該当コード</h5>
          {code.length ? <ul className="flex flex-wrap gap-2">{code.slice(0, 4).map((c) => <li key={`${c.file}:${c.line}`}><code className="rounded-md bg-zinc-100 px-2 py-1 text-[13px] dark:bg-zinc-800">{c.file}:{c.line}</code></li>)}</ul>
            : <p className="text-[14px] text-zinc-500">静的解析でこのAPIの処理位置を特定できませんでした。</p>}</div>
        <div><h5 className="mb-2 text-[13px] font-medium text-zinc-500">実測の証拠</h5><Evidence r={r} /></div>
        {(attack || (fixed && before && before.verdict === "exploited")) && <div className="grid gap-4 lg:grid-cols-2">
          <div><h5 className="mb-2 text-[13px] font-medium text-zinc-500">修正方法</h5><p className="text-[15px] leading-relaxed text-zinc-800 dark:text-zinc-200">{fix.text}</p></div>
          {fix.diff && <div><h5 className="mb-2 text-[13px] font-medium text-zinc-500">{fixed ? "修正案（このアプリのコードへの差分・隔離環境のコピーに適用済み）" : "修正例（差分・フレームワークに合わせて読み替え）"}</h5>
            <pre className="overflow-x-auto rounded-lg bg-zinc-50 p-3 text-[13px] leading-relaxed dark:bg-zinc-900">{fix.diff.split("\n").map((l, i) =>
              <span key={i} className={cx("block", l.startsWith("+") ? "text-emerald-700 dark:text-emerald-300" : l.startsWith("-") ? "text-red-700 dark:text-red-300" : "")}>{l}</span>)}</pre></div>}
        </div>}
        {attack && <div className="flex flex-wrap items-center gap-3 rounded-lg bg-zinc-50 px-3 py-2.5 dark:bg-zinc-900">
          <span className="text-[14px] text-zinc-700 dark:text-zinc-300">再検証：{before ? <>前回 <Chip v={before.verdict} /> → 今回 <Chip v={r.verdict} /></> : "コードを修正して隔離環境に反映すると、同じ計画で実測し、前回との比較をここに表示します。"}</span>
          {onReverify && <button type="button" onClick={onReverify} disabled={reverifyBusy} className="rounded-lg bg-zinc-900 px-3 py-1.5 text-sm font-medium text-white hover:bg-zinc-700 disabled:opacity-50 dark:bg-zinc-100 dark:text-zinc-900">同じ計画で再検証を依頼</button>}
          {!onReverify && reverifyNote && <span className="text-[13px] text-zinc-500">{reverifyNote}</span>}
        </div>}
      </div>}
    </li>
  );
}

// ---- the page -------------------------------------------------------------------------------------------------------

/**
 * Runtime-first results: what actually happened in the isolated copy (not the static findings). Overview with the
 * coverage first, then the fixes to make, the attack paths, the flow of attempts, the permission matrix and every
 * finding with its evidence, code location, fix and re-verification.
 */
export function RuntimeResults({ run, title, previous, locate, onReverify, reverifyBusy, reverifyNote, patch, fixInfo }: {
  run: RuntimeRun; title: string; previous?: { run: RuntimeRun; title: string } | null; patch?: string;
  fixInfo?: { repeat: RuntimeRun | null; approvedSource: string | null; originalUnchanged: boolean | null };
  locate?: (method: string, path: string) => CodeLocation[]; onReverify?: () => void; reverifyBusy?: boolean; reverifyNote?: string;
}) {
  const [open, setOpen] = useState<Set<string>>(() => new Set());
  const [filter, setFilter] = useState<string | null>(null);
  const [flow, setFlow] = useState<{ col: number; name: string } | null>(null);
  const [showAll, setShowAll] = useState(false);
  const sorted = useMemo(() => [...run.results].sort((a, b) => ORDER.indexOf(a.verdict) - ORDER.indexOf(b.verdict)
    || severity(a).rank - severity(b).rank || a.path.localeCompare(b.path)), [run]);
  const counts = useMemo(() => { const c: Record<string, number> = {}; for (const r of run.results) c[r.verdict] = (c[r.verdict] ?? 0) + 1; return c; }, [run]);
  const attacks = sorted.filter((r) => r.verdict === "exploited" || r.verdict === "unauthorized_success");
  const before = useMemo(() => new Map((previous?.run.results ?? []).map((r) => [r.id, r])), [previous]);

  // coverage by API operation (not by check or attempt): each operation in one bucket — its worst measured verdict,
  // "unverified" when none of its checks reached a verdict, "unplanned" when no check could be planned
  const cov = useMemo(() => {
    const rank = ["exploited", "unauthorized_success", "review", "defended"];
    const byOp = new Map<string, Result[]>();
    for (const r of run.results) byOp.set(opKey(r.method, r.path), [...(byOp.get(opKey(r.method, r.path)) ?? []), r]);
    const bucket = new Map<string, string>();
    for (const [k, rs] of byOp) bucket.set(k, rank.find((v) => rs.some((r) => r.verdict === v)) ?? "unverified");
    const unplannedReason = new Map<string, string>();
    for (const u of run.unplanned ?? []) { const k = opKey(u.method, u.path); if (!byOp.has(k) && !unplannedReason.has(k)) unplannedReason.set(k, u.reason); }
    for (const k of unplannedReason.keys()) bucket.set(k, "unplanned");
    const n = (v: string) => [...bucket.values()].filter((b) => b === v).length;
    const all = bucket.size, decided = all - n("unverified") - n("unplanned");
    const reasons = new Map<string, number>();
    for (const reason of unplannedReason.values()) reasons.set(`計画できず：${reason}`, (reasons.get(`計画できず：${reason}`) ?? 0) + 1);
    for (const [k, rs] of byOp) if (bucket.get(k) === "unverified") { const t = `実行したが判定できず：${unverifiedReason(rs[0])}`; reasons.set(t, (reasons.get(t) ?? 0) + 1); }
    const attempts = run.results.reduce((m, r) => m + Object.values(r.roles ?? {}).filter((o) => o.expect === "deny").length, 0);
    const causes = new Set(attacks.map((r) => fixOf(r).text)).size;
    return { all, decided, n, attempts, causes, pct: all ? decided / all : 0, reasons: [...reasons.entries()].sort((a, b) => b[1] - a[1]) };
  }, [run, attacks]);
  const reasons = cov.reasons;

  const pick = (id: string) => {
    setOpen((s) => new Set(s).add(id)); setFilter(null); setFlow(null); setShowAll(true);
    requestAnimationFrame(() => document.getElementById(`finding-${id}`)?.scrollIntoView({ behavior: "smooth", block: "start" }));
  };
  const flowMatch = (r: Result) => !flow || Object.entries(r.roles ?? {}).some(([role, o]) => o.expect === "deny" && (
    (flow.col === 0 && (ROLE[role] ?? role) === flow.name) || (flow.col === 1 && (KIND[r.kind] ?? r.kind) === flow.name) || (flow.col === 2 && outcomeOf(o.verdict, r.verdict) === flow.name)));
  const shown = sorted.filter((r) => (!filter || r.verdict === filter) && flowMatch(r));
  const view = showAll || filter || flow ? shown : shown.slice(0, Math.max(LIMIT, attacks.length));
  const ex = counts.exploited ?? 0, un = counts.unauthorized_success ?? 0;
  const headline = ex ? `${ex}件の攻撃成立を確認しました` : un ? `攻撃成立は確認されませんでしたが、権限外の要求が ${un}件 成功しました` : "攻撃は成立しませんでした";
  const notVerified = cov.n("unverified") + cov.n("unplanned");
  const pct = (cov.pct * 100).toFixed(1);
  const bar = [
    { k: "攻撃成立", n: cov.n("exploited"), c: "bg-red-600" },
    { k: "権限外の要求が成功", n: cov.n("unauthorized_success"), c: "bg-orange-500" },
    { k: "要確認", n: cov.n("review"), c: "bg-amber-400" },
    { k: "防御確認済み", n: cov.n("defended"), c: "bg-emerald-500" },
    { k: "実行したが判定できず", n: cov.n("unverified"), c: "bg-zinc-400 dark:bg-zinc-600" },
    { k: "計画できず", n: cov.n("unplanned"), c: "bg-zinc-200 dark:bg-zinc-700" },
  ];
  const barTotal = bar.reduce((n, b) => n + b.n, 0) || 1;

  return (
    <section className="space-y-6 text-[15px] text-zinc-800 dark:text-zinc-200" aria-label="実行時検証の結果">
      {/* overview */}
      <Section title="Security overview" aside={<p className="text-[13px] text-zinc-500">計画 {run.plan_sha256.slice(0, 10)}… ・ {new Date(run.finished_at).toLocaleString()}</p>}>
        <p className="text-[15px] text-zinc-500">{title}</p>
        <p className="mt-1 text-sm text-zinc-500">{run.attestation?.ok ? "隔離環境（外部通信遮断）で検証完了・合成データのみ" : "隔離を確認できませんでした（防御確認済みは表示しません）"}</p>
        <p role="status" className={cx("mt-4 text-2xl font-semibold tracking-tight sm:text-[28px]", ex ? "text-red-700 dark:text-red-300" : "text-zinc-900 dark:text-zinc-50")}>{headline}</p>
        <div className="mt-6 grid grid-cols-2 gap-3 lg:grid-cols-4">
          {[{ k: "攻撃成立", n: String(ex).padStart(2, "0"), red: ex > 0, f: "exploited" },
            { k: "防御確認済み", n: String(counts.defended ?? 0).padStart(2, "0"), f: "defended" },
            { k: "未検証・計画できず", n: String(notVerified).padStart(2, "0"), f: "unverified", sub: `API操作の数：実行して判定できず ${cov.n("unverified")} ・ 計画できず ${cov.n("unplanned")}` },
            { k: "検証網羅率", n: `${pct}%`, sub: `API操作 ${cov.all}件のうち ${cov.decided}件を実測で判定` }].map((t) =>
            <button key={t.k} type="button" disabled={!t.f} aria-pressed={!!t.f && filter === t.f} onClick={() => t.f && setFilter(filter === t.f ? null : t.f)}
              className={cx("rounded-xl border p-4 text-left transition-colors", filter === t.f ? "border-zinc-900 dark:border-zinc-100" : "border-zinc-200 hover:border-zinc-400 dark:border-zinc-800", !t.f && "cursor-default hover:border-zinc-200")}>
              <span className="block text-[13px] text-zinc-500">{t.k}</span>
              <span className={cx("mt-1 block text-[32px] font-semibold leading-none tabular-nums", t.red ? "text-red-600 dark:text-red-400" : "text-zinc-900 dark:text-zinc-50")}>{t.n}</span>
              {t.sub && <span className="mt-2 block text-xs text-zinc-500">{t.sub}</span>}
            </button>)}
        </div>
        <div className="mt-6">
          <div className="flex h-2.5 overflow-hidden rounded-full bg-zinc-100 dark:bg-zinc-800" role="img" aria-label={`検証網羅率 ${pct}%`}>
            {bar.map((b) => b.n > 0 && <span key={b.k} className={b.c} style={{ width: `${(b.n / barTotal) * 100}%` }} />)}</div>
          <ul className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-[13px] text-zinc-600 dark:text-zinc-400">{bar.map((b) =>
            <li key={b.k} className="flex items-center gap-1.5"><span aria-hidden className={cx("h-2 w-2 rounded-full", b.c)} />{b.k} {b.n}</li>)}</ul>
          <p className="mt-2 text-[13px] text-zinc-500">数え方：棒と網羅率はAPI操作 {cov.all}件（1操作は最も重い結果で1回だけ数える） ・ 試行 {cov.attempts}回（拒否されるべき呼び出し元 × 検証項目） ・ 成立した攻撃の根本原因 {cov.causes}種類</p>
        </div>
        {reasons.length > 0 && <details className="mt-5 rounded-xl bg-zinc-50 px-4 py-3 dark:bg-zinc-900">
          <summary className="cursor-pointer text-[14px] font-medium">未検証 {notVerified}操作の理由（安全とは判定していません）</summary>
          <ul className="mt-2 space-y-1 text-[14px] text-zinc-700 dark:text-zinc-300">{reasons.map(([k, n]) => <li key={k} className="flex justify-between gap-3"><span>{k}</span><span className="tabular-nums text-zinc-500">{n}</span></li>)}</ul>
          {!!run.unplanned?.length && <details className="mt-2 text-[13px]"><summary className="cursor-pointer text-zinc-500">計画できなかった操作の一覧（{run.unplanned.length}件）</summary>
            <ul className="mt-1 space-y-0.5">{run.unplanned.map((u, i) => <li key={i}><code>{u.method} {u.path}</code>：{u.reason}</li>)}</ul></details>}
        </details>}
      </Section>

      {/* what to fix first */}
      {attacks.length > 0 && <Section title="優先して修正する項目" note="実測で成立した攻撃を、深刻度の順に並べています。押すと証拠と修正方法を開きます。">
        <ol className="divide-y divide-zinc-100 dark:divide-zinc-800">{[...attacks].sort((a, b) => severity(a).rank - severity(b).rank).map((r, i) =>
          <li key={r.id}><button type="button" onClick={() => pick(r.id)} className="flex w-full items-center gap-4 py-3.5 text-left">
            <span className="w-6 text-center text-sm tabular-nums text-zinc-400">{i + 1}</span>
            <span className="min-w-0 flex-1"><span className="block text-[16px] font-medium text-zinc-900 dark:text-zinc-50">{effectOf(r)}</span>
              <code className="mt-0.5 block break-all text-[13px] text-zinc-500">{r.method} {r.path}</code></span>
            <span className="hidden shrink-0 sm:block"><Tag>{category(r)}</Tag></span>
            <span className={cx("shrink-0 text-sm font-semibold", r.verdict === "exploited" ? "text-red-700 dark:text-red-300" : "text-orange-700 dark:text-orange-300")}>{severity(r).label}</span>
          </button></li>)}</ol>
      </Section>}

      <Section title="攻撃経路" note="拒否されるべき呼び出し元が、どの要求で、何を実際に起こしたか（実測した影響のみ）。要求を押すと該当の検出結果へ移動します。">
        <AttackGraph attacks={attacks} onPick={pick} />
      </Section>

      <Section title="攻撃の流れ" note="拒否されるべき呼び出し元 → 試した検証 → 実測の結果。成立・拒否・判定できずを色で区別しています。"
        aside={flow ? <button type="button" onClick={() => setFlow(null)} className="text-sm underline underline-offset-4">絞り込みを解除（{flow.name}）</button> : undefined}>
        <Sankey results={run.results} onPick={setFlow} picked={flow} />
      </Section>

      <Section title="権限マトリクス" note="API操作ごとに、各呼び出し元の期待と実測の結果。行を押すと検出結果を開きます。">
        <Matrix results={sorted} onPick={pick} />
      </Section>

      {previous && patch && <Section title="修正の効果（同じ検証計画で再検証）" note={`${previous.title} → ${title}`}>
        <FixEffect run={run} previous={previous.run} onPick={pick} info={fixInfo} />
      </Section>}

      {previous && <Section title="修正前後・構成間の比較" note={`${previous.title} → ${title}`}>
        <Compare run={run} previous={previous.run} />
      </Section>}

      <Section title="検出結果" note={filter || flow ? `絞り込み中：${filter ? VERDICT[filter]?.label : ""}${flow ? ` ${flow.name}` : ""}` : "すべての検証項目。攻撃が成立したものを先頭に表示しています。"}
        aside={filter ? <button type="button" onClick={() => setFilter(null)} className="text-sm underline underline-offset-4">絞り込みを解除</button> : undefined}>
        <ul className="space-y-2">{view.map((r) => <Finding key={r.id} r={r} before={before.get(r.id)} locate={locate} onReverify={onReverify} reverifyBusy={reverifyBusy} reverifyNote={reverifyNote} patch={patch}
          open={open.has(r.id)} setOpen={(v) => setOpen((s) => { const n = new Set(s); if (v) n.add(r.id); else n.delete(r.id); return n; })} />)}</ul>
        {shown.length > view.length && <button type="button" onClick={() => setShowAll(true)} className="mt-4 text-sm font-medium underline underline-offset-4">すべて表示（ほか {shown.length - view.length}件）</button>}
      </Section>
    </section>
  );
}

function Compare({ run, previous }: { run: RuntimeRun; previous: RuntimeRun }) {
  const [all, setAll] = useState(false);
  const before = new Map(previous.results.map((r) => [r.id, r]));
  const both = run.results.filter((r) => before.has(r.id));
  const changed = both.filter((r) => before.get(r.id)!.verdict !== r.verdict);
  const list = all ? both : changed;
  return (
    <div className="space-y-3">
      <p className="text-[15px]">結果が変わった項目 <strong className="tabular-nums">{changed.length}</strong>件 ・ 変化なし {both.length - changed.length}件</p>
      <ul className="divide-y divide-zinc-100 dark:divide-zinc-800">{list.map((r) => <li key={r.id} className="flex flex-wrap items-center gap-x-3 gap-y-1.5 py-2.5">
        <code className="min-w-0 basis-full break-all text-[14px] sm:basis-0 sm:flex-1">{r.method} {r.path}</code>
        <Chip v={before.get(r.id)!.verdict} /><span aria-hidden className="text-zinc-400">→</span><Chip v={r.verdict} /></li>)}</ul>
      {both.length > changed.length && <button type="button" onClick={() => setAll(!all)} className="text-sm underline underline-offset-4">{all ? "変わった項目だけ表示" : "すべて表示"}</button>}
    </div>
  );
}

/** Before and after a proposed fix, on the same checks. Every condition is measured or shown as unverified; a fix
 * that only refuses everyone fails (the legitimate caller must still succeed). */
function FixEffect({ run, previous, onPick, info }: { run: RuntimeRun; previous: RuntimeRun; onPick: (id: string) => void;
  info?: { repeat: RuntimeRun | null; approvedSource: string | null; originalUnchanged: boolean | null } }) {
  const proofs = proveFixes(previous as unknown as ProofRun, run as unknown as ProofRun, { repeat: (info?.repeat ?? null) as unknown as ProofRun | null,
    originalUnchanged: info?.originalUnchanged ?? null, approvedSource: info?.approvedSource ?? null });
  if (!proofs.length) return <p className="text-[15px] text-zinc-600 dark:text-zinc-300">修正前の実行で成立した攻撃はありませんでした。</p>;
  const before = new Map(previous.results.map((r) => [r.id, r])), now = new Map(run.results.map((r) => [r.id, r]));
  const n = { proven: proofs.filter((p) => p.outcome === "proven").length, failed: proofs.filter((p) => p.outcome === "failed").length };
  const mark = { pass: "✓", fail: "✕", unverified: "—" } as const;
  const state = (r: Result | undefined, which: "attack" | "legit") => {
    if (!r) return "未実行";
    const rs = Object.entries(r.roles ?? {}).filter(([, o]) => (which === "attack" ? o.expect === "deny" : o.expect === "allow"));
    if (!rs.length) return which === "legit" ? "実測なし" : "—";
    if (which === "attack") return rs.some(([, o]) => o.verdict === "exploited") ? "成功（攻撃成立）" : rs.every(([, o]) => o.verdict === "defended" || o.verdict === "unaffected") ? "拒否" : "判定できず";
    return rs.every(([, o]) => o.verdict === "allowed") ? "成功" : "失敗";
  };
  return (
    <div className="space-y-4">
      <p className="text-[15px]">修正効果を実証 <strong className="tabular-nums">{n.proven}</strong> / {proofs.length}件 ・ 不合格 {n.failed}件 ・ 未確認 {proofs.length - n.proven - n.failed}件
        <span className="block text-[13px] text-zinc-500">合格は、攻撃の阻止・正規操作の維持・他機能の維持・API互換・再現性・元のコードの保護・承認との一致をすべて実測で満たしたものだけです。</span></p>
      <ul className="space-y-3">{proofs.map((p) => {
        const b = before.get(p.id)!, a = now.get(p.id);
        return <li key={p.id} className="rounded-xl border border-zinc-200 p-4 dark:border-zinc-800">
          <div className="flex flex-wrap items-center gap-2">
            <button type="button" onClick={() => onPick(p.id)} className="min-w-0 flex-1 text-left text-[16px] font-medium text-zinc-900 hover:underline dark:text-zinc-50">{effectOf(b)}</button>
            <span className={cx("rounded-full px-3 py-1 text-[13px] font-semibold", p.outcome === "proven" ? "bg-emerald-600 text-white" : p.outcome === "failed" ? "bg-red-600 text-white" : "bg-zinc-200 text-zinc-700 dark:bg-zinc-800 dark:text-zinc-200")}>
              {p.outcome === "proven" ? "修正効果を実証" : p.outcome === "failed" ? "不合格" : "未確認の条件あり"}</span>
          </div>
          <code className="mt-1 block break-all text-[13px] text-zinc-500">{p.method} {p.path}</code>
          <div className="mt-3 grid gap-3 sm:grid-cols-2">
            {([["修正前", b], ["修正後", a]] as const).map(([label, r]) =>
              <div key={label} className={cx("rounded-lg p-3", r?.verdict === "exploited" ? "bg-red-50 dark:bg-red-950/40" : r?.verdict === "defended" ? "bg-emerald-50 dark:bg-emerald-950/40" : "bg-zinc-50 dark:bg-zinc-900")}>
                <div className="flex items-center justify-between gap-2"><span className="text-[13px] text-zinc-500">{label}</span>{r && <Chip v={r.verdict} />}</div>
                <p className="mt-2 text-[15px]">不正な操作：{state(r, "attack")}</p><p className="text-[15px]">正規の操作：{state(r, "legit")}</p>
              </div>)}
          </div>
          <ul className="mt-3 space-y-1.5">{p.conditions.map((c) => <li key={c.key} className="flex gap-2 text-[14px]">
            <span aria-hidden className={cx("w-4 shrink-0 text-center font-semibold", c.state === "pass" ? "text-emerald-600" : c.state === "fail" ? "text-red-600" : "text-zinc-400")}>{mark[c.state]}</span>
            <span><span className="font-medium">{c.label}</span><span className="sr-only">：{c.state === "pass" ? "合格" : c.state === "fail" ? "不合格" : "未確認"}</span>
              <span className="text-zinc-500"> — {c.detail}</span></span></li>)}</ul>
        </li>;
      })}</ul>
    </div>
  );
}
