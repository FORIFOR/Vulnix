"use client";

import { useMemo, useState } from "react";
import type { RuntimeReport } from "@/lib/security-graph/graph";

/** A finished runtime run, as the host recomputed it (verdicts never come from the isolated machine itself). */
export type RuntimeRun = RuntimeReport & { unplanned?: { method: string; path: string; reason: string }[] };
type Result = RuntimeRun["results"][number];

const VERDICT: Record<string, { label: string; tone: string; dot: string }> = {
  exploited: { label: "攻撃成立", tone: "border-red-200 bg-red-50 text-red-800 dark:border-red-900 dark:bg-red-950/40 dark:text-red-200", dot: "#dc2626" },
  unauthorized_success: { label: "権限外の要求が成功", tone: "border-orange-200 bg-orange-50 text-orange-800 dark:border-orange-900 dark:bg-orange-950/40 dark:text-orange-200", dot: "#ea580c" },
  defended: { label: "防御確認済み", tone: "border-emerald-200 bg-emerald-50 text-emerald-800 dark:border-emerald-900 dark:bg-emerald-950/40 dark:text-emerald-200", dot: "#059669" },
  review: { label: "要確認", tone: "border-amber-200 bg-amber-50 text-amber-800 dark:border-amber-900 dark:bg-amber-950/40 dark:text-amber-200", dot: "#d97706" },
  unverified: { label: "未確認", tone: "border-zinc-200 bg-zinc-50 text-zinc-700 dark:border-zinc-700 dark:bg-zinc-900 dark:text-zinc-300", dot: "#a1a1aa" },
};
const ORDER = ["exploited", "unauthorized_success", "review", "defended", "unverified"];
const ROLE: Record<string, string> = { subject: "本人", other_org: "他人のアカウント", same_org: "同じ組織の別アカウント", anonymous: "未ログイン", admin: "管理者", member: "メンバー" };
const KIND: Record<string, string> = { object_ownership: "他人のデータ（所有者の確認）", authentication: "ログインの確認", function_level: "管理機能の権限",
  information_exposure: "一覧・応答からの漏えい", tenant_isolation: "組織の分離" };
const ROLE_RESULT: Record<string, string> = { allowed: "許可（正常）", defended: "拒否（防御）", exploited: "データ取得・改変", succeeded: "要求が成功",
  review: "要確認", inconclusive: "判定不能", baseline_failed: "本人でも失敗" };
const FIX: Record<string, string> = {
  object_ownership: "記録を取り出す・変更する処理で、ログイン中の利用者が所有者であることを条件に含めます（例：WHERE id = :id AND owner_id = :current_user）。所有者でなければ 404 を返し、存在も明かしません。",
  information_exposure: "一覧・プロフィール・デバッグ用の応答から、他人の個人情報（メールアドレス、パスワード、秘密の項目）を除きます。デバッグ用のエンドポイントは本番の構成で無効にします。",
  authentication: "このルートにログイン必須の確認（認証の依存関係・デコレーター）を付け、未ログインには 401 を返します。",
  function_level: "管理者ロールの確認を画面ではなく API 側で行い、一般の利用者には 403 を返します。",
  tenant_isolation: "検索条件に組織 ID を必ず含め、他の組織の記録には 404 を返します。",
};

function attackOutcome(v: string): string {
  return v === "exploited" ? "データ取得・改変" : v === "succeeded" ? "要求が成功" : v === "defended" ? "拒否（防御）" : "判定不能・要確認";
}
const OUTCOME_COLOR: Record<string, string> = { "データ取得・改変": "#dc2626", "要求が成功": "#ea580c", "拒否（防御）": "#059669", "判定不能・要確認": "#a1a1aa" };

/** Callers that should have been refused → what they tried → what happened, weighted by the number of attempts. */
function Sankey({ results }: { results: Result[] }) {
  const flows: [string, string, string][] = [];
  for (const r of results) for (const [role, o] of Object.entries(r.roles ?? {}))
    if (o.expect === "deny") flows.push([ROLE[role] ?? role, KIND[r.kind] ?? r.kind, attackOutcome(o.verdict)]);
  if (!flows.length) return null;
  const cols = [0, 1, 2].map((i) => {
    const m = new Map<string, number>();
    for (const f of flows) m.set(f[i], (m.get(f[i]) ?? 0) + 1);
    return [...m.entries()];
  });
  // labels sit beside their bar on the outer columns and above it in the middle, so none of them cross
  const W = 760, H = Math.max(180, flows.length * 16), colX = [8, 330, 600], nodeW = 10, gap = 22;
  const unit = (H - 16 - gap * 5) / flows.length;
  const pos = cols.map((col) => {
    let y = 16; const out = new Map<string, { y: number; h: number; off: number; offIn: number }>();
    for (const [name, n] of col) { out.set(name, { y, h: n * unit, off: 0, offIn: 0 }); y += n * unit + gap; }
    return out;
  });
  const links: { d: string; color: string; w: number; key: string }[] = [];
  for (let s = 0; s < 2; s++) {
    const pairs = new Map<string, number>();
    for (const f of flows) pairs.set(`${f[s]}\u0000${f[s + 1]}\u0000${f[2]}`, (pairs.get(`${f[s]}\u0000${f[s + 1]}\u0000${f[2]}`) ?? 0) + 1);
    for (const [k, n] of [...pairs.entries()].sort()) {
      const [a, b, outcome] = k.split("\u0000");
      const A = pos[s].get(a)!, B = pos[s + 1].get(b)!, w = n * unit;
      const y0 = A.y + A.off + w / 2, y1 = B.y + B.offIn + w / 2; A.off += w; B.offIn += w;
      const x0 = colX[s] + nodeW, x1 = colX[s + 1], mx = (x0 + x1) / 2;
      links.push({ d: `M${x0},${y0} C${mx},${y0} ${mx},${y1} ${x1},${y1}`, color: OUTCOME_COLOR[outcome], w, key: `${s}-${k}` });
    }
  }
  return (
    <figure className="space-y-1">
      <figcaption className="text-xs text-zinc-500">拒否されるべき呼び出し元 → 試した操作 → 実測の結果（線の太さは試行数）</figcaption>
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label="攻撃の流れ" className="w-full" style={{ maxHeight: 420 }}>
        {links.map((l) => <path key={l.key} d={l.d} stroke={l.color} strokeOpacity={0.28} strokeWidth={Math.max(1, l.w)} fill="none" />)}
        {pos.map((col, i) => [...col.entries()].map(([name, p]) => (
          <g key={`${i}-${name}`}>
            <rect x={colX[i]} y={p.y} width={nodeW} height={Math.max(2, p.h)} rx={2} fill={i === 2 ? OUTCOME_COLOR[name] : "#3f3f46"} />
            <text x={i === 1 ? colX[i] - 2 : colX[i] + nodeW + 6} y={i === 1 ? p.y - 5 : p.y + p.h / 2} dominantBaseline={i === 1 ? "auto" : "middle"}
              textAnchor={i === 1 ? "middle" : "start"}
              className="fill-zinc-700 dark:fill-zinc-200" fontSize={11}>{name}（{cols[i].find((c) => c[0] === name)?.[1]}）</text>
          </g>)))}
      </svg>
    </figure>
  );
}

function Badge({ v }: { v: string }) {
  const t = VERDICT[v] ?? VERDICT.unverified;
  return <span className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-xs font-medium ${t.tone}`}>
    <span aria-hidden className="h-1.5 w-1.5 rounded-full" style={{ background: t.dot }} />{t.label}</span>;
}

function Evidence({ r }: { r: Result }) {
  const roles = Object.entries(r.roles ?? {});
  if (!roles.length) return <p className="text-xs text-zinc-500">この項目の合成データを用意できず、実行していません。</p>;
  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[420px] text-xs">
        <thead className="text-left text-zinc-500"><tr><th className="py-1 pr-2 font-normal">呼び出し元</th><th className="pr-2 font-normal">期待</th>
          <th className="pr-2 font-normal">応答</th><th className="pr-2 font-normal">合成データ</th><th className="pr-2 font-normal">記録の変化</th><th className="font-normal">判定</th></tr></thead>
        <tbody>{roles.map(([role, o]) => <tr key={role} className="border-t border-zinc-100 dark:border-zinc-800">
          <td className="py-1 pr-2">{ROLE[role] ?? role}</td><td className="pr-2">{o.expect === "allow" ? "許可" : "拒否"}</td>
          <td className="pr-2 font-mono">{o.status ?? "—"}</td><td className="pr-2">{o.marker_seen ? "含まれていた" : "なし"}</td>
          <td className="pr-2">{o.state_changed === true ? "変わった" : o.state_changed === false ? "変わらない" : "—"}</td>
          <td className={o.verdict === "exploited" || o.verdict === "succeeded" ? "font-medium text-red-700 dark:text-red-300" : ""}>{ROLE_RESULT[o.verdict] ?? o.verdict}</td></tr>)}</tbody>
      </table>
    </div>
  );
}

function pathOf(r: Result): string {
  const attacker = Object.entries(r.roles ?? {}).filter(([, o]) => o.expect === "deny" && (o.verdict === "exploited" || o.verdict === "succeeded")).map(([role]) => ROLE[role] ?? role);
  const effect = Object.values(r.roles ?? {}).some((o) => o.expect === "deny" && o.state_changed) ? "本人の記録を変更・削除できた"
    : Object.values(r.roles ?? {}).some((o) => o.expect === "deny" && o.marker_seen) ? "本人の合成データを取得できた" : "拒否されるべき要求が成功した";
  return `${attacker.join("・") || "—"} → ${r.method} ${r.path} → ${effect}`;
}

/**
 * Runtime-first results: what actually happened in the isolated copy (not the static findings). Works without any
 * static match, so a backend-only app shows its measured attacks, defences, evidence, fixes and the comparison with
 * an earlier run (another configuration, or the code before a fix).
 */
export function RuntimeResults({ run, title, previous }: { run: RuntimeRun; title: string; previous?: { run: RuntimeRun; title: string } | null }) {
  const [open, setOpen] = useState<string | null>(null);
  const [filter, setFilter] = useState<string | null>(null);
  const counts = useMemo(() => {
    const c: Record<string, number> = {};
    for (const r of run.results) c[r.verdict] = (c[r.verdict] ?? 0) + 1;
    return c;
  }, [run]);
  const sorted = useMemo(() => [...run.results].sort((a, b) => ORDER.indexOf(a.verdict) - ORDER.indexOf(b.verdict) || a.path.localeCompare(b.path)), [run]);
  const shown = filter ? sorted.filter((r) => r.verdict === filter) : sorted;
  const attacks = sorted.filter((r) => r.verdict === "exploited" || r.verdict === "unauthorized_success");
  const before = useMemo(() => new Map((previous?.run.results ?? []).map((r) => [r.id, r])), [previous]);
  const compared = previous ? sorted.filter((r) => before.has(r.id)) : [];
  return (
    <section aria-label="実行時検証の結果" className="space-y-4 rounded-xl border border-zinc-200 bg-white p-4 dark:border-zinc-800 dark:bg-zinc-950">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h3 className="text-base font-semibold">実測の結果：{title}</h3>
        <p className="text-xs text-zinc-500">計画 {run.plan_sha256.slice(0, 12)}… ／ {run.finished_at.slice(0, 19).replace("T", " ")} ／ {run.attestation?.ok ? "隔離を確認済み" : "隔離を確認できず（防御確認なし）"}</p>
      </div>
      <div className="grid grid-cols-2 gap-2 sm:grid-cols-6">
        {[...ORDER, "unplanned"].map((k) => {
          const n = k === "unplanned" ? run.unplanned?.length ?? 0 : counts[k] ?? 0;
          const label = k === "unplanned" ? "計画できず" : VERDICT[k].label;
          return <button key={k} type="button" aria-pressed={filter === k} disabled={k === "unplanned"} onClick={() => setFilter(filter === k ? null : k)}
            className={`rounded-lg border px-3 py-2 text-left transition-colors ${filter === k ? "border-zinc-900 dark:border-zinc-100" : "border-zinc-200 hover:border-zinc-400 dark:border-zinc-800"}`}>
            <span className="block text-[11px] text-zinc-500">{label}</span><span className="text-xl font-semibold tabular-nums">{n}</span></button>;
        })}
      </div>
      <p className="text-xs text-zinc-500">「攻撃成立」は拒否されるべき呼び出し元が本人の合成データを取得・変更できたことを実測したもの、「権限外の要求が成功」はデータの取得までは確認していないもの、「防御確認済み」は本人では成功し、それ以外は拒否されたことを隔離環境で確認したものです。静的解析の指摘とは別に表示しています。</p>

      {attacks.length > 0 && <div className="space-y-2">
        <h4 className="text-sm font-semibold">成立した攻撃経路</h4>
        <ol className="space-y-2">{attacks.map((r) => <li key={r.id} className="rounded-lg border border-red-100 p-3 dark:border-red-900/60">
          <div className="flex flex-wrap items-center gap-2"><Badge v={r.verdict} /><span className="text-xs text-zinc-500">{KIND[r.kind] ?? r.kind}</span></div>
          <p className="mt-1 break-words font-mono text-xs">{pathOf(r)}</p>
          <p className="mt-2 text-xs"><span className="font-medium">修正方法：</span>{FIX[r.kind] ?? "期待どおりに拒否するよう、API側で権限を確認します。"}</p>
        </li>)}</ol>
      </div>}

      <Sankey results={run.results} />

      {previous && compared.length > 0 && <div className="space-y-1">
        <h4 className="text-sm font-semibold">比較：{previous.title} → {title}</h4>
        <ul className="divide-y divide-zinc-100 text-xs dark:divide-zinc-800">{compared.map((r) => {
          const b = before.get(r.id)!;
          return <li key={r.id} className="flex flex-wrap items-center gap-2 py-1.5"><code className="min-w-0 flex-1 break-all">{r.method} {r.path}</code>
            <Badge v={b.verdict} /><span aria-hidden>→</span><Badge v={r.verdict} />{b.verdict !== r.verdict && <span className="text-zinc-500">変化あり</span>}</li>;
        })}</ul>
      </div>}

      <div className="space-y-1">
        <h4 className="text-sm font-semibold">検証した項目{filter ? `（${VERDICT[filter]?.label}）` : ""}</h4>
        <ul className="divide-y divide-zinc-100 dark:divide-zinc-800">{shown.map((r) => <li key={r.id} className="py-2">
          <button type="button" aria-expanded={open === r.id} onClick={() => setOpen(open === r.id ? null : r.id)} className="flex w-full flex-wrap items-center gap-2 text-left">
            <Badge v={r.verdict} /><code className="min-w-0 flex-1 break-all text-xs">{r.method} {r.path}</code><span className="text-xs text-zinc-500">{KIND[r.kind] ?? r.kind}</span></button>
          {open === r.id && <div className="mt-2 space-y-2 pl-1"><Evidence r={r} />
            {(r.verdict === "exploited" || r.verdict === "unauthorized_success") && <p className="text-xs"><span className="font-medium">修正方法：</span>{FIX[r.kind]}</p>}</div>}
        </li>)}</ul>
      </div>
      {!!run.unplanned?.length && <details className="text-xs"><summary className="cursor-pointer">計画を作れなかった操作 {run.unplanned.length}件（評価から除外せず記録）</summary>
        <ul className="mt-1 space-y-0.5">{run.unplanned.map((u, i) => <li key={i}><code>{u.method} {u.path}</code>：{u.reason}</li>)}</ul></details>}
    </section>
  );
}
