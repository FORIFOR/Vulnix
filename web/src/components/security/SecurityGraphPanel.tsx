"use client";

import { useMemo, useState } from "react";
import type { A2BItem, A2BKind, CheckStatus, SecurityGraph } from "@/lib/security-graph/graph";

/** Static results never claim "防御確認済み": that label is reserved for runtime evidence. */
export const CHECK_LABEL: Record<CheckStatus, string> = {
  action: "対策が必要", review: "要確認", static_ok: "静的に確認", unverified: "未確認", not_applicable: "対象外", verified: "防御確認済み",
};
const CHECK_STYLE: Record<CheckStatus, string> = {
  action: "bg-red-50 text-red-800 ring-red-200 dark:bg-red-950 dark:text-red-200 dark:ring-red-900",
  review: "bg-amber-50 text-amber-800 ring-amber-200 dark:bg-amber-950 dark:text-amber-200 dark:ring-amber-900",
  static_ok: "bg-zinc-50 text-zinc-700 ring-zinc-200 dark:bg-zinc-900 dark:text-zinc-300 dark:ring-zinc-700",
  unverified: "bg-white text-zinc-500 ring-zinc-300 ring-dashed dark:bg-zinc-950 dark:text-zinc-400 dark:ring-zinc-700",
  not_applicable: "bg-white text-zinc-400 ring-zinc-200 dark:bg-zinc-950 dark:text-zinc-500 dark:ring-zinc-800",
  verified: "bg-green-50 text-green-800 ring-green-200 dark:bg-green-950 dark:text-green-200 dark:ring-green-900",
};
const KIND_LABEL: Record<A2BKind, string> = { authentication: "認証", object_ownership: "所有者・組織の確認（BOLA/IDOR）", function_level: "管理者権限（BFLA）", client_database: "DB直接アクセス" };
const COLUMNS: A2BKind[] = ["authentication", "object_ownership", "function_level"];
const rank: Record<CheckStatus, number> = { action: 0, review: 1, unverified: 2, static_ok: 3, verified: 4, not_applicable: 5 };

export function SecurityGraphPanel({ graph }: { graph: SecurityGraph }) {
  const [onlyReached, setOnlyReached] = useState(graph.stats.reachable > 0);
  const [onlyOpen, setOnlyOpen] = useState(true);
  const [picked, setPicked] = useState<A2BItem | null>(null);
  // one row per endpoint, one cell per check kind
  const rows = useMemo(() => {
    const by = new Map<string, Partial<Record<A2BKind, A2BItem>>>();
    for (const a of graph.a2b) {
      const key = `${a.method} ${a.endpoint}`;
      by.set(key, { ...by.get(key), [a.kind]: a });
    }
    return [...by.entries()].map(([key, cells]) => {
      const items = Object.values(cells) as A2BItem[];
      return { key, cells, reached: items.some((i) => i.reachedFrom.length), worst: Math.min(...items.map((i) => rank[i.status])) };
    }).filter((r) => (!onlyReached || r.reached) && (!onlyOpen || r.worst <= rank.unverified))
      .sort((a, b) => a.worst - b.worst || Number(b.reached) - Number(a.reached) || a.key.localeCompare(b.key));
  }, [graph, onlyReached, onlyOpen]);
  const counts = useMemo(() => {
    const c: Partial<Record<CheckStatus, number>> = {};
    for (const a of graph.a2b) c[a.status] = (c[a.status] ?? 0) + 1;
    return c;
  }, [graph]);
  // one lane per path the screens reach: 画面 → API → 認証 → 認可 → データ (the A2B items are the evidence)
  const lanes = useMemo(() => {
    const byEp = new Map<string, A2BItem[]>();
    for (const a of graph.a2b) if (a.reachedFrom.length || a.kind === "client_database") {
      const k = `${a.method} ${a.endpoint}`; if (!byEp.has(k)) byEp.set(k, []); byEp.get(k)!.push(a);
    }
    return [...byEp.entries()].map(([key, items]) => {
      const auth = items.find((i) => i.kind === "authentication" || i.kind === "client_database");
      const own = items.find((i) => i.kind === "object_ownership");
      const fl = items.find((i) => i.kind === "function_level");
      const screens = [...new Set(items.flatMap((i) => i.reachedFrom.map((r) => r.file)))];
      return { key, screens, auth, own, fl, worst: Math.min(...items.map((i) => rank[i.status])) };
    }).sort((a, b) => a.worst - b.worst || a.key.localeCompare(b.key));
  }, [graph]);
  return (
    <section aria-label="画面・API・認可の関係（A2B）" className="space-y-4 rounded-2xl border border-zinc-200 bg-white p-4 dark:border-zinc-800 dark:bg-zinc-900">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h2 className="text-lg font-semibold">画面・API・認可の関係（A2B 防御評価）</h2>
        <p className="text-xs text-zinc-500">静的解析の結果です。「静的に確認」はコード上で確認できたという意味で、実行時は未検証です。「防御確認済み」は隔離環境での実測があるときだけ表示します。</p>
      </div>
      <dl className="grid grid-cols-2 gap-2 text-sm sm:grid-cols-4">
        {([["画面からのAPI呼び出し", `${graph.stats.matched} / ${graph.stats.calls}`], ["バックエンドのAPI", String(graph.stats.endpoints)], ["画面から届くAPI", String(graph.stats.reachable)],
          ["対応先が見つからない呼び出し", String(graph.unmatchedCalls.length)]] as const).map(([k, v]) =>
          <div key={k} className="rounded-xl border border-zinc-200 p-3 dark:border-zinc-800"><dt className="text-xs text-zinc-500">{k}</dt><dd className="text-xl font-semibold tabular-nums">{v}</dd></div>)}
      </dl>
      <p className="text-sm" role="status">全APIの確認項目：{(["action", "review", "unverified", "static_ok", "not_applicable"] as CheckStatus[]).map((s) => `${CHECK_LABEL[s]} ${counts[s] ?? 0}件`).join(" ・ ")}</p>
      {lanes.length > 0 && <div aria-label="画面からAPI・認証・認可・データへの経路" className="space-y-2">
        <div className="hidden grid-cols-[minmax(0,1.1fr)_minmax(0,1.3fr)_minmax(0,1fr)_minmax(0,1fr)] gap-2 px-1 text-xs text-zinc-500 md:grid"><span>画面</span><span>API</span><span>認証</span><span>認可（所有者・権限）</span></div>
        {lanes.map((l) => <div key={l.key} className="grid grid-cols-1 gap-1 rounded-xl border border-zinc-200 p-2 text-sm md:grid-cols-[minmax(0,1.1fr)_minmax(0,1.3fr)_minmax(0,1fr)_minmax(0,1fr)] md:items-center md:gap-2 dark:border-zinc-800">
          <span className="truncate text-blue-700 dark:text-blue-300" title={l.screens.join("\n")}><span className="md:hidden text-xs text-zinc-500">画面　</span><bdi>{l.screens.map((s) => s.split("/").slice(-2).join("/")).join("、") || "—"}</bdi></span>
          <span className="truncate font-mono text-xs" title={l.key}><span className="md:hidden font-sans text-zinc-500">→ API　</span><bdi>{l.key}</bdi></span>
          <span>{l.auth ? <Chip item={l.auth} onPick={setPicked} active={picked?.id === l.auth.id} prefix="→ 認証 " /> : "—"}</span>
          <span className="flex flex-wrap gap-1">{[l.own, l.fl].filter(Boolean).map((i) => <Chip key={i!.id} item={i!} onPick={setPicked} active={picked?.id === i!.id} prefix={i!.kind === "object_ownership" ? "→ 所有者 " : "→ 管理者 "} />)}
            {!l.own && !l.fl && <span className="text-xs text-zinc-400">ID指定・管理機能なし</span>}</span>
        </div>)}
      </div>}
      <div className="flex flex-wrap gap-4 text-sm">
        <label className="flex items-center gap-2"><input type="checkbox" checked={onlyReached} onChange={(e) => setOnlyReached(e.target.checked)} />画面から呼ばれるAPIだけ</label>
        <label className="flex items-center gap-2"><input type="checkbox" checked={onlyOpen} onChange={(e) => setOnlyOpen(e.target.checked)} />対策が必要・要確認・未確認だけ</label>
        <span className="text-zinc-500">{rows.length}件</span>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full min-w-[640px] text-left text-sm">
          <caption className="sr-only">API ごとの防御状況。セルを選ぶと根拠と検証方法を表示します。</caption>
          <thead><tr className="border-b border-zinc-200 text-xs text-zinc-500 dark:border-zinc-800">
            <th scope="col" className="py-2 pr-3 font-medium">API</th>{COLUMNS.map((k) => <th key={k} scope="col" className="py-2 pr-3 font-medium">{KIND_LABEL[k]}</th>)}
          </tr></thead>
          <tbody>{rows.slice(0, 200).map((r) => <tr key={r.key} className="border-b border-zinc-100 align-top dark:border-zinc-800">
            <th scope="row" className="max-w-[18rem] py-2 pr-3 font-mono text-xs font-normal"><bdi>{r.key}</bdi>{r.reached && <span className="ml-1 rounded bg-blue-50 px-1 text-[10px] text-blue-700 dark:bg-blue-950 dark:text-blue-200">画面から</span>}</th>
            {COLUMNS.map((k) => { const c = r.cells[k]; return <td key={k} className="py-2 pr-3">{c
              ? <button type="button" onClick={() => setPicked(c)} aria-pressed={picked?.id === c.id}
                className={`whitespace-nowrap rounded-md px-2 py-1 text-xs ring-1 ${CHECK_STYLE[c.status]} ${picked?.id === c.id ? "outline outline-2 outline-offset-1 outline-zinc-900 dark:outline-zinc-100" : ""}`}>{CHECK_LABEL[c.status]}</button>
              : <span className="text-xs text-zinc-400">—</span>}</td>; })}
          </tr>)}</tbody>
        </table>
      </div>
      {graph.a2b.some((a) => a.kind === "client_database") && <ul className="space-y-1 text-sm">{graph.a2b.filter((a) => a.kind === "client_database").map((a) =>
        <li key={a.id}><button type="button" className={`rounded-md px-2 py-1 text-xs ring-1 ${CHECK_STYLE[a.status]}`} onClick={() => setPicked(a)}>{CHECK_LABEL[a.status]}</button> <bdi>{a.endpoint}</bdi>（ブラウザから直接）</li>)}</ul>}
      {picked && <div className="space-y-2 rounded-xl border border-zinc-200 p-4 text-sm dark:border-zinc-800" aria-live="polite">
        <p className="font-semibold"><bdi>{picked.method} {picked.endpoint}</bdi> ／ {KIND_LABEL[picked.kind]} ／ {CHECK_LABEL[picked.status]}</p>
        <p>{picked.reason}</p>
        {picked.code.length > 0 && <p>該当コード：{picked.code.map((c) => <code key={`${c.file}:${c.line}`} className="mr-2"><bdi>{c.file}:{c.line}</bdi></code>)}</p>}
        {picked.reachedFrom.length > 0 && <p>呼び出している画面：{picked.reachedFrom.slice(0, 5).map((c) => <code key={`${c.file}:${c.line}`} className="mr-2"><bdi>{c.file}:{c.line}</bdi></code>)}</p>}
        {picked.runtimeCheck && <p className="text-zinc-600 dark:text-zinc-400">実行時に確かめる方法（隔離環境・試験データ）：{picked.runtimeCheck}</p>}
      </div>}
      {graph.unmatchedCalls.length > 0 && <details className="text-sm">
        <summary className="cursor-pointer">対応するAPIが選んだフォルダに見つからない呼び出し（{graph.unmatchedCalls.length}件・未確認）</summary>
        <p className="text-xs text-zinc-500">別のサービス、未選択のフォルダ、実行時に決まるURLの可能性があります。安全とは判定していません。</p>
        <ul className="mt-1 space-y-1">{graph.unmatchedCalls.slice(0, 50).map((c) => <li key={`${c.file}:${c.line}`}><code><bdi>{c.method} {c.url}</bdi></code> — <bdi>{c.file}:{c.line}</bdi></li>)}</ul>
      </details>}
      {graph.stats.unparsedFrontend > 0 && <p className="text-xs text-zinc-500">構文を解析できなかった画面のファイル {graph.stats.unparsedFrontend}件は未確認です。</p>}
    </section>
  );
}

function Chip({ item, onPick, active, prefix }: { item: A2BItem; onPick: (i: A2BItem) => void; active: boolean; prefix: string }) {
  return <button type="button" onClick={() => onPick(item)} aria-pressed={active}
    className={`whitespace-nowrap rounded-md px-2 py-1 text-xs ring-1 ${CHECK_STYLE[item.status]} ${active ? "outline outline-2 outline-offset-1 outline-zinc-900 dark:outline-zinc-100" : ""}`}>
    <span className="md:hidden">{prefix}</span>{CHECK_LABEL[item.status]}</button>;
}
