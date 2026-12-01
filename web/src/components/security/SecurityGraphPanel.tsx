"use client";

import { useCallback, useMemo, useState } from "react";
import { RuntimeValidation } from "./RuntimeValidation";
import { applyRuntime, checkRuntimeBinding, parseRuntimeReport, planCandidates, type A2BItem, type A2BKind, type CheckStatus, type RuntimeReport, type SecurityGraph } from "@/lib/security-graph/graph";

/** Static results never claim "防御確認済み": that label is reserved for runtime evidence. */
export const CHECK_LABEL: Record<CheckStatus, string> = {
  action: "対策が必要", review: "要確認", static_ok: "静的に確認", unverified: "未確認", not_applicable: "対象外", verified: "防御確認済み", exploited: "攻撃成立", unauthorized: "権限外の要求が成功",
};
const CHECK_STYLE: Record<CheckStatus, string> = {
  action: "bg-red-50 text-red-800 ring-red-200 dark:bg-red-950 dark:text-red-200 dark:ring-red-900",
  review: "bg-amber-50 text-amber-800 ring-amber-200 dark:bg-amber-950 dark:text-amber-200 dark:ring-amber-900",
  static_ok: "bg-zinc-50 text-zinc-700 ring-zinc-200 dark:bg-zinc-900 dark:text-zinc-300 dark:ring-zinc-700",
  unverified: "bg-white text-zinc-500 ring-zinc-300 ring-dashed dark:bg-zinc-950 dark:text-zinc-400 dark:ring-zinc-700",
  not_applicable: "bg-white text-zinc-400 ring-zinc-200 dark:bg-zinc-950 dark:text-zinc-500 dark:ring-zinc-800",
  verified: "bg-green-50 text-green-800 ring-green-200 dark:bg-green-950 dark:text-green-200 dark:ring-green-900",
  exploited: "bg-red-700 text-white ring-red-800 dark:bg-red-700 dark:text-white dark:ring-red-500",
  unauthorized: "bg-red-100 text-red-900 ring-red-400 dark:bg-red-950 dark:text-red-100 dark:ring-red-700",
};
const KIND_LABEL: Record<A2BKind, string> = { authentication: "認証", object_ownership: "所有者・組織の確認（BOLA/IDOR）", function_level: "管理者権限（BFLA）", client_database: "DB直接アクセス" };
const COLUMNS: A2BKind[] = ["authentication", "object_ownership", "function_level"];
const rank: Record<CheckStatus, number> = { exploited: -1, unauthorized: -1, action: 0, review: 1, unverified: 2, static_ok: 3, verified: 4, not_applicable: 5 };
const ROLE_LABEL: Record<string, string> = { subject: "所有者（本人）", same_org: "同じ組織の別利用者", other_org: "別の利用者・別組織", member: "一般利用者", admin: "管理者", anonymous: "未認証" };
const RUNTIME_LABEL: Record<string, string> = { allowed: "許可（期待どおり）", baseline_failed: "本人も取得できない（検証不成立）", defended: "拒否・データなし",
  exploited: "保護対象データを取得できた", succeeded: "拒否されるべき要求が成功（データ取得・変更は未確認）", review: "受理されたがデータは返らず（要確認）", inconclusive: "判定できない（認証情報の拒否・タイムアウト等）" };

export function SecurityGraphPanel({ graph: staticGraph, files = [] }: { graph: SecurityGraph; files?: File[] }) {
  const [runtime, setRuntime] = useState<{ graph: SecurityGraph; report: RuntimeReport; unmatched: RuntimeReport["results"] } | null>(null);
  const [runtimeError, setRuntimeError] = useState("");
  const [onlyExploited, setOnlyExploited] = useState(false);
  // a new scan or another folder: results measured on the previous code are not carried over
  const [shownFor, setShownFor] = useState<{ graph: SecurityGraph; files: File[] }>({ graph: staticGraph, files });
  if (shownFor.graph !== staticGraph || shownFor.files !== files) {
    setShownFor({ graph: staticGraph, files });
    setRuntime(null);
  }
  const graph = runtime?.graph ?? staticGraph;
  const [onlyReached, setOnlyReached] = useState(graph.stats.reachable > 0);
  const [onlyOpen, setOnlyOpen] = useState(true);
  const [picked, setPicked] = useState<A2BItem | null>(null);
  // a run finished in the registered isolated environment: apply its evidence (code match and isolation are re-checked)
  const onRuntime = useCallback((report: RuntimeReport | null) => {
    if (!report) return;
    void checkRuntimeBinding(report, files.map((f) => ({ path: f.webkitRelativePath || f.name, bytes: () => f.arrayBuffer() })))
      .then(() => { setRuntime({ ...applyRuntime(staticGraph, report), report }); setRuntimeError(""); setOnlyOpen(false); setOnlyReached(false); })
      .catch((e: unknown) => setRuntimeError(e instanceof Error ? e.message : "検証結果を表示できません。"));
  }, [files, staticGraph]);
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
    }).filter((r) => (!onlyReached || r.reached) && (!onlyOpen || r.worst <= rank.unverified) && (!onlyExploited || r.worst === rank.exploited))
      .sort((a, b) => a.worst - b.worst || Number(b.reached) - Number(a.reached) || a.key.localeCompare(b.key));
  }, [graph, onlyReached, onlyOpen, onlyExploited]);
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
  // where the static analysis found each API's handler (for the runtime findings)
  const locate = (method: string, path: string) => {
    const norm = (p: string) => p.replace(/\{[^}]*\}/g, "{}").replace(/\/+$/, "");
    const hits = staticGraph.a2b.filter((a) => a.method.toUpperCase() === method.toUpperCase() && norm(a.endpoint) === norm(path)).flatMap((a) => a.code);
    return [...new Map(hits.map((c) => [`${c.file}:${c.line}`, c])).values()];
  };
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
      <div className="space-y-2 rounded-xl border border-zinc-200 p-3 text-sm dark:border-zinc-800">
        <p className="font-medium">隔離環境での実行時検証</p>
        {runtime ? <>
          <p role="status">攻撃成立（データ取得・改変を確認） {counts.exploited ?? 0}件 ・ 権限外の要求が成功（漏洩は未実証） {counts.unauthorized ?? 0}件 ・ 防御確認済み {counts.verified ?? 0}件 ・ 実測で要確認 {graph.a2b.filter((a) => a.runtime?.verdict === "review").length}件 ・ 実測できず {graph.a2b.filter((a) => a.runtime?.verdict === "unverified").length}件（静的な結果のまま）</p>
          <p className="text-xs text-zinc-500">検証環境：{runtime.report.environment || "記載なし"} ／ 検証先 {runtime.report.target} ／ 計画 SHA-256 {runtime.report.plan_sha256.slice(0, 12)}… ／ 結果 SHA-256 {runtime.report.report_sha256.slice(0, 12)}… ／ {new Date(runtime.report.finished_at).toLocaleString()}</p>
          {runtime.unmatched.length > 0 && <p className="text-xs text-zinc-500">静的解析の項目に対応しない検証結果 {runtime.unmatched.length}件：{runtime.unmatched.slice(0, 5).map((u) => `${u.method} ${u.path}`).join("、")}</p>}
          <button type="button" className="text-xs underline" onClick={() => { setRuntime(null); setOnlyExploited(false); }}>実行時検証の結果を外す</button>
        </> : <p className="text-xs text-zinc-500">まだ読み込んでいません。上の項目はすべて静的解析の結果で、攻撃が成立するか・防御できるかは実測していません。</p>}
        <RuntimeValidation files={files} onResult={onRuntime} locate={locate} />
        <PlanCandidates graph={staticGraph} />
        <details className="text-xs"><summary className="cursor-pointer text-zinc-500">別の端末で得た検証結果を読み込む</summary>
        <label className="block text-xs">検証結果（vulnix.runtime_a2b.v1 の JSON）を読み込む
          <input type="file" accept=".json,application/json" className="mt-1 block w-full text-xs" onChange={async (event) => {
            const file = event.target.files?.[0]; event.target.value = "";
            if (!file) return;
            try {
              if (file.size > 4 * 1024 * 1024) throw new Error("4 MB を超えるファイルは読み込めません。");
              const report = parseRuntimeReport(JSON.parse(await file.text()));
              await checkRuntimeBinding(report, files.map((f) => ({ path: f.webkitRelativePath || f.name, bytes: () => f.arrayBuffer() })));
              const applied = applyRuntime(staticGraph, report);
              setRuntime({ ...applied, report }); setRuntimeError(""); setOnlyOpen(false); setOnlyReached(false);
            } catch (e) { setRuntimeError(e instanceof Error ? e.message : "読み込めませんでした。"); }
          }} />
        </label></details>
        {runtimeError && <p role="alert" className="text-xs text-red-700 dark:text-red-300">{runtimeError}</p>}
      </div>
      <p className="text-sm" role="status">全APIの確認項目：{(["exploited", "unauthorized", "action", "review", "unverified", "static_ok", "verified", "not_applicable"] as CheckStatus[]).map((s) => `${CHECK_LABEL[s]} ${counts[s] ?? 0}件`).join(" ・ ")}</p>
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
        {runtime && <label className="flex items-center gap-2"><input type="checkbox" checked={onlyExploited} onChange={(e) => setOnlyExploited(e.target.checked)} />攻撃が成立したものだけ</label>}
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
        <p>{picked.runtime ? <><span className="text-zinc-500">静的解析の根拠（実測前）：</span>{picked.reason.replace(/（静的解析。実行時は未検証）/, "")}</> : picked.reason}</p>
        {picked.code.length > 0 && <p>該当コード：{picked.code.map((c) => <code key={`${c.file}:${c.line}`} className="mr-2"><bdi>{c.file}:{c.line}</bdi></code>)}</p>}
        {picked.reachedFrom.length > 0 && <p>呼び出している画面：{picked.reachedFrom.slice(0, 5).map((c) => <code key={`${c.file}:${c.line}`} className="mr-2"><bdi>{c.file}:{c.line}</bdi></code>)}</p>}
        {picked.runtime ? <div className="space-y-1">
          <p className="font-medium">隔離環境での実測（合成データ）：{picked.runtime.verdict === "exploited" ? "攻撃成立" : picked.runtime.verdict === "defended" ? "防御確認済み" : picked.runtime.verdict === "review" ? "要確認" : "実測できず"}（静的解析では「{CHECK_LABEL[picked.runtime.staticStatus]}」）</p>
          <div className="overflow-x-auto"><table className="w-full min-w-[420px] text-left text-xs">
            <thead><tr className="text-zinc-500"><th className="py-1 pr-2 font-medium">試験アカウント</th><th className="py-1 pr-2 font-medium">期待</th><th className="py-1 pr-2 font-medium">実測</th><th className="py-1 font-medium">判定</th></tr></thead>
            <tbody>{Object.entries(picked.runtime.roles).map(([role, r]) => <tr key={role} className="border-t border-zinc-100 dark:border-zinc-800">
              <td className="py-1 pr-2">{ROLE_LABEL[role] ?? role}</td><td className="py-1 pr-2">{r.expect === "allow" ? "許可" : "拒否"}</td>
              <td className="py-1 pr-2 tabular-nums">{r.status ?? "応答なし"}{r.marker_seen ? "・試験データあり" : ""}{r.state_changed === true ? "・DB変更あり" : r.state_changed === false ? "・DB変更なし" : ""}</td><td className={`py-1 ${r.verdict === "exploited" ? "font-semibold text-red-700 dark:text-red-300" : ""}`}>{r.verdict === "exploited" && r.state_changed ? "試験用DBのデータが変更された" : RUNTIME_LABEL[r.verdict] ?? r.verdict}</td></tr>)}</tbody>
          </table></div>
        </div> : picked.runtimeCheck && <p className="text-zinc-600 dark:text-zinc-400">実行時に確かめる方法（隔離環境・試験データ）：{picked.runtimeCheck}</p>}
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

function PlanCandidates({ graph }: { graph: SecurityGraph }) {
  const list = useMemo(() => planCandidates(graph), [graph]);
  if (!list.length) return null;
  const needData = list.filter((c) => c.needs.length).length;
  const download = () => {
    const blob = new Blob([JSON.stringify({ kind: "vulnix.runtime_plan_candidates.v1", candidates: list }, null, 1)], { type: "application/json" });
    const a = document.createElement("a"); a.href = URL.createObjectURL(blob); a.download = "runtime-plan-candidates.json"; a.click(); URL.revokeObjectURL(a.href);
  };
  return <details className="text-xs">
    <summary className="cursor-pointer">静的解析から作った検証計画の候補 {list.length}件（合成データの準備が必要 {needData}件・データを変更する要求 {list.filter((c) => c.changes).length}件）</summary>
    <p className="mt-1 text-zinc-500">各候補は「許可される利用者が成功すること」と「拒否されるべき利用者が拒否されること」を組で確かめます。IDを指定するAPIは、所有者を決めた合成データが必要です。データを変更する要求は使い捨ての記録と試験用DBの状態確認が必要です。</p>
    <ul className="mt-1 space-y-0.5">{list.slice(0, 15).map((c) => <li key={c.id}><code><bdi>{c.method} {c.path}</bdi></code>（{c.kind === "authentication" ? "認証" : c.kind === "object_ownership" ? "所有者" : "管理者権限"}・静的解析「{CHECK_LABEL[c.from]}」{c.needs.length ? `・合成データ: ${c.needs.map((n) => n.param).join(", ")}` : ""}）</li>)}</ul>
    <button type="button" className="mt-1 underline" onClick={download}>候補をJSONで保存（隔離環境の準備に使う）</button>
  </details>;
}
