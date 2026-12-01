"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import { getJSON, postJSON } from "@/lib/api";
import { sourceManifest, type RuntimeReport } from "@/lib/security-graph/graph";
import { createPortal } from "react-dom";
import { RuntimeResults, type CodeLocation, type RuntimeRun } from "./RuntimeResults";

const endpoint = "/api/assets/runtime-validation";
const btn = "rounded-lg border border-zinc-300 px-3 py-1.5 text-sm font-medium hover:bg-zinc-50 disabled:opacity-50 dark:border-zinc-700 dark:hover:bg-zinc-800";
const primary = "rounded-lg bg-zinc-900 px-3 py-1.5 text-sm font-medium text-white hover:bg-zinc-700 disabled:opacity-50 dark:bg-zinc-100 dark:text-zinc-900";
type Described = { plan: { title: string; environment: string; checks: { id: string; method: string; path: string }[];
  unplanned?: { method: string; path: string; reason: string }[] }; plan_sha256: string;
  source: { sha256: string; files: number; prefix: string }; checked_at: number;
  /** a copy with a proposed fix: the original code it was made from (the selected folder) and the patch */
  base?: { sha256: string; files: number; prefix: string }; patch?: string; patch_sha256?: string };
type Job = { id: string; environment: string; requester: string; status: string; plan_sha256: string; source_sha256: string;
  started_at: number | null; finished_at: number | null; approval: { status: string; decided_by: string | null } | null;
  receipt: { run_id: string; receipt_sha256: string; approved_by: string; result: RuntimeRun } | null };
type View = { actor: string; assessment: string; available: boolean; may_approve: boolean; may_request: boolean;
  environments: { id: string; title: string; source_prefix?: string; described: Described | null }[]; job: Job | null };
const STATUS: Record<string, string> = { waiting: "承認待ち（別の承認責任者が承認します）", running: "隔離環境で検証中", cancelling: "停止・回収中",
  cancelled: "停止しました", completed: "検証完了", failed: "検証できませんでした", expired: "承認の期限切れ" };

/**
 * Runtime verification in the registered isolated environment, from the screen: check that the environment holds the
 * same code as the selected folder, request, get a distinct approver's approval, start, stop at any time. A finished run's
 * evidence is applied to the A2B items directly (no file handling).
 */
export function RuntimeValidation({ files, onResult, locate }: { files: File[]; onResult: (report: RuntimeReport | null) => void;
  locate?: (method: string, path: string) => CodeLocation[] }) {
  const [view, setView] = useState<View | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  // the digest of exactly this selection (the File list itself is the key, never its size)
  const [local, setLocal] = useState<{ files: File[]; prefix: string; sha256: string; files_: number } | null>(null);
  const job = view?.job;
  const active = !!job && ["waiting", "running", "cancelling"].includes(job.status);
  // environments that hold the selected folder's code (by path prefix); an active run keeps its own
  const matching = useMemo(() => (view?.environments ?? []).filter((e) => e.source_prefix !== undefined
    && files.some((f) => (f.webkitRelativePath || f.name).startsWith(e.source_prefix as string))), [view, files]);
  const [chosen, setChosen] = useState<string | null>(null);
  const env = (active ? view?.environments.find((e) => e.id === job?.environment) : undefined)
    ?? matching.find((e) => e.id === chosen) ?? matching[0];
  // a failed environment check hides the last description: an unreachable environment is never shown as ready
  const [envDown, setEnvDown] = useState(false);
  const described = envDown ? null : env?.described ?? null;

  useEffect(() => {
    let disposed = false; let timer: ReturnType<typeof setTimeout>;
    const read = async () => {
      try { const next = await getJSON<View>(endpoint); if (!disposed) { setView(next); setError(""); } }
      catch (e) { if (!disposed) setError(e instanceof Error && /404/.test(e.message) ? "" : "隔離環境の状態を読み込めませんでした（ログインが必要です）。"); }
      if (!disposed) timer = setTimeout(read, active ? 1000 : 5000);
    };
    void read();
    return () => { disposed = true; clearTimeout(timer); };
  }, [active]);

  // the code the environment holds must be the code selected on this screen
  const prefix = described?.source.prefix;
  useEffect(() => {
    if (prefix === undefined) return;
    let current = true;
    void sourceManifest(files.map((f) => ({ path: f.webkitRelativePath || f.name, bytes: () => f.arrayBuffer() })), prefix)
      .then((m) => { if (current) setLocal({ files, prefix, sha256: m.sha256, files_: m.files }); });
    return () => { current = false; };
  }, [prefix, files]);
  const mine = local && local.files === files && local.prefix === prefix ? { sha256: local.sha256, files: local.files_ } : undefined;
  // the environment holds the selected code itself, or a copy of it with a proposed fix applied
  const same = !!(described && mine && mine.files > 0 && mine.sha256 === (described.base ?? described.source).sha256);

  const result = job?.status === "completed" && job.environment === env?.id ? job.receipt?.result ?? null : null;
  const resultSame = !!(result && same && described && result.bindings?.source?.sha256 === described.source.sha256);
  useEffect(() => { onResult(resultSame ? result : null); }, [resultSame, result, onResult]);
  // results seen on this screen, for the comparison (another configuration, or the code before a fix)
  const [history, setHistory] = useState<{ key: string; run: RuntimeRun; title: string }[]>([]);
  const shownKey = resultSame && result ? result.report_sha256 : null;
  if (shownKey && result && env && !history.some((h) => h.key === shownKey))
    setHistory([...history, { key: shownKey, run: result, title: env.title }].slice(-6));
  // for a fixed copy the comparison is always against the original code's run; another run of the same copy shows
  // whether the result repeats
  const isFix = !!described?.base;
  const previous = shownKey ? [...history].reverse().find((h) => h.key !== shownKey && (!isFix || h.title !== env?.title)) ?? null : null;
  const repeat = shownKey && isFix ? [...history].reverse().find((h) => h.key !== shownKey && h.title === env?.title)?.run ?? null : null;
  const fixInfo = isFix && previous ? { repeat, approvedSource: job?.source_sha256 ?? null,
    originalUnchanged: mine ? mine.sha256 === described?.base?.sha256 && mine.sha256 === previous.run.bindings?.source?.sha256 : null } : undefined;

  const act = async (body: Record<string, unknown>) => {
    setBusy(true); setError("");
    try { setView({ ...(view as View), ...(await postJSON<View>(endpoint, body)) }); if (body.action === "describe") setEnvDown(false); }
    catch (e) { setError(e instanceof Error ? e.message : "操作できませんでした。"); if (body.action === "describe") setEnvDown(true); }
    finally { setBusy(false); }
  };
  const decide = async (decision: "approve" | "reject") => {
    if (!view || !job) return;
    setBusy(true); setError("");
    try { await postJSON(`/api/assessments/${view.assessment}/approvals/${job.id}`, { decision }); setView(await getJSON<View>(endpoint)); }
    catch (e) { setError(e instanceof Error ? e.message : "承認できませんでした。"); }
    finally { setBusy(false); }
  };
  // the environment check runs by itself once per folder selection (it only reads the VM: same audit as the button)
  const checkedFor = useRef<string | null>(null);
  useEffect(() => { checkedFor.current = null; }, [files]);
  useEffect(() => {
    if (!view?.may_request || !view.available || !env || active || busy || !files.length || checkedFor.current === `${env.id}`) return;
    checkedFor.current = `${env.id}`;
    void act({ action: "describe", environment: env.id });
  });
  const seconds = useMemo(() => job?.started_at && job.finished_at ? Math.round(job.finished_at - job.started_at) : null, [job]);

  if (!view && !error) return null;
  return (
    <div className="space-y-2 rounded-xl border border-zinc-200 p-3 text-sm dark:border-zinc-800">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <p className="font-medium">隔離環境で実際に試す（合成データ・外部通信遮断）</p>
        {view && <span className={`text-xs ${view.available ? "text-zinc-500" : "text-red-700 dark:text-red-300"}`}>{view.available ? "実行可能" : "停止中（緊急停止・一時停止）"}</span>}
      </div>
      {error && <p role="alert" className="text-xs text-red-700 dark:text-red-300">{error}</p>}
      {view && !env && <p className="text-xs text-zinc-500">選択したフォルダのコードを持つ隔離検証環境が登録されていません。</p>}
      {matching.length > 1 && !active && <div role="radiogroup" aria-label="検証する構成" className="flex flex-wrap gap-2">
        {matching.map((e) => <label key={e.id} className={`cursor-pointer rounded-lg border px-2.5 py-1 text-xs ${e.id === env?.id ? "border-zinc-900 bg-zinc-900 text-white dark:border-zinc-100 dark:bg-zinc-100 dark:text-zinc-900" : "border-zinc-300 dark:border-zinc-700"}`}>
          <input type="radio" className="sr-only" name="runtime-env" checked={e.id === env?.id} onChange={() => setChosen(e.id)} />{e.title}</label>)}
      </div>}
      {env && <>
        <p className="text-xs text-zinc-500">{env.title}{described ? ` ／ ${described.plan.checks.length}項目 ／ 計画 ${described.plan_sha256.slice(0, 12)}…` : ""}</p>
        {described && <p className={`text-xs ${same ? "text-green-800 dark:text-green-300" : "text-amber-800 dark:text-amber-300"}`}>
          {same ? (described.base ? `隔離環境のコードは、選択したフォルダに修正案（${(described.patch ?? "").split("\n").filter((l) => /^[+-][^+-]/.test(l)).length}行の変更）を適用したコピーです。選択したフォルダと一致しています（${described.base.files}ファイル）。`
            : `隔離環境のコードは、選択したフォルダと一致しています（${described.source.files}ファイル）。`)
            : mine ? `隔離環境のコード（${described.source.files}ファイル・${described.source.sha256.slice(0, 12)}…）が、選択したフォルダ（${mine.files}ファイル・${mine.sha256.slice(0, 12)}…）と一致しません。結果は表示しません。`
            : "選択したフォルダのコードと照合しています…"}</p>}
        {described?.plan.unplanned?.length ? <details className="text-xs"><summary>計画を作れなかった操作 {described.plan.unplanned.length}件（評価から除外せず記録）</summary>
          <ul className="mt-1 space-y-0.5">{described.plan.unplanned.slice(0, 100).map((u, i) => <li key={i}><code>{u.method} {u.path}</code>：{u.reason}</li>)}</ul></details> : null}
        {job && <p role="status" className="text-xs">状態：{STATUS[job.status] ?? job.status}{job.approval?.decided_by ? ` ／ 承認：${job.approval.decided_by}` : ""}{seconds !== null ? ` ／ 所要 ${seconds}秒` : ""}</p>}
        <div className="flex flex-wrap gap-2">
          <button type="button" className={btn} disabled={busy || active} onClick={() => act({ action: "describe", environment: env.id })}>隔離環境の状態を確認</button>
          {view?.may_request && !active && described && <button type="button" className={primary} disabled={busy || !same || !view.available}
            onClick={() => act({ action: "request", environment: env.id, plan_sha256: described.plan_sha256, source_sha256: described.source.sha256 })}>
            {job?.status === "completed" ? "同じ条件で再検証を依頼" : "検証を依頼"}</button>}
          {job?.status === "waiting" && view?.may_approve && job.requester !== view.actor && job.approval?.status === "pending" && <>
            <button type="button" className={primary} disabled={busy} onClick={() => decide("approve")}>承認する</button>
            <button type="button" className={btn} disabled={busy} onClick={() => decide("reject")}>却下</button></>}
          {job?.status === "waiting" && job.requester === view?.actor && job.approval?.status === "approved" &&
            <button type="button" className={primary} disabled={busy} onClick={() => act({ action: "start", id: job.id })}>検証を開始</button>}
          {active && (job!.requester === view?.actor || view?.may_approve) &&
            <button type="button" className="rounded-lg border border-red-300 px-3 py-1.5 text-sm font-medium text-red-800 hover:bg-red-50 disabled:opacity-50 dark:border-red-800 dark:text-red-200"
              disabled={busy} onClick={() => act({ action: "cancel", id: job!.id })}>停止する</button>}
        </div>
        {resultSame && result && env && (() => {
          const canReverify = !!(view?.may_request && !active && described && same && view.available);
          const results = <RuntimeResults run={result} title={env.title} previous={previous} locate={locate} patch={described?.patch} fixInfo={fixInfo}
            onReverify={canReverify ? () => { if (!busy && !active) void act({ action: "request", environment: env.id, plan_sha256: described!.plan_sha256, source_sha256: described!.source.sha256 }); } : undefined}
            reverifyBusy={busy} reverifyNote="修正したコードを隔離環境に反映すると、同じ計画で再検証を依頼できます（別の承認責任者の承認後に実行）。" />;
          // the results get their own place on the page (sections of their own, full width), not this control box
          const slot = typeof document !== "undefined" ? document.getElementById("vx-runtime-results") : null;
          return slot ? <>{createPortal(results, slot)}<p className="text-xs text-zinc-500">結果はページ上部の「Security overview」に表示しています。</p></> : results;
        })()}
        <p className="text-xs text-zinc-500">依頼者とは別の承認責任者の承認後に、依頼者が開始します。依頼・開始・停止・結果は監査ログに記録され、緊急停止で実行中の検証も止まります。</p>
      </>}
    </div>
  );
}

/**
 * The approver's side, shown at the top of the page without scanning anything: what is asked (environment, checks,
 * plan and code digests, requester) and one click to approve or reject. Only a member who may approve and is not the
 * requester sees it; the server enforces the same.
 */
export function RuntimeApprovalRequest() {
  const [view, setView] = useState<View | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  useEffect(() => {
    let disposed = false; let timer: ReturnType<typeof setTimeout>;
    const read = async () => {
      try { const next = await getJSON<View>(endpoint); if (!disposed) setView(next); } catch { /* not signed in or no environment */ }
      if (!disposed) timer = setTimeout(read, 5000);
    };
    void read();
    return () => { disposed = true; clearTimeout(timer); };
  }, []);
  const job = view?.job;
  if (!view || !job || job.status !== "waiting" || !view.may_approve || job.requester === view.actor || job.approval?.status !== "pending") return null;
  const env = view.environments.find((e) => e.id === job.environment);
  const plan = env?.described?.plan_sha256 === job.plan_sha256 ? env.described : null;
  const decide = async (decision: "approve" | "reject") => {
    setBusy(true); setError("");
    try { await postJSON(`/api/assessments/${view.assessment}/approvals/${job.id}`, { decision }); setView(await getJSON<View>(endpoint)); }
    catch (e) { setError(e instanceof Error ? e.message : "承認できませんでした。"); }
    finally { setBusy(false); }
  };
  return (
    <section aria-label="実行時検証の承認依頼" className="space-y-2 rounded-xl border border-amber-300 bg-amber-50 p-3 text-sm dark:border-amber-800 dark:bg-amber-950/40">
      <p className="font-medium">隔離環境での検証の承認依頼（依頼者：{job.requester}）</p>
      <p className="text-xs">{env?.title ?? job.environment}{plan ? ` ／ ${plan.plan.checks.length}項目` : ""} ／ 計画 {job.plan_sha256.slice(0, 12)}… ／ コード {job.source_sha256.slice(0, 12)}…</p>
      {plan && <details className="text-xs"><summary>試す要求の一覧</summary>
        <ul className="mt-1 space-y-0.5">{plan.plan.checks.map((c) => <li key={c.id}><code>{c.method} {c.path}</code></li>)}</ul></details>}
      {plan?.patch !== undefined && <details open className="text-xs"><summary>適用した修正案（隔離環境のコピーだけに適用・元のコードは変更しない）</summary>
        <pre className="mt-1 max-h-64 overflow-auto rounded bg-zinc-50 p-2 dark:bg-zinc-900">{plan.patch.split("\n").map((l, i) =>
          <span key={i} className={l.startsWith("+") && !l.startsWith("+++") ? "block text-emerald-700 dark:text-emerald-300" : l.startsWith("-") && !l.startsWith("---") ? "block text-red-700 dark:text-red-300" : "block"}>{l}</span>)}</pre></details>}
      <p className="text-xs text-zinc-600 dark:text-zinc-300">合成データだけを使い、外部通信を遮断した環境で実行します。承認は1回限りで、開始は依頼者が行います。</p>
      {error && <p role="alert" className="text-xs text-red-700 dark:text-red-300">{error}</p>}
      <div className="flex gap-2">
        {!plan && <p className="text-xs text-amber-800 dark:text-amber-300">依頼された計画の内容をまだ表示できません。内容を確認できるまで承認できません。</p>}
        <button type="button" className={primary} disabled={busy || !plan} onClick={() => decide("approve")}>承認する</button>
        <button type="button" className={btn} disabled={busy} onClick={() => decide("reject")}>却下</button>
      </div>
    </section>
  );
}
