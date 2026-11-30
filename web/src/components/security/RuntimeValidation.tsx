"use client";

import { useEffect, useMemo, useState } from "react";
import { getJSON, postJSON } from "@/lib/api";
import { sourceManifest, type RuntimeReport } from "@/lib/security-graph/graph";

const endpoint = "/api/assets/runtime-validation";
const btn = "rounded-lg border border-zinc-300 px-3 py-1.5 text-sm font-medium hover:bg-zinc-50 disabled:opacity-50 dark:border-zinc-700 dark:hover:bg-zinc-800";
const primary = "rounded-lg bg-zinc-900 px-3 py-1.5 text-sm font-medium text-white hover:bg-zinc-700 disabled:opacity-50 dark:bg-zinc-100 dark:text-zinc-900";
type Described = { plan: { title: string; environment: string; checks: { id: string; method: string; path: string }[] }; plan_sha256: string;
  source: { sha256: string; files: number; prefix: string }; checked_at: number };
type Job = { id: string; environment: string; requester: string; status: string; plan_sha256: string; source_sha256: string;
  started_at: number | null; finished_at: number | null; approval: { status: string; decided_by: string | null } | null;
  receipt: { run_id: string; receipt_sha256: string; approved_by: string; result: RuntimeReport } | null };
type View = { actor: string; assessment: string; available: boolean; may_approve: boolean; may_request: boolean;
  environments: { id: string; title: string; described: Described | null }[]; job: Job | null };
const STATUS: Record<string, string> = { waiting: "承認待ち（別の承認責任者が承認します）", running: "隔離環境で検証中", cancelling: "停止・回収中",
  cancelled: "停止しました", completed: "検証完了", failed: "検証できませんでした", expired: "承認の期限切れ" };

/**
 * Runtime verification in the registered isolated environment, from the screen: check that the environment holds the
 * same code as the selected folder, request, get a distinct approver's approval, start, stop at any time. A finished run's
 * evidence is applied to the A2B items directly (no file handling).
 */
export function RuntimeValidation({ files, onResult }: { files: File[]; onResult: (report: RuntimeReport | null) => void }) {
  const [view, setView] = useState<View | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  // the digest of exactly this selection (the File list itself is the key, never its size)
  const [local, setLocal] = useState<{ files: File[]; prefix: string; sha256: string; files_: number } | null>(null);
  const job = view?.job;
  const active = !!job && ["waiting", "running", "cancelling"].includes(job.status);
  const env = view?.environments.find((e) => e.id === job?.environment) ?? view?.environments[0];
  const described = env?.described ?? null;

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
  const same = !!(described && mine && mine.files > 0 && mine.sha256 === described.source.sha256);

  const result = job?.status === "completed" ? job.receipt?.result ?? null : null;
  const resultSame = !!(result && same && result.bindings?.source?.sha256 === mine?.sha256);
  useEffect(() => { onResult(resultSame ? result : null); }, [resultSame, result, onResult]);

  const act = async (body: Record<string, unknown>) => {
    setBusy(true); setError("");
    try { setView({ ...(view as View), ...(await postJSON<View>(endpoint, body)) }); }
    catch (e) { setError(e instanceof Error ? e.message : "操作できませんでした。"); }
    finally { setBusy(false); }
  };
  const decide = async (decision: "approve" | "reject") => {
    if (!view || !job) return;
    setBusy(true); setError("");
    try { await postJSON(`/api/assessments/${view.assessment}/approvals/${job.id}`, { decision }); setView(await getJSON<View>(endpoint)); }
    catch (e) { setError(e instanceof Error ? e.message : "承認できませんでした。"); }
    finally { setBusy(false); }
  };
  const seconds = useMemo(() => job?.started_at && job.finished_at ? Math.round(job.finished_at - job.started_at) : null, [job]);

  if (!view && !error) return null;
  return (
    <div className="space-y-2 rounded-xl border border-zinc-200 p-3 text-sm dark:border-zinc-800">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <p className="font-medium">隔離環境で実際に試す（合成データ・外部通信遮断）</p>
        {view && <span className={`text-xs ${view.available ? "text-zinc-500" : "text-red-700 dark:text-red-300"}`}>{view.available ? "実行可能" : "停止中（緊急停止・一時停止）"}</span>}
      </div>
      {error && <p role="alert" className="text-xs text-red-700 dark:text-red-300">{error}</p>}
      {view && !env && <p className="text-xs text-zinc-500">この組織には隔離検証環境が登録されていません。</p>}
      {env && <>
        <p className="text-xs text-zinc-500">{env.title}{described ? ` ／ ${described.plan.checks.length}項目 ／ 計画 ${described.plan_sha256.slice(0, 12)}…` : ""}</p>
        {described && <p className={`text-xs ${same ? "text-green-800 dark:text-green-300" : "text-amber-800 dark:text-amber-300"}`}>
          {same ? `隔離環境のコードは、選択したフォルダと一致しています（${described.source.files}ファイル）。`
            : mine ? `隔離環境のコード（${described.source.files}ファイル・${described.source.sha256.slice(0, 12)}…）が、選択したフォルダ（${mine.files}ファイル・${mine.sha256.slice(0, 12)}…）と一致しません。結果は表示しません。`
            : "選択したフォルダのコードと照合しています…"}</p>}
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
        <p className="text-xs text-zinc-500">依頼者とは別の承認責任者の承認後に、依頼者が開始します。依頼・開始・停止・結果は監査ログに記録され、緊急停止で実行中の検証も止まります。</p>
      </>}
    </div>
  );
}
