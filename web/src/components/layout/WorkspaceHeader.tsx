"use client";

import { STATE } from "@/lib/labels";
import { diagnosisSource } from "@/lib/diagnosisSource";
import type { Snapshot } from "@/lib/types";
import type { Conn } from "@/lib/useAssessment";
import { useSession } from "@/lib/useSession";
import { ExecutionControls } from "../assessment/ExecutionControls";
import { HelpPopover } from "../learning/HelpPopover";
import { Pill } from "../ui";

const CONN: Record<Conn, string> = {
  connecting: "接続中…",
  live: "リアルタイム更新中",
  reconnecting: "再接続中…",
  offline: "オフライン",
};

/** Sticky so the emergency stop is always reachable while running. */
export function WorkspaceHeader({ snap, conn, onUpdate, refetch }: {
  snap: Snapshot;
  conn: Conn;
  onUpdate: (s: Snapshot) => void;
  refetch: () => void;
}) {
  // a step that did not apply (e.g. no L2 on a read-only run) counts as passed through
  const done = snap.phases.filter((p) => p.status === "done" || p.status === "skipped").length;
  const currentCheck = snap.phases.find((phase) => phase.status === "running");
  const auth = snap.authorization;
  const source = diagnosisSource(snap);
  const { multiTenant } = useSession();
  const live = snap.state === "running" || snap.state === "paused";
  const shownRisk = snap.state === "idle" || (snap.state === "failed" && snap.findings.length === 0) ? null : snap.risk;
  return (
    // pinned only while a run can be stopped, so the emergency stop stays in reach
    <header className={`z-30 border-b ${live ? "sticky top-0" : ""} border-zinc-200 bg-white/90 px-4 py-3 backdrop-blur md:px-6 dark:border-zinc-800 dark:bg-zinc-950/90`}>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <h1 className="truncate text-xl font-bold">{snap.asset.name}</h1>
            {auth.status === "authorized" ? (
              <Pill className="bg-emerald-100 text-emerald-900 dark:bg-emerald-900/50 dark:text-emerald-100">✓ 許可済み</Pill>
            ) : (
              <Pill className="bg-red-100 text-red-900">✕ 許可なし</Pill>
            )}
            <Pill className={STATE[snap.state].cls}>{STATE[snap.state].label}</Pill>
          </div>
          <p className="mt-0.5 text-sm text-zinc-500">
            {snap.asset.kind}・{snap.asset.environment}・{snap.state === "completed" ? "診断完了" : `${done} / ${snap.phases.length} ステップ完了`}
            {/* the live link matters while results can still change */}
            {(live || conn !== "live") && <span className="ml-2 text-xs" aria-live="polite">● {CONN[conn]}</span>}
          </p>
          {/* The score is context, not the headline: what to fix leads in the results.
              Before any check has run, or when a run failed before finding anything, it
              says 未診断 rather than a misleading 0 / 低リスク. */}
          <p className="mt-0.5 flex items-center text-sm text-zinc-600 dark:text-zinc-300">
            総合スコア{" "}
            {shownRisk ? <><span className="ml-1 font-semibold tabular-nums">{shownRisk.score}</span>/100（{shownRisk.label}{shownRisk.provisional ? "・暫定" : ""}）</>
              : "未診断（安全とは判定していません）"}
            <HelpPopover term="risk_score" context={shownRisk?.basis} />
          </p>
        </div>
      </div>
      {/* a real site's provenance note moves into 診断方法と確認範囲 once nothing is running */}
      {(!snap.is_external_service || live) && <div className={`mt-3 ${live ? "hidden sm:flex" : "flex"} flex-wrap items-center gap-x-3 gap-y-1 rounded-lg bg-zinc-100 px-3 py-2 text-xs dark:bg-zinc-900`}>
        <span className="min-w-0 max-w-full wrap-anywhere font-semibold">{source.plan}</span>
        {/* zinc-600 on zinc-100 keeps 4.5:1 (WCAG AA); zinc-500 did not */}
        <span className="hidden min-w-0 max-w-full wrap-anywhere text-zinc-600 sm:inline dark:text-zinc-400">{source.explanation}</span>
        {snap.is_external_service && (multiTenant || snap.real_site_read_only) && <span className="text-zinc-600 dark:text-zinc-400">読み取り専用の診断</span>}
      </div>}
      {/* the progress card below the tabs names the current step */}
      <div className="mt-3">
        <ExecutionControls snap={snap} onUpdate={onUpdate} refetch={refetch} />
      </div>
    </header>
  );
}
