"use client";

import type { Snapshot } from "@/lib/types";

/** While a diagnosis runs: how far it is, and what it is checking right now. */
export function RunProgress({ snap }: { snap: Snapshot }) {
  if (snap.state !== "running" && snap.state !== "paused") return null;
  const phases = snap.phases ?? [];
  const done = phases.filter((p) => p.status === "done" || p.status === "skipped").length;
  const current = phases.find((p) => p.status === "running");
  const pct = phases.length ? Math.round((done / phases.length) * 100) : 0;
  // the step's plain name; its technical detail (request counts and the like) stays in the log
  const now = current?.label || "次の確認を準備しています";
  return (
    <section aria-label="診断の進み具合" className="vx-rise mb-4 rounded-2xl border border-zinc-200 bg-white p-4 shadow-sm sm:p-5 dark:border-zinc-800 dark:bg-zinc-900">
      <div className="flex items-baseline justify-between gap-3">
        <h2 className="text-base font-semibold">{snap.state === "paused" ? "一時停止中" : "診断しています"}</h2>
        <span className="text-sm tabular-nums text-zinc-500">{done} / {phases.length} ステップ</span>
      </div>
      <div className="mt-3 h-2 overflow-hidden rounded-full bg-zinc-100 dark:bg-zinc-800" role="progressbar"
        aria-valuemin={0} aria-valuemax={100} aria-valuenow={pct} aria-label="進み具合">
        <div className="vx-progress h-full rounded-full bg-zinc-900 transition-[width] duration-500 ease-out dark:bg-white" style={{ width: `${pct}%` }} />
      </div>
      <p className="mt-3 text-sm">
        <span className="text-zinc-500">いま確認していること：</span>
        <span className="font-medium">{now}</span>
      </p>
      <ol className="mt-3 flex flex-wrap gap-1.5 text-[11px]" aria-label="ステップ">
        {phases.map((p) => (
          <li key={p.key} className={`rounded-full px-2.5 py-1 ${p.status === "done" ? "bg-emerald-50 text-emerald-800 dark:bg-emerald-950/50 dark:text-emerald-200"
            : p.status === "running" ? "bg-zinc-900 text-white dark:bg-white dark:text-zinc-900" : "bg-zinc-100 text-zinc-500 dark:bg-zinc-800"}`}>
            {p.status === "done" ? "✓ " : ""}{p.label}
          </li>
        ))}
      </ol>
      <p className="mt-3 text-xs text-zinc-500">許可された範囲の読み取りだけを行います。ステップは実際の処理状況を表示しています。終わると結果を自動で表示します。</p>
    </section>
  );
}
