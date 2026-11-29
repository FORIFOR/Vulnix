"use client";

import Link from "next/link";
import { useMemo } from "react";
import { recheckDiff, ruleName } from "@/lib/recheckDiff";
import type { Finding, RunHistoryEntry } from "@/lib/types";

function List({ title, tone, keys, titles, assessmentId, note, link }: {
  title: string; tone: string; keys: string[]; titles: Record<string, string>; assessmentId: string; note?: string; link: boolean;
}) {
  if (!keys.length) return null;
  return (
    <div className="min-w-0">
      <h3 className={`text-xs font-semibold ${tone}`}>{title}（{keys.length}件）</h3>
      {note && <p className="mt-0.5 text-[11px] text-zinc-500">{note}</p>}
      <ul className="mt-1.5 space-y-1">
        {keys.map((k) => (
          <li key={k} className="text-sm leading-snug">
            {link ? <Link href={`/findings/${k}?a=${assessmentId}`} className="underline-offset-2 hover:underline">{ruleName(k, titles)}</Link>
              : ruleName(k, titles)}
          </li>
        ))}
      </ul>
    </div>
  );
}

/** After a re-diagnosis: what is gone, new or still found, compared with the run before. */
export function RecheckDiffCard({ runs, findings, assessmentId }: { runs: RunHistoryEntry[]; findings: Finding[]; assessmentId: string }) {
  const diff = useMemo(() => recheckDiff(runs), [runs]);
  const titles = useMemo(() => Object.fromEntries(findings.map((f) => [f.id, f.title])), [findings]);
  if (diff.kind === "none") return null;
  return (
    <section aria-label="前回の診断との比較" className="vx-rise mb-4 rounded-2xl border border-zinc-200 bg-white p-4 shadow-sm sm:px-6 dark:border-zinc-800 dark:bg-zinc-900">
      <div className="flex flex-wrap items-end justify-between gap-2">
        <div>
          <p className="text-xs font-medium text-zinc-500">再診断が完了しました</p>
          <h2 className="text-lg font-bold">前回の診断との比較</h2>
        </div>
        <p className="text-sm tabular-nums" aria-label={`前回 ${diff.before}件、今回 ${diff.after}件`}>
          前回 <span className="text-xl font-bold">{diff.before}</span>件 → 今回 <span className="text-xl font-bold">{diff.after}</span>件
        </p>
      </div>
      {diff.kind === "counts_only" && <p className="mt-2 text-sm text-zinc-600 dark:text-zinc-300">{diff.reason}</p>}
      {diff.kind === "items" && (
        diff.gone.length + diff.added.length === 0
          ? <p className="mt-2 text-sm text-zinc-600 dark:text-zinc-300">前回と同じ項目が検出されています。修正を反映した場合は、設定が保存・反映されているかを確かめてください。</p>
          : <div className="mt-3 grid gap-4 sm:grid-cols-3">
            <List title="今回は検出されなかった項目" tone="text-emerald-700 dark:text-emerald-300" keys={diff.gone} titles={titles}
              assessmentId={assessmentId} link={false} note="前回と同じ条件の読み取り診断で検出されませんでした。問題が無いことの保証ではありません。" />
            <List title="新しく検出した項目" tone="text-red-700 dark:text-red-300" keys={diff.added} titles={titles} assessmentId={assessmentId} link />
            <List title="引き続き検出している項目" tone="text-amber-700 dark:text-amber-300" keys={diff.kept} titles={titles} assessmentId={assessmentId} link />
          </div>
      )}
    </section>
  );
}
