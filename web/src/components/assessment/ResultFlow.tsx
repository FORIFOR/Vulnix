"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useCallback, useMemo } from "react";
import type { EChartsCoreOption } from "echarts/core";
import { ACTION_LABEL, findingAction, priorityFindings, resultFlow, SEVERITY_LABEL } from "@/lib/resultFlow";
import { findingQuery } from "@/lib/securityIntelligence";
import type { Finding } from "@/lib/types";
import { IntelligenceChart } from "./IntelligenceChart";

const ACTION_TONE: Record<string, string> = {
  priority: "bg-red-50 text-red-800 ring-red-200 dark:bg-red-950/40 dark:text-red-200 dark:ring-red-900",
  planned: "bg-amber-50 text-amber-900 ring-amber-200 dark:bg-amber-950/40 dark:text-amber-100 dark:ring-amber-900",
};

/** Results at a glance: how the findings split by severity, evidence and what to do. */
export function ResultFlow({ rows, assessmentId, state }: { rows: Finding[]; assessmentId: string; state: string }) {
  const router = useRouter();
  const flow = useMemo(() => resultFlow(rows), [rows]);
  const first = useMemo(() => priorityFindings(rows), [rows]);
  const counts = useMemo(() => {
    const c = { priority: 0, planned: 0, needs_check: 0, resolved: 0, reference: 0 };
    for (const f of rows) c[findingAction(f)]++;
    return c;
  }, [rows]);
  const option = useMemo<EChartsCoreOption>(() => ({
    tooltip: { trigger: "item", formatter: (p: { dataType?: string; name?: string; value?: number; data?: { source?: string; target?: string } }) =>
      p.dataType === "edge" ? `${p.data?.source} → ${p.data?.target}：${p.value}件` : `${p.name}：${p.value}件` },
    series: [{
      type: "sankey", left: 4, right: 118, top: 8, bottom: 8, nodeWidth: 12, nodeGap: 12, draggable: false,
      layoutIterations: 0, emphasis: { focus: "adjacency" },
      label: { fontSize: 12, color: "inherit" },
      lineStyle: { color: "gradient", opacity: 0.28, curveness: 0.5 },
      data: flow.nodes.map((n) => ({ name: n.name, depth: n.depth, itemStyle: { color: n.color, borderWidth: 0 } })),
      links: flow.links.map((l) => ({ source: l.source, target: l.target, value: l.value })),
    }],
  }), [flow]);
  const onItem = useCallback((item: { dataType?: string; dataIndex?: number }) => {
    if (typeof item.dataIndex !== "number") return;
    const filter = item.dataType === "edge" ? flow.links[item.dataIndex]?.filter : flow.nodes[item.dataIndex]?.filter;
    if (filter) router.push(findingQuery(filter), { scroll: false });
  }, [flow, router]);

  if (!flow.total) return null;
  return (
    <section aria-label="診断結果の流れ" className="vx-rise overflow-hidden rounded-2xl border border-zinc-200 bg-white shadow-sm dark:border-zinc-800 dark:bg-zinc-900">
      <div className="flex flex-wrap items-end justify-between gap-3 border-b border-zinc-100 px-4 py-3 sm:px-5 dark:border-zinc-800">
        <div>
          <h2 className="text-base font-semibold">診断結果</h2>
          <p className="text-xs text-zinc-500">{state === "completed" ? "今回の確認範囲で見つかった問題です。" : "診断中の暫定結果です。"}図の帯や項目を押すと、該当する問題だけを表示します。</p>
        </div>
        <Link href="?tab=intelligence" scroll={false} className="text-xs font-semibold underline underline-offset-2">詳しい分析を見る →</Link>
      </div>
      <dl className="grid grid-cols-2 gap-px bg-zinc-100 sm:grid-cols-4 dark:bg-zinc-800">
        {([
          ["問題の合計", flow.total, {}],
          [ACTION_LABEL.priority, counts.priority, { action: "priority" }],
          [ACTION_LABEL.planned, counts.planned, { action: "planned" }],
          ["確認中・参考", counts.needs_check + counts.reference + counts.resolved, null],
        ] as const).map(([label, value, filter]) => (
          <div key={label} className="bg-white px-4 py-3 dark:bg-zinc-900">
            <dt className="text-xs text-zinc-500">{label}</dt>
            <dd className="mt-0.5 text-2xl font-bold tabular-nums">
              {filter && value ? <Link href={findingQuery(filter)} scroll={false} className="hover:underline">{value}</Link> : value}
              <span className="ml-0.5 text-xs font-normal text-zinc-500">件</span>
            </dd>
          </div>
        ))}
      </dl>
      <div className="px-2 pt-2 sm:px-4">
        <IntelligenceChart option={option} onItem={onItem} className="h-64 sm:h-72"
          label={`問題${flow.total}件を、深刻度、確認の状況、対応の目安に分けた図`} />
      </div>
      {first.length > 0 && <div className="border-t border-zinc-100 px-4 py-3 sm:px-5 dark:border-zinc-800">
        <h3 className="mb-2 text-sm font-semibold">まず修正する項目</h3>
        <ol className="space-y-2">
          {first.map((f, i) => (
            <li key={f.id} className="vx-rise flex items-center gap-3 rounded-xl border border-zinc-200 p-2.5 dark:border-zinc-800" style={{ animationDelay: `${i * 60}ms` }}>
              <span className={`shrink-0 rounded-full px-2 py-0.5 text-[11px] font-semibold ring-1 ${ACTION_TONE[findingAction(f)]}`}>
                深刻度 {SEVERITY_LABEL[f.severity]}
              </span>
              <span className="line-clamp-2 min-w-0 flex-1 text-sm font-medium">{f.title}</span>
              <Link href={`/findings/${f.id}?a=${assessmentId}`} className="shrink-0 rounded-lg bg-zinc-900 px-3 py-1.5 text-xs font-semibold text-white transition hover:bg-zinc-700 dark:bg-white dark:text-zinc-900">
                原因と直し方 →
              </Link>
            </li>
          ))}
        </ol>
      </div>}
    </section>
  );
}
