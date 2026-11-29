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
export function ResultFlow({ rows, assessmentId, state, target, external }: {
  rows: Finding[]; assessmentId: string; state: string; target: string; external: boolean;
}) {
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
          <p className="break-all text-xs text-zinc-500">
            {target}{external ? " ・ 公開ページの読み取りで確認" : ""}{state === "completed" ? "" : " ・ 診断中の暫定結果"}
          </p>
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
      <div className="grid lg:grid-cols-[minmax(0,1fr)_22rem]">
      <div className="min-w-0 px-2 pt-2 sm:px-4">
        <IntelligenceChart option={option} onItem={onItem} className="h-56 sm:h-64"
          label={`問題${flow.total}件を、深刻度、確認の状況、対応の目安に分けた図`} />
        <p className="px-2 pb-2 text-[11px] text-zinc-500">図の帯や項目を押すと、該当する問題だけを下に表示します。</p>
      </div>
      {first.length > 0 && <div className="order-first border-b border-zinc-100 px-4 py-3 sm:px-5 lg:order-none lg:border-b-0 lg:border-l dark:border-zinc-800">
        <h3 className="mb-2 text-sm font-semibold">まず修正する項目</h3>
        <ol className="space-y-2">
          {first.map((f, i) => (
            <li key={f.id} className={`vx-rise rounded-xl border p-2.5 ${i === 0 ? "border-zinc-900 dark:border-white" : "border-zinc-200 dark:border-zinc-800"}`} style={{ animationDelay: `${i * 60}ms` }}>
              <div className="flex items-start gap-2">
                <span className={`mt-0.5 shrink-0 rounded-full px-2 py-0.5 text-[11px] font-semibold ring-1 ${ACTION_TONE[findingAction(f)]}`}>
                  {SEVERITY_LABEL[f.severity]}
                </span>
                <span className="min-w-0 flex-1 text-sm font-medium leading-snug">{f.title}</span>
              </div>
              <Link href={`/findings/${f.id}?a=${assessmentId}`} className="mt-2 inline-flex rounded-lg bg-zinc-900 px-3 py-1.5 text-xs font-semibold text-white transition hover:bg-zinc-700 dark:bg-white dark:text-zinc-900">
                原因と直し方 →
              </Link>
            </li>
          ))}
        </ol>
      </div>}
      {first.length === 0 && <div className="order-first border-b border-zinc-100 px-4 py-3 text-sm text-zinc-600 lg:order-none lg:border-b-0 lg:border-l dark:border-zinc-800 dark:text-zinc-300">
        すぐに修正が必要な問題は見つかっていません。下の一覧で、確認が必要な項目と参考情報を確認してください。
      </div>}
      </div>
      {external && <p className="border-t border-zinc-100 px-4 py-2 text-[11px] leading-relaxed text-zinc-500 sm:px-5 dark:border-zinc-800">
        未確認のこと：ログイン後の画面と権限、組織の分離、サーバー内部の設定、依存関係。公開ページだけでは判断できないため、問題が無いことを意味しません。
      </p>}
    </section>
  );
}
