"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useCallback, useEffect, useMemo, useState } from "react";
import type { EChartsCoreOption } from "echarts/core";
import { ACTION_LABEL, findingAction, priorityFindings, resultFlow, SEVERITY_LABEL } from "@/lib/resultFlow";
import { findingQuery } from "@/lib/securityIntelligence";
import type { Finding } from "@/lib/types";
import { IntelligenceChart } from "./IntelligenceChart";

const ACTION_TONE: Record<string, string> = {
  priority: "bg-red-50 text-red-800 ring-red-200 dark:bg-red-950/40 dark:text-red-200 dark:ring-red-900",
  planned: "bg-amber-50 text-amber-900 ring-amber-200 dark:bg-amber-950/40 dark:text-amber-100 dark:ring-amber-900",
};

function useNarrow() {
  const [narrow, setNarrow] = useState(false);
  useEffect(() => {
    const query = matchMedia("(max-width: 639px)");
    const update = () => setNarrow(query.matches);
    update();
    query.addEventListener("change", update);
    return () => query.removeEventListener("change", update);
  }, []);
  return narrow;
}

/** Results at a glance: what to fix first, then how the findings split. */
export function ResultFlow({ rows, assessmentId, state, target, external }: {
  rows: Finding[]; assessmentId: string; state: string; target: string; external: boolean;
}) {
  const router = useRouter();
  const narrow = useNarrow();
  const flow = useMemo(() => resultFlow(rows, { compact: narrow }), [rows, narrow]);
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
      type: "sankey", left: 4, right: narrow ? 104 : 150, top: 8, bottom: 8, nodeWidth: 10, nodeGap: 14, draggable: false,
      layoutIterations: 0,
      // hovering a node or band lights up only the paths through it
      emphasis: { focus: "adjacency", lineStyle: { opacity: 0.55 } },
      blur: { lineStyle: { opacity: 0.08 }, itemStyle: { opacity: 0.35 } },
      label: { fontSize: 12, color: "inherit", formatter: (p: { name: string; value: number }) => `${p.name}  ${p.value}件` },
      lineStyle: { color: "#a1a1aa", opacity: 0.22, curveness: 0.5 },
      data: flow.nodes.map((n) => ({ name: n.name, depth: n.depth, itemStyle: { color: n.color, borderWidth: 0 } })),
      links: flow.links.map((l) => ({ source: l.source, target: l.target, value: l.value })),
    }],
  }), [flow, narrow]);
  const onItem = useCallback((item: { dataType?: string; dataIndex?: number }) => {
    if (typeof item.dataIndex !== "number") return;
    const filter = item.dataType === "edge" ? flow.links[item.dataIndex]?.filter : flow.nodes[item.dataIndex]?.filter;
    if (!filter) return;
    router.push(findingQuery(filter), { scroll: false });
    // the filtered list is below the chart: bring it into view so the click visibly did something
    const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
    let tries = 0;
    const reveal = () => {
      const target = document.getElementById("filtered-findings");
      if (target) target.scrollIntoView({ behavior: reduce ? "auto" : "smooth", block: "start" });
      else if (++tries < 15) window.setTimeout(reveal, 100);
    };
    window.setTimeout(reveal, 80);
  }, [flow, router]);

  if (!flow.total) return null;
  const [top, ...rest] = first;
  const others = counts.needs_check + counts.reference + counts.resolved;
  return (
    <section aria-label="診断結果の流れ" className="vx-rise overflow-hidden rounded-2xl border border-zinc-200 bg-white shadow-sm dark:border-zinc-800 dark:bg-zinc-900">
      <div className="flex flex-wrap items-end justify-between gap-3 px-4 pb-3 pt-4 sm:px-6 sm:pt-5">
        <div className="min-w-0">
          <p className="text-xs font-medium text-zinc-500">{state === "completed" ? "診断が完了しました" : "診断中の暫定結果です"}</p>
          <h2 className="mt-0.5 text-xl font-bold tracking-tight sm:text-2xl">{flow.total}件の改善点が見つかりました</h2>
          <p className="mt-1 break-all text-xs text-zinc-500">{target}{external ? " ・ 公開ページの読み取り診断に基づく結果です" : ""}</p>
        </div>
        <Link href="?tab=intelligence" scroll={false} className="text-xs font-semibold underline underline-offset-2">詳しい分析を見る →</Link>
      </div>

      <dl className="grid grid-cols-3 border-y border-zinc-100 dark:border-zinc-800">
        {([
          [ACTION_LABEL.priority, counts.priority, { action: "priority" }, "text-red-700 dark:text-red-300"],
          [ACTION_LABEL.planned, counts.planned, { action: "planned" }, "text-amber-700 dark:text-amber-300"],
          ["確認中・参考", others, null, ""],
        ] as const).map(([label, value, filter, tone]) => (
          <div key={label} className="border-r border-zinc-100 px-4 py-3 last:border-r-0 sm:px-6 dark:border-zinc-800">
            <dt className="text-xs text-zinc-500">{label}</dt>
            <dd className={`mt-0.5 text-2xl font-bold tabular-nums ${value ? tone : ""}`}>
              {filter && value ? <Link href={findingQuery(filter)} scroll={false} className="hover:underline">{value}</Link> : value}
              <span className="ml-0.5 text-xs font-normal text-zinc-500">件</span>
            </dd>
          </div>
        ))}
      </dl>

      {top && (
        <div className="px-4 pt-4 sm:px-6">
          <div className="vx-rise rounded-xl border border-red-200 bg-red-50/60 p-4 dark:border-red-900/60 dark:bg-red-950/20">
            <p className="text-xs font-semibold text-red-800 dark:text-red-200">まず修正する項目 ・ {SEVERITY_LABEL[top.severity]}</p>
            <p className="mt-1 text-base font-semibold leading-snug">{top.title}</p>
            {top.remediation.steps[0] && <p className="mt-1 text-sm text-zinc-700 dark:text-zinc-300">{top.remediation.steps[0]}</p>}
            <Link href={`/findings/${top.id}?a=${assessmentId}`} className="mt-3 inline-flex rounded-lg bg-zinc-900 px-3.5 py-2 text-sm font-semibold text-white transition hover:bg-zinc-700 dark:bg-white dark:text-zinc-900">
              修正方法を見る →
            </Link>
          </div>
        </div>
      )}

      <div className="grid lg:grid-cols-[minmax(0,1fr)_20rem]">
        <div className="min-w-0 px-2 pt-3 sm:px-4">
          <IntelligenceChart option={option} onItem={onItem} className="h-52 sm:h-60"
            label={`問題${flow.total}件を、影響の大きさ${narrow ? "" : "、確認の状況"}、対応の目安に分けた図`} />
          <p className="px-2 pb-3 text-[11px] text-zinc-500">帯や項目を押すと、該当する問題だけの一覧へ移動します。</p>
        </div>
        {rest.length > 0 && <div className="border-t border-zinc-100 px-4 py-3 sm:px-6 lg:border-l lg:border-t-0 dark:border-zinc-800">
          <h3 className="mb-2 text-sm font-semibold">次に修正する項目</h3>
          <ol className="space-y-2">
            {rest.map((f, i) => (
              <li key={f.id} className="vx-rise rounded-xl border border-zinc-200 p-2.5 dark:border-zinc-800" style={{ animationDelay: `${i * 60}ms` }}>
                <div className="flex items-start gap-2">
                  <span className={`mt-0.5 shrink-0 rounded-full px-2 py-0.5 text-[11px] font-semibold ring-1 ${ACTION_TONE[findingAction(f)]}`}>
                    {SEVERITY_LABEL[f.severity]}
                  </span>
                  <span className="min-w-0 flex-1 text-sm font-medium leading-snug">{f.title}</span>
                </div>
                <Link href={`/findings/${f.id}?a=${assessmentId}`} className="mt-2 inline-flex text-xs font-semibold underline underline-offset-2">
                  原因と直し方 →
                </Link>
              </li>
            ))}
          </ol>
        </div>}
      </div>
      {!top && <p className="border-t border-zinc-100 px-4 py-3 text-sm text-zinc-600 sm:px-6 dark:border-zinc-800 dark:text-zinc-300">
        すぐに修正が必要な問題は見つかっていません。下の一覧で、確認が必要な項目と参考情報を確認してください。
      </p>}
      {external && <p className="border-t border-zinc-100 px-4 py-2 text-[11px] leading-relaxed text-zinc-500 sm:px-6 dark:border-zinc-800">
        未確認のこと：ログイン後の画面と権限、組織の分離、サーバー内部の設定、依存関係。公開ページだけでは判断できないため、問題が無いことを意味しません。
      </p>}
    </section>
  );
}
