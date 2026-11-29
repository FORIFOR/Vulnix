"use client";

import Link from "next/link";
import { useParams, useSearchParams } from "next/navigation";
import { Suspense, useState } from "react";
import { ReasoningTrace } from "@/components/assessment/ReasoningTrace";
import { FindingLearningCard } from "@/components/findings/FindingLearningCard";
import { CookieCheckList } from "@/components/findings/CookieCheckList";
import { EvidencePanel } from "@/components/findings/EvidencePanel";
import { RemediationPanel } from "@/components/findings/RemediationPanel";
import { FixGuidePanel } from "@/components/findings/FixGuidePanel";
import { HelpPopover } from "@/components/learning/HelpPopover";
import { Card, FixtureBadge, Pill, SeverityBadge, VerdictBadge } from "@/components/ui";
import { postJSON } from "@/lib/api";
import { fmtTime } from "@/lib/labels";
import { findingReason } from "@/lib/findingReason";
import type { Snapshot } from "@/lib/types";
import { useAssessment } from "@/lib/useAssessment";
import { useSession } from "@/lib/useSession";

function Detail() {
  const { id } = useParams<{ id: string }>();
  const aid = useSearchParams().get("a") ?? "scan_001";
  const { snap, setSnap, audit, chainValid, error } = useAssessment(aid);
  const { multiTenant } = useSession();
  const [busy, setBusy] = useState(false);
  const [verifyErr, setVerifyErr] = useState<string | null>(null);
  if (!snap) return <p className="p-6 text-sm">{error ? `読み込めませんでした：${error}` : "読み込み中…"}</p>;
  const f = snap.findings.find((x) => x.id === id);
  if (!f) return <p className="p-6 text-sm">この問題は見つかりません。</p>;
  const reason = findingReason(f);

  const runLiveVerify = async () => {
    setBusy(true);
    setVerifyErr(null);
    try {
      const updated = await postJSON<Snapshot>(`/api/assessments/${aid}/verify-finding`, {
        finding_id: f.id,
      });
      setSnap(updated);
    } catch (e) {
      setVerifyErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <main className="mx-auto max-w-3xl space-y-4 p-4 md:p-8">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <Link href={`/assessments/${aid}?tab=findings`} className="text-sm text-zinc-500 hover:underline">← 結果一覧</Link>
        {!(snap.is_external_service && (multiTenant || snap.real_site_read_only)) && <button
          type="button"
          disabled={busy}
          onClick={runLiveVerify}
          className="rounded-lg bg-zinc-900 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-zinc-700 disabled:opacity-50 dark:bg-white dark:text-zinc-900"
        >
          {busy ? "再検証中…" : "再検証する"}
        </button>}
      </div>
      {verifyErr && <p className="text-xs text-red-600">{verifyErr}</p>}
      <div className="flex flex-wrap items-center gap-2">
        {f.evidence_status !== "candidate" && <SeverityBadge s={f.severity} />}
        {f.evidence_status === "candidate" ? <Pill className="border border-zinc-400">未計測の候補</Pill> : <VerdictBadge v={f.verdict} />}
        {f.demo_fixture && <FixtureBadge />}
      </div>
      <h1 className="flex items-center text-2xl font-bold">
        {f.title}
        {f.help_term && <HelpPopover term={f.help_term} context={f.why_detected} findingId={f.id} />}
      </h1>

      <FindingLearningCard finding={f} localLab={snap.demo} busy={busy} />

      <Card>
        <h2 className="mb-2 text-sm font-semibold">どう直すか</h2>
        <RemediationPanel r={f.remediation} />
      </Card>

      {f.evidence_status !== "candidate" && <FixGuidePanel finding={f} host={snap.asset.name} />}

      <Card>
        <h2 className="mb-1 text-sm font-semibold">確認できたこと</h2>
        {/* the summary card above already gives the weakness and its impact */}
        {!f.impact && f.evidence_status !== "candidate" && <p className="text-sm">{f.summary}</p>}
        {f.cookie_checks && f.cookie_checks.length > 0 && <CookieCheckList checks={f.cookie_checks} />}
        {f.what_was_established && (f.evidence_status === "detected" || f.evidence_status === "proven") && (
          <p className={`mt-2 rounded-lg p-2 text-sm ${f.evidence_status === "proven" ? "bg-red-50 dark:bg-red-950/30" : "bg-sky-50 dark:bg-sky-950/30"}`}>
            <span className="font-semibold">{f.evidence_status === "proven" ? "実証で成立したこと：" : "何が観測されたか："}</span>{f.what_was_established}
          </p>
        )}
        {f.verdict_note && <p className="mt-2 text-sm text-zinc-600 dark:text-zinc-400">{f.verdict_note}</p>}
        {f.caveat && <p className="mt-2 text-xs text-zinc-500"><span className="font-semibold">何がまだ証明されていないか：</span>{f.caveat}</p>}
        {f.cve.length > 0 && (
          <p className="mt-2 flex items-center font-mono text-xs"><span className="mr-1 font-sans text-zinc-500">関連CVE:</span>{f.cve.join(" / ")}<HelpPopover term="cve" /></p>
        )}
      </Card>

      <details className="rounded-xl border border-zinc-200 px-4 py-3 dark:border-zinc-800">
        <summary className="cursor-pointer text-sm font-semibold">技術的な詳細（検出の理由・検査の記録）</summary>
        <div className="mt-3 space-y-4">
      <Card>
        <h2 className="mb-1 text-sm font-semibold">{reason.heading}</h2>
        <p className="text-sm">{reason.text}</p>
        <dl className="mt-3 grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-xs">
          <dt className="text-zinc-500">検査元</dt><dd>{f.executor.agent}（ツール: {f.executor.tool}）</dd>
          <dt className="text-zinc-500">モデル</dt><dd>{f.executor.model}</dd>
          <dt className="text-zinc-500">最新の証拠ID</dt><dd className="font-mono">{f.evidence.at(-1)?.evidence_id ?? "未計測（証拠なし）"}</dd>
          <dt className="text-zinc-500">検査日時</dt><dd>{fmtTime(f.evidence.at(-1)?.saved_at)}</dd>
          <dt className="flex items-center text-zinc-500">危険度<HelpPopover term="risk_level" /></dt><dd>{f.risk_level}</dd>
        </dl>
      </Card>

      <ReasoningTrace
        snap={snap}
        audit={audit}
        chainValid={chainValid}
        externalBusy={busy}
        compact
      />

        </div>
      </details>

      <Card>
        <h2 className="mb-2 text-sm font-semibold">証拠</h2>
        <EvidencePanel evidence={f.evidence} />
      </Card>
    </main>
  );
}

export default function FindingPage() {
  return (
    <Suspense>
      <Detail />
    </Suspense>
  );
}
