"use client";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { Suspense, useEffect, useState } from "react";
import { AssetRegistrationModal } from "@/components/AssetRegistrationModal";
import { assetProject, ProjectOverview } from "@/components/ProjectOverview";
import { endpoint, OwnershipWizard } from "@/components/OwnershipWizard";
import { RiskScore } from "@/components/findings/RiskScore";
import { PENDING_URL_KEY, SiteCheckHero } from "@/components/SiteCheckHero";
import { Card, Pill } from "@/components/ui";
import { getJSON, postJSON } from "@/lib/api";
import type { Asset } from "@/lib/types";
import { useSession } from "@/lib/useSession";

const STATUS_CLS: Record<string, string> = {
  診断済み: "bg-emerald-100 text-emerald-900 dark:bg-emerald-900/50 dark:text-emerald-100",
  診断中: "bg-blue-600 text-white",
  承認待ち: "bg-amber-200 text-amber-950",
  未診断: "bg-zinc-200 text-zinc-800 dark:bg-zinc-700 dark:text-zinc-100",
};

export default function Dashboard() {
  return (
    <Suspense fallback={null}>
      <DashboardInner />
    </Suspense>
  );
}

function DashboardInner() {
  const router = useRouter();
  const params = useSearchParams();
  const [assets, setAssets] = useState<Asset[] | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [modalOpen, setModalOpen] = useState(false);
  const [editingAsset, setEditingAsset] = useState<Asset | null>(null);
  const [wizardOpen, setWizardOpen] = useState(false);
  const [wizardAsset, setWizardAsset] = useState<Asset | null>(null);
  // public beta: plain view (no permit records, no demo targets that need one)
  const { multiTenant: plain } = useSession();
  const lab = assets?.find((asset) => asset.id === "lab" && asset.name === "lab.test" && asset.assessment_id);
  const requestedProject = params.get("project") ?? "";
  const project = requestedProject && assets?.some((a) => assetProject(a) === requestedProject) ? requestedProject : "";
  const visible = assets?.filter((a) => (!project || assetProject(a) === project)
    && !(plain && !a.assessment_id && !a.challenge));

  const [wizardNotice, setWizardNotice] = useState<string | null>(null);
  const [heroBusy, setHeroBusy] = useState(false);
  const [heroErr, setHeroErr] = useState<string | null>(null);
  // a URL typed on the public landing page before signing in: shown, never checked automatically
  const [pendingUrl] = useState(() => {
    if (typeof window === "undefined") return "";
    try {
      const value = sessionStorage.getItem(PENDING_URL_KEY) ?? "";
      sessionStorage.removeItem(PENDING_URL_KEY);
      return value.slice(0, 2048);
    } catch { return ""; }
  });
  // One box for every case: a site already proven and in scope opens its workspace,
  // one part-way through continues where it stopped, a new one gets its challenge.
  // Nothing is sent to the site here; the server only records the request.
  const checkUrl = async (value: string) => {
    setHeroErr(null);
    setHeroBusy(true);
    try {
      const want = endpoint(value);
      if (!want) throw new Error("URLを確認してください（例: https://example.com）");
      const known = assets?.find((a) => a.challenge && a.target_url && endpoint(a.target_url) === want);
      if (known?.ownership_verified && known.scope_confirmed && known.assessment_id) {
        await postJSON("/api/assets/select", { id: known.id });
        router.push(`/assessments/${known.assessment_id}`);
        return;
      }
      let asset = known;
      if (!asset) {
        const res = await postJSON<{ asset: Asset; assets: Asset[] }>("/api/assets/challenge",
          { url: value, ...(project ? { project_label: project } : {}) });
        setAssets(res.assets);
        asset = res.assets.find((a) => a.id === res.asset.id) ?? res.asset;
      }
      setWizardAsset(asset);
      setWizardNotice(null);
      setWizardOpen(true);
    } catch (e) {
      setHeroErr((e as Error).message);
    } finally {
      setHeroBusy(false);
    }
  };

  useEffect(() => {
    getJSON<Asset[]>("/api/assets").then((list) => {
      setAssets(list);
      // back from Google: continue the dialog for that site
      const host = params.get("resume");
      const a = host ? list.find((x) => x.name === host) : undefined;
      if (a) {
        setWizardAsset(a);
        setWizardNotice(params.get("google") === "failed"
          ? "Google では、このサイトの所有者として確認できませんでした。Search Console の「ドメイン」プロパティ、またはこの URL のプロパティの所有者アカウントでお試しいただくか、下の方法で確認してください。"
          : null);
        setWizardOpen(true);
        router.replace("/dashboard");
      }
    }, (e) => setErr(e.message));
  }, [params, router]);

  const handleSelectAsset = async (a: Asset) => {
    if (!a.assessment_id) return;
    setBusyId(a.id);
    setErr(null);
    try {
      await postJSON("/api/assets/select", { id: a.id });
      router.push(`/assessments/${a.assessment_id}`);
    } catch (e) {
      setErr((e as Error).message);
      setBusyId(null);
    }
  };

  const handleDeleteAsset = async (a: Asset) => {
    setBusyId(a.id);
    setErr(null);
    try {
      const res = await postJSON<{ assets: Asset[] }>("/api/assets/delete", { id: a.id });
      setAssets(res.assets);
    } catch (e) {
      // The error stays on screen (e.g. the asset was deleted but a worker could not be
      // confirmed stopped). The list is re-read so it shows what the server actually holds.
      setErr((e as Error).message);
      getJSON<Asset[]>("/api/assets").then(setAssets, () => {});
    } finally {
      setBusyId(null);
    }
  };

  return (
    <main className="mx-auto max-w-5xl p-4 md:p-8">
      <SiteCheckHero onCheck={checkUrl} busy={heroBusy} error={heroErr} initialUrl={pendingUrl} quickDefenseHref={project ? `/quick-defense?project=${encodeURIComponent(project)}` : "/quick-defense"} />
      <div className="mb-4 mt-10 flex flex-wrap items-end justify-between gap-3">
        <div>
          <h2 className="text-lg font-bold">登録済みのサイト</h2>
          <p className="text-xs text-zinc-500">
            所有確認が済んだサイトは、上の欄にURLを入れるか「このサイトを開く」からすぐに診断できます。
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => {
              setWizardAsset(null);
              setWizardNotice(null);
              setWizardOpen(true);
            }}
            className="rounded-lg border border-zinc-300 px-3.5 py-2 text-sm font-semibold hover:bg-zinc-50 dark:border-zinc-700 dark:hover:bg-zinc-800"
          >
            ＋ サイトを診断する
          </button>
        </div>
      </div>

      {err && <p role="alert" className="mb-4 rounded-lg border border-red-300 bg-red-50 px-3 py-2 text-sm text-red-700 dark:border-red-800 dark:bg-red-950/40 dark:text-red-200">{err}</p>}
      {!assets && !err && <p className="text-sm text-zinc-500">読み込み中…</p>}

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
        {visible?.map((a) => (
          <Card key={a.id} className="flex h-full flex-col justify-between">
            <div>
              <div className="flex items-start justify-between gap-2">
                <div className="min-w-0">
                  <div className="truncate font-semibold">{a.display_name ?? a.name}</div>
                  <div className="text-xs text-zinc-500">{a.kind}・{a.environment}</div>
                </div>
                <Pill className={STATUS_CLS[a.status] ?? "bg-zinc-200 text-zinc-800"}>{a.status}</Pill>
              </div>
              {!plain && a.authorization_ref && (
                <div className="mt-2 text-[11px] font-mono text-emerald-700 dark:text-emerald-400">
                  許可証: {a.authorization_ref}
                </div>
              )}
              <div className="mt-4">
                <RiskScore risk={a.risk} compact />
              </div>
              {a.note && <p className="mt-2 text-xs text-amber-800 dark:text-amber-300">{a.note}</p>}
            </div>

            <div className="mt-4 flex items-center justify-between gap-2 border-t border-zinc-100 pt-3 dark:border-zinc-800">
              {a.assessment_id && (!a.challenge || (a.ownership_verified && a.scope_confirmed)) ? (
                <button
                  type="button"
                  disabled={busyId === a.id}
                  onClick={() => handleSelectAsset(a)}
                  className="flex-1 rounded-lg bg-zinc-900 px-3 py-1.5 text-xs font-semibold text-white hover:bg-zinc-700 disabled:opacity-50 dark:bg-white dark:text-zinc-900"
                >
                  {busyId === a.id ? "切替中…" : "このサイトを開く →"}
                </button>
              ) : a.challenge ? (
                <button
                  type="button"
                  onClick={() => {
                    setWizardAsset(a);
                    setWizardOpen(true);
                  }}
                  className="flex-1 rounded-lg bg-zinc-900 px-3 py-1.5 text-xs font-semibold text-white hover:bg-zinc-700 dark:bg-white dark:text-zinc-900"
                >
                  {a.ownership_verified ? "診断範囲を確認する →" : "所有確認を続ける →"}
                </button>
              ) : (
                <button
                  type="button"
                  disabled={busyId === a.id}
                  onClick={() => {
                    setEditingAsset(a);
                    setModalOpen(true);
                  }}
                  className="flex-1 rounded-lg border border-amber-300 bg-amber-50 px-3 py-1.5 text-xs font-semibold text-amber-900 hover:bg-amber-100 dark:border-amber-800 dark:bg-amber-950/40 dark:text-amber-200"
                >
                  書面許可（SOW）を登録
                </button>
              )}
              <button
                type="button"
                disabled={busyId === a.id}
                onClick={() => handleDeleteAsset(a)}
                className="rounded-lg border border-red-200 px-2.5 py-1.5 text-xs font-medium text-red-700 hover:bg-red-50 disabled:opacity-50 dark:border-red-900/60 dark:text-red-300 dark:hover:bg-red-950/40"
                title={`${a.name} を削除`}
              >
                削除
              </button>
            </div>
          </Card>
        ))}
      </div>

      {/* management and lab tools: out of the beginner's way, one click away */}
      <details open={Boolean(project) || undefined} className="mt-8 rounded-2xl border border-zinc-200 px-4 py-3 dark:border-zinc-800">
        <summary className="cursor-pointer text-sm font-semibold">その他の機能（プロジェクト・模擬ラボ・分析）</summary>
        <div className="mt-3 flex flex-wrap items-center gap-2">
          <Link href="/assessments/scan_001?tab=intelligence" className="rounded-lg border border-zinc-300 px-3.5 py-2 text-sm font-semibold dark:border-zinc-700">
            分析を開く
          </Link>
          {lab ? <button
            type="button"
            disabled={busyId === lab.id}
            onClick={() => handleSelectAsset(lab)}
            className="rounded-lg border border-zinc-300 px-3.5 py-2 text-sm font-semibold disabled:opacity-50 dark:border-zinc-700"
          >
            隔離ラボを開く
          </button> : <Link href="/assets" className="text-sm underline">登録済みサイト・隔離ラボ</Link>}
        </div>
        {assets && <div className="mt-3"><ProjectOverview assets={assets} selected={project} page="/dashboard" /></div>}
      </details>

      <p className="mt-6 text-xs text-zinc-500">
        まだ診断していないサイトを「安全」とは判定しません。診断できるのは、所有確認が済んだサイトだけです。
      </p>

      <AssetRegistrationModal
        key={editingAsset?.id ?? "new"}
        open={modalOpen}
        onClose={() => setModalOpen(false)}
        initialAsset={editingAsset}
        onRegistered={(updated) => setAssets(updated)}
      />
      <OwnershipWizard
        key={wizardOpen ? `open-${wizardAsset?.id ?? "new"}` : "closed"}
        open={wizardOpen}
        initialAsset={wizardAsset}
        projectLabel={wizardAsset ? assetProject(wizardAsset) : project}
        knownAssets={assets}
        notice={wizardNotice}
        onClose={() => setWizardOpen(false)}
        onAssetsChanged={setAssets}
      />
    </main>
  );
}
