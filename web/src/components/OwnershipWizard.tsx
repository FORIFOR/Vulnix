"use client";

import { useRouter } from "next/navigation";
import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import { ApiHttpError, command, getJSON, postJSON } from "@/lib/api";
import type { Asset, OwnershipChallenge, Snapshot } from "@/lib/types";
import { assetProject, projectHref } from "./ProjectOverview";
import { canApprove, useSession } from "@/lib/useSession";
import { needsOwnershipRefresh as needsRefresh } from "@/lib/polling";
import { methodSupported, recommendedOwnershipMethod, type OwnershipMethod } from "@/lib/ownershipMethods";

interface Props {
  open: boolean;
  onClose: () => void;
  onAssetsChanged: (assets: Asset[]) => void;
  /** Resume the flow for an asset that already has a challenge. */
  initialAsset?: Asset | null;
  initialUrl?: string;
  projectLabel?: string;
  knownAssets?: Asset[] | null;
  /** shown on the ownership step (e.g. Google could not confirm this site) */
  notice?: string | null;
}

type Method = OwnershipMethod;

interface OwnershipTraffic {
  status: "not_requested" | "pending" | "approved" | "rejected" | "expired" | "scheduled" | "unavailable";
  id?: string;
  expires_at?: number;
  can_decide: boolean;
  can_verify: boolean;
  stopped: boolean;
  available_methods?: Method[];
  managed?: boolean;
  can_request?: boolean;
  self_service?: boolean;
  can_revoke?: boolean;
}

const TRAFFIC_STATUS = {
  not_requested: "未申請", pending: "申請中", approved: "承認済み",
  rejected: "拒否", expired: "期限切れ", scheduled: "開始時刻待ち", unavailable: "現在利用不可",
};

const METHOD_CARDS = [
  { id: "google_search_console", name: "Google", hint: "Search Console の所有者アカウント" },
  { id: "dns_txt", name: "DNS", hint: "ドメインの設定に確認情報を追加" },
  { id: "well_known", name: "確認用ファイル", hint: "サイトにテキストファイルを置く" },
] as const;

interface ChallengeResponse {
  asset: Asset;
  challenge: OwnershipChallenge;
  prohibited_actions: string[];
  assets: Asset[];
}

interface VerifyResponse {
  verified: boolean;
  verification: { detail: string };
  asset: Asset | null;
  assets: Asset[];
}

interface ScopeResponse {
  asset: Asset;
  assets: Asset[];
  snapshot: Snapshot;
  /** what was just agreed to, read under the save's own lock; null when not opened */
  review: { asset_id: string; authority_generation: string } | null;
}

interface CloudBinding { subject: string | null; configured: boolean; ownership_verified: boolean; scope_confirmed: boolean }
interface CloudChallenge { challenge: string; audience: string; proof_token: string; host_url: string; expires_at: number }

const FALLBACK_PROHIBITED = [
  "データの取得・変更・削除",
  "ログインの試行や攻撃的な検査",
  "大量のアクセス（サイトに負荷をかけること）",
  "リンク先など、登録したサイト以外へのアクセス",
];

const STEPS = ["URLを入力", "所有確認", "診断範囲"] as const;

export function endpoint(value: string): string | null {
  try {
    const url = new URL(value.includes("://") ? value : `https://${value}`);
    if (!["https:", "http:"].includes(url.protocol) || url.username || url.password) return null;
    return `${url.protocol}//${url.hostname.replace(/\.$/, "")}${url.port ? `:${url.port}` : ""}`;
  } catch {
    return null;
  }
}

function supportsFileProof(value: string) {
  const target = endpoint(value);
  if (!target) return true;
  const parsed = new URL(target);
  return parsed.protocol === "https:" && !parsed.port;
}

function CopyRow({ label, value }: { label: string; value: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="flex items-start gap-2">
      <dt className="w-14 shrink-0 pt-1 text-[11px] text-zinc-500">{label}</dt>
      <dd className="min-w-0 flex-1 break-all rounded bg-zinc-100 px-2 py-1 font-mono text-[11px] dark:bg-zinc-800">{value}</dd>
      <button
        type="button"
        onClick={() => {
          navigator.clipboard?.writeText(value).then(() => {
            setCopied(true);
            setTimeout(() => setCopied(false), 1500);
          }, () => undefined);
        }}
        className="shrink-0 rounded border border-zinc-300 px-1.5 py-0.5 text-[11px] hover:bg-zinc-100 dark:border-zinc-700 dark:hover:bg-zinc-800"
      >
        {copied ? "コピー済み" : "コピー"}
      </button>
    </div>
  );
}

export function OwnershipWizard({ open, onClose, onAssetsChanged, initialAsset, initialUrl, projectLabel, knownAssets, notice }: Props) {
  const router = useRouter();
  const { googleOwnership, dnsTxtAvailable, ownershipTrafficMode, optionalStatusCheck, externalSiteTrafficEnabled, session } = useSession();
  const [cloudOpen, setCloudOpen] = useState(false);
  const resumeAt = initialAsset?.challenge ? (initialAsset.ownership_verified ? 2 : 1) : 0;
  const [step, setStep] = useState(resumeAt);
  const [url, setUrl] = useState(initialAsset?.target_url ?? (initialAsset?.name ? `https://${initialAsset.name}` : initialUrl ?? ""));
  const [challenge, setChallenge] = useState<OwnershipChallenge | null>(initialAsset?.challenge ?? null);
  const [targetUrl, setTargetUrl] = useState<string>((initialAsset as { target_url?: string } | undefined)?.target_url ?? "");
  const prohibited = FALLBACK_PROHIBITED;
  const methodEnv = { googleOwnership, fileProof: supportsFileProof(url), dnsTxtAvailable };
  // only what this installation can check for this URL is offered at all
  const supportedCards = METHOD_CARDS.filter((option) => methodSupported(option.id, methodEnv));
  // nothing checkable: the cards are all disabled, the state still needs a value
  const recommendedMethod: Method = recommendedOwnershipMethod(methodEnv) ?? "well_known";
  const [method, setMethod] = useState<Method>(recommendedMethod);
  const [proofTraffic, setProofTraffic] = useState<{ key: string; value: OwnershipTraffic } | null>(null);
  const pendingRef = useRef(true);
  const [trafficTick, setTrafficTick] = useState(0);
  const [copiedDns, setCopiedDns] = useState(false);
  const [registeredAsset, setRegisteredAsset] = useState<Asset | null | undefined>(initialAsset);
  const [verifyDetail, setVerifyDetail] = useState<string | null>(null);
  const [confirmed, setConfirmed] = useState(false);
  const [statusCheckConsent, setStatusCheckConsent] = useState(false);
  const [failedReuse, setFailedReuse] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [cloudBinding, setCloudBinding] = useState<CloudBinding | null>(null);
  const [cloudSubjectEntry, setCloudSubjectEntry] = useState({ host: "", value: "" });
  const [cloudChallenge, setCloudChallenge] = useState<CloudChallenge | null>(null);
  const [cloudToken, setCloudToken] = useState("");
  const [cloudStatus, setCloudStatus] = useState("未設定");
  const cloudHost = (() => { try { return new URL(url).hostname; } catch { return ""; } })();
  const cloudSubject = cloudSubjectEntry.host === cloudHost ? cloudSubjectEntry.value : "";
  const trafficBlocked = externalSiteTrafficEnabled === false;
  const cloudAdmin = session?.roles.includes("admin") ?? false;
  const canRegister = Boolean(session?.roles.some((role) => ["operator", "approver", "admin"].includes(role)));
  const canConfirmScope = canApprove(session);
  const fileAvailable = supportsFileProof(url);
  const approvalRequired = ownershipTrafficMode === "approved";
  const preapproved = ownershipTrafficMode === "preapproved";
  const checkTraffic = approvalRequired || preapproved;
  const proofMethod = cloudOpen ? "cloud_run_oidc" : method;
  const proofUrl = targetUrl || url.trim();
  const proofKey = `${proofUrl}:${proofMethod}`;
  const permission = proofTraffic?.key === proofKey ? proofTraffic.value : null;
  const matchingTraffic = proofTraffic?.key.startsWith(`${proofUrl}:`) ? proofTraffic.value : undefined;
  const availableMethods = matchingTraffic?.available_methods;
  const managed = matchingTraffic?.managed === true;
  const usable = (id: Method) => availableMethods?.includes(id) && methodSupported(id, methodEnv);
  // The same preference as outside preapproval, narrowed to the methods allowed now.
  const recommended = preapproved
    ? (usable(recommendedMethod) ? recommendedMethod : METHOD_CARDS.find(({ id }) => usable(id))?.id)
    : recommendedMethod;
  const expires = permission?.expires_at;
  const proofAllowed = ownershipTrafficMode === "existing" || (checkTraffic && permission?.can_verify === true);

  useEffect(() => {
    if (!open || step !== 1 || !checkTraffic || !proofUrl || !canRegister) return;
    let active = true;
    const read = async () => {
      try {
        const value = await postJSON<OwnershipTraffic>("/api/assets/ownership-traffic", { action: "status", url: proofUrl, method: proofMethod });
        if (active) {
          pendingRef.current = needsRefresh(value);
          setProofTraffic({ key: proofKey, value });
          if (preapproved && value.available_methods && !value.managed) {
            const allowed = METHOD_CARDS.map(({ id }) => id).filter(
              (id) => value.available_methods?.includes(id)
                && methodSupported(id, { googleOwnership, fileProof: fileAvailable, dnsTxtAvailable }),
            );
            const preferred = allowed.some((id) => id === recommendedMethod) ? recommendedMethod : allowed[0];
            setMethod((selected) => allowed.some((id) => id === selected) ? selected : preferred ?? selected);
          }
        }
      } catch {
        if (active) setProofTraffic(null);
      }
    };
    void read();
    // Re-read only while another person's decision or an expiring grant can change the state.
    const timer = window.setInterval(() => { if (pendingRef.current) void read(); }, 5000);
    return () => { active = false; window.clearInterval(timer); };
  }, [open, step, checkTraffic, preapproved, googleOwnership, fileAvailable, dnsTxtAvailable, recommendedMethod, proofUrl, proofMethod, proofKey, canRegister, trafficTick]);

  useEffect(() => {
    if (!open || !cloudAdmin || !cloudHost || !cloudOpen || step !== 1) return;
    let active = true;
    getJSON<CloudBinding>(`/api/assets/cloud-run/binding?host=${encodeURIComponent(cloudHost)}`)
      .then((binding) => {
        if (!active) return;
        setCloudBinding(binding);
        setCloudSubjectEntry((current) => current.host === cloudHost && current.value
          ? current : { host: cloudHost, value: binding.subject || "" });
        setCloudStatus(binding.configured ? (binding.ownership_verified ? "検証成功" : "検証待ち") : "未設定");
      }).catch(() => { if (active) setCloudStatus("未設定"); });
    return () => { active = false; };
  }, [open, cloudAdmin, cloudHost, cloudOpen, step]);

  useEffect(() => {
    if (!cloudChallenge) return;
    const delay = Math.max(0, cloudChallenge.expires_at * 1000 - Date.now());
    const timer = window.setTimeout(() => setCloudStatus("期限切れ"), delay);
    return () => window.clearTimeout(timer);
  }, [cloudChallenge]);

  if (!open) return null;

  const run = async (fn: () => Promise<void>) => {
    setBusy(true);
    setErr(null);
    try {
      await fn();
    } catch (e) {
      const message = (e as Error).message;
      setErr(e instanceof ApiHttpError && e.status === 401
        ? "ログインが切れました。ログインし直してから操作してください。"
        : e instanceof ApiHttpError && e.status === 403
          ? `${message} 現在の組織と、この対象を操作できる権限を確認してください。`
          : e instanceof ApiHttpError && e.status === 429
            ? `${message}（対象には何も送信していません）`
            : message);
    } finally {
      setBusy(false);
    }
  };

  const requested = endpoint(url.trim());
  const targetName = registeredAsset && (step > 0 || endpoint(registeredAsset.target_url ?? "") === requested)
    ? registeredAsset.display_name || registeredAsset.name
    : requested ? new URL(requested).hostname : "診断対象";
  const permittedAsset = requested && !trafficBlocked && failedReuse !== requested && knownAssets?.find((asset) => asset.challenge && asset.ownership_verified &&
    asset.scope_confirmed && asset.assessment_id && asset.target_url && endpoint(asset.target_url) === requested);

  const issue = () =>
    run(async () => {
      if (permittedAsset) {
        if (projectLabel && assetProject(permittedAsset) !== projectLabel) {
          const grouped = await postJSON<{ assets: Asset[] }>("/api/assets/project", {
            id: permittedAsset.id, project_label: projectLabel,
          });
          onAssetsChanged(grouped.assets);
        }
        try {
          await postJSON("/api/assets/select", { id: permittedAsset.id });
        } catch (error) {
          setFailedReuse(requested);
          throw error;
        }
        onClose();
        router.push(`/assessments/${permittedAsset.assessment_id}`);
        return;
      }
      const verified = requested && knownAssets?.find((asset) => asset.challenge && asset.ownership_verified
        && asset.target_url && endpoint(asset.target_url) === requested);
      if (verified) {
        setRegisteredAsset(verified);
        setTargetUrl(verified.target_url ?? url.trim());
        setStep(2);
        return;
      }
      setMethod(recommendedMethod);
      const res = await postJSON<ChallengeResponse>("/api/assets/challenge", { url: url.trim(), ...(projectLabel ? { project_label: projectLabel } : {}) });
      const registered = res.assets.find((asset) => asset.id === res.asset.id) ?? res.asset;
      setRegisteredAsset(registered);
      setChallenge(res.challenge);
      setTargetUrl((res.asset as { target_url?: string }).target_url ?? url.trim());
      onAssetsChanged(res.assets);
      setStep(registered.ownership_verified ? 2 : 1);
    });

  const viaGoogle = () =>
    run(async () => {
      const res = await postJSON<{ url: string }>("/api/assets/google/start", { url: url.trim() });
      try { sessionStorage.setItem("vulnix_google_pending_host", new URL(url.trim()).hostname); } catch { /* ignore */ }
      window.location.assign(res.url);       // Google, then back to /verify/google
    });

  const verify = () =>
    run(async () => {
      setVerifyDetail(null);
      try {
        const res = await postJSON<VerifyResponse>("/api/assets/verify-ownership", { url: url.trim(), method });
        onAssetsChanged(res.assets);
        setVerifyDetail(res.verification.detail);
        if (res.verified) setStep(2);
      } finally {
        setTrafficTick((tick) => tick + 1);   // the attempt budget changed
      }
    });

  const changeTraffic = (action: "request" | "approve" | "reject" | "revoke") => run(async () => {
    const value = await postJSON<OwnershipTraffic>("/api/assets/ownership-traffic", {
      url: proofUrl, method: proofMethod, action, ...(action !== "request" ? { id: permission?.id } : {}),
    });
    pendingRef.current = needsRefresh(value);
    setProofTraffic({ key: proofKey, value });
  });

  const registerCloud = () => run(async () => {
    const binding = await postJSON<CloudBinding & { assets: Asset[] }>("/api/assets/cloud-run/register",
      { host: cloudHost, subject: cloudSubject.trim() });
    setCloudBinding(binding);
    setCloudChallenge(null);
    setCloudStatus("検証待ち");
    onAssetsChanged(binding.assets);
  });

  const issueCloud = () => run(async () => {
    const issued = await postJSON<CloudChallenge>("/api/assets/cloud-run/issue", { host: cloudHost });
    setCloudChallenge(issued);
    setCloudStatus("検証待ち");
  });

  const finishCloud = () => run(async () => {
    if (!cloudChallenge) return;
    if (Date.now() / 1000 >= cloudChallenge.expires_at) { setCloudStatus("期限切れ"); return; }
    const res = await postJSON<VerifyResponse>("/api/assets/cloud-run/finish",
      { host: cloudHost, challenge: cloudChallenge.challenge, id_token: cloudToken.trim() });
    onAssetsChanged(res.assets);
    setCloudChallenge(null);
    setCloudToken("");
    setVerifyDetail(res.verification.detail);
    setCloudStatus(res.verified ? "検証成功" : "検証待ち");
    if (res.verified) setStep(2);
  });

  const revokeCloud = () => run(async () => {
    const res = await postJSON<{ assets: Asset[] }>("/api/assets/cloud-run/revoke", { host: cloudHost });
    onAssetsChanged(res.assets);
    setCloudBinding(null);
    setCloudChallenge(null);
    setCloudStatus("失効");
  });

  // `start`: the person agreed to the scope shown above and asked to begin now. The
  // start is bound to the authority this save created, as the workspace button does.
  const confirmScope = (start: boolean) =>
    run(async () => {
      const res = await postJSON<ScopeResponse>("/api/assets/confirm-scope", {
        url: url.trim(),
        confirmed_prohibited: confirmed,
        allow_status_probe: optionalStatusCheck && statusCheckConsent,
        activate_workspace: true,
      });
      onAssetsChanged(res.assets);
      // The start names the asset and authority the server recorded with this save; if
      // anyone switched the site or changed the authority since, the server refuses it.
      if (start && res.review && res.snapshot.state === "idle") {
        try {
          await command(`/api/assessments/${res.snapshot.id}/start`, {
            reviewed_asset_id: res.review.asset_id,
            reviewed_authority_generation: res.review.authority_generation,
          });
        } catch {
          // the scope is saved; the workspace shows the start button and the reason
        }
      }
      onClose();
      router.push(`/assessments/${res.snapshot.id}`);
    });

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4 backdrop-blur-xs"
      role="dialog"
      aria-modal="true"
      aria-labelledby="ownership-wizard-title"
    >
      <div className="max-h-[90dvh] w-full max-w-xl overflow-y-auto rounded-2xl border border-zinc-200 bg-white p-4 shadow-xl sm:p-6 dark:border-zinc-800 dark:bg-zinc-900">
        <div className="sticky -top-4 z-10 -mx-4 mb-3 space-y-2 bg-white px-4 pb-2 pt-3 sm:-top-6 sm:-mx-6 sm:px-6 dark:bg-zinc-900">
          <div className="flex items-start justify-between gap-2">
            <div>
              <h2 id="ownership-wizard-title" className="text-lg font-bold">サイトを診断する</h2>
              <p className="mt-0.5 text-sm text-zinc-600 dark:text-zinc-300">所有確認と診断の許可を、順に確認します。</p>
            </div>
            <button type="button" onClick={onClose} className="shrink-0 whitespace-nowrap rounded-lg px-2.5 py-1 text-xs text-zinc-500 hover:bg-zinc-100 dark:hover:bg-zinc-800">
              閉じる ✕
            </button>
          </div>
          <div className="rounded-xl bg-zinc-50 px-3 py-2 text-sm dark:bg-zinc-800">
            <p className="font-semibold wrap-anywhere">{targetName}</p>
            <p className="wrap-anywhere text-zinc-600 dark:text-zinc-300">{step === 0 ? (url || "URLを入力してください") : proofUrl}</p>
          </div>
        </div>

        <ol className="mb-4 flex flex-wrap gap-1.5 text-[11px]">
          {STEPS.map((label, i) => (
            <li
              key={label}
              aria-current={i === step ? "step" : undefined}
              className={`rounded-full px-2.5 py-1 font-semibold ${
                i < step
                  ? "bg-emerald-100 text-emerald-900 dark:bg-emerald-900/50 dark:text-emerald-100"
                  : i === step
                    ? "bg-zinc-900 text-white dark:bg-white dark:text-zinc-900"
                    : "bg-zinc-100 text-zinc-500 dark:bg-zinc-800"
              }`}
            >
              {i < step ? "✓ " : `${i + 1}. `}
              {label}
            </li>
          ))}
        </ol>

        {!canRegister && <p role="status" className="text-sm">閲覧権限のみです。対象を登録できる担当者に所有確認を依頼してください。</p>}
        {projectLabel && <p className="mb-2 break-words text-xs text-zinc-600 dark:text-zinc-300">プロジェクト {projectLabel}</p>}
        {step === 0 && (
          <form
            className="space-y-3 text-sm"
            onSubmit={(e) => {
              e.preventDefault();
              if (url.trim()) issue();
            }}
          >
            <div>
              <label htmlFor="own-url" className="mb-1 block text-xs font-semibold">診断するサイトのURL</label>
              <input
                id="own-url"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="例: https://example.com"
                required
                className="w-full rounded-lg border border-zinc-300 px-3 py-2 text-sm dark:border-zinc-700 dark:bg-zinc-950"
              />
            </div>
            <div className="flex justify-end">
              <button type="submit" disabled={busy || !canRegister || !url.trim()} className="rounded-lg bg-zinc-900 px-4 py-2 text-xs font-semibold text-white hover:bg-zinc-700 disabled:opacity-50 dark:bg-white dark:text-zinc-900">
                {busy ? "準備中…" : permittedAsset ? "診断ワークスペースへ" : "所有確認へ"}
              </button>
            </div>
          </form>
        )}

        {step === 1 && challenge && (
          <div className="space-y-3 text-sm">
            {notice && (
              <p role="status" className="rounded-lg bg-amber-50 px-3 py-2 text-xs text-amber-900 dark:bg-amber-950/40 dark:text-amber-200">
                {notice}
              </p>
            )}
            <details className="rounded-xl bg-zinc-50 px-3 py-2 text-xs leading-relaxed text-zinc-700 dark:bg-zinc-800/60 dark:text-zinc-200">
              <summary className="cursor-pointer font-semibold text-zinc-900 dark:text-zinc-50">なぜ必要？ — 所有確認と同意が終わるまで、診断は始まりません</summary>
              <p className="mt-1">他人のサイトを勝手に診断できないように、あなたがこのサイトの管理者であることを最初に確認します。</p>
              <p className="mt-1">所有確認では、選んだ方法に必要な通信だけを行います（DNSはドメインの設定を参照し、確認用ファイルはサイトからそのファイルだけを取得します）。
                所有確認と診断内容への同意が完了するまで、診断は開始しません。</p>
              <p className="mt-1">下の方法から1つ選び、表示される確認情報をサイトやドメインの設定に追加して「確認する」を押してください。分からない場合は、サイトの管理を担当している人にこの画面を見せてください。</p>
            </details>
            {supportedCards.length === 0 && (
              <div role="status" className="rounded-xl border border-amber-300 bg-amber-50 p-3 text-xs leading-relaxed text-amber-950 dark:border-amber-800 dark:bg-amber-950/40 dark:text-amber-100">
                <p className="font-semibold">この環境で使える所有確認の方法がありません</p>
                <p className="mt-1">確認用ファイルはHTTPSの標準ポート（https://〜、ポート指定なし）のサイトでのみ使えます。DNSとGoogleでの確認は、この環境では運営者が有効にしていません。</p>
                <p className="mt-1">HTTPSのURLで登録し直すか、この組織の管理者（または運営者）に「Googleでの所有確認」か「DNSでの所有確認」を有効にするよう依頼してください。</p>
              </div>
            )}
            {supportedCards.length > 0 && <fieldset className="space-y-2">
              <legend className="mb-2 font-semibold">1. 所有確認の方法を選ぶ</legend>
              <div className={`grid gap-2 ${supportedCards.length === 1 ? "" : supportedCards.length === 2 ? "sm:grid-cols-2" : "sm:grid-cols-3"}`}>
                {supportedCards.map((option) => {
                  const unavailable = (preapproved && !managed && !!availableMethods && !availableMethods.includes(option.id));
                  return <label key={option.id} className={`rounded-xl border p-3 ${method === option.id ? "border-zinc-900 bg-zinc-50 dark:border-white dark:bg-zinc-800" : "border-zinc-200 dark:border-zinc-700"}`}>
                    <span className="flex items-center gap-2 font-semibold">
                      <input type="radio" name="own-method" aria-label={option.name} checked={method === option.id} disabled={unavailable}
                        onChange={() => { setMethod(option.id); setVerifyDetail(null); }} />
                      {option.name}
                    </span>
                    <span className="mt-1 block text-zinc-600 dark:text-zinc-300">{option.hint}</span>
                    {option.id === recommended && <span className="mt-1 block font-medium text-emerald-700 dark:text-emerald-300">おすすめ</span>}
                    {preapproved && !managed && availableMethods && !availableMethods.includes(option.id) && <span className="mt-1 block text-zinc-600 dark:text-zinc-300">この対象では現在利用できません</span>}
                  </label>;
                })}
              </div>
            </fieldset>}
            {/* a permission that must be requested first comes before any set-up work */}
            {preapproved && !managed && <div role="status" className="rounded-lg border border-zinc-200 p-3 dark:border-zinc-700">
              {permission?.stopped ? "緊急停止中です。運用担当者に確認してください。"
                : permission?.can_verify ? "この方法で確認できます。利用者からの通信申請は不要です。"
                : recommended ? "選んだ方法は現在利用できません。「おすすめ」の方法で続けてください。"
                : permission?.status === "expired" ? "事前許可の期限が切れました。運営者に対象URLと確認方法を伝えてください。"
                : permission?.status === "scheduled" ? "事前許可の開始時刻を過ぎてから、もう一度お試しください。"
                : permission?.status === "unavailable" && permission.self_service ? "この方法の本日の試行上限に達しました。日本時間9時以降に再試行するか、別の方法を選んでください。"
                : permission?.status === "unavailable" ? "試行上限に達したか、許可を確認できません。運営者に確認してください。"
                : "事前許可のある方法を利用できません。運営者に対象URLと確認方法を伝えるか、ソースコード・SBOM診断に進んでください。"}
              {permission?.can_verify && expires && !permission.self_service ? <p>有効期限 {new Date(expires * 1000).toLocaleString("ja-JP")}</p> : null}
            </div>}
            {(approvalRequired || managed) && <div className="space-y-2 rounded-xl border border-zinc-200 p-3 dark:border-zinc-700">
              <p className="font-semibold" role="status">
                {cloudOpen ? "Cloud Run の確認通信" : "所有確認用の通信"} {permission ? TRAFFIC_STATUS[permission.status] : "状態を確認中"}
              </p>
              {expires && permission?.status === "approved" && <p>有効期限 {new Date(expires * 1000).toLocaleString("ja-JP")}</p>}
              {permission?.stopped && <p>緊急停止中です。運用担当者に確認してください。</p>}
              {managed && !permission?.stopped && permission?.status === "unavailable" &&
                <p>この許可で試せる回数に達しました。時間をおいてもう一度申請してください。</p>}
              {permission && !permission.stopped && (managed ? permission.can_request === true :
                ["not_requested", "expired", "rejected"].includes(permission.status))
                && methodSupported(proofMethod, methodEnv)
                && <button type="button" disabled={busy} onClick={() => changeTraffic("request")} className="rounded-lg border px-3 py-2 font-medium">
                  {managed ? "運営者に確認通信の許可を申請する" : "管理者に所有確認の許可を依頼する"}
                </button>}
              {permission?.can_revoke && <button type="button" disabled={busy} onClick={() => changeTraffic("revoke")}
                className="rounded-lg border px-3 py-2">確認通信の許可を取り消す</button>}
              {permission?.can_decide && <div className="flex flex-wrap gap-2">
                <button type="button" disabled={busy} onClick={() => changeTraffic("approve")} className="rounded-lg border px-3 py-2">
                  {managed ? "この方法を15分間・最大3回許可する" : "この方法を15分間承認する"}
                </button>
                <button type="button" disabled={busy} onClick={() => changeTraffic("reject")} className="rounded-lg border px-3 py-2">拒否する</button>
              </div>}
            </div>}
            {ownershipTrafficMode === "off" && <p role="status" className="rounded-lg bg-amber-50 p-3 dark:bg-amber-950/40">
              所有確認の通信は停止中です。<Link className="underline" href="/settings#ownership-google">設定状況を確認</Link>
            </p>}
            {method === "well_known" && fileAvailable && canRegister && ownershipTrafficMode !== "off" && (
              <div className="space-y-2 rounded-lg bg-zinc-50 p-3 dark:bg-zinc-800">
                <h3 className="font-semibold">2. 確認用ファイルをサイトに置く</h3>
                <p>サイトに確認用のファイルを1つ置きます。</p>
                <details><summary className="cursor-pointer font-semibold">設定の手順</summary>
                <ol className="mt-1 list-decimal space-y-0.5 pl-5 text-zinc-600 dark:text-zinc-300">
                  <li>下の「確認用ファイルをダウンロード」でファイルを保存します。</li>
                  <li>サイトのファイルを置く場所（サーバーの公開フォルダやホスティングの管理画面）にアップロードし、下のURLで開けるようにします。</li>
                  <li>ブラウザでそのURLを開いて文字が表示されたら、「確認する」を押します。</li>
                </ol>
                </details>
                <dl><CopyRow label="URL" value={challenge.well_known_url} /></dl>
                <a className="inline-block font-semibold underline" download="vulnix-verify.txt"
                  href={`data:text/plain;charset=utf-8,${encodeURIComponent(challenge.well_known_content)}`}>確認用ファイルをダウンロード</a>
                <p className="text-zinc-600 dark:text-zinc-300">自分で置けない場合は、ファイルとURLをサイトの管理担当者に送り、置いてもらってください。</p>
              </div>
            )}
            {method === "dns_txt" && dnsTxtAvailable && canRegister && ownershipTrafficMode !== "off" && (
              <div className="space-y-2 rounded-lg bg-zinc-50 p-3 dark:bg-zinc-800">
                <h3 className="font-semibold">2. ドメインの設定に確認情報を追加する</h3>
                <p>ドメインの設定でTXTレコードを追加してください。</p>
                <details><summary className="cursor-pointer font-semibold">設定の手順</summary>
                <ol className="mt-1 list-decimal space-y-0.5 pl-5 text-zinc-600 dark:text-zinc-300">
                  <li>ドメインを管理しているサービスの「DNS設定」画面を開きます。</li>
                  <li>種類「TXT」のレコードを追加し、下の「名前」と「値」をそのまま貼り付けて保存します。</li>
                  <li>数分から1時間ほど待ってから「確認する」を押します。</li>
                </ol>
                </details>
                <p className="text-zinc-600 dark:text-zinc-300">設定画面が分からない場合は、「名前と値をまとめてコピー」してサイトの管理担当者に送ってください。</p>
                <dl className="space-y-1.5">
                  <CopyRow label="名前" value={challenge.dns_txt_name} />
                  <CopyRow label="値" value={challenge.dns_txt_value} />
                </dl>
                <button type="button" className="font-semibold underline" onClick={() => {
                  void run(async () => {
                    await navigator.clipboard.writeText(`${challenge.dns_txt_name}\t${challenge.dns_txt_value}`);
                    setCopiedDns(true);
                  });
                }}>{copiedDns ? "名前と値をコピーしました" : "名前と値をまとめてコピー"}</button>
              </div>
            )}
            {!preapproved && fileAvailable && <details className="space-y-2">
              <summary className="cursor-pointer text-sm">その他の確認方法</summary>
              <label className="block"><input type="radio" name="own-method" checked={method === "meta_tag"}
                disabled={!fileAvailable} onChange={() => setMethod("meta_tag")} /> HTMLに確認タグを追加</label>
              {method === "meta_tag" && canRegister && ownershipTrafficMode !== "off" && <div className="space-y-1.5 rounded-lg bg-zinc-50 p-3 dark:bg-zinc-800">
                <h3 className="font-semibold">2. トップページにタグを追加する</h3>
                <p className="text-zinc-600 dark:text-zinc-300">トップページのHTMLの &lt;head&gt; の中に下のタグを貼り付け、公開します。HTMLを編集できない場合は、サイトの管理担当者に送ってください。</p>
                <dl><CopyRow label="タグ" value={challenge.meta_tag_html || `<meta name="vulnix-verify" content="${challenge.token}">`} /></dl>
              </div>}
              <label className="block"><input type="radio" name="own-method" checked={method === "verification_code"}
                disabled={!fileAvailable} onChange={() => setMethod("verification_code")} /> 管理画面に確認コードを設定</label>
              {method === "verification_code" && canRegister && ownershipTrafficMode !== "off" && <div className="space-y-1.5 rounded-lg bg-zinc-50 p-3 dark:bg-zinc-800">
                <h3 className="font-semibold">2. サイトの管理画面にコードを貼る</h3>
                <p className="text-zinc-600 dark:text-zinc-300">ホームページ作成サービスなどの管理画面にある「サイト確認」「確認コード」などの欄に下のコードを貼り、保存・公開します。コードがトップページに確認タグとして出力されると確認できます。</p>
                <dl><CopyRow label="コード" value={challenge.code || challenge.token} /></dl>
              </div>}
            </details>}
            {/* in the order the user acts: choose (1), set up (2), then check (3) */}
            {!cloudOpen && method !== "google_search_console" && supportedCards.length > 0 &&
              <h3 className="font-semibold">3. 設定が終わったら確認する</h3>}
            {verifyDetail && <p role="status" className="rounded-lg bg-amber-50 p-3 dark:bg-amber-950/40">{verifyDetail}</p>}
            {!cloudOpen && <div className="flex flex-wrap justify-end gap-2">
              <button type="button" disabled={busy || !proofAllowed || !canRegister || !methodSupported(method, methodEnv)}
                onClick={method === "google_search_console" ? viaGoogle : verify}
                className="rounded-lg bg-zinc-900 px-4 py-2 font-semibold text-white disabled:opacity-50 dark:bg-white dark:text-zinc-900">
                {busy ? <span className="inline-flex items-center gap-2"><Spinner />確認中…</span>
                  : method === "google_search_console" ? "Google で確認する" : "確認する"}
              </button>
            </div>}
            {/\.run\.app$/.test(cloudHost) && <p>Cloud Runのサービスも、使える方法で所有確認できます。Cloud Runの閲覧連携では所有確認は完了しません。</p>}
            {cloudAdmin && !preapproved && ownershipTrafficMode !== "off" && fileAvailable && (
              <details onToggle={(event) => setCloudOpen(event.currentTarget.open)} className="space-y-2 rounded-xl border border-zinc-300 p-3 text-xs dark:border-zinc-700">
                <summary className="cursor-pointer font-semibold">詳細設定（Cloud Run OIDC 所有確認）</summary>
                {cloudOpen && <div className="space-y-2">
                <p role="status">状態 {cloudStatus}</p>
                <label className="block">サービスアカウントの識別子（sub）
                  <input value={cloudSubject} onChange={(e) => setCloudSubjectEntry({ host: cloudHost, value: e.target.value })}
                    className="mt-1 w-full rounded border border-zinc-300 px-2 py-1 dark:border-zinc-700 dark:bg-zinc-950" />
                </label>
                <div className="flex gap-2">
                  <button type="button" disabled={busy || !cloudSubject.trim()} onClick={registerCloud} className="rounded border px-2 py-1 disabled:opacity-50">主体を登録</button>
                  <button type="button" disabled={busy || !cloudBinding?.configured} onClick={revokeCloud} className="rounded border px-2 py-1 disabled:opacity-50">登録を解除</button>
                  <button type="button" disabled={busy || !cloudBinding?.configured} onClick={issueCloud} className="rounded border px-2 py-1 disabled:opacity-50">チャレンジ発行</button>
                </div>
                {cloudChallenge && (
                  <div className="space-y-2">
                    <CopyRow label="対象" value={cloudChallenge.host_url} />
                    <CopyRow label="aud" value={cloudChallenge.audience} />
                    <CopyRow label="meta" value={`<meta name="vulnix-verify" content="${cloudChallenge.proof_token}">`} />
                    <p>有効期限: {new Date(cloudChallenge.expires_at * 1000).toLocaleString()}</p>
                    <label className="block">Google署名付き ID トークン
                      <textarea value={cloudToken} onChange={(e) => setCloudToken(e.target.value)}
                        className="mt-1 w-full rounded border border-zinc-300 px-2 py-1 dark:border-zinc-700 dark:bg-zinc-950" />
                    </label>
                    <button type="button" disabled={busy || !proofAllowed || !cloudToken.trim()} onClick={finishCloud}
                      className="rounded border px-2 py-1 disabled:opacity-50">Cloud Run で確認</button>
                  </div>
                )}
              </div>}
              </details>
            )}
            <div className="flex flex-wrap items-center gap-3">
              <button type="button" onClick={onClose} className="underline">所有確認を後で行う</button>
              <Link className="underline" href={projectHref("/quick-defense", projectLabel ?? "")}>ソースコード・SBOM診断へ進む</Link>
              <button type="button" onClick={() => setStep(0)} className="rounded-lg border border-zinc-300 px-3 py-2 text-xs hover:bg-zinc-50 dark:border-zinc-700 dark:hover:bg-zinc-800">
                ← URLを修正
              </button>
            </div>
          </div>
        )}

        {step === 2 && (
          <div className="space-y-3 text-sm">
            <p className="rounded-lg bg-emerald-50 px-3 py-2 text-xs text-emerald-900 dark:bg-emerald-950/40 dark:text-emerald-100">
              ✓ 所有確認が完了しました。診断するのはこのサイトだけです：
              <span className="mt-0.5 block break-all font-mono font-semibold">{targetUrl || "（登録したURL）"}</span>
            </p>
            <div className="rounded-xl border border-zinc-200 p-3 text-xs text-zinc-700 dark:border-zinc-800 dark:text-zinc-300">
              <p className="mb-1.5">
                公開されているページを1回だけ読み取り、通信の暗号化・セキュリティ設定・Cookie などを調べます。
                結果と対策を表示します。公開ページだけでは判断できない項目は、未計測の候補として区別します。
              </p>
              {optionalStatusCheck && <p className="mb-1.5">
                希望する場合は、AIが必要と判断したときに限り、Apacheの状態情報が公開されているか
                <code className="mx-1">/server-status?auto</code>を追加で最大1回確認できます。
              </p>}
              <h3 className="mb-1 mt-2 font-semibold">行わないこと</h3>
              <ul className="list-disc space-y-0.5 pl-4">
                {prohibited.map((p) => (
                  <li key={p}>{p}</li>
                ))}
              </ul>
            </div>
            <p className="text-xs leading-relaxed text-zinc-600 dark:text-zinc-300">最後に、診断で行うことと行わないことを確認してください。診断は公開ページの読み取りだけで、サイトの内容を変えたり、攻撃したりすることはありません。</p>
            {!canConfirmScope && <p role="status" className="text-sm">所有確認は完了しています。診断範囲の確定は、この組織の承認責任者に依頼してください。</p>}
            {trafficBlocked && <p role="status" className="text-sm">実サイトへの通信が停止中です。運用担当者にこの対象の許可範囲と受入環境を確認してください。</p>}
            <label className="flex cursor-pointer items-start gap-2.5 text-xs">
              <input type="checkbox" checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)} className="mt-0.5 rounded border-zinc-300" />
              <span>このサイトの管理者として、上記の内容で診断することに同意します。</span>
            </label>
            {optionalStatusCheck && <label className="flex cursor-pointer items-start gap-2.5 text-xs">
              <input type="checkbox" checked={statusCheckConsent} onChange={(e) => setStatusCheckConsent(e.target.checked)} className="mt-0.5 rounded border-zinc-300" />
              <span>AIが提案した場合、上記の固定パスへの追加の読み取りを最大1回許可します（任意）。</span>
            </label>}
            <div className="flex flex-wrap justify-end gap-2">
              <button type="button" disabled={busy || trafficBlocked || !canConfirmScope || !confirmed} onClick={() => confirmScope(false)} className="mr-auto px-1 py-2 text-xs text-zinc-600 underline underline-offset-2 disabled:no-underline disabled:opacity-50 dark:text-zinc-300">
                診断範囲を保存
              </button>
              <button type="button" disabled={busy || trafficBlocked || !canConfirmScope || !confirmed} onClick={() => confirmScope(true)} className="rounded-lg bg-zinc-900 px-4 py-2 text-sm font-semibold text-white transition hover:bg-zinc-700 disabled:opacity-50 dark:bg-white dark:text-zinc-900">
                {busy ? "準備しています…" : "同意して診断を開始"}
              </button>
            </div>
          </div>
        )}

        {err && (
          <p role="alert" className="mt-3 rounded-lg bg-red-50 px-3 py-2 text-xs text-red-800 dark:bg-red-950/40 dark:text-red-200">
            {err}
          </p>
        )}
      </div>
    </div>
  );
}

function Spinner() {
  return <span aria-hidden="true" className="h-3 w-3 animate-spin rounded-full border-2 border-current border-r-transparent motion-reduce:animate-none" />;
}
