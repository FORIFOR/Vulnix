"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useState } from "react";
import { getJSON } from "@/lib/api";
import { useSession } from "@/lib/useSession";
import { OrgSwitcher } from "@/components/org/OrgSwitcher";
import { ORG_ROLE_LABELS } from "@/lib/org";

interface SystemStatus { unstopped_workers: { host: string; pids: number[] } | null }

/** Shown on every page: a worker that could not be confirmed stopped is never out of sight. */
function UnstoppedWorkersAlert() {
  const [status, setStatus] = useState<SystemStatus | null>(null);
  useEffect(() => {
    let live = true;
    const load = () => getJSON<SystemStatus>("/api/system/status").then((s) => { if (live) setStatus(s); }, () => {});
    load();
    const timer = setInterval(load, 5000);
    return () => { live = false; clearInterval(timer); };
  }, []);
  const u = status?.unstopped_workers;
  if (!u || u.pids.length === 0) return null;
  return (
    <div role="alert" className="w-full rounded-lg border border-red-300 bg-red-50 px-2 py-1.5 text-[11px] leading-snug text-red-900 md:mb-3 dark:border-red-900 dark:bg-red-950/40 dark:text-red-100">
      <div className="font-semibold">Workerの停止を確認できていません</div>
      {u.host}：{u.pids.length} 件（PID {u.pids.join(", ")}）。停止・取り消し・削除は完了として扱いません。新しいWorkerは起動しません。
    </div>
  );
}

const NAV = [
  { href: "/dashboard", label: "ホーム", short: "ホーム", icon: "⌂" },
  { href: "/assets", label: "サイト", short: "サイト", icon: "▤" },
  { href: "/api-check", label: "API診断", short: "API診断", icon: "⇄" },
  { href: "/assessments/scan_001", label: "診断ワークスペース", short: "診断結果", icon: "◎" },
  { href: "/settings", label: "設定", short: "設定", icon: "⚙" },
];

export function AppSidebar() {
  const path = usePathname();
  return (
    <nav
      aria-label="メイン"
      className="flex flex-wrap shrink-0 items-center gap-1 border-b border-zinc-200 bg-zinc-50 px-3 py-2 md:h-dvh md:w-56 md:flex-nowrap md:flex-col md:items-stretch md:border-b-0 md:border-r md:px-3 md:py-4 dark:border-zinc-800 dark:bg-zinc-950"
    >
      <Link href="/dashboard" className="flex shrink-0 items-center gap-2 px-1 md:mb-6 md:px-2">
        <span className="flex h-8 w-8 items-center justify-center rounded-lg bg-zinc-900 text-sm font-bold text-white dark:bg-white dark:text-zinc-900">
          V
        </span>
        <span className="leading-tight">
          <span className="sr-only text-sm font-semibold sm:not-sr-only sm:block">Vulnix</span>
          <span className="hidden text-[11px] text-zinc-500 md:block">Find. Prove. Secure.</span>
        </span>
      </Link>
      <OrgSwitcher />
      {/* phone: sign-out stays on the first row; the full badge is in the sidebar on wider screens */}
      <CompactSignOut />
      <div aria-hidden className="h-0 basis-full md:hidden" />
      <UnstoppedWorkersAlert />
      {NAV.map((n) => {
        const active = path === n.href || (n.href !== "/dashboard" && path.startsWith(n.href.split("/").slice(0, 2).join("/")));
        return (
          <Link
            key={n.href}
            href={n.href}
            aria-current={active ? "page" : undefined}
            className={`flex min-w-0 flex-1 flex-col items-center gap-0.5 rounded-lg px-1 py-1.5 text-[11px] sm:flex-none sm:flex-row sm:gap-2 sm:px-2.5 sm:py-2 sm:text-sm ${
              active ? "bg-zinc-200 font-semibold dark:bg-zinc-800" : "text-zinc-600 hover:bg-zinc-100 dark:text-zinc-400 dark:hover:bg-zinc-900"
            }`}
          >
            <span aria-hidden className="w-4 text-center text-base leading-none sm:text-sm">{n.icon}</span>
            {/* a phone shows a short word under each icon; wider screens show the full name */}
            <span className="whitespace-nowrap sm:hidden">{n.short}</span>
            <span className="hidden sm:inline">{n.label}</span>
          </Link>
        );
      })}
      <div className="mt-auto hidden md:block">
        <OperatorBadge />
        <SidebarNote />
      </div>
    </nav>
  );
}

function CompactSignOut() {
  const { session, logout } = useSession();
  if (!session) return null;
  return (
    <button onClick={logout} title={session.operator}
      className="shrink-0 rounded-md border border-zinc-300 px-2 py-1 text-xs font-medium hover:bg-zinc-100 md:hidden dark:border-zinc-600 dark:hover:bg-zinc-800">
      ログアウト
    </button>
  );
}

function SidebarNote() {
  const { multiTenant } = useSession();
  return (
    <p className="mt-2 hidden px-2 text-[11px] leading-relaxed text-zinc-500 md:block">
      {multiTenant
        ? "「サイトを診断する」から、あなたのサイトの URL を入力して始められます。"
        : "既定の対象はローカル模擬ラボです。対象の種別と提案エンジンの設定状態は診断画面で確認できます。"}
    </p>
  );
}

function OperatorBadge() {
  const { session, logout, multiTenant, org } = useSession();
  if (!session) return null;
  // in an organization, what counts is the role there (the org switcher above shows it)
  const role = multiTenant && org
    ? org.roles.map((r) => ORG_ROLE_LABELS[r] ?? r).join("・")
    : session.roles.includes("approver") ? "承認責任者" : session.roles.includes("admin") ? "管理者" : "診断オペレーター";
  return (
    <div className="rounded-lg border border-zinc-200 px-2.5 py-2 text-xs dark:border-zinc-800">
      <div className="truncate font-semibold">{session.operator}</div>
      <div className="text-zinc-500">{role}</div>
      <button onClick={logout} className="mt-1.5 w-full rounded-md border border-zinc-300 py-1 font-medium hover:bg-zinc-100 dark:border-zinc-600 dark:hover:bg-zinc-800">
        ログアウト
      </button>
    </div>
  );
}
