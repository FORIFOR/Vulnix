"use client";

import Link from "next/link";
import { useState } from "react";

export const PENDING_URL_KEY = "vulnix_pending_check_url";

/** The home screen's one question: which site? Everything else follows from the URL. */
export function SiteCheckHero({ onCheck, initialUrl = "", quickDefenseHref = "/quick-defense", busy = false, error = null }: {
  onCheck: (url: string) => void;
  initialUrl?: string;
  quickDefenseHref?: string;
  busy?: boolean;
  error?: string | null;
}) {
  const [url, setUrl] = useState(initialUrl);
  return (
    <section className="vx-rise relative overflow-hidden rounded-3xl border border-zinc-200 bg-white px-5 py-10 text-center shadow-[0_24px_60px_-32px_rgba(24,24,27,0.35)] sm:px-10 sm:py-14 dark:border-zinc-800 dark:bg-zinc-900">
      <p className="relative text-xs font-semibold uppercase tracking-[0.18em] text-zinc-600 dark:text-zinc-400">Vulnix</p>
      <h1 className="relative mt-2 text-3xl font-bold tracking-tight sm:text-4xl">あなたのサイトは安全ですか？</h1>
      <p className="relative mx-auto mt-3 max-w-xl text-sm leading-relaxed text-zinc-600 sm:text-base dark:text-zinc-300">
        セキュリティの専門知識は必要ありません。URLを入れるだけで、公開ページの設定を読み取りだけで確認し、直し方まで案内します。
      </p>
      <form className="relative mx-auto mt-7 flex max-w-2xl flex-col gap-2 sm:flex-row"
        onSubmit={(e) => { e.preventDefault(); if (url.trim()) onCheck(url.trim()); }}>
        <label htmlFor="hero-url" className="sr-only">チェックするサイトのURL</label>
        <input id="hero-url" type="text" inputMode="url" autoComplete="url" value={url} onChange={(e) => setUrl(e.target.value)}
          placeholder="https://example.com" required
          className="min-w-0 flex-1 rounded-xl border border-zinc-300 bg-white px-4 py-3.5 text-base shadow-sm outline-none transition focus:border-zinc-900 focus:ring-4 focus:ring-zinc-900/10 dark:border-zinc-700 dark:bg-zinc-950 dark:focus:border-white dark:focus:ring-white/10" />
        <button type="submit" disabled={busy || !url.trim()}
          className="rounded-xl bg-zinc-900 px-6 py-3.5 text-base font-semibold text-white shadow-sm transition hover:-translate-y-0.5 hover:bg-zinc-800 hover:shadow-md active:translate-y-0 disabled:opacity-50 disabled:hover:translate-y-0 dark:bg-white dark:text-zinc-900">
          {busy ? "準備しています…" : "セキュリティをチェックする"}
        </button>
      </form>
      {error && <p role="alert" className="relative mx-auto mt-3 max-w-2xl rounded-lg bg-red-50 px-3 py-2 text-sm text-red-800 dark:bg-red-950/40 dark:text-red-200">{error}</p>}
      <p className="relative mt-3 text-xs text-zinc-600 dark:text-zinc-400">初回だけ、サイトの持ち主であることの確認と、診断内容への同意が必要です。</p>
      <Link href={quickDefenseHref}
        className="relative mx-auto mt-8 flex max-w-md items-center justify-between gap-3 rounded-2xl border border-zinc-200 px-4 py-3 text-left transition hover:-translate-y-0.5 hover:border-zinc-300 hover:shadow-sm dark:border-zinc-700">
        <span>
          <span className="block text-sm font-semibold">ソースコードを診断する</span>
          <span className="block text-xs text-zinc-600 dark:text-zinc-400">登録不要・ファイルは端末内で解析します</span>
        </span>
        <span aria-hidden className="text-zinc-400">→</span>
      </Link>
    </section>
  );
}
