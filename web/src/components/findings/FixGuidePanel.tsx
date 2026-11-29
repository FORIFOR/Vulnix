"use client";

import { useState } from "react";
import { FIX_ENVS, fixGuide, fixGuideSupported, type FixEnv, type GuideInput } from "@/lib/fixGuides";

const KEY = "vx-fix-env:";

function savedEnv(host: string): FixEnv | null {
  try {
    const saved = typeof window === "undefined" ? null : localStorage.getItem(KEY + host);
    return saved && FIX_ENVS.some((e) => e.id === saved) ? saved as FixEnv : null;
  } catch {
    return null;   // storage unavailable: the user picks again
  }
}

/** Steps for the environment the user picks; nothing is shown as settings until they pick one. */
export function FixGuidePanel({ finding, host }: { finding: GuideInput; host: string }) {
  // read once on mount: this panel renders only in the browser, after the result has loaded
  const [env, setEnv] = useState<FixEnv | null>(() => savedEnv(host));
  const [copied, setCopied] = useState(false);
  if (!fixGuideSupported(finding)) return null;
  const choose = (id: FixEnv) => {
    setEnv(id);
    setCopied(false);
    try { localStorage.setItem(KEY + host, id); } catch { /* not remembered */ }
  };
  const guide = env ? fixGuide(finding, env, host) : null;
  return (
    <section aria-label="利用している環境に合わせた修正手順" className="rounded-2xl border border-zinc-200 bg-white p-4 shadow-sm dark:border-zinc-800 dark:bg-zinc-900">
      <h2 className="text-sm font-semibold">あなたの環境での直し方</h2>
      <p className="mt-0.5 text-xs text-zinc-500">サイトを動かしているサービスを選ぶと、その環境の具体的な手順を表示します。</p>
      <fieldset className="mt-3">
        <legend className="sr-only">利用している環境</legend>
        <div className="flex flex-wrap gap-2">
          {FIX_ENVS.map((e) => (
            <label key={e.id} className={`cursor-pointer rounded-full border px-3 py-1.5 text-sm transition ${env === e.id
              ? "border-zinc-900 bg-zinc-900 text-white dark:border-white dark:bg-white dark:text-zinc-900"
              : "border-zinc-300 hover:border-zinc-500 dark:border-zinc-700"}`}>
              <input type="radio" name={`fix-env-${finding.id}`} className="sr-only" checked={env === e.id} onChange={() => choose(e.id)} />
              {e.label}
            </label>
          ))}
        </div>
      </fieldset>
      {!env && <p className="mt-3 text-sm text-zinc-600 dark:text-zinc-300">利用している環境を選んでください。分からない場合は「分からない」を選ぶと、確認の仕方を案内します。</p>}
      {env && !guide && <p className="mt-3 text-sm text-zinc-600 dark:text-zinc-300">この環境向けの手順はまだ用意していません。上の「どう直すか」をサイトの管理担当者に伝えてください。</p>}
      {guide && (
        <div className="vx-rise mt-3 space-y-3 text-sm">
          <ol className="list-decimal space-y-1.5 pl-5">{guide.steps.map((s) => <li key={s}>{s}</li>)}</ol>
          {guide.code && (
            <div>
              <div className="flex items-center justify-between gap-2">
                <p className="text-xs font-semibold text-zinc-600 dark:text-zinc-300">設定例：{guide.code.where}</p>
                <button type="button" className="rounded-md border border-zinc-300 px-2 py-0.5 text-xs dark:border-zinc-700"
                  onClick={() => { void navigator.clipboard.writeText(guide.code!.text).then(() => setCopied(true)).catch(() => setCopied(false)); }}>
                  {copied ? "コピーしました" : "コピー"}
                </button>
              </div>
              <pre className="mt-1 overflow-x-auto rounded-lg bg-zinc-950 p-3 text-xs leading-relaxed text-zinc-100"><code>{guide.code.text}</code></pre>
            </div>
          )}
          {guide.cautions.map((c) => <p key={c} className="rounded-lg bg-amber-50 px-3 py-2 text-xs text-amber-950 dark:bg-amber-950/40 dark:text-amber-100">注意：{c}</p>)}
        </div>
      )}
    </section>
  );
}
