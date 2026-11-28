"use client";

import { useRouter } from "next/navigation";
import { PENDING_URL_KEY } from "../SiteCheckHero";

/** Public page: keep the URL in this tab only, then sign in. Nothing is checked until
 * the signed-in person presses the button again on the home screen. */
export function LandingCheckForm() {
  const router = useRouter();
  return (
    <form className="mt-8 flex max-w-xl flex-col gap-2 sm:flex-row" onSubmit={(e) => {
      e.preventDefault();
      const value = String(new FormData(e.currentTarget).get("url") ?? "").trim();
      try { if (value) sessionStorage.setItem(PENDING_URL_KEY, value.slice(0, 2048)); } catch { /* private mode: retype after sign-in */ }
      router.push("/login");
    }}>
      <label htmlFor="landing-url" className="sr-only">チェックするサイトのURL</label>
      <input id="landing-url" name="url" type="text" inputMode="url" autoComplete="url" placeholder="https://example.com" required
        className="min-w-0 flex-1 rounded-xl border border-zinc-300 bg-white px-4 py-3 text-base shadow-sm outline-none transition focus:border-zinc-900 focus:ring-4 focus:ring-zinc-900/10" />
      <button type="submit" className="rounded-xl bg-zinc-900 px-5 py-3 text-base font-semibold text-white transition hover:-translate-y-0.5 hover:bg-zinc-800">
        セキュリティをチェックする
      </button>
    </form>
  );
}
