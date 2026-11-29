"use client";

import { ORG_ROLE_LABELS, selectOrg } from "@/lib/org";
import { useSession } from "@/lib/useSession";

/** Sidebar: which organization the workspace shows. Switching reloads every view. */
export function OrgSwitcher() {
  const { multiTenant, orgs, org } = useSession();
  if (!multiTenant || !org) return null;
  return (
    // phone: one compact chip next to the logo; the current organization stays in view
    <div className="min-w-0 flex-1 px-1 md:mb-4 md:w-full md:flex-none md:px-2">
      <label htmlFor="org-switch" className="sr-only md:not-sr-only md:mb-1 md:block md:text-[11px] md:font-medium md:text-zinc-500">組織</label>
      {orgs.length > 1 ? (
        <select
          id="org-switch"
          value={org.id}
          onChange={(e) => { selectOrg(e.target.value); window.location.assign("/dashboard"); }}
          className="w-full max-w-full truncate rounded-lg border border-zinc-300 bg-white px-2 py-1 text-xs md:py-1.5 md:text-sm dark:border-zinc-700 dark:bg-zinc-900"
        >
          {orgs.map((o) => <option key={o.id} value={o.id}>{o.name}</option>)}
        </select>
      ) : (
        <div id="org-switch" className="truncate rounded-lg border border-zinc-200 bg-white px-2 py-1 text-xs md:py-1.5 md:text-sm dark:border-zinc-800 dark:bg-zinc-900">
          <span className="text-zinc-500 md:hidden">組織 </span>{org.name}
        </div>
      )}
      <div className="mt-1 hidden truncate text-[11px] text-zinc-500 md:block">{org.roles.map((r) => ORG_ROLE_LABELS[r] ?? r).join("・")}</div>
    </div>
  );
}
