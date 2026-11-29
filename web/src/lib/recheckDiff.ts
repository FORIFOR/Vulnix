/** Item-by-item comparison of the latest run with the one before it.
 *
 * Items are compared only when both runs recorded which checks found something and
 * ran under the same conditions; otherwise the counts are shown without claiming
 * that any particular item went away. "No longer detected" is what this run
 * observed, not a guarantee that the problem is fixed.
 */

export interface DiffRun { condition_id?: string | null; detected_keys?: string[]; findings: number; at: number }

/** Fixed names for checks that may no longer have a finding to take a title from. */
export const RULE_NAME: Record<string, string> = {
  f_l1_no_tls: "HTTPS が使われていません",
  f_l1_tls: "通信の暗号化（TLS）の設定",
  f_headers: "セキュリティヘッダーの未設定",
  f_powered: "公開技術情報の露出",
  f_l1_cors: "CORS設定の過剰な許可",
  f_l1_cookies: "Cookie の属性",
  f_l1_apache_mod_status: "Apache の状態ページの公開",
  f_l1_unauth_api: "認証なしで使える API",
};

export type RecheckDiff =
  | { kind: "none" }
  | { kind: "counts_only"; before: number; after: number; reason: string }
  | { kind: "items"; before: number; after: number; gone: string[]; added: string[]; kept: string[] };

export function recheckDiff(runs: DiffRun[] | undefined): RecheckDiff {
  if (!runs || runs.length < 2) return { kind: "none" };
  const [latest, previous] = runs;   // newest first
  const before = previous.detected_keys?.length ?? previous.findings;
  const after = latest.detected_keys?.length ?? latest.findings;
  if (!latest.detected_keys || !previous.detected_keys)
    return { kind: "counts_only", before, after, reason: "前回の診断は項目ごとの記録がないため、件数だけを比べています。" };
  if (!latest.condition_id || latest.condition_id !== previous.condition_id)
    return { kind: "counts_only", before, after, reason: "前回と診断の条件（対象・範囲・方法）が異なるため、項目ごとには比べていません。" };
  const prev = new Set(previous.detected_keys);
  const cur = new Set(latest.detected_keys);
  return {
    kind: "items", before, after,
    gone: [...prev].filter((k) => !cur.has(k)),
    added: [...cur].filter((k) => !prev.has(k)),
    kept: [...cur].filter((k) => prev.has(k)),
  };
}

export function ruleName(key: string, titles: Record<string, string>): string {
  return titles[key] ?? RULE_NAME[key.replace(/@.*$/, "")] ?? `前回検出した項目（${key}）`;
}
