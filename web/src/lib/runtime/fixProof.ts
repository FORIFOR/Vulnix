/**
 * Was a proposed fix proven? Only from two measured runs of the same checks: before (the selected code) and after (an
 * isolated copy with the patch). A refused attack alone is never enough: the legitimate callers must still succeed,
 * nothing else in the plan may get worse, the API must keep its operations, the result must repeat, and the code
 * that ran must be the approved patch on the untouched original. Anything not measured is "unverified", never a pass.
 */
export type Obs = { expect: "allow" | "deny"; status: number | null; verdict: string; state_changed?: boolean | null; marker_seen?: boolean; own_changed?: boolean };
export type Check = { id: string; kind: string; method: string; path: string; verdict: string; roles: Record<string, Obs> };
export type Run = { results: Check[]; unplanned?: { method: string; path: string }[]; bindings?: { source?: { sha256: string } | null };
  state_reset?: "snapshot" | "none" };
export type Condition = { key: string; label: string; state: "pass" | "fail" | "unverified"; detail: string };
export type FindingProof = { id: string; method: string; path: string; conditions: Condition[]; proven: boolean; outcome: "proven" | "failed" | "unverified" };

const PASS = "pass", FAIL = "fail", UNV = "unverified";
const attackRoles = (c: Check) => Object.entries(c.roles ?? {}).filter(([, o]) => o.expect === "deny");
const legitRoles = (c: Check) => Object.entries(c.roles ?? {}).filter(([, o]) => o.expect === "allow");
const ops = (r: Run) => new Set([...r.results.map((c) => `${c.method} ${c.path}`), ...(r.unplanned ?? []).map((u) => `${u.method} ${u.path}`)]);

/** Checks elsewhere in the plan that got worse: an owner that used to succeed now fails, or a defence now breaks. */
export function regressions(before: Run, after: Run): string[] {
  const b = new Map(before.results.map((c) => [c.id, c]));
  const out: string[] = [];
  for (const a of after.results) {
    const p = b.get(a.id);
    if (!p) continue;
    for (const [role, o] of legitRoles(a)) if (p.roles?.[role]?.verdict === "allowed" && o.verdict !== "allowed") out.push(`${a.method} ${a.path}：正規の呼び出し元（${role}）が失敗するようになった`);
    if (p.verdict === "defended" && (a.verdict === "exploited" || a.verdict === "unauthorized_success")) out.push(`${a.method} ${a.path}：防御されていた攻撃が成立するようになった`);
  }
  return out;
}

/** Server errors (5xx) the fixed code gives where the original did not, per check and caller. */
export function newErrors(before: Run, after: Run): string[] {
  const b = new Map(before.results.map((c) => [c.id, c]));
  const out: string[] = [];
  for (const a of after.results) for (const [role, o] of Object.entries(a.roles ?? {}))
    if (o.status !== null && o.status >= 500 && !((b.get(a.id)?.roles?.[role]?.status ?? 0) >= 500)) out.push(`${a.method} ${a.path}（${role}）：応答 ${o.status}`);
  return out;
}

/** Records a refused caller changed anywhere in the fixed copy's run (the read-back saw a change). */
/** Changes by a refused caller that the fix introduced: the subject's record changed, or the request rewrote the
 * refused caller's own record. A change the same caller already made before the fix belongs to another (still
 * unfixed) finding, judged by that finding's own proof. */
export function unintendedChanges(before: Run, after: Run): string[] {
  const prev = new Map(before.results.map((c) => [c.id, c]));
  const changed = (o?: Obs) => !!o && o.expect === "deny" && (o.state_changed === true || o.own_changed === true);
  return after.results.flatMap((a) => Object.entries(a.roles ?? {}).filter(([role, o]) => changed(o) && !changed(prev.get(a.id)?.roles?.[role]))
    .map(([role, o]) => `${a.method} ${a.path}（${role}${o.own_changed ? "：自分の記録が変更された" : ""}）`));
}

export function proveFixes(before: Run, after: Run, opts: { repeat?: Run | null; originalUnchanged?: boolean | null; approvedSource?: string | null }): FindingProof[] {
  const now = new Map(after.results.map((c) => [c.id, c]));
  const again = opts.repeat ? new Map(opts.repeat.results.map((c) => [c.id, c])) : null;
  const regress = regressions(before, after);
  const errors = newErrors(before, after);
  const changes = unintendedChanges(before, after);
  const sameOps = [...ops(before)].every((k) => ops(after).has(k)) && ops(before).size === ops(after).size;
  const executed = after.bindings?.source?.sha256 ?? null;
  return before.results.filter((c) => c.verdict === "exploited").map((b) => {
    const a = now.get(b.id);
    const conds: Condition[] = [];
    conds.push({ key: "reproduced", label: "修正前の攻撃を再現", state: PASS, detail: "修正前の実行で攻撃成立を実測" });
    if (!a || a.verdict === "unverified") conds.push({ key: "blocked", label: "不正な操作の阻止", state: UNV, detail: "修正後の実行でこの項目を判定できなかった" });
    else {
      const bad = attackRoles(a).filter(([, o]) => o.verdict === "exploited" || o.verdict === "succeeded");
      const unk = attackRoles(a).filter(([, o]) => !["defended", "unaffected", "exploited", "succeeded"].includes(o.verdict));
      // no observed impact (a 2xx that changed nothing, or a validation-style 4xx) is not yet an authorization refusal
      const noImpact = attackRoles(a).filter(([, o]) => o.verdict === "unaffected");
      conds.push({ key: "blocked", label: "不正な操作の阻止", state: bad.length ? FAIL : unk.length || noImpact.length || a.verdict !== "defended" ? UNV : PASS,
        detail: bad.length ? `修正後も ${bad.map(([r]) => r).join("・")} の操作が成立` : unk.length ? "一部の呼び出し元を判定できなかった"
          : noImpact.length ? `${noImpact.map(([r, o]) => `${r}（応答 ${o.status ?? "なし"}）`).join("・")}：影響は観測されなかったが、認可による拒否かは未確認`
          : attackRoles(a).map(([r, o]) => `${r}：応答 ${o.status ?? "なし"}・${o.state_changed === false ? "状態の変化なし" : "データなし"}`).join(" ／ ") });
    }
    const legit = a ? legitRoles(a) : [];
    conds.push({ key: "legit", label: "正規の操作を維持", state: !a ? UNV : !legit.length ? UNV : legit.every(([, o]) => o.verdict === "allowed") ? PASS : FAIL,
      detail: !a ? "—" : !legit.length ? "この項目には許可される呼び出し元がなく、正規の操作を実測していない（拒否一律の修正と区別できない）"
        : legit.map(([r, o]) => `${r}：${o.verdict === "allowed" ? "成功" : "失敗"}（応答 ${o.status ?? "なし"}）`).join(" ／ ") });
    conds.push({ key: "regression", label: "他の機能・管理者操作を維持", state: regress.length ? FAIL : PASS,
      detail: regress.length ? regress.slice(0, 3).join(" ／ ") : `計画の全${after.results.length}項目で、以前成功した正規操作と防御が維持された` });
    conds.push({ key: "errors", label: "実行時エラーなし", state: errors.length ? FAIL : PASS,
      detail: errors.length ? `修正後に新しく出たサーバーエラー：${errors.slice(0, 3).join(" ／ ")}` : "修正後の実行で新しいサーバーエラー（5xx）なし" });
    conds.push({ key: "data", label: "意図しないデータ変更なし", state: changes.length ? FAIL : PASS,
      detail: changes.length ? `修正後に新たに生じた、拒否されるべき呼び出し元による変更：${changes.slice(0, 3).join(" ／ ")}`
        : "全項目の読み戻しで、修正によって新たに生じた変更なし（修正前から残る他の脆弱性は、その項目で判定）" });
    conds.push({ key: "api", label: "API互換性", state: sameOps ? PASS : FAIL, detail: sameOps ? `API操作 ${ops(after).size}件が修正前と同一` : "API操作の一覧が修正前と異なる" });
    conds.push({ key: "repeat", label: "再現性", state: !again ? UNV : again.get(b.id)?.verdict === a?.verdict ? PASS : FAIL,
      detail: !again ? "修正後の実行は1回のみ（もう一度実行すると確認できる）" : `修正後の2回の実行で同じ判定（${again.get(b.id)?.verdict ?? "なし"}）` });
    const runs = [before, after, ...(opts.repeat ? [opts.repeat] : [])];
    const reset = runs.every((r) => r.state_reset === "snapshot");
    conds.push({ key: "isolation", label: "検証間の状態汚染なし", state: reset && opts.repeat ? PASS : UNV,
      detail: !reset ? "データベースを初期状態に戻したことを確認できない実行がある（初期化できない環境では修正実証済みと判定しない）"
        : !opts.repeat ? "再実行の結果がないため未確認"
        : "各実行は同じコードの初期状態から開始し、変更操作は呼び出し元ごとに合成データ作成直後の状態へ戻して測定" });
    conds.push({ key: "original", label: "元のソースコードの保護", state: opts.originalUnchanged == null ? UNV : opts.originalUnchanged ? PASS : FAIL,
      detail: opts.originalUnchanged ? "選択したフォルダのコードは修正前の検証時と同一（修正は隔離環境のコピーだけに適用）" : opts.originalUnchanged === false ? "選択したフォルダのコードが変わっている" : "未確認" });
    conds.push({ key: "approved", label: "承認した差分と実行した差分の一致", state: !opts.approvedSource || !executed ? UNV : opts.approvedSource === executed ? PASS : FAIL,
      detail: opts.approvedSource && executed ? `承認したコード ${opts.approvedSource.slice(0, 12)}… ／ 実行したコード ${executed.slice(0, 12)}…` : "未確認" });
    const proven = conds.every((c) => c.state === PASS);
    return { id: b.id, method: b.method, path: b.path, conditions: conds, proven, outcome: proven ? "proven" : conds.some((c) => c.state === FAIL) ? "failed" : "unverified" };
  });
}
