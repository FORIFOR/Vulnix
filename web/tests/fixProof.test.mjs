import assert from "node:assert/strict";
import test from "node:test";
import { readFileSync } from "node:fs";
import ts from "typescript";
const src = readFileSync(new URL("../src/lib/runtime/fixProof.ts", import.meta.url), "utf8");
const { proveFixes, regressions, newErrors, unintendedChanges } = await import(`data:text/javascript;base64,${Buffer.from(ts.transpileModule(src, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ES2022 } }).outputText).toString("base64")}`);

const o = (expect, verdict, extra = {}) => ({ expect, status: verdict === "allowed" ? 200 : 403, verdict, ...extra });
const check = (id, verdict, roles) => ({ id, kind: "object_ownership", method: "PUT", path: `/${id}`, verdict, roles });
const before = { results: [check("a", "exploited", { subject: o("allow", "allowed"), other_org: o("deny", "exploited") }),
  check("b", "defended", { subject: o("allow", "allowed"), other_org: o("deny", "defended") })], bindings: { source: { sha256: "1".repeat(64) } } };
const fixed = (aRoles, extra = {}) => ({ results: [check("a", aRoles.verdict, aRoles.roles), check("b", "defended", { subject: o("allow", "allowed"), other_org: o("deny", "defended") })],
  bindings: { source: { sha256: "2".repeat(64) } }, ...extra });
const ok = { originalUnchanged: true, approvedSource: "2".repeat(64) };

test("a fix is proven only when the attack is refused, the owner still succeeds, nothing regresses and it repeats", () => {
  const after = fixed({ verdict: "defended", roles: { subject: o("allow", "allowed", { state_changed: true }), other_org: o("deny", "defended") } });
  const [p] = proveFixes(before, after, { ...ok, repeat: after });
  assert.equal(p.outcome, "proven");
  assert.equal(proveFixes(before, after, ok)[0].outcome, "unverified"); // one run only: reproducibility not shown
});

test("refusing everyone is not a fix: the owner's own operation fails", () => {
  const after = fixed({ verdict: "unverified", roles: { subject: o("allow", "baseline_failed"), other_org: o("deny", "defended") } });
  const [p] = proveFixes(before, after, { ...ok, repeat: after });
  assert.notEqual(p.outcome, "proven");
  assert.equal(p.conditions.find((c) => c.key === "legit").state, "fail");
});

test("a check with no legitimate caller cannot prove the owner still works", () => {
  const priv = { results: [{ ...check("p", "exploited", { subject: o("deny", "exploited") }), kind: "privilege_escalation" }] };
  const after = { results: [{ ...check("p", "defended", { subject: o("deny", "defended") }), kind: "privilege_escalation" }], bindings: { source: { sha256: "2".repeat(64) } } };
  const [p] = proveFixes(priv, after, { ...ok, repeat: after });
  assert.equal(p.conditions.find((c) => c.key === "legit").state, "unverified");
  assert.equal(p.outcome, "unverified");
});

test("regressions elsewhere, a changed API, the wrong code or a touched original fail the proof", () => {
  const good = { verdict: "defended", roles: { subject: o("allow", "allowed"), other_org: o("deny", "defended") } };
  const broken = { ...fixed(good), results: [fixed(good).results[0], check("b", "unverified", { subject: o("allow", "baseline_failed"), other_org: o("deny", "defended") })] };
  assert.equal(regressions(before, broken).length, 1);
  assert.equal(proveFixes(before, broken, { ...ok, repeat: broken })[0].outcome, "failed");
  const moreOps = { ...fixed(good), unplanned: [{ method: "GET", path: "/new" }] };
  assert.equal(proveFixes(before, moreOps, { ...ok, repeat: moreOps })[0].conditions.find((c) => c.key === "api").state, "fail");
  assert.equal(proveFixes(before, fixed(good), { ...ok, approvedSource: "3".repeat(64), repeat: fixed(good) })[0].outcome, "failed");
  assert.equal(proveFixes(before, fixed(good), { ...ok, originalUnchanged: false, repeat: fixed(good) })[0].outcome, "failed");
});

test("new server errors or a refused caller's change anywhere fail the proof", () => {
  const good = { verdict: "defended", roles: { subject: o("allow", "allowed"), other_org: o("deny", "defended") } };
  const crashing = fixed(good);
  crashing.results[1] = check("b", "defended", { subject: o("allow", "allowed"), other_org: { expect: "deny", status: 500, verdict: "inconclusive" } });
  assert.equal(newErrors(before, crashing).length, 1);
  assert.equal(proveFixes(before, crashing, { ...ok, repeat: crashing })[0].conditions.find((c) => c.key === "errors").state, "fail");
  const leaky = fixed(good);
  leaky.results[1] = check("b", "defended", { subject: o("allow", "allowed"), other_org: o("deny", "defended", { state_changed: true }) });
  assert.equal(unintendedChanges(leaky).length, 1);
  assert.equal(proveFixes(before, leaky, { ...ok, repeat: leaky })[0].outcome, "failed");
});
