import assert from "node:assert/strict";
import test from "node:test";
import { readFileSync } from "node:fs";
import ts from "typescript";
const source = readFileSync(new URL("../src/lib/resultFlow.ts", import.meta.url), "utf8");
const { outputText } = ts.transpileModule(source, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ES2022 } });
const { findingAction, resultFlow, priorityFindings } = await import(`data:text/javascript;base64,${Buffer.from(outputText).toString("base64")}`);

const f = (id, severity, evidence_status) => ({ id, severity, evidence_status, title: id });

test("an unobserved candidate is never presented as something to fix", () => {
  assert.equal(findingAction(f("a", "critical", "candidate")), "needs_check");
  assert.equal(findingAction(f("a", "high", "incomplete")), "needs_check");
  assert.equal(findingAction(f("a", "high", "detected")), "priority");
  assert.equal(findingAction(f("a", "medium", "proven")), "planned");
  assert.equal(findingAction(f("a", "high", "not_reproduced")), "resolved");
  assert.equal(findingAction(f("a", "info", "detected")), "reference");
});

test("every finding flows through each column once", () => {
  const rows = [f("a", "high", "detected"), f("b", "high", "detected"), f("c", "low", "candidate")];
  const flow = resultFlow(rows);
  assert.equal(flow.total, 3);
  const into = (depth) => flow.links.filter((l) => flow.nodes.find((n) => n.name === l.target).depth === depth)
    .reduce((sum, l) => sum + l.value, 0);
  assert.deepEqual([into(1), into(2), into(3)], [3, 3, 3]);
  const high = flow.links.find((l) => l.source === "影響 大" && l.target === "設定を確認（悪用は未確認）");
  assert.deepEqual([high.value, high.filter], [2, { severity: "high", evidence: "detected" }]);
});

test("no findings, no chart nodes", () => {
  assert.deepEqual(resultFlow([]).nodes, []);
});

test("the fix-first list leaves out what is not established", () => {
  const rows = [f("low", "low", "detected"), f("cand", "critical", "candidate"), f("hi", "high", "detected")];
  assert.deepEqual(priorityFindings(rows).map((r) => r.id), ["hi", "low"]);
});

test("an unknown severity is treated like the chart treats it", () => {
  assert.equal(findingAction(f("a", "weird", "detected")), "reference");
});

test("each chart node holds exactly the findings its filter shows", () => {
  const sev = ["critical", "high", "medium", "low", "info"];
  const ev = ["candidate", "detected", "proven", "not_reproduced", "incomplete"];
  const rows = [];
  for (let i = 0; i < 60; i++) rows.push(f(`r${i}`, sev[i % 5], ev[(i * 7) % 5]));
  const flow = resultFlow(rows);
  for (const node of flow.nodes.filter((n) => n.depth > 0)) {
    const incoming = flow.links.filter((l) => l.target === node.name).reduce((s, l) => s + l.value, 0);
    const { severity, evidence, action } = node.filter;
    const shown = rows.filter((r) => (!severity || r.severity === severity) && (!evidence || r.evidence_status === evidence)
      && (!action || findingAction(r) === action)).length;
    assert.equal(incoming, shown, node.name);
  }
  for (const link of flow.links) {
    const { severity, evidence, action } = link.filter;
    const shown = rows.filter((r) => (!severity || r.severity === severity) && (!evidence || r.evidence_status === evidence)
      && (!action || findingAction(r) === action)).length;
    assert.equal(link.value, shown, `${link.source} → ${link.target}`);
  }
});

test("a detected finding is never labelled as proven", () => {
  const names = resultFlow([f("a", "high", "detected"), f("b", "low", "candidate")]).nodes.map((n) => n.name);
  assert.ok(names.includes("設定を確認（悪用は未確認）") && names.includes("可能性あり（未確認）"));
  assert.ok(!names.includes("悪用できることを確認"));
});

test("the narrow chart skips the evidence column and keeps every count", () => {
  const rows = [f("a", "high", "detected"), f("b", "high", "candidate"), f("c", "low", "detected")];
  const flow = resultFlow(rows, { compact: true });
  assert.ok(flow.nodes.every((n) => n.depth <= 2));
  for (const link of flow.links) {
    const { severity, evidence, action } = link.filter;
    const shown = rows.filter((r) => (!severity || r.severity === severity) && (!evidence || r.evidence_status === evidence)
      && (!action || findingAction(r) === action)).length;
    assert.equal(link.value, shown, `${link.source} → ${link.target}`);
  }
});
