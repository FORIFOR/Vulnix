import assert from "node:assert/strict";
import test from "node:test";
import { readFileSync } from "node:fs";
import ts from "typescript";
const source = readFileSync(new URL("../src/lib/recheckDiff.ts", import.meta.url), "utf8");
const { outputText } = ts.transpileModule(source, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ES2022 } });
const { recheckDiff, ruleName } = await import(`data:text/javascript;base64,${Buffer.from(outputText).toString("base64")}`);

const run = (keys, condition = "c1", at = 1) => ({ detected_keys: keys, condition_id: condition, findings: keys?.length ?? 0, at });

test("same conditions: items are split into gone, new and still found", () => {
  const d = recheckDiff([run(["f_headers", "f_l1_no_tls", "f_new"], "c1", 2), run(["f_headers", "f_l1_cors", "f_l1_no_tls"], "c1", 1)]);
  assert.equal(d.kind, "items");
  assert.deepEqual(d.gone, ["f_l1_cors"]);
  assert.deepEqual(d.added, ["f_new"]);
  assert.deepEqual(d.kept, ["f_headers", "f_l1_no_tls"]);
  assert.equal(d.before, 3);
  assert.equal(d.after, 3);
});

test("a fewer count alone is never shown as an item that went away", () => {
  const changed = recheckDiff([run(["a"], "c2", 2), run(["a", "b"], "c1", 1)]);
  assert.equal(changed.kind, "counts_only");
  assert.match(changed.reason, /条件/);
  const missing = recheckDiff([run(["a"], null, 2), run(["a", "b"], null, 1)]);
  assert.equal(missing.kind, "counts_only");
  const old = recheckDiff([run(["a"], "c1", 2), { findings: 4, at: 1 }]);
  assert.equal(old.kind, "counts_only");
  assert.equal(old.before, 4);
});

test("a single run has nothing to compare", () => {
  assert.equal(recheckDiff([run(["a"])]).kind, "none");
  assert.equal(recheckDiff(undefined).kind, "none");
});

test("an item that is gone keeps a plain name without its old text", () => {
  assert.equal(ruleName("f_l1_cors", {}), "CORS設定の過剰な許可");
  assert.equal(ruleName("f_l1_cors", { f_l1_cors: "現在のタイトル" }), "現在のタイトル");
  assert.match(ruleName("f_custom_rule", {}), /f_custom_rule/);
});
