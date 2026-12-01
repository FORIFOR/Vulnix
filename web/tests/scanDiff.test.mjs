import assert from "node:assert/strict";
import test from "node:test";
import { readFileSync } from "node:fs";
import ts from "typescript";
const source = readFileSync(new URL("../src/lib/scanDiff.ts", import.meta.url), "utf8");
const { outputText } = ts.transpileModule(source, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ES2022 } });
const { scanDiff } = await import(`data:text/javascript;base64,${Buffer.from(outputText).toString("base64")}`);

const row = (title, path, status = "action") => ({ category: "Code", title, status, location: { path } });

test("a finding is matched by rule and file, not by line", () => {
  const d = scanDiff([row("IDOR", "a.py"), row("SQL", "b.py")], [row("IDOR", "a.py"), row("XSS", "c.py")]);
  assert.deepEqual(d.gone.map((r) => r.title), ["SQL"]);
  assert.deepEqual(d.added.map((r) => r.title), ["XSS"]);
  assert.deepEqual(d.kept.map((r) => r.title), ["IDOR"]);
  assert.equal(d.before, 2);
  assert.equal(d.after, 2);
});

test("repeated findings in one file are counted one by one", () => {
  const d = scanDiff([row("IDOR", "a.py"), row("IDOR", "a.py")], [row("IDOR", "a.py")]);
  assert.equal(d.gone.length, 1);
  assert.equal(d.kept.length, 1);
});

test("only findings that need action are compared", () => {
  const d = scanDiff([row("X", "a.py", "unknown")], [row("X", "a.py", "unknown")]);
  assert.equal(d.before, 0);
  assert.equal(d.gone.length + d.added.length + d.kept.length, 0);
});
