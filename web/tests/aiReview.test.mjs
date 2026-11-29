import assert from "node:assert/strict";
import test from "node:test";
import { readFileSync } from "node:fs";
import ts from "typescript";
const tr = (name, map = {}) => {
  let s = readFileSync(new URL(`../src/lib/${name}.ts`, import.meta.url), "utf8");
  for (const [a, b] of Object.entries(map)) s = s.split(`from "${a}"`).join(`from "${b}"`);
  return `data:text/javascript;base64,${Buffer.from(ts.transpileModule(s, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ES2022 } }).outputText).toString("base64")}`;
};
const ast = tr("pyAst"); const graphSrc = tr("pyGraph", { "./pyAst": ast });
const { buildGraph } = await import(graphSrc);
const AI = await import(tr("aiReview", { "./pyAst": ast, "./pyGraph": graphSrc }));

const SRC = `
API_KEY = "sk-${"a".repeat(30)}"

@router.get("/items/{item_id}")
def get_item(item_id: str, user=Depends(get_current_user)):
    doc = db.collection("items").document(item_id).get().to_dict()
    return doc

@router.get("/notes/{note_id}")
def get_note(note_id: str, user=Depends(get_current_user)):
    note = db.collection("notes").document(note_id).get().to_dict()
    if note["ownerUid"] != user.uid:
        raise HTTPException(status_code=404)
    return note
`;
const files = [{ path: "app/r.py", text: SRC }];
const g = buildGraph(files);
const lines = new Map(files.map((f) => [f.path, f.text.split("\n")]));
const targets = AI.buildTargets(g, files, { maxTargets: 10, withStatic: true });
const item = targets.find((t) => t.name === "get_item"), note = targets.find((t) => t.name === "get_note");

test("secrets are masked before they reach a prompt", () => {
  assert.ok(!AI.maskSecrets(SRC).includes("sk-aaaa"));
  assert.ok(AI.maskSecrets('password = "hunter2hunter2"').includes("<masked>"));
  for (const t of targets) assert.ok(!t.prompt.includes("sk-aaaa"));
});

test("findings need a quote that matches the cited line; they are never final", () => {
  const ok = AI.verifyAnswer(item, JSON.stringify({ findings: [{ line: 6, category: "missing_ownership", quote: 'doc = db.collection("items").document(item_id).get().to_dict()', explanation: "所有者確認がない" }] }), lines, g);
  assert.equal(ok.accepted.length, 1);
  assert.equal(ok.accepted[0].status, "unknown");
  assert.match(ok.accepted[0].title, /^AIの指摘（要確認）/);
  const made = AI.verifyAnswer(item, JSON.stringify({ findings: [{ line: 6, category: "injection", quote: "cursor.execute(sql)", explanation: "x" }] }), lines, g);
  assert.deepEqual(made.rejected.map((r) => r.reason), ["quote_mismatch"]);
  const outside = AI.verifyAnswer(item, JSON.stringify({ findings: [{ line: 2, category: "secret", quote: "API_KEY", explanation: "x" }] }), lines, g);
  assert.deepEqual(outside.rejected.map((r) => r.reason), ["line_outside"]);
  assert.deepEqual(AI.verifyAnswer(item, "not json", lines, g).rejected.map((r) => r.reason), ["malformed"]);
});

test("a claim that contradicts what the static analysis proved is dropped", () => {
  const r = AI.verifyAnswer(note, JSON.stringify({ findings: [{ line: 11, category: "missing_ownership", quote: 'note = db.collection("notes").document(note_id).get().to_dict()', explanation: "x" }] }), lines, g);
  assert.deepEqual(r.rejected.map((x) => x.reason), ["contradicts_static"]);
});

test("one request at a time; stops on abort and when the load guard refuses", async () => {
  let inFlight = 0, maxInFlight = 0, calls = 0;
  const ask = async () => { inFlight++; maxInFlight = Math.max(maxInFlight, inFlight); calls++; await new Promise((r) => setTimeout(r, 5)); inFlight--; return '{"findings":[]}'; };
  const ctl = new AbortController();
  const r = await AI.reviewAll(targets, ask, { signal: ctl.signal, perRequestMs: 1000, totalMs: 10000 });
  assert.equal(maxInFlight, 1);
  assert.equal(r.stoppedBy, "done");
  let n = 0;
  const load = await AI.reviewAll(targets, ask, { signal: ctl.signal, perRequestMs: 1000, totalMs: 10000, loadOk: async () => n++ < 1 });
  assert.equal(load.stoppedBy, "load");
  assert.equal(load.answers.size, 1);
  ctl.abort();
  assert.equal((await AI.reviewAll(targets, ask, { signal: ctl.signal, perRequestMs: 1000, totalMs: 10000 })).stoppedBy, "aborted");
});
