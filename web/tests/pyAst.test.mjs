import assert from "node:assert/strict";
import test from "node:test";
import { readFileSync } from "node:fs";
import ts from "typescript";
const source = readFileSync(new URL("../src/lib/pyAst.ts", import.meta.url), "utf8");
const { outputText } = ts.transpileModule(source, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ES2022 } });
const { parsePython, dotted, walkExprs, walkStmts } = await import(`data:text/javascript;base64,${Buffer.from(outputText).toString("base64")}`);

test("decorated async route with annotated and Depends parameters", () => {
  const m = parsePython(`
@router.post("/items/{item_id}", dependencies=[Depends(auth)])
async def update(item_id: str, body: Body, user: User = Depends(get_current_user)) -> Item:
    doc = db.collection("items").document(item_id)
    if doc.get().to_dict()["owner"] != user.uid:
        raise HTTPException(status_code=404)
    return doc
`);
  assert.equal(m.errors, 0);
  const def = m.body[0];
  assert.equal(def.k, "Def");
  assert.equal(def.async, true);
  assert.equal(def.line, 2);                                   // the decorator's line, as Python reports it
  assert.deepEqual(def.params.map((p) => p.name), ["item_id", "body", "user"]);
  assert.equal(dotted(def.params[2].default.func), "Depends");
  assert.equal(dotted(def.decorators[0].func), "router.post");
  const calls = [...walkExprs(def.body)].filter((e) => e.k === "Call").map((e) => dotted(e.func)).filter(Boolean);
  assert.ok(calls.includes("db.collection") && calls.includes("HTTPException"));
  const cmp = [...walkStmts(def.body)].find((s) => s.k === "If").test;
  assert.equal(cmp.k, "Cmp");
  assert.deepEqual(cmp.ops, ["!="]);
});

test("f-strings keep their expressions; tuples, comprehensions, lambdas, walrus", () => {
  const m = parsePython(`
html = f"<p>{error_description}</p>{x!r:>10}{{literal}}"
ok, detail = await guard(uid, amount=3)
names = [u.name for u in users if u.active]
key = lambda r: (r.score, -r.id)
if (n := len(items)) > 10: pass
`);
  assert.equal(m.errors, 0);
  const f = m.body[0].value;
  assert.equal(f.k, "FStr");
  assert.deepEqual(f.parts.map((e) => dotted(e)), ["error_description", "x"]);
  assert.equal(m.body[1].targets[0].k, "Seq");
  assert.equal(m.body[1].value.k, "Await");
  assert.equal(m.body[2].value.k, "Comp");
  assert.equal(m.body[3].value.k, "Lambda");
});

test("an unreadable statement is skipped and the rest is still parsed", () => {
  const m = parsePython(`
def a():
    return 1
this is not ( python
def b(x):
    return x
`);
  assert.equal(m.errors, 1);
  assert.deepEqual(m.body.filter((s) => s.k === "Def").map((s) => s.name), ["a", "b"]);
});

test("imports, classes, try/except, with, match", () => {
  const m = parsePython(`
from ..deps import verify_request as vr, get_user
import os.path as p
class Repo(Base):
    def get(self, id):
        try:
            with open(p) as f, lock:
                return f.read()
        except (KeyError, ValueError) as e:
            raise
match cmd:
    case "a":
        run()
`);
  assert.equal(m.errors, 0);
  const from = m.body[0];
  assert.equal(from.level, 2);
  assert.deepEqual(from.names.map((n) => n.as ?? n.name), ["vr", "get_user"]);
  assert.equal(m.body[2].k, "Class");
  assert.equal(m.body[3].k, "Match");
});
