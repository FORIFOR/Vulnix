import assert from "node:assert/strict";
import test from "node:test";
import { readFileSync } from "node:fs";
import ts from "typescript";
const tr = (name, map = {}) => {
  let s = readFileSync(new URL(`../src/lib/${name}.ts`, import.meta.url), "utf8");
  for (const [a, b] of Object.entries(map)) s = s.split(`from "${a}"`).join(`from "${b}"`);
  return `data:text/javascript;base64,${Buffer.from(ts.transpileModule(s, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ES2022 } }).outputText).toString("base64")}`;
};
const ast = tr("pyAst");
const graphSrc = tr("pyGraph", { "./pyAst": ast });
const { buildGraph } = await import(graphSrc);
const { runChecks } = await import(tr("pyChecks", { "./pyAst": ast, "./pyGraph": graphSrc }));
const fn = (g, id) => g.summaries.get([...g.fns.keys()].find((k) => k.endsWith(id)));

test("an ownership check is recognized by what the code does, not by its name", () => {
  const g = buildGraph([{ path: "app/deps.py", text: `
def owned_child(db, guardian, child_id):
    return db.get(child_id)

def ensure_is_owner(session_data, user_or_uid):
    owner = session_data.get("ownerAccountId")
    if owner == user_or_uid.account_id:
        return
    raise HTTPException(status_code=403)

def check_member(doc, user):
    if doc["ownerUid"] != user.uid:
        raise HTTPException(status_code=404)
` }]);
  assert.equal(fn(g, ":owned_child").checksAnyOwner, false);      // named "owned", checks nothing
  assert.equal(fn(g, ":ensure_is_owner").checksAnyOwner, true);   // allow on match, refuse otherwise
  assert.equal(fn(g, ":check_member").checksAnyOwner, true);
});

test("summaries follow calls across files, including module-level instances", () => {
  const g = buildGraph([
    { path: "app/services/guard.py", text: `
class Guard:
    def can_consume(self, uid, amount):
        return self._check(uid, amount)
    def _check(self, uid, amount):
        if amount > 10:
            return False, {"error": "limit"}
        return True, None
guard = Guard()
` },
    { path: "app/routes/tasks.py", text: `
from app.services.guard import guard

@router.post("/tasks/transcribe")
async def transcribe(body: dict):
    allowed = guard.can_consume(body["uid"], body["amount"])
    if not allowed:
        raise HTTPException(status_code=429)
    run()
` },
  ]);
  assert.equal(fn(g, ":Guard.can_consume").tupleReturn, true);
  const r = runChecks(g, []);
  assert.deepEqual(r.filter((f) => f.rule === "tuple_truthiness").map((f) => f.line), [7]);
});

test("request data reaching an HTML response through a helper in another file", () => {
  const g = buildGraph([
    { path: "app/html.py", text: `
def page(message):
    return HTMLResponse(f"<p>{message}</p>")
` },
    { path: "app/routes/cb.py", text: `
from app.html import page

@router.get("/callback")
async def callback(error_description: str = ""):
    return page(error_description)
` },
  ]);
  const r = runChecks(g, []);
  assert.equal(r.filter((f) => f.rule === "html_via_helper").length, 1);
});

test("integration target from the request: reported without, not with, a membership check", () => {
  const route = (check) => [{ path: "app/routes/share.py", text: `
@router.post("/share:confirm")
async def confirm(req: ShareRequest, current_user=Depends(get_current_user)):
    team = req.destination.get("teamId")
${check}    slack_client.post_message(team_id=team, channel="c", text="t")
` }];
  assert.equal(runChecks(buildGraph(route("")), []).filter((f) => f.rule === "cross_tenant_target").length, 1);
  const checked = "    if team not in linked_teams(current_user.account_id):\n        raise HTTPException(status_code=403)\n";
  assert.equal(runChecks(buildGraph(route(checked)), []).filter((f) => f.rule === "cross_tenant_target").length, 0);
});

test("check-then-act outside a transaction, privileged write before the check, verification bypass", () => {
  const g = buildGraph([{ path: "app/routes/x.py", text: `
@router.post("/pair/exchange")
async def exchange(req: Req):
    ref = db.collection("pairs").document(req.id)
    snap = ref.get()
    if snap.get("exchanged"):
        raise HTTPException(status_code=409)
    ref.update({"exchanged": True})

@router.post("/billing/confirm")
async def confirm(body: Body, current_user=Depends(get_current_user)):
    db.collection("users").document(current_user.uid).update({"plan": body.plan})
    existing = db.collection("entitlements").document(body.tx).get().to_dict()
    if existing["ownerAccountId"] != current_user.account_id:
        raise HTTPException(status_code=409)

def apply_membership(event):
    db.collection("members").document(event.uid).set({"status": "active"})

async def handle(request):
    apply_membership(await request.json())
    return "ok"

@router.post("/webhooks/provider")
async def register(request: Request):
    early = await handle(request)
    if early is not None:
        return early
    verify_callback(request)
` }]);
  const rules = runChecks(g, []).map((f) => f.rule);
  assert.ok(rules.includes("check_then_act"));
  assert.ok(rules.includes("write_before_check"));
  assert.ok(rules.includes("verify_bypass"));
});

test("statements that cannot be parsed are reported by location, not silently skipped", () => {
  const g = buildGraph([{ path: "app/x.py", text: "def ok():\n    return 1\n\nx = = 2\n\ndef later():\n    return 2\n" }]);
  assert.ok(g.unparsed >= 1);
  assert.deepEqual(g.unparsedAt[0], { path: "app/x.py", line: 4 });
  assert.ok([...g.fns.keys()].some((k) => k.endsWith(":later")));   // parsing resumes after the bad line
});

test("route handlers defined inside an app factory are analyzed too", () => {
  const g = buildGraph([{ path: "app/server.py", text: `
def create_app():
    app = FastAPI()

    @app.get("/callback")
    async def callback(error_description: str = ""):
        return HTMLResponse(f"<p>{error_description}</p>")
    return app
` }]);
  assert.ok(g.fns.has("app.server:create_app.callback"));
});

test("a write followed by a refusal inside a transaction is not reported (the write is rolled back)", () => {
  const g = buildGraph([{ path: "app/routes/c.py", text: `
@router.post("/claim")
async def claim(body: Body, current_user=Depends(get_current_user)):
    @firestore.transactional
    def claim_in_transaction(tx, ref):
        tx.update(ref, {"plan": "pro"})
        doc = ref.get(transaction=tx).to_dict()
        if doc["ownerUid"] != current_user.uid:
            raise HTTPException(status_code=409)
    claim_in_transaction(db.transaction(), db.collection("claims").document(body.id))
` }]);
  assert.equal(runChecks(g, []).filter((f) => f.rule === "write_before_check").length, 0);
});

test("a helper that escapes its parameter before building HTML no longer counts as an HTML sink", () => {
  const files = (prelude) => [
    { path: "app/html.py", text: `def page(message):\n${prelude}    return HTMLResponse(f"<p>{message}</p>")\n` },
    { path: "app/routes/cb.py", text: "from app.html import page\n\n@router.get('/cb')\nasync def cb(error_description: str = ''):\n    return page(error_description)\n" },
  ];
  assert.equal(runChecks(buildGraph(files("")), []).filter((f) => f.rule === "html_via_helper").length, 1);
  assert.equal(runChecks(buildGraph(files("    message = html.escape(message)\n")), []).filter((f) => f.rule === "html_via_helper").length, 0);
});
