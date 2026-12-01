import assert from "node:assert/strict";
import test from "node:test";
import { readFileSync } from "node:fs";
import ts from "typescript";
const source = readFileSync(new URL("../src/lib/pythonApp.ts", import.meta.url), "utf8");
const { outputText } = ts.transpileModule(source, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ES2022 } });
const { analyzePythonApp } = await import(`data:text/javascript;base64,${Buffer.from(outputText).toString("base64")}`);

const run = (files) => analyzePythonApp(Object.entries(files).map(([path, text]) => ({ path, text })));
const rules = (r, rule) => r.findings.filter((f) => f.rule === rule);

test("an unauthenticated internal route is reported; auth at route, router or include protects", () => {
  const r = run({
    "app/routes/tasks.py": `
router = APIRouter()

@router.post("/internal/tasks/purge_user")
async def purge_user(body: dict):
    db.collection("users").document(body["uid"]).delete()
`,
    "app/routes/safe.py": `
router = APIRouter(dependencies=[Depends(verify_internal_caller)])

@router.post("/internal/tasks/rebuild")
async def rebuild():
    db.collection("x").document("y").delete()
`,
    "app/routes/admin.py": `
router = APIRouter()

@router.delete("/admin/users/{uid}")
async def remove(uid: str, admin=Depends(get_current_admin_user)):
    db.collection("users").document(uid).delete()
`,
    "app/routes/jobs.py": `
router = APIRouter()

@router.post("/jobs/cleanup")
async def cleanup():
    db.collection("jobs").document("a").delete()
`,
    "app/main.py": `
app.include_router(jobs.router, prefix="/v1", dependencies=[Depends(require_scheduler)])
`,
  });
  const unauth = rules(r, "unauth_route").filter((f) => f.status === "action");
  assert.deepEqual(unauth.map((f) => f.path), ["app/routes/tasks.py"]);
  assert.match(unauth[0].evidence, /POST \/internal\/tasks\/purge_user/);
});

test("a route that checks a secret header itself counts as authenticated", () => {
  const r = run({ "app/routes/cron.py": `
router = APIRouter()

@router.post("/internal/scheduler/tick")
async def tick(x_secret: Optional[str] = Header(None)):
    expected = os.environ.get("SCHEDULER_SECRET")
    if not expected:
        raise HTTPException(status_code=503)
    if not hmac.compare_digest(x_secret or "", expected):
        raise HTTPException(status_code=401)
    run_all()
` });
  assert.equal(rules(r, "unauth_route").length, 0);
  assert.equal(rules(r, "fail_open_secret").length, 0);
});

test("health and a token-exchange endpoint are not reported as admin routes", () => {
  const r = run({ "app/routes/misc.py": `
router = APIRouter()

@router.get("/healthz")
async def health():
    return {"ok": True}

@router.get("/latest")
async def latest():
    return {"v": 1}

@router.post("/pair/exchange")
async def exchange(req: ExchangeRequest):
    doc = db.collection("pairs").where("hash", "==", sha256(req.pairToken)).get()
    doc.reference.update({"used": True})
` });
  assert.equal(rules(r, "unauth_route").filter((f) => f.status === "action").length, 0);
});

test("an auth helper that nobody calls is reported", () => {
  const r = run({ "app/deps.py": `
def verify_internal_request(request):
    return request.headers.get("x") == "y"
` });
  assert.equal(rules(r, "unused_auth").length, 1);
});

test("IDOR: an id from the path loads a record with no ownership check", () => {
  const files = (check) => ({ "app/routes/notes.py": `
router = APIRouter()

@router.post("/notes/{note_id}/state")
async def set_state(note_id: str, user=Depends(get_current_user)):
    ref = db.collection("notes").document(note_id)
${check}    ref.update({"state": 1})
` });
  assert.equal(rules(run(files("")), "idor").length, 1);
  // a helper whose body is not known proves nothing by its name alone
  assert.equal(rules(run(files("    ensure_can_edit(ref.get(), user)\n")), "idor").length, 1);
  assert.equal(rules(run(files("    if ref.get().to_dict()['ownerUid'] != user.uid:\n        raise HTTPException(404)\n")), "idor").length, 0);
});

test("an admin-only route may read any record by design", () => {
  const r = run({ "app/routes/a.py": `
router = APIRouter()

@router.get("/admin/notes/{note_id}")
async def get_note(note_id: str, admin=Depends(get_current_admin_user)):
    return db.collection("notes").document(note_id).get().to_dict()
` });
  assert.equal(rules(r, "idor").length, 0);
});

test("signed URLs: a write URL under a view check, and a long lifetime set through a variable", () => {
  const r = run({ "app/routes/assets.py": `
router = APIRouter()

@router.post("/sessions/{sid}/upload_url")
async def upload_url(sid: str, user=Depends(get_current_user)):
    ensure_can_view(sid, user)
    expires = now + timedelta(days=7)
    return blob.generate_signed_url(version="v4", method="PUT", expiration=expires)
` });
  assert.equal(rules(r, "signed_url_write").length, 1);
  assert.equal(rules(r, "signed_url_long").length, 1);
});

test("prefix allow-lists, default secrets (value never shown), fail-open checks, CORS", () => {
  const r = run({ "app/main.py": `
ALLOWED_ORIGINS = ["https://app.example.com"]
def is_allowed_redirect(url):
    return any(url.startswith(o) for o in ALLOWED_ORIGINS)

SIGNING_SECRET = os.environ.get("SIGNING_SECRET", "dev-only-value-123")

def issue(request):
    expected = os.environ.get("LINK_TOKEN")
    if not expected:
        logger.warning("token not set")
    return make_token()

def warn_and_stop():
    token = os.environ.get("BOT_TOKEN")
    if not token:
        logger.warning("no token")
        return False

app.add_middleware(CORSMiddleware, allow_origins=["https://app.example.com", "http://localhost:3000"], allow_credentials=True)
` });
  assert.equal(rules(r, "prefix_allowlist").length, 1);
  const secret = rules(r, "default_secret");
  assert.equal(secret.length, 1);
  assert.doesNotMatch(JSON.stringify(secret), /dev-only-value-123/);
  assert.equal(rules(r, "fail_open_secret").length, 1);
  assert.equal(rules(r, "cors_dev_origin").length, 1);
});

test("every finding names a file and a line, and says it is static", () => {
  const r = run({ "app/routes/tasks.py": `
router = APIRouter()

@router.post("/internal/nuke")
async def nuke(body: dict):
    db.collection("users").document(body["uid"]).delete()
` });
  for (const f of r.findings) {
    assert.ok(f.path && f.line > 0);
    assert.match(f.evidence, /静的解析/);
  }
});

test("no false alarm: account-scoped lookups, WebSocket self-checks, custom identity dependencies", () => {
  const r = run({ "app/routes/x.py": `
router = APIRouter()

@router.patch("/terms/{term_id}")
async def update_term(term_id: str, user=Depends(get_current_user)):
    ref = _collection(user.account_id).document(term_id)
    ref.update({"a": 1})

@router.websocket("/ws/sessions")
async def ws(websocket: WebSocket):
    token = websocket.headers.get("authorization")
    if not verify(token):
        await websocket.close(code=4401)

@router.post("/internal/runs/{run_id}:heartbeat")
async def heartbeat(run_id: str, identity=Depends(resolve_runner_or_device)):
    run = db.collection("runs").document(run_id)
    if run.get().to_dict()["ownerId"] != identity.id:
        raise HTTPException(status_code=404)
    run.update({"t": 1})
` });
  assert.equal(rules(r, "idor").length, 0);
  assert.equal(rules(r, "unauth_route").filter((f) => f.status === "action").length, 0);
});

test("an Annotated alias that carries an auth dependency protects the route", () => {
  const r = run({
    "app/deps.py": `CurrentGuardian = Annotated[Guardian, Depends(get_current_guardian)]\n`,
    "app/routes.py": `
router = APIRouter()

@router.put("/me/consent")
def give_consent(body: ConsentIn, guardian: CurrentGuardian, db: Db):
    db.update(guardian.id, body)
` });
  assert.equal(rules(r, "unauth_route").filter((f) => f.status === "action").length, 0);
});

test("a helper's name alone does not count as the ownership check", () => {
  const r = run({ "app/routes.py": `
router = APIRouter()

@router.get("/children/{child_id}/alerts")
def child_alerts(child_id: uuid.UUID, guardian=Depends(get_current_guardian), db=None):
    owned_child(db, guardian, child_id)
    return db.scalars(select(Alert).where(Alert.child_id == child_id)).all()
` });
  assert.equal(rules(r, "idor").length, 1);
  // with the call graph, the decision comes from what the helper does (see pyGraph tests)
  const proven = analyzePythonApp([{ path: "app/routes.py", text: `
router = APIRouter()

@router.get("/children/{child_id}/alerts")
def child_alerts(child_id: uuid.UUID, guardian=Depends(get_current_guardian), db=None):
    owned_child(db, guardian, child_id)
    return db.scalars(select(Alert).where(Alert.child_id == child_id)).all()
` }], () => true);
  assert.equal(proven.findings.filter((f) => f.rule === "idor").length, 0);
});

test("no false alarm: numeric settings named *_TOKENS, path-prefix routing, middleware auth", () => {
  const r = run({ "app/config.py": `
MAX_TOKENS = int(os.getenv("AI_MAX_TOKENS", "2400"))
PRICE = float(os.getenv("PRICE_PER_1K_TOKENS_USD", "0.02"))
SECRET = os.getenv("APP_SECRET", "change-me-please")
`, "app/server.py": `
app = FastAPI()
ALLOWED = {"https://example.test"}

@app.middleware("http")
async def guard(request, call_next):
    p = request.url.path
    origin_url = request.headers.get("origin")
    if p.startswith("/api/") and p != "/api/session":
        if not auth(request): return JSONResponse({"detail": "login"}, 401)
    return await call_next(request)

@app.post("/api/campaigns/{cid}/release")
async def release(cid: str):
    db.delete(cid)

@app.post("/admin/purge")
async def purge():
    db.delete_all()
` });
  assert.deepEqual(rules(r, "default_secret").map((f) => f.line), [4]);
  assert.equal(rules(r, "prefix_allowlist").length, 0);
  const unauth = rules(r, "unauth_route").filter((f) => f.status === "action").map((f) => f.line);
  assert.ok(!unauth.includes(13), "route under the middleware-guarded prefix");
  assert.ok(unauth.includes(17), "route outside the guarded prefix is still reported");
});

test("webhook: verification in called code is accepted; handing off to unresolved code is only 要確認", () => {
  const hook = `
@router.post("/webhooks/store")
async def store_webhook(request: Request):
    return handler.handle(signed_payload=request.body)
`;
  assert.equal(analyzePythonApp([{ path: "app/h.py", text: hook }], undefined, () => "verified").findings.filter((f) => f.rule === "webhook_unverified").length, 0);
  assert.deepEqual(analyzePythonApp([{ path: "app/h.py", text: hook }], undefined, () => "opaque").findings.filter((f) => f.rule === "webhook_unverified").map((f) => f.status), ["unknown"]);
  assert.deepEqual(analyzePythonApp([{ path: "app/h.py", text: hook }], undefined, () => "none").findings.filter((f) => f.rule === "webhook_unverified").map((f) => f.status), ["action"]);
});
