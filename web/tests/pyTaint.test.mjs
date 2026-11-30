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
const { parsePython } = await import(ast);
const { buildGraph } = await import(tr("pyGraph", { "./pyAst": ast }));
const { analyzeTaint } = await import(tr("pyTaint", { "./pyAst": ast }));
const { runRules } = await import(tr("pyRules", { "./pyAst": ast }));
const taint = (files) => analyzeTaint(buildGraph(Object.entries(files).map(([path, text]) => ({ path, text })))).findings;
const rules = (files) => { const f = Object.entries(files).map(([path, text]) => ({ path, text })); return runRules(buildGraph(f), f); };
const kinds = (r) => r.map((f) => `${f.kind}@${f.path}:${f.line}`);

test("request data reaches a sink in another file; reported at the sink with the entry point", () => {
  const r = taint({
    "app/db.py": "def find_user(name):\n    cur = conn.cursor()\n    return cur.execute(\"SELECT * FROM u WHERE n = '\" + name + \"'\")\n",
    "app/views.py": "from app import db\n\n@app.route('/u')\ndef user():\n    name = request.args.get('name')\n    return str(db.find_user(name))\n",
  });
  assert.deepEqual(kinds(r), ["sql@app/db.py:3"]);
  assert.equal(r[0].entry.path, "app/views.py");
});

test("parameterized queries, int() and constant branches are not reported", () => {
  const r = taint({ "app/v.py": `
@app.route('/a')
def a():
    p = request.args.get('p')
    cur.execute("SELECT * FROM t WHERE id = ?", (p,))
    n = int(request.args.get('n'))
    cur.execute("SELECT * FROM t WHERE id = " + str(n))
    num = 10
    bar = "fixed" if num * 3 > 20 else p
    return redirect(bar)
` });
  assert.deepEqual(kinds(r), []);
});

test("literal keys of containers are tracked separately", () => {
  const r = taint({ "app/v.py": `
@app.route('/a')
def a():
    d = {"safe": "x", "user": request.form.get("v")}
    os.system("ls " + d["safe"])
    os.system("ls " + d["user"])
` });
  assert.deepEqual(kinds(r), ["command@app/v.py:6"]);
});

test("guards: allowlist, URL host check, quote check, path containment", () => {
  const r = taint({ "app/v.py": `
@app.route('/a')
def a():
    nxt = request.args.get('next')
    u = urlparse(nxt)
    if u.netloc not in ALLOWED:
        return "bad"
    q = request.args.get('q')
    if "'" in q:
        return "bad"
    cur.execute("SELECT * FROM t WHERE n = '" + q + "'")
    p = (BASE / request.args.get('f')).resolve()
    if BASE not in p.parents:
        raise ValueError()
    data = p.read_text()
    return redirect(nxt)
` });
  assert.deepEqual(kinds(r), []);
});

test("framework sources: Django, Tornado, http.server, aliases and a shell argument list", () => {
  const r = taint({ "app/v.py": `
import os as _os
def view(request):
    _os.system("ping " + request.GET.get("h"))
class H(tornado.web.RequestHandler):
    def post(self):
        subprocess.run(["sh", "-c", "echo " + self.get_argument("x")])
class S(BaseHTTPRequestHandler):
    def do_GET(self):
        open(self.path[1:]).read()
` });
  assert.deepEqual(kinds(r).sort(), ["command@app/v.py:4", "command@app/v.py:7", "path@app/v.py:10"]);
});

test("a sink inside a call receiver and Flask's returned string are seen", () => {
  const r = taint({ "app/v.py": `
@app.route('/t')
def t():
    s = request.args.get('s')
    out = Template("Hi " + s).render()
    return "<p>" + s + "</p>"
` });
  assert.deepEqual(kinds(r).sort(), ["template@app/v.py:5", "xss@app/v.py:6"]);
});

test("configuration and crypto rules", () => {
  const r = rules({ "app/settings.py": `
DEBUG = True
SECRET_KEY = "s3cr3t-value-for-signing"
SESSION_COOKIE_SECURE = False
MAX_TOKENS = "2400"
`, "app/v.py": `
@app.route('/r', methods=['POST'])
def reset():
    token = random.randint(100000, 999999)
    h = hashlib.md5(password.encode())
    resp.set_cookie("sid", token, secure=False)
    jwt.decode(tok, options={"verify_signature": False})
    requests.get(url, verify=False)
    return "ok"
` });
  const got = r.map((f) => f.rule).sort();
  for (const want of ["debug", "hardcoded_secret", "insecure_cookie", "weak_random", "weak_hash", "jwt", "tls_verify", "rate_limit"]) assert.ok(got.includes(want), want);
  assert.ok(!r.some((f) => f.rule === "hardcoded_secret" && f.line === 5), "MAX_TOKENS is not a secret");
});

test("parser: PEP 701 f-strings and starred for-targets parse without errors", () => {
  assert.equal(parsePython("x = f\"a {\"b\"} c\"\nfor a, *rest in rows:\n    pass\n").errors, 0);
});

test("hostile shapes finish quickly: doubled strings, deep loops, nested argument lists", () => {
  const t0 = performance.now();
  taint({ "a.py": "def f():\n    x = 'ab'\n" + "    x = x + x\n".repeat(40) + "    return x\n" });
  let loops = "def g(request):\n", ind = "    ";
  for (let i = 0; i < 24; i++) { loops += `${ind}for i${i} in range(2):\n`; ind += "    "; }
  taint({ "b.py": loops + `${ind}os.system(request.GET.get("c"))\n` });
  taint({ "c.py": "def h(request):\n    subprocess.run(" + "[x, ".repeat(25) + "1" + "]".repeat(25) + ")\n" });
  assert.ok(performance.now() - t0 < 3000, `took ${performance.now() - t0} ms`);
});

test("long call chains converge; tuple assignment clears a folded constant", () => {
  let src = "@app.route('/x')\ndef entry():\n    h1(request.args.get('v'))\n";
  for (let i = 1; i <= 6; i++) src += `def h${i}(v):\n    ${i < 6 ? `h${i + 1}(v)` : "os.system(v)"}\n`;
  assert.equal(taint({ "a.py": src }).length, 1);
  const r = taint({ "b.py": "@app.route('/y')\ndef y():\n    flag = False\n    flag, z = request.args.get('f'), 1\n    if flag:\n        os.system(request.args['c'])\n" });
  assert.equal(r.length, 1);
});
