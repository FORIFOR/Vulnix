"""Fix proposals for measured runtime findings, made from the application's own code (operator side).

For each finding of a runtime run that a refused caller broke (exploited), the handler is located in the source
(the route decorator for its method and path), and a local model (Ollama on a registered managed machine, CPU only,
no paid API) is asked for the corrected file. The model's answer is untrusted data: it is accepted only when it
changes that one file, compiles, keeps the route, and stays small. The result is a unified diff, never applied to
the original code: `envbuild fixvariant` applies it to a disposable copy in the isolated environment, where the
same plan is run again to prove (or disprove) the fix.

    python3 -m aegis.local_validation.fixgen --source ~/code/app --result result.json --plan plan.json \
        --host user@host --out fix.patch [--model qwen3:14b]
"""

from __future__ import annotations

import argparse
import ast
import difflib
import json
import re
import subprocess
import sys
from pathlib import Path

from .control import ssh_command

MAX_FILE = 60_000
MAX_CHANGED_LINES = 60
DEFAULT_MODEL = "qwen3:14b"
ROUTE = r"""@\w+\.(?:{m})\(\s*['"]{p}['"]"""


def locate(source: Path, method: str, path: str) -> tuple[Path, int] | None:
    """The file and line of the route handler (FastAPI/Flask style decorators), by method and path."""
    pat = re.compile(ROUTE.format(m=method.lower() + ("|route" if method == "GET" else ""), p=re.escape(path)))
    for f in sorted(source.rglob("*.py")):
        if any(part in ("tests", "test", "node_modules", ".venv", "venv") or part.startswith(".") for part in f.relative_to(source).parts):
            continue
        try:
            text = f.read_text(errors="replace")
        except OSError:
            continue
        m = pat.search(text)
        if m:
            return f, text[:m.start()].count("\n") + 1
    return None


def describe(finding: dict, check: dict | None) -> str:
    """What was measured and what is expected, from the finding itself (no knowledge of the application)."""
    kind, method, path = finding["kind"], finding["method"], finding["path"]
    body = sorted((check or {}).get("body") or {})
    attackers = [r for r, o in (finding.get("roles") or {}).items() if o.get("expect") == "deny" and o.get("verdict") in ("exploited", "succeeded")]
    who = "a signed-in ordinary account" if attackers == ["subject"] else "another signed-in account" if "other_org" in attackers else "an unauthenticated caller"
    if kind == "privilege_escalation":
        return (f"{method} {path}: {who} raised its own privilege (request fields: {', '.join(body) or 'none'}), and the new privilege was read "
                "back. Expected: an ordinary account cannot change privileges; only an already privileged caller may, and the request "
                "is refused with HTTP 403 otherwise.")
    if kind == "account_takeover":
        return (f"{method} {path}: {who} changed the password of an account that is not its own, and the new password logged in. "
                "Expected: only the account itself can change its password (refuse others with HTTP 403).")
    if finding["id"].startswith("account.update"):
        return (f"{method} {path}: {who} changed a different account by naming it in the request body (fields: {', '.join(body)}); the change "
                "was read back as that account. Expected: the account to change is the signed-in caller itself (never chosen from the body), "
                "or the request is refused with HTTP 403.")
    if kind in ("object_ownership", "tenant_isolation"):
        verb = {"GET": "read", "DELETE": "deleted", "POST": "wrote into"}.get(method, "changed")
        return (f"{method} {path}: {who} {verb} a record owned by a different account (the owner's synthetic data was observed). "
                "Expected: only the record's owner may do this; others get HTTP 404 without revealing the record.")
    if kind == "information_exposure":
        return (f"{method} {path}: {who} received another account's private data in the response. Expected: the response contains only "
                "data the caller may see (never passwords or secrets); private fields are removed.")
    if kind in ("authentication", "function_level"):
        return (f"{method} {path}: {who} called a protected route successfully. Expected: the route requires the right sign-in / role and "
                "refuses others (401 without sign-in, 403 without the role).")
    return f"{method} {path}: a refused caller succeeded. Expected: the caller's authorization is checked on the server."


AUTHZ = re.compile(r"auth|permission|role|current_?user|require|admin|owner|checker|privilege|is_staff|superuser", re.I)


def _module_file(source: Path, here: Path, module: str, level: int) -> Path | None:
    base = here.parent
    for _ in range(max(0, level - 1)):
        base = base.parent
    root = base if level else source
    for cand in (root / (module.replace(".", "/") + ".py"), root / module.replace(".", "/") / "__init__.py"):
        if module and cand.is_file():
            return cand
    return None


def _describe_def(node: ast.AST, text_len: int = 160) -> str | None:
    if isinstance(node, ast.ClassDef):
        members = []
        for st in node.body:
            if isinstance(st, ast.Assign) and isinstance(st.targets[0], ast.Name):
                v = st.value
                members.append(f"{st.targets[0].id}={ast.unparse(v)[:40]}" if isinstance(v, ast.Constant) else st.targets[0].id)
            elif isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name):
                members.append(f"{st.target.id}: {ast.unparse(st.annotation)[:40]}")
            elif isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)) and (not st.name.startswith("__") or st.name in ("__init__", "__call__")):
                members.append(f"{st.name}({ast.unparse(st.args)[:80]})")
        bases = ", ".join(ast.unparse(b) for b in node.bases)
        return f"class {node.name}({bases}): " + ", ".join(members[:40])
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        sig = f"def {node.name}({ast.unparse(node.args)[:text_len]})" + (f" -> {ast.unparse(node.returns)[:60]}" if node.returns else "")
        return sig
    return None


def code_context(source: Path, file: Path) -> list[str]:
    """What actually exists for the fix to use, collected from the code (not guessed): the definitions of every name the
    file imports from the project (classes with their members and enum values, function signatures), the classes of
    modules it imports, and the project's authorization helpers."""
    out: list[str] = []
    try:
        tree = ast.parse(file.read_text(errors="replace"))
    except (SyntaxError, OSError):
        return out
    for node in tree.body:
        if isinstance(node, ast.ImportFrom) and node.module is not None:
            mod = _module_file(source, file, node.module, node.level)
            for alias in node.names:
                sub = _module_file(source, file, f"{node.module}.{alias.name}", node.level)
                target = sub or mod
                if not target:
                    continue
                try:
                    defs = ast.parse(target.read_text(errors="replace")).body
                except (SyntaxError, OSError):
                    continue
                if sub:  # a module imported by name (from db import models): its classes
                    out += [f"(module {alias.asname or alias.name}) {d}" for d in (_describe_def(n) for n in defs) if d and d.startswith("class ")][:15]
                else:
                    out += [d for d in (_describe_def(n) for n in defs if getattr(n, "name", None) == alias.name) if d]
    seen = set(out)
    for f in sorted(source.rglob("*.py")):
        if len(out) > 80 or any(part in ("tests", "test", "migrations") or part.startswith(".") for part in f.relative_to(source).parts):
            continue
        try:
            defs = ast.parse(f.read_text(errors="replace")).body
        except (SyntaxError, OSError, ValueError):
            continue
        for n in defs:
            d = _describe_def(n)
            if d and AUTHZ.search(getattr(n, "name", "")) and d not in seen:
                seen.add(d)
                out.append(f"{d}    # in {f.relative_to(source)}")
    return out[:90]


def prompt(rel: str, code: str, line: int, what: str, context: list[str] | None = None) -> str:
    ctx = ("\nNames that exist in this code base (collected from the code; use only these, or names already in the file):\n"
           + "\n".join(f"- {c}" for c in context) + "\n") if context else ""
    return (f"You fix one authorization vulnerability in a Python web API. An isolated runtime test proved it.\n\n"
            f"Finding: {what}\nFile: {rel} (the handler starts near line {line})\n\n```python\n{code}\n```\n{ctx}\n"
            "Rules: change only this file; use only names already imported or defined in it (or standard FastAPI/Flask features); "
            "keep everything unrelated unchanged; do not remove the route.\n"
            "Answer with ONLY the complete corrected file in one ```python block, nothing else.\n/no_think")


def ask(host: str, model: str, text: str, timeout: float = 900) -> str:
    user, _, h = host.partition("@")
    req = json.dumps({"model": model, "prompt": text, "stream": False, "options": {"num_gpu": 0, "temperature": 0, "num_ctx": 8192}})
    p = subprocess.run([*ssh_command(user, h), "curl -s -m 880 http://127.0.0.1:11434/api/generate -d @-"], input=req,
                       capture_output=True, text=True, timeout=timeout)
    if p.returncode != 0:
        raise RuntimeError("the local model could not be reached")
    try:
        return json.loads(p.stdout).get("response", "")
    except ValueError:
        raise RuntimeError("the local model returned no answer") from None


def class_members(source: Path) -> dict[str, set[str]]:
    """Names each class of the project defines (enum members, attributes, methods): a fix may not invent new ones."""
    out: dict[str, set[str]] = {}
    for f in source.rglob("*.py"):
        if any(part.startswith(".") or part in ("node_modules", "venv", ".venv") for part in f.relative_to(source).parts):
            continue
        try:
            tree = ast.parse(f.read_text(errors="replace"))
        except (SyntaxError, OSError, ValueError):
            continue
        for c in (n for n in ast.walk(tree) if isinstance(n, ast.ClassDef)):
            names = out.setdefault(c.name, set())
            for st in c.body:
                for t in (st.targets if isinstance(st, ast.Assign) else [st.target] if isinstance(st, ast.AnnAssign) else []):
                    if isinstance(t, ast.Name):
                        names.add(t.id)
                if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    names.add(st.name)
    return out


def unknown_members(fixed: str, original: str, members: dict[str, set[str]]) -> list[str]:
    """Class.attribute references the fix adds that the project's class does not define (e.g. Role.ADMIN)."""
    bad = []
    for n in ast.walk(ast.parse(fixed)):
        if isinstance(n, ast.Attribute):
            owner = n.value.attr if isinstance(n.value, ast.Attribute) else n.value.id if isinstance(n.value, ast.Name) else None
            ref = f"{owner}.{n.attr}"
            if owner in members and members[owner] and n.attr not in members[owner] and not n.attr.startswith("_") \
                    and ref not in original and n.attr not in ("value", "name"):
                bad.append(ref)
    return sorted(set(bad))


def accept(original: str, answer: str, route_line: str) -> str | None:
    """The corrected file from the model's answer, or None when it does not pass the checks."""
    m = re.search(r"```(?:python)?\n(.*?)```", answer, re.S)
    fixed = (m.group(1) if m else "").rstrip() + "\n"
    if not fixed.strip() or len(fixed) > MAX_FILE:
        return None
    try:
        ast.parse(fixed)
    except SyntaxError:
        return None
    if route_line.strip() not in fixed:
        return None
    changed = [ln for ln in difflib.unified_diff(original.splitlines(), fixed.splitlines(), lineterm="", n=0) if ln[:1] in "+-" and ln[:3] not in ("+++", "---")]
    if not changed or len(changed) > MAX_CHANGED_LINES:
        return None
    return fixed


def propose(source: Path, result: dict, plan: dict, host: str, model: str = DEFAULT_MODEL, log=print) -> tuple[str, list[dict]]:
    """A unified diff for the exploited findings of one run, and a record of each attempt (kept, never dropped)."""
    checks = {c["id"]: c for c in plan.get("checks", [])}
    files: dict[Path, str] = {}
    record = []
    members = class_members(source)
    for f in result.get("results", []):
        if f.get("verdict") != "exploited":
            continue
        where = locate(source, f["method"], f["path"])
        if not where:
            record.append({"id": f["id"], "status": "not located", "reason": "the route handler was not found in the code"})
            continue
        path, line = where
        rel = str(path.relative_to(source))
        current = files.get(path) or path.read_text(errors="replace")
        if len(current) > MAX_FILE:
            record.append({"id": f["id"], "status": "skipped", "reason": "file too large"})
            continue
        route_line = current.splitlines()[line - 1]
        text = prompt(rel, current, line, describe(f, checks.get(f["id"])), code_context(source, path))
        fixed, why = None, "the answer did not pass the checks (one file, compiles, route kept, small)"
        for attempt in range(2):  # one retry, told what was wrong
            log(f"asking the local model about {f['method']} {f['path']} ({rel}:{line}), attempt {attempt + 1}")
            try:
                answer = ask(host, model, text)
            except (RuntimeError, subprocess.TimeoutExpired) as e:
                why = str(e)
                break
            fixed = accept(current, answer, route_line)
            unknown = unknown_members(fixed, current, members) if fixed else []
            attempts = attempt + 1
            if fixed and not unknown:
                break
            if unknown:
                why = f"the answer uses names the code does not define: {', '.join(unknown)}"
                hint = "; ".join(f"{u.split('.')[0]} defines: {', '.join(sorted(members[u.split('.')[0]]))}" for u in unknown)
                text = text.replace("\n/no_think", f"\nA previous answer used {', '.join(unknown)}, which do not exist ({hint}). Use only existing names.\n/no_think")
            fixed = None
        if not fixed:
            record.append({"id": f["id"], "status": "rejected", "reason": why, "file": rel, "line": line})
            continue
        files[path] = fixed
        record.append({"id": f["id"], "status": "proposed", "file": rel, "line": line, "model": model, "attempts": attempts})
    diff = ""
    for path, fixed in files.items():
        rel = str(path.relative_to(source))
        diff += "".join(difflib.unified_diff(path.read_text(errors="replace").splitlines(True), fixed.splitlines(True), f"a/{rel}", f"b/{rel}"))
    return diff, record


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--source", required=True, help="the project folder the run verified (read only)")
    ap.add_argument("--result", required=True, help="runtime result JSON (vulnix.runtime_a2b.v1)")
    ap.add_argument("--plan", required=True, help="the plan JSON of that run")
    ap.add_argument("--host", required=True, help="registered managed machine running Ollama, user@host")
    ap.add_argument("--model", default=DEFAULT_MODEL)
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    with open(a.result, encoding="utf-8") as f:
        result = json.load(f)
    with open(a.plan, encoding="utf-8") as f:
        plan = json.load(f)
    diff, record = propose(Path(a.source).expanduser().resolve(), result.get("result", result), plan, a.host, a.model,
                           log=lambda m: print(m, file=sys.stderr))
    Path(a.out).write_text(diff)
    Path(a.out).with_suffix(".json").write_text(json.dumps({"model": a.model, "findings": record}, ensure_ascii=False, indent=1))
    print(json.dumps({"files": diff.count("\n+++ ") + diff.startswith("--- "), "findings": record}, ensure_ascii=False))


if __name__ == "__main__":
    main()
