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
import time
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
    return _locate_operation(source, method, path)


SKIP_DIRS = ("tests", "test", "node_modules", ".venv", "venv")


def _locate_operation(source: Path, method: str, path: str) -> tuple[Path, int] | None:
    """Routes declared in an OpenAPI description (connexion style): the operationId "package.module.function" names
    the handler. Read from the project's own description files; the module is a file of the project."""
    try:
        import yaml
    except ImportError:  # pragma: no cover - without a YAML reader only JSON descriptions are read
        yaml = None
    for f in sorted([*source.rglob("*.yml"), *source.rglob("*.yaml"), *source.rglob("*.json")]):
        rel = f.relative_to(source).parts
        if any(part in SKIP_DIRS or part.startswith(".") for part in rel) or f.stat().st_size > 2_000_000:
            continue
        try:
            text = f.read_text(errors="replace")
            if "operationId" not in text:
                continue
            spec = json.loads(text) if f.suffix == ".json" else (yaml.safe_load(text) if yaml else None)
        except (OSError, ValueError, Exception):  # noqa: BLE001 - a file that is not a readable description is skipped
            continue
        op = ((spec or {}).get("paths") or {}).get(path, {}) if isinstance(spec, dict) else {}
        op = op.get(method.lower()) if isinstance(op, dict) else None
        oid = op.get("operationId") if isinstance(op, dict) else None
        if not isinstance(oid, str) or not re.fullmatch(r"[A-Za-z_][\w.]*\.[A-Za-z_]\w*", oid):
            continue
        module, func = oid.rsplit(".", 1)
        for base in (source, f.parent):
            mod = base.joinpath(*module.split(".")).with_suffix(".py")
            try:
                mod.resolve().relative_to(source.resolve())
            except ValueError:
                continue
            if mod.is_file():
                try:
                    tree = ast.parse(mod.read_text(errors="replace"))
                except SyntaxError:
                    continue
                for n in tree.body:
                    if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == func:
                        return mod, n.lineno
    return None


def handler_span(text: str, line: int) -> tuple[int, int, str] | None:
    """(first line incl. decorators, last line, name) of the top-level or class-level function at this line."""
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return None
    for n in ast.walk(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            start = min([n.lineno, *(d.lineno for d in n.decorator_list)])
            if start <= line <= n.end_lineno:
                return start, n.end_lineno, n.name
    return None


def handler_source(text: str, span: tuple[int, int, str]) -> str:
    return "".join(text.splitlines(True)[span[0] - 1:span[1]])


def splice(original: str, answer: str, span: tuple[int, int, str]) -> str | None:
    """The file with only this handler replaced by the model's version (and the imports it added): the model writes one
    function, not the whole file, so less is generated and nothing else can change by accident."""
    m = re.search(r"```(?:python)?\n(.*?)```", answer, re.S)
    code = m.group(1) if m else ""
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return None
    funcs = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == span[2]]
    if len(funcs) != 1:
        return None
    fn = funcs[0]
    lines = code.splitlines(True)
    start = min([fn.lineno, *(d.lineno for d in fn.decorator_list)])
    body = "".join(lines[start - 1:fn.end_lineno])
    indent = re.match(r"[ \t]*", original.splitlines()[span[0] - 1]).group(0)
    import textwrap
    body = textwrap.indent(textwrap.dedent(body), indent)  # a method keeps its class indentation
    if not body.endswith("\n"):
        body += "\n"
    have = set(original.splitlines())
    new_imports = [ast.get_source_segment(code, n) for n in tree.body if isinstance(n, (ast.Import, ast.ImportFrom))]
    new_imports = [i for i in new_imports if i and i not in have]
    out = original.splitlines(True)
    out[span[0] - 1:span[1]] = [body]
    if new_imports:
        top = ast.parse(original).body
        last = max([n.end_lineno for n in top if isinstance(n, (ast.Import, ast.ImportFrom))], default=0)
        text = "".join(out).splitlines(True)
        text[last:last] = [i + "\n" for i in new_imports]
        return "".join(text)
    return "".join(out)


def describe(finding: dict, check: dict | None) -> str:
    """What was measured and what is expected, from the finding itself (no knowledge of the application)."""
    kind, method, path = finding["kind"], finding["method"], finding["path"]
    body = sorted((check or {}).get("body") or {})
    attackers = [r for r, o in (finding.get("roles") or {}).items() if o.get("expect") == "deny" and o.get("verdict") in ("exploited", "succeeded")]
    who = "a signed-in ordinary account" if attackers == ["subject"] else "another signed-in account" if "other_org" in attackers else "an unauthenticated caller"
    if kind == "privilege_escalation":
        return (f"{method} {path}: {who} raised its own privilege (request fields: {', '.join(body) or 'none'}), and the new privilege was read "
                "back. Expected: an ordinary account's request changes no privilege; an already privileged caller can still do this.")
    if kind == "account_takeover":
        return (f"{method} {path}: {who} changed the password of an account that is not its own, and the new password logged in. "
                "Expected: only the account itself can change its password; another caller's request changes nothing.")
    if finding["id"].startswith("account.update"):
        return (f"{method} {path}: {who} changed a different account by naming it in the request body (fields: {', '.join(body)}); the change "
                "was read back as that account. Expected: a caller can change only its own account; a request naming another account "
                "changes nothing (neither that account nor the caller's own), and the account's own update keeps working.")
    if kind in ("object_ownership", "tenant_isolation"):
        verb = {"GET": "read", "DELETE": "deleted", "POST": "wrote into"}.get(method, "changed")
        return (f"{method} {path}: {who} {verb} a record owned by a different account (the owner's synthetic data was observed). "
                "Expected: only the record's owner may do this; another caller neither sees nor changes the record (not even that it exists).")
    if kind == "information_exposure":
        return (f"{method} {path}: {who} received another account's private data in the response. Expected: the response contains only "
                "data the caller may see (never passwords or secrets); private fields are removed.")
    if kind in ("authentication", "function_level"):
        return (f"{method} {path}: {who} called a protected route successfully. Expected: the route requires the right sign-in / role and "
                "lets nobody else use it.")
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


def _type_name(node: ast.AST) -> str:
    """The base name of an annotation: models.User -> User, Optional[models.User] -> User, list[X] -> list."""
    if isinstance(node, ast.Subscript):
        outer = _type_name(node.value)
        if outer == "Optional":
            return _type_name(node.slice)
        if outer == "Annotated" and isinstance(node.slice, ast.Tuple) and node.slice.elts:
            return _type_name(node.slice.elts[0])
        return outer
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Name):
        return node.id
    return ast.unparse(node)


def _depends_params(tree: ast.AST):
    """(helper, declared type or None, source text) for every parameter that takes Depends(helper)."""
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        a = fn.args
        pos = a.posonlyargs + a.args
        pairs = list(zip(pos[len(pos) - len(a.defaults):], a.defaults)) + [(k, d) for k, d in zip(a.kwonlyargs, a.kw_defaults) if d is not None]
        pairs += [(p, None) for p in pos + a.kwonlyargs if p.annotation is not None]
        for arg, default in pairs:
            ann, dep = arg.annotation, default
            if isinstance(ann, ast.Subscript) and _type_name(ann.value) == "Annotated" and isinstance(ann.slice, ast.Tuple) and len(ann.slice.elts) > 1:
                ann, dep = ann.slice.elts[0], ann.slice.elts[1]
            elif default is None:
                continue
            if isinstance(dep, ast.Call) and _type_name(dep.func) == "Depends" and dep.args:
                yield _type_name(dep.args[0]), (_type_name(ann) if ann is not None else None), ast.unparse(arg)


def dependency_types(source: Path) -> dict[str, set[str]]:
    """What each injected helper gives, as the project itself declares it (current_user: User = Depends(get_current_user))."""
    out: dict[str, set[str]] = {}
    for f in source.rglob("*.py"):
        if any(part.startswith(".") or part in ("node_modules", "venv", ".venv", "tests", "test") for part in f.relative_to(source).parts):
            continue
        try:
            tree = ast.parse(f.read_text(errors="replace"))
        except (SyntaxError, OSError, ValueError):
            continue
        for helper, typ, _ in _depends_params(tree):
            if typ:
                out.setdefault(helper, set()).add(typ)
    return out


def wrong_dependency_types(fixed: str, original: str, types: dict[str, set[str]]) -> list[str]:
    """Parameters the fix adds with a type the project never gives for that helper (a User declared as dict)."""
    bad = []
    for helper, typ, text in _depends_params(ast.parse(fixed)):
        if typ and helper in types and typ not in types[helper] and text not in original:
            bad.append(f"Depends({helper}) declared as {typ}; the project declares it as {', '.join(sorted(types[helper]))}")
    return sorted(set(bad))


def undefined_names(fixed: str, original: str) -> list[str]:
    """Names the fix reads that nothing in the file defines or imports (a NameError when the app loads or runs)."""
    import builtins
    tree = ast.parse(fixed)
    bound = set(dir(builtins))
    for n in ast.walk(tree):
        if isinstance(n, ast.ImportFrom) and any(a.name == "*" for a in n.names):
            return []
        if isinstance(n, (ast.Import, ast.ImportFrom)):
            bound |= {(a.asname or a.name).split(".")[0] for a in n.names}
        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            bound.add(n.name)
        elif isinstance(n, ast.arg):
            bound.add(n.arg)
        elif isinstance(n, ast.Name) and not isinstance(n.ctx, ast.Load):
            bound.add(n.id)
        elif isinstance(n, ast.ExceptHandler) and n.name:
            bound.add(n.name)
        elif isinstance(n, (ast.MatchAs, ast.MatchStar)) and n.name:
            bound.add(n.name)
        elif isinstance(n, ast.MatchMapping) and n.rest:
            bound.add(n.rest)
        elif isinstance(n, (ast.Global, ast.Nonlocal)):
            bound |= set(n.names)
    try:
        before = {n.id for n in ast.walk(ast.parse(original)) if isinstance(n, ast.Name)}
    except SyntaxError:
        before = set()
    return sorted({n.id for n in ast.walk(tree) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)} - bound - before)


def privileged_note(source: Path, check: dict | None) -> str:
    """When the test expects the privileged account to keep this operation: which account and role that is, read from
    the app's own start-up code (never its password)."""
    if not check or (check.get("expect") or {}).get("admin") != "allow":
        return ""
    from .envbuild import hardcoded_credentials
    acct = next((a for a in hardcoded_credentials(source) if a["privileged"]), None)
    if not acct:
        return ""
    return (f"In the test, the caller that must still succeed ('admin') is the application's own privileged account "
            f"'{acct['username']}' with role {acct['role']} (created at {acct['file']}:{acct['line']}). It must keep this ability.")


def _own_returns(fn: ast.AST) -> list[ast.Return]:
    out, stack = [], list(fn.body)
    while stack:
        n = stack.pop()
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue  # a nested function's return is not this one's
        if isinstance(n, ast.Return):
            out.append(n)
        stack.extend(ast.iter_child_nodes(n))
    return out


def _return_kind(fn) -> str | None:
    """What a function gives back, from the code alone: its annotation, or what every return statement returns
    (a constant True/False -> bool, an annotated parameter -> its type). None when the code does not settle it."""
    if fn.returns is not None:
        return _type_name(fn.returns)
    rets = _own_returns(fn)
    if not rets:
        return None
    params = {a.arg: a.annotation for a in fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs}
    kinds = set()
    for r in rets:
        v = r.value
        if isinstance(v, ast.Constant) and isinstance(v.value, bool):
            kinds.add("bool")
        elif v is None or (isinstance(v, ast.Constant) and v.value is None):
            kinds.add("None")
        elif isinstance(v, ast.Name) and params.get(v.id) is not None:
            kinds.add(_type_name(params[v.id]))
        else:
            return None
    return kinds.pop() if len(kinds) == 1 else None


def dependency_returns(source: Path) -> dict[str, str]:
    """{callable name: what it returns} for the project's classes with __call__ (dependencies used as Depends(C(...)))
    and its top-level functions, where the code settles it."""
    out: dict[str, str] = {}
    for f in source.rglob("*.py"):
        if any(part in SKIP_DIRS or part.startswith(".") for part in f.relative_to(source).parts):
            continue
        try:
            tree = ast.parse(f.read_text(errors="replace"))
        except (SyntaxError, OSError, ValueError):
            continue
        for n in tree.body:
            fn = next((m for m in n.body if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef)) and m.name == "__call__"), None) \
                if isinstance(n, ast.ClassDef) else n if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) else None
            kind = _return_kind(fn) if fn is not None else None
            if kind:
                out[n.name] = kind
    return out


NOT_AN_OBJECT = ("bool", "None", "int", "str", "float")


def misused_dependencies(fixed: str, original: str, returns: dict[str, str]) -> list[str]:
    """Uses the fix adds of an injected value as an object (x.attr, x[...]) when the dependency gives a bool or None."""
    bad = []
    for fn in ast.walk(ast.parse(fixed)):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        a = fn.args
        pos = a.posonlyargs + a.args
        pairs = list(zip(pos[len(pos) - len(a.defaults):], a.defaults)) + [(k, d) for k, d in zip(a.kwonlyargs, a.kw_defaults) if d is not None]
        for arg in pos + a.kwonlyargs:
            ann = arg.annotation
            if isinstance(ann, ast.Subscript) and _type_name(ann.value) == "Annotated" and isinstance(ann.slice, ast.Tuple) and len(ann.slice.elts) > 1:
                pairs.append((arg, ann.slice.elts[1]))
        for arg, dep in pairs:
            if not (isinstance(dep, ast.Call) and _type_name(dep.func) == "Depends" and dep.args):
                continue
            target = dep.args[0]
            name = _type_name(target.func) if isinstance(target, ast.Call) else _type_name(target)
            kind = returns.get(name)
            if kind not in NOT_AN_OBJECT:
                continue
            shown = f"Depends({name}(...))" if isinstance(target, ast.Call) else f"Depends({name})"
            for n in ast.walk(fn):
                if isinstance(n, (ast.Attribute, ast.Subscript)) and isinstance(n.value, ast.Name) and n.value.id == arg.arg:
                    use = ast.unparse(n)
                    if use not in original:
                        bad.append(f"{arg.arg} comes from {shown}, which returns a {kind}, not an object: {use} fails")
    return sorted(set(bad))


def _status_tuples(code: str) -> set[str]:
    out = set()
    for n in ast.walk(ast.parse(code)):
        if isinstance(n, ast.Return) and isinstance(n.value, ast.Tuple) and len(n.value.elts) == 2:
            last = n.value.elts[1]
            if (isinstance(last, ast.Constant) and isinstance(last.value, int) and 400 <= last.value < 600) or \
                    (isinstance(last, ast.Attribute) and last.attr.startswith("HTTP_")):
                out.add(ast.unparse(n))
    return out


def code_context(source: Path, file: Path, focus: str | None = None) -> list[str]:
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
                elif focus is None or re.search(rf"\b{re.escape(alias.asname or alias.name)}\b", focus):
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
    out = out[:80] if focus is None else out[:40]
    out += [f"Depends({h}) gives {' or '.join(sorted(t))} (as the project declares it)" for h, t in sorted(dependency_types(source).items())][:10]
    text = focus if focus is not None else file.read_text(errors="replace")
    out += [f"{n}{'(...)' if n[:1].isupper() else ''} returns {k} (read from its code)" for n, k in sorted(dependency_returns(source).items())
            if re.search(rf"\b{re.escape(n)}\b", text)][:10]
    return out


def tracebacks(log: str, rel: str, limit: int = 14) -> list[str]:
    """The last stack trace in the isolated copy's application log that passes through the given file."""
    blocks = re.split(r"(?=^Traceback \(most recent call last\):)", log, flags=re.M)
    for b in reversed(blocks):
        if b.startswith("Traceback") and ("/" + rel) in b:
            lines = [ln for ln in b.splitlines() if ln.strip()]
            end = next((i for i, ln in enumerate(lines) if re.match(r"^[A-Za-z_.]*(Error|Exception)\b", ln)), len(lines) - 1)
            keep, frame_ok = [], False
            for ln in lines[1:end]:  # each frame is a "File ..." line and its code line: kept or dropped together
                if ln.lstrip().startswith("File "):
                    frame_ok = "/site-packages/" not in ln and "/lib/python" not in ln
                    if frame_ok:
                        keep.append(ln)
                elif frame_ok:
                    keep.append(ln)
            keep.append(lines[end])
            return [ln[:200] for ln in keep][-limit:]
    return []


def feedback_for(proof: dict, log: str, rel: str, previous: str) -> str:
    """What the isolated copy measured about a previous fix, for the next attempt."""
    parts = ["A previous fix was applied to an isolated copy and the same tests were run again. It did not pass:"]
    parts += [f"- {x}" for x in proof.get("failed", [])[:8]]
    tb = tracebacks(log, rel)
    if tb:
        parts += ["The application log of that copy shows:", *tb]
    if previous:
        parts += ["The previous fix was:", "```diff", previous[:4000], "```"]
    parts.append("Write a fix that blocks the attack AND keeps the legitimate uses working, without server errors.")
    return "\n".join(parts)


def prompt(rel: str, code: str, line: int, what: str, context: list[str] | None = None, feedback: str = "") -> str:
    ctx = ("\nNames that exist in this code base (collected from the code; use only these, or names already in the file):\n"
           + "\n".join(f"- {c}" for c in context) + "\n") if context else ""
    return (f"You fix one authorization vulnerability in a Python web API. An isolated runtime test proved it.\n\n"
            f"Finding: {what}\nFile: {rel} (the handler starts near line {line})\n\n```python\n{code}\n```\n{ctx}\n"
            + (f"{feedback}\n\n" if feedback else "") +
            "Rules: change only this file; use only names already imported or defined in it (or standard FastAPI/Flask features); "
            "keep everything unrelated unchanged; do not remove the route; keep every legitimate use the code and its comments "
            "describe (for example which roles may still do this) working - refusing everyone is not a fix. A caller who may "
            "not do this must change nothing: neither the record the request names nor the caller's own record.\n"
            "Answer with ONLY the complete corrected file in one ```python block, nothing else.\n/no_think")


def prompt_function(rel: str, imports: str, handler: str, name: str, line: int, what: str, context: list[str] | None = None,
                    feedback: str = "") -> str:
    """Only the handler and what it can use: fewer tokens in, and only one function out."""
    ctx = ("\nNames that exist in this code base (collected from the code; use only these, or names already imported):\n"
           + "\n".join(f"- {c}" for c in context) + "\n") if context else ""
    return (f"You fix one authorization vulnerability in a Python web API. An isolated runtime test proved it.\n\n"
            f"Finding: {what}\nFile: {rel}, function {name} (line {line}).\n\nThe file's imports:\n```python\n{imports}\n```\n\n"
            f"The handler:\n```python\n{handler}```\n{ctx}\n"
            + (f"{feedback}\n\n" if feedback else "") +
            "Rules: change only this function; use only names already imported or defined (or standard FastAPI/Flask features); "
            "use an injected value only as what its dependency returns; keep its decorators, name and parameters; keep every "
            "legitimate use the code and its comments describe (for example which roles may still do this) working - refusing "
            "everyone is not a fix. A caller who may not do this must change nothing: neither the record the request names nor "
            "the caller's own record.\n"
            f"Answer with ONLY the corrected function {name} in one ```python block (new import lines, if any, first), nothing else.\n/no_think")


def ask(host: str, model: str, text: str, timeout: float = 1800) -> str:
    user, _, h = host.partition("@")
    req = json.dumps({"model": model, "prompt": text, "stream": False, "options": {"num_gpu": 0, "temperature": 0, "num_ctx": 8192, "num_predict": 1536}})
    for _ in range(2):  # one reconnect: a dropped connection is the machine, not the answer
        p = subprocess.run([*ssh_command(user, h), "curl -s -m 1780 http://127.0.0.1:11434/api/generate -d @-"], input=req,
                           capture_output=True, text=True, timeout=timeout)
        if p.returncode not in (255, 7, 52, 56):  # retry only a dropped connection, never a slow answer (28)
            break
    if p.returncode != 0:
        raise RuntimeError(f"the local model could not be reached (exit {p.returncode}{', curl timed out' if p.returncode == 28 else ''})")
    try:
        d = json.loads(p.stdout)
    except ValueError:
        raise RuntimeError("the local model returned no answer") from None
    # measured by the model server itself, kept with the attempt (tokens in and out, time spent)
    LAST_STATS.clear()
    LAST_STATS.update({"tokens_in": d.get("prompt_eval_count"), "tokens_out": d.get("eval_count"),
                       "model_seconds": round((d.get("total_duration") or 0) / 1e9, 1), "truncated": d.get("done_reason") == "length"})
    return d.get("response", "")


LAST_STATS: dict = {}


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
    if re.search(r"^\s*(from|import) fastapi", original, re.M) and _status_tuples(fixed) - _status_tuples(original):
        return None  # FastAPI sends (body, 403) as a 200 list: the refusal would not be one
    changed = [ln for ln in difflib.unified_diff(original.splitlines(), fixed.splitlines(), lineterm="", n=0) if ln[:1] in "+-" and ln[:3] not in ("+++", "---")]
    if not changed or len(changed) > MAX_CHANGED_LINES:
        return None
    return fixed


PROMPT_VERSION = "fixgen-2026-12-01.2"  # the rules and prompt an evaluation ran with; changed only as a new version


def propose_each(source: Path, result: dict, plan: dict, host: str, model: str = DEFAULT_MODEL, log=print,
                 feedback: dict | None = None, keep: dict | None = None) -> tuple[dict[str, str], list[dict]]:
    """One patch per exploited finding, each made from the original code (never on top of another fix), so each can
    be proven on its own isolated copy. keep: {finding id: its earlier patch} for fixes already proven."""
    checks = {c["id"]: c for c in plan.get("checks", [])}
    patches: dict[str, str] = {}
    record = []
    members = class_members(source)
    dep_types = dependency_types(source)
    dep_returns = dependency_returns(source)
    for f in result.get("results", []):
        if f.get("verdict") == "succeeded":
            # a refused caller's request succeeded, but no unauthorized effect was observed: a working API is never
            # "fixed" on a status code; the effect must first be measured (then it is "exploited", or no fix is needed)
            record.append({"id": f["id"], "status": "needs evidence", "prompt_version": PROMPT_VERSION,
                           "reason": "the request succeeded but no unauthorized effect was observed; verify the effect before fixing"})
            continue
        if f.get("verdict") != "exploited":
            continue
        if f["id"] in (keep or {}):
            patches[f["id"]] = keep[f["id"]]
            record.append({"id": f["id"], "status": "kept", "reason": "its earlier fix was proven in the isolated copy", "prompt_version": PROMPT_VERSION})
            continue
        stages, t_stage = {}, time.time()
        where = locate(source, f["method"], f["path"])
        stages["locate"] = {"ok": bool(where), "seconds": round(time.time() - t_stage, 2)}
        if not where:
            record.append({"id": f["id"], "status": "not located", "reason": "the route handler was not found in the code",
                           "prompt_version": PROMPT_VERSION, "stages": stages})
            continue
        path, line = where
        rel = str(path.relative_to(source))
        current = path.read_text(errors="replace")
        if len(current) > MAX_FILE:
            record.append({"id": f["id"], "status": "skipped", "reason": "file too large", "prompt_version": PROMPT_VERSION})
            continue
        route_line = current.splitlines()[line - 1]
        what = " ".join(x for x in (describe(f, checks.get(f["id"])), privileged_note(source, checks.get(f["id"]))) if x)
        t_stage = time.time()
        span = handler_span(current, line)
        if span:  # only the handler goes to the model and only the handler comes back (spliced into the file)
            top = ast.parse(current).body
            imports = "\n".join(ast.get_source_segment(current, n) or "" for n in top if isinstance(n, (ast.Import, ast.ImportFrom)))
            handler = handler_source(current, span)
            text = prompt_function(rel, imports, handler, span[2], line, what, code_context(source, path, handler), (feedback or {}).get(f["id"], ""))
        else:
            text = prompt(rel, current, line, what, code_context(source, path), (feedback or {}).get(f["id"], ""))
        stages["understand"] = {"ok": True, "seconds": round(time.time() - t_stage, 2), "handler_only": bool(span)}
        fixed, why, infra, attempts = None, "the answer did not pass the checks (one file, compiles, route kept, small)", False, 0
        tries: list[dict] = []
        t0 = time.time()
        for attempt in range(2):  # one retry, told what was wrong
            log(f"asking the local model about {f['method']} {f['path']} ({rel}:{line}), attempt {attempt + 1}")
            t_gen = time.time()
            try:
                answer = ask(host, model, text)
            except (RuntimeError, subprocess.TimeoutExpired) as e:
                why, infra = str(e), True  # the machine, not the answer: reported apart (still a fix not produced)
                tries.append({"generate_seconds": round(time.time() - t_gen, 1), "error": "model unavailable"})
                break
            tries.append({"generate_seconds": round(time.time() - t_gen, 1), **LAST_STATS})
            t_static = time.time()
            if span:
                whole = splice(current, answer, span)
                fixed = accept(current, f"```python\n{whole}```", route_line) if whole else None
            else:
                fixed = accept(current, answer, route_line)
            unknown = unknown_members(fixed, current, members) if fixed else []
            mistyped = wrong_dependency_types(fixed, current, dep_types) if fixed else []
            mistyped += misused_dependencies(fixed, current, dep_returns) if fixed else []
            mistyped += [f"{n} is used but never imported or defined" for n in (undefined_names(fixed, current) if fixed else [])]
            attempts = attempt + 1
            tries[-1].update({"static_ok": bool(fixed and not unknown and not mistyped), "static_seconds": round(time.time() - t_static, 2),
                              "static_reason": None if fixed and not unknown and not mistyped else
                              ("not a valid single-function change" if not fixed else "; ".join(unknown + mistyped)[:300])})
            if fixed and not unknown and not mistyped:
                break
            if mistyped:
                why = f"the answer would fail when it runs: {'; '.join(mistyped)}"
                text = text.replace("\n/no_think", f"\nA previous answer was wrong: {'; '.join(mistyped)}. Import what you use and use injected values as what their dependencies return.\n/no_think")
            if unknown:
                why = f"the answer uses names the code does not define: {', '.join(unknown)}"
                hint = "; ".join(f"{u.split('.')[0]} defines: {', '.join(sorted(members[u.split('.')[0]]))}" for u in unknown)
                text = text.replace("\n/no_think", f"\nA previous answer used {', '.join(unknown)}, which do not exist ({hint}). Use only existing names.\n/no_think")
            fixed = None
        seconds = round(time.time() - t0)
        stages["generate"] = {"ok": any("tokens_out" in t for t in tries), "attempts": tries}
        stages["static"] = {"ok": bool(fixed)}
        if not fixed:
            record.append({"id": f["id"], "status": "unavailable" if infra else "rejected", "reason": why, "file": rel, "line": line,
                           "seconds": seconds, "prompt_version": PROMPT_VERSION, "stages": stages})
            continue
        patches[f["id"]] = "".join(difflib.unified_diff(current.splitlines(True), fixed.splitlines(True), f"a/{rel}", f"b/{rel}"))
        record.append({"id": f["id"], "status": "proposed", "file": rel, "line": line, "model": model, "attempts": attempts,
                       "seconds": seconds, "prompt_version": PROMPT_VERSION, "stages": stages})
    return patches, record


def combine(source: Path, patches: dict[str, str]) -> tuple[str, list[str]]:
    """The proven fixes together, as one diff against the original (applied to a temporary copy of the files they
    touch; the original is never written). A patch that no longer applies on top of the others is reported, never forced."""
    import shutil
    import tempfile
    rels = sorted({r for p in patches.values() for r in re.findall(r"^\+\+\+ b/(\S+)$", p, re.M)})
    if any(".." in r or r.startswith("/") for r in rels):
        raise ValueError("a patch names a path outside the project")
    conflicts = []
    with tempfile.TemporaryDirectory() as tmp:
        for r in rels:
            (Path(tmp) / r).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source / r, Path(tmp) / r)
        for pid in sorted(patches):
            dry = subprocess.run(["patch", "-p1", "-d", tmp, "--batch", "--forward", "--dry-run", "--silent"],
                                 input=patches[pid], text=True, capture_output=True)
            if dry.returncode != 0:
                conflicts.append(pid)
                continue
            subprocess.run(["patch", "-p1", "-d", tmp, "--batch", "--forward", "--silent"], input=patches[pid], text=True,
                           capture_output=True, check=True)
        diff = "".join("".join(difflib.unified_diff((source / r).read_text(errors="replace").splitlines(True),
                                                    (Path(tmp) / r).read_text(errors="replace").splitlines(True), f"a/{r}", f"b/{r}"))
                       for r in rels)
    return diff, conflicts


def propose(source: Path, result: dict, plan: dict, host: str, model: str = DEFAULT_MODEL, log=print,
            feedback: dict | None = None, keep: dict | None = None) -> tuple[str, list[dict]]:
    """All of one run's fixes as one diff (each made from the original code; see propose_each)."""
    patches, record = propose_each(source, result, plan, host, model, log, feedback, keep)
    diff, conflicts = combine(source, patches)
    for r in record:
        if r["id"] in conflicts:
            r["combined"] = False
    return diff, record


def _safe_id(fid: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9_.{}-]{1,120}", fid):
        raise ValueError(f"unexpected finding id: {fid!r}")
    return fid.replace("{", "").replace("}", "")


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--source", required=True, help="the project folder the run verified (read only)")
    ap.add_argument("--result", help="runtime result JSON (vulnix.runtime_a2b.v1)")
    ap.add_argument("--plan", help="the plan JSON of that run")
    ap.add_argument("--host", help="registered managed machine running Ollama, user@host")
    ap.add_argument("--model", default=DEFAULT_MODEL)
    ap.add_argument("--out", required=True, help="the combined diff; each finding's own patch goes to <out>.d/<finding>.patch")
    ap.add_argument("--previous", help="folder of an earlier attempt's per-finding patches (<finding>.patch)")
    ap.add_argument("--proof", help="their proof results (JSON with 'proofs'): proven ones are kept, failed ones regenerated with the evidence")
    ap.add_argument("--app-log", help="the isolated copy's application log (stack traces)")
    ap.add_argument("--combine", nargs="+", metavar="PATCH", help="instead of generating: combine these proven per-finding patches")
    a = ap.parse_args(argv)
    source = Path(a.source).expanduser().resolve()
    if a.combine:
        diff, conflicts = combine(source, {Path(p).stem: Path(p).read_text() for p in a.combine})
        Path(a.out).write_text(diff)
        print(json.dumps({"combined": sorted(Path(p).stem for p in a.combine if Path(p).stem not in conflicts), "conflicts": conflicts}))
        return
    if not (a.result and a.plan and a.host):
        ap.error("--result, --plan and --host are needed to generate fixes")
    with open(a.result, encoding="utf-8") as f:
        result = json.load(f)
    with open(a.plan, encoding="utf-8") as f:
        plan = json.load(f)
    result = result.get("result", result)
    feedback, keep = None, None
    if a.proof:
        prev = Path(a.previous) if a.previous else None
        logtext = Path(a.app_log).read_text(errors="replace") if a.app_log else ""
        feedback, keep = {}, {}
        for p in json.loads(Path(a.proof).read_text()).get("proofs", []):
            own = prev / f"{_safe_id(p['id'])}.patch" if prev else None
            text = own.read_text() if own and own.exists() else ""
            if p.get("outcome") == "proven" and text:
                keep[p["id"]] = text  # a proven fix is kept exactly as it was measured, not regenerated
                continue
            f = next((x for x in result.get("results", []) if x["id"] == p["id"]), None)
            where = locate(source, f["method"], f["path"]) if f else None
            rel = str(where[0].relative_to(source)) if where else ""
            feedback[p["id"]] = feedback_for(p, logtext, rel, text)
    patches, record = propose_each(source, result, plan, a.host, a.model, log=lambda m: print(m, file=sys.stderr), feedback=feedback, keep=keep)
    out = Path(a.out)
    folder = out.with_name(out.name + ".d")
    folder.mkdir(exist_ok=True)
    for old in folder.glob("*.patch"):
        old.unlink()
    for fid, text in patches.items():
        (folder / f"{_safe_id(fid)}.patch").write_text(text)
    diff, conflicts = combine(source, patches)
    out.write_text(diff)
    out.with_suffix(".json").write_text(json.dumps({"model": a.model, "prompt_version": PROMPT_VERSION, "findings": record,
                                                     "conflicts": conflicts}, ensure_ascii=False, indent=1))
    print(json.dumps({"patches": sorted(patches), "conflicts": conflicts, "findings": record}, ensure_ascii=False))


if __name__ == "__main__":
    main()
