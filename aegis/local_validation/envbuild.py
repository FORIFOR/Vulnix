"""Build an isolated verification environment for an application folder, without app-specific scripts.

1. Detect (static, nothing is run): framework and entry point (FastAPI, Flask/connexion), dependencies
   (requirements.txt or pyproject.toml), Python version, database (PostgreSQL or SQLite), the settings the app
   requires (pydantic BaseSettings fields without a default) and its migrations (alembic / scripts/prestart.sh).
2. Fetch (network allowed): a disposable Lima VM with no host folders and no port forwarding; system packages,
   the interpreter and the dependencies from their official sources; the code copied in without secrets.
3. Isolate and prepare (outbound blocked first): `vmprep prepare` inside the VM starts the database and the app with
   synthetic settings and generates the plan, test accounts and synthetic records (autoplan).
4. Register the environment for the screen (operator registry, 0600).

Usage:
    python3 -m aegis.local_validation.envbuild --source ~/code/app --prefix app/ --vm vulnix-env-app --slot app \
        --registry runtime-envs.json --id app --title "app (isolated)" [--set NAME=VALUE ...]
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import re
import secrets
import shlex
import subprocess
import sys
import time
import tomllib
import warnings
from pathlib import Path

from .control import DOCKER_VM, ssh_command, vm_command

SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "env", "__pycache__", "dist", "build", ".mypy_cache", ".pytest_cache", "tests", "test"}
SECRET_GLOBS = (".env*", "*.key", "*.pem", "*credential*", "*api-key*")
SAFE_NAME = re.compile(r"^[A-Za-z0-9_-]{1,40}$")
# folder names come from the code being verified (untrusted): only plain path characters ever reach a shell
SAFE_REL = re.compile(r"^(?:[A-Za-z0-9_][A-Za-z0-9_.-]{0,60}(?:/[A-Za-z0-9_][A-Za-z0-9_.-]{0,60}){0,8})?$")
SAFE_PREFIX = re.compile(r"^[\w.-]+(?:/[\w.-]+)*/$")
# a dependency is a package from the index, never a path or option that would build the app's own code with network
REQUIREMENT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*(\[[A-Za-z0-9_,.\s-]*\])?\s*((==|>=|<=|~=|!=|<|>)[^;#\s@]*(\s*,\s*(==|>=|<=|~=|!=|<|>)[^;#\s@]*)*)?\s*(;[^#@]*)?$")
HERE = Path(__file__).resolve().parent


class BuildError(RuntimeError):
    pass


# --- detection -------------------------------------------------------------------------------------------------------

def _py_files(root: Path):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        for f in filenames:
            if f.endswith(".py"):
                yield Path(dirpath) / f


def _project_root(entry: Path, top: Path) -> Path:
    d = entry.parent
    while True:
        if any((d / n).exists() for n in ("pyproject.toml", "requirements.txt", "setup.py")):
            return d
        if d == top or top not in d.parents:
            return top
        d = d.parent


def _module(path: Path, root: Path) -> str:
    rel = path.relative_to(root).with_suffix("")
    return ".".join(rel.parts)


def _settings(root: Path) -> list[dict]:
    """Fields of pydantic BaseSettings classes that have no default: the app refuses to start without them."""
    out = []
    for f in _py_files(root):
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                tree = ast.parse(f.read_text(errors="replace"))
        except SyntaxError:
            continue
        for cls in (n for n in ast.walk(tree) if isinstance(n, ast.ClassDef)):
            if not any("BaseSettings" in ast.unparse(b) for b in cls.bases):
                continue
            for st in cls.body:
                if isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name) and st.value is None:
                    out.append({"name": st.target.id, "type": ast.unparse(st.annotation)})
    return out


def role_enums(root: Path) -> dict:
    """Static analysis for the plan: the values of role-like enumerations in the code (class UserRole(Enum): ...),
    keyed by "role", for APIs whose description leaves a role field as free text."""
    out: dict[str, list[str]] = {}
    for f in sorted(_py_files(root)):  # sorted: the same plan on every machine
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                tree = ast.parse(f.read_text(errors="replace"))
        except SyntaxError:
            continue
        for cls in (n for n in ast.walk(tree) if isinstance(n, ast.ClassDef)):
            if not re.search(r"role|permission|level", cls.name, re.I) or not any("Enum" in ast.unparse(b) for b in cls.bases):
                continue
            vals = [st.value.value for st in cls.body if isinstance(st, ast.Assign) and isinstance(st.value, ast.Constant)
                    and isinstance(st.value.value, str) and re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", st.value.value)]
            if vals:
                out.setdefault("role", [])
                out["role"] += [v for v in vals if v not in out["role"]][:20]
    return out


PRIVILEGED = re.compile(r"admin|super|owner|root|staff|employee|manager|moderator|operator", re.I)


def _literal_accounts(root: Path):
    for f in sorted(_py_files(root)):
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                tree = ast.parse(f.read_text(errors="replace"))
        except SyntaxError:
            continue
        for c in (n for n in ast.walk(tree) if isinstance(n, ast.Call)):
            kw = {k.arg: k.value for k in c.keywords if k.arg}
            user, pw = kw.get("username") or kw.get("email"), kw.get("password")
            if not (isinstance(user, ast.Constant) and isinstance(user.value, str) and isinstance(pw, ast.Constant) and isinstance(pw.value, str)):
                continue
            if not re.fullmatch(r"[A-Za-z0-9_.@+-]{1,64}", user.value) or not 1 <= len(pw.value) <= 128:
                continue
            role = kw.get("role") or kw.get("is_admin") or kw.get("is_superuser")
            privileged = (isinstance(role, ast.Constant) and role.value is True) or (role is not None and PRIVILEGED.search(ast.unparse(role)) is not None)
            yield {"username": user.value, "role": ast.unparse(role) if role is not None else None, "privileged": privileged,
                   "file": str(f.relative_to(root)), "line": c.lineno}, pw.value


def hardcoded_credentials(root: Path) -> list[dict]:
    """Static finding: accounts the code creates with a password written in the source (user, role, place; the
    password itself is never reported)."""
    return [info for info, _ in _literal_accounts(root)]


def test_admin_from_code(root: Path) -> dict | None:
    """Preparing the isolated copy's administrator test account (a separate step from the finding above): a privileged
    account the app's own start-up data creates with a literal password. In the isolated copy it is synthetic; a random
    password is never guessed."""
    for info, pw in _literal_accounts(root):
        if info["privileged"]:
            return {"username": info["username"], "password": pw, "from": f"{info['file']}:{info['line']}"}
    return None


def detect(source: str) -> dict:
    top = Path(source).expanduser().resolve()
    found = []
    for f in _py_files(top):
        text = f.read_text(errors="replace")
        for m in re.finditer(r"^(\w+)\s*(?::\s*\w+\s*)?=\s*FastAPI\(", text, re.M):
            found.append(("fastapi", f, m.group(1)))
        if re.search(r"""if\s+__name__\s*==\s*['"]__main__['"]""", text) and re.search(r"\b(flask|connexion)\b", text + "".join(
                p.read_text(errors="replace")[:4000] for p in f.parent.glob("*.py"))):
            m = re.search(r"^\s*(\w+)\.run\(", text, re.M)
            if m:
                found.append(("flask", f, m.group(1)))
    found = [(k, f, v, _project_root(f, top)) for k, f, v in found]
    # the entry the project itself starts (Dockerfile, Procfile, compose: "uvicorn app.main:app"), else the shallowest
    # one that is not an old copy or a debug script
    launch = " ".join(p.read_text(errors="replace")[:20000] for pat in ("Dockerfile*", "Procfile", "*.toml", "*.yaml", "*.yml", "Makefile")
                      for p in top.glob(pat) if p.is_file())
    named = set(re.findall(r"(?:uvicorn|gunicorn|hypercorn|flask\s+--app|FLASK_APP=)\S*\s+(?:[^\s:]+\s+)*?([\w.]+:\w+)", launch))
    # an app built by a factory ("app = create_app()"): the module the launcher names, found in the folder it runs from
    uses = "fastapi" if any(re.search(r"^\s*(?:from fastapi\b|import fastapi\b)", f.read_text(errors="replace"), re.M) for f in _py_files(top)) else "flask"
    for ref in sorted(named):
        mod, var = ref.split(":")
        for f in _py_files(top):
            if f.with_suffix("").as_posix().endswith("/" + mod.replace(".", "/")) and \
                    re.search(rf"^{re.escape(var)}\s*(?::[^=]+)?=", f.read_text(errors="replace"), re.M):
                cwd = Path(*f.parts[:len(f.parts) - len(mod.split("."))])
                if top == cwd or top in cwd.parents:
                    found.append((uses, f, var, cwd))
    if not found:
        raise BuildError("対応するフレームワーク（FastAPI・Flask）の起動箇所が見つかりません")

    def rank(x):
        mod = f"{_module(x[1], x[3])}:{x[2]}"
        return (mod not in named, x[0] != "fastapi", bool(re.search(r"old|legacy|backup|debug|test|example", x[1].name, re.I)), len(x[1].parts))
    kind, entry, var, root = sorted(found, key=rank)[0]
    deps_root = _project_root(entry, top)  # where the dependencies are declared (may be above the folder it runs from)
    deps, requires = [], None
    if (deps_root / "pyproject.toml").exists():
        doc = tomllib.loads((deps_root / "pyproject.toml").read_text())
        meta = doc.get("project", {})
        deps, requires = list(meta.get("dependencies", [])), meta.get("requires-python")
        poetry = ((doc.get("tool") or {}).get("poetry") or {}).get("dependencies") or {}
        if not deps and poetry:
            # Poetry: the versions its lock file pinned
            # Poetry: every package its lock file pinned for the main group (indirect ones too: an unpinned indirect
            # dependency is how an old app breaks), never Windows- or macOS-only ones
            locked, lock = {}, []
            if (deps_root / "poetry.lock").exists():
                lock = tomllib.loads((deps_root / "poetry.lock").read_text()).get("package", [])
                for pkg in lock:
                    locked[str(pkg.get("name", "")).lower().replace("_", "-")] = pkg.get("version")
            skipped = []
            for name, spec in poetry.items():
                if name.lower() == "python":
                    requires = spec if isinstance(spec, str) else (spec or {}).get("version")
                    continue
                if isinstance(spec, dict) and set(spec) & {"git", "path", "url", "source", "file"}:
                    skipped.append(name)  # never fetched by name from the public index (dependency confusion)
                    continue
                extras = spec.get("extras") if isinstance(spec, dict) else None
                v = locked.get(name.lower().replace("_", "-"))
                deps.append(f"{name}{'[' + ','.join(extras) + ']' if extras else ''}{'==' + v if v else ''}")
            direct = {d.split("[")[0].split("=")[0].lower().replace("_", "-") for d in deps}
            for pkg in lock:
                n, v = str(pkg.get("name", "")).lower().replace("_", "-"), pkg.get("version")
                main = "main" in (pkg.get("groups") or []) or pkg.get("category") == "main" or ("groups" not in pkg and "category" not in pkg)
                if pkg.get("source"):
                    skipped.append(n)
                    continue
                if n and v and n not in direct and main and not re.search(r"win32|darwin|cygwin", str(pkg.get("markers", ""))):
                    deps.append(f"{n}=={v}")
            skipped_names = {x.lower().replace("_", "-") for x in skipped}
            deps = [d for d in deps if d.split("[")[0].split("=")[0].lower().replace("_", "-") not in skipped_names]
    requirements = (deps_root / "requirements.txt").exists()
    if not deps and not requirements:
        raise BuildError("依存関係の定義（requirements.txt・pyproject.toml）が見つかりません")
    code = "\n".join(p.read_text(errors="replace") for p in _py_files(root))
    db = "postgres" if re.search(r"PostgresDsn|postgresql|psycopg", code) else "sqlite" if re.search(r"sqlite", code, re.I) else "none"
    if re.search(r"^\s*(?:import firebase_admin|from firebase_admin\b|from google\.cloud import firestore|import google\.cloud\.firestore)", code, re.M):
        db = "firebase"  # Firestore and Firebase Auth: their official local emulators, never the real project
    if re.search(r"\bpymongo\b|\bmotor\b|MongoClient", code):
        db = "unsupported:mongodb"
    minor = None
    if requires:
        m = re.search(r"(?:>=|\^|~|==)\s*3\.(\d+)", requires)
        minor = int(m.group(1)) if m else None
    frontend = sorted(str(p.parent.relative_to(top)) for p in top.rglob("package.json") if "node_modules" not in p.parts)[:5]
    return {"framework": kind, "root": str(root.relative_to(top)) if root != top else "", "entry": f"{_module(entry, root)}:{var}",
            "deps_root": str(deps_root.relative_to(top)) if deps_root != top else "", "enums": role_enums(root), "hardcoded_credentials": hardcoded_credentials(root),
            "requirements": requirements, "dependencies": deps, "python_minor": minor, "database": db,
            "settings": _settings(root), "env_names": sorted(set(re.findall(r"os\.(?:environ\.get|getenv)\(\s*['\"]([A-Z][A-Z0-9_]{1,60})['\"]", code))
                                                             | set(re.findall(r"os\.environ\[\s*['\"]([A-Z][A-Z0-9_]{1,60})['\"]\s*\]", code))),
            "rules": next((str(p.relative_to(root)) for p in (root / "firestore.rules", top / "firestore.rules") if p.exists() and root in (p.parent, *p.parents)), None),
            "alembic": (root / "alembic.ini").exists(), "prestart": (root / "scripts" / "prestart.sh").exists(),
            "frontend": frontend}


FIREBASE_PROJECT = "demo-vulnix"  # demo-*: the emulators never reach a real project under this id
FIREBASE_ADMIN_UID = "vulnix-admin"
STORAGE_STUB_PORT = 9023  # stub_storage: answers at once, holds nothing


def emulator_settings(env_names: list[str]) -> dict:
    """Settings for an app on Firestore / Firebase Auth: the official emulators on loopback, a demo project, the
    synthetic administrator, synthetic signing secrets. Values for external services stay unset (outbound is blocked)."""
    env = {"FIRESTORE_EMULATOR_HOST": "127.0.0.1:8080", "FIREBASE_AUTH_EMULATOR_HOST": "127.0.0.1:9099",
           "GOOGLE_CLOUD_PROJECT": FIREBASE_PROJECT, "GCLOUD_PROJECT": FIREBASE_PROJECT, "GCP_PROJECT": FIREBASE_PROJECT,
           "FIREBASE_PROJECT_ID": FIREBASE_PROJECT, "STORAGE_EMULATOR_HOST": f"http://127.0.0.1:{STORAGE_STUB_PORT}"}
    for n in env_names:
        if re.fullmatch(r"ADMIN_(UIDS?|USER_IDS?)", n):
            env[n] = FIREBASE_ADMIN_UID
        elif re.fullmatch(r"ADMIN_EMAILS?", n):
            env[n] = f"{FIREBASE_ADMIN_UID}@example.com"
    return env


def signing_secrets(env_names: list[str]) -> dict:
    """Synthetic values for the app's own signing secrets and salts (HMAC of share links, state tokens, JWT keys)."""
    return {n: secrets.token_hex(24) for n in env_names
            if re.search(r"_(SECRET|SALT)$", n) or re.fullmatch(r"(?:(?:JWT|SESSION|APP|AUTH|TOKEN)_)?SECRET(?:_KEY)?|JWT_(?:SECRET_)?KEY", n)}


def database_env(env_names: list[str], db_url: str, user: str, password: str, name: str) -> dict:
    """The app's database settings read from environment variables (POSTGRES_HOST, DB_USER, DATABASE_URL ...): the
    synthetic loopback database."""
    out = {}
    for n in env_names:
        if re.fullmatch(r"(?:DATABASE|DB|SQLALCHEMY_DATABASE)_(?:URL|URI|DSN)", n):
            out[n] = db_url
        elif re.fullmatch(r"(?:POSTGRES|PG|DB|DATABASE)_(?:SERVER|HOST(?:NAME)?)", n):
            out[n] = "127.0.0.1"
        elif re.fullmatch(r"(?:POSTGRES|PG|DB|DATABASE)_PORT", n):
            out[n] = "5432"
        elif re.fullmatch(r"(?:POSTGRES|PG|DB|DATABASE)_USER(?:NAME)?", n):
            out[n] = user
        elif re.fullmatch(r"(?:POSTGRES|PG|DB|DATABASE)_PASS(?:WORD)?", n):
            out[n] = password
        elif re.fullmatch(r"(?:POSTGRES|PG)_DB|(?:DB|DATABASE)_NAME|POSTGRES_DATABASE", n):
            out[n] = name
    return out


def synthetic_settings(fields: list[dict], db: str, db_url: str) -> tuple[dict, dict | None]:
    """Synthetic values for the required settings, and the administrator account they define (if any)."""
    env, admin = {}, {}
    for f in fields:
        n, t = f["name"], f["type"]
        up = n.upper()
        if "Dsn" in t or re.search(r"(DATABASE|DB)_(URL|URI|DSN)$", up):
            v = db_url
        elif "PASSWORD" in up or "SECRET" in up or up.endswith("KEY") or "TOKEN" in up:
            v = secrets.token_hex(16)
            if re.search(r"ADMIN|SUPERUSER|ROOT", up):
                admin["password"] = v
        elif "EmailStr" in t or "EMAIL" in up or re.search(r"(ADMIN|SUPERUSER)(_USER(NAME)?)?$", up):
            v = "vulnix-admin@example.com" if re.search(r"ADMIN|SUPERUSER", up) else "vulnix@example.com"
            if re.search(r"ADMIN|SUPERUSER", up):
                admin["username"] = v
        elif t in ("int",):
            v = "1"
        elif t in ("bool",):
            v = "false"
        elif "Url" in t:
            v = "http://127.0.0.1:9"
        else:
            v = "vulnix-synthetic"
        env[n] = v
    return env, (admin if {"username", "password"} <= set(admin) else None)


# --- the VM ----------------------------------------------------------------------------------------------------------

def sh(vm: str, script: str, timeout: float = 1800) -> str:
    p = subprocess.run(vm_command(vm, script), capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
    if p.returncode != 0:
        raise BuildError(f"VM command failed ({p.returncode}): {(p.stderr or p.stdout)[-800:]}")
    return p.stdout


def push_tar(vm: str, local_dir: Path, remote_dir: str, excludes: tuple[str, ...]) -> None:
    ex = []
    for e in excludes:
        ex += ["--exclude", e]
    tar = subprocess.Popen(["tar", "--no-xattrs", *ex, "-czf", "-", "-C", str(local_dir), "."], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    p = subprocess.run(vm_command(vm, f"mkdir -p {remote_dir} && tar -xzf - -C {remote_dir} 2>/dev/null"),
                       stdin=tar.stdout, capture_output=True, timeout=600)
    tar.wait()
    if p.returncode != 0:
        raise BuildError("copying into the VM failed")


def write_remote(vm: str, path: str, text: str) -> None:
    p = subprocess.run(vm_command(vm, f"umask 077 && mkdir -p $(dirname {path}) && cat > {path}"),
                       input=text, capture_output=True, text=True, timeout=60)
    if p.returncode != 0:
        raise BuildError("writing into the VM failed")


def busy_check(vm: str) -> None:
    """No rebuild (which opens the network) while a verification runs in this environment."""
    try:
        sh(vm, "pgrep -f '[v]x-run-' >/dev/null && exit 1 || exit 0", timeout=60)
    except BuildError:
        raise BuildError("検証の実行中は環境を作り直せません") from None


def build(source: str, vm: str, slot: str, port: int, overrides: dict, prefix: str, log=print) -> dict:
    docker = DOCKER_VM.match(vm)
    if not (SAFE_NAME.match(vm) or docker) or not SAFE_NAME.match(slot):
        raise BuildError("unsafe VM or slot name")
    t0 = time.time()
    timings: dict[str, float] = {}
    prof = detect(source)
    if not SAFE_REL.match(prof["root"]) or ".." in prof["root"] or not SAFE_PREFIX.match(prefix) or len(prefix) > 40:
        raise BuildError("フォルダ名に使えない文字が含まれています（英数字・._- と / のみ）")
    log(f"detected: {prof['framework']} {prof['entry']} db={prof['database']} python>=3.{prof['python_minor']}")
    if prof["database"].startswith("unsupported"):
        raise BuildError(f"未対応のデータベース: {prof['database']}")
    timings["detect_s"] = time.time() - t0
    if docker:
        # a container on the operator's other machine: created from the official Python image, on the default
        # network only while dependencies are fetched (it is detached from every network before the app starts)
        user, host, name = docker.groups()
        remote = ssh_command(user, host)  # a registered managed machine only, its host key pinned

        def rdocker(*args, **kw):  # every argument quoted for the remote shell
            return subprocess.run([*remote, shlex.join(["docker", *args])], capture_output=True, text=True, **kw)
        names = rdocker("ps", "-a", "--format", "{{.Names}}", timeout=60).stdout.split()
        if name not in names:
            # Firebase emulators need Java 21 and Node 20+: Debian 13 ships both
            image = f"python:3.{prof['python_minor'] or 12}-slim-{'trixie' if prof['database'] == 'firebase' else 'bookworm'}"
            if rdocker("run", "-d", "--name", name, "--label", "vulnix.env=1", "--memory", "4g", "--cpus", "4", image, "sleep", "infinity",
                       timeout=900).returncode != 0:
                raise BuildError("the container could not be created")
        else:
            rdocker("start", name, timeout=120)
        busy_check(vm)
        # restarting the container ends every process in it (the app, anything it started): nothing runs when the
        # network is attached
        if rdocker("restart", "-t", "5", name, timeout=120).returncode != 0:
            raise BuildError("the container could not be restarted before fetching")
        sh(vm, "rm -f ~/slots/*/dyn/app.pid")
        rdocker("network", "connect", "bridge", name, timeout=60)
    exists = docker or vm in subprocess.run(["limactl", "list", "-q"], capture_output=True, text=True).stdout.split()
    if not exists:
        subprocess.run(["limactl", "start", f"--name={vm}", "--plain", "--mount-none", "--cpus=4", "--memory=4", "--disk=20", "--tty=false",
                        "template:ubuntu-24.04"], check=True, capture_output=True, timeout=900, stdin=subprocess.DEVNULL)
    else:
        subprocess.run(["limactl", "start", vm, "--tty=false"], capture_output=True, timeout=600, stdin=subprocess.DEVNULL)
    timings["vm_s"] = time.time() - t0
    # --- fetch phase: the only phase with network access --------------------------------------------------------
    # no application runs while the network is open: stop every app of this machine, confirm none is left, then lift
    # the outbound block
    if not docker:
        busy_check(vm)
        sh(vm, "for f in ~/slots/*/dyn/app.pid; do [ -f $f ] && kill -TERM -$(cat $f) 2>/dev/null; done; "
               "for i in $(seq 1 20); do pgrep -f \"$HOME/slots/\" >/dev/null || break; sleep 0.5; done; "
               "pkill -KILL -f \"$HOME/slots/\"; sleep 0.5; pgrep -f \"$HOME/slots/\" >/dev/null && exit 1; rm -f ~/slots/*/dyn/app.pid; "
               "sudo nft delete table inet vulnix_egress 2>/dev/null; true")
    if prof["database"] == "firebase" and not docker:
        raise BuildError("Firebase を使うアプリは Ubuntu 上のコンテナで構築します（エミュレーターに Java 21 と Node 20 が必要）")
    pkgs = ("build-essential curl libpq-dev procps" if docker else "python3-venv python3-dev build-essential nftables curl libpq-dev") + \
        (" postgresql" if prof["database"] == "postgres" else "") + \
        (" openjdk-21-jre-headless nodejs npm openssl" if prof["database"] == "firebase" else "")
    sudo = "" if docker else "sudo "
    sh(vm, f"export DEBIAN_FRONTEND=noninteractive; {sudo}apt-get update -q >/dev/null && {sudo}apt-get install -y -q {pkgs} >/dev/null")
    timings["packages_s"] = time.time() - t0
    base = f"~/slots/{slot}"
    # a fresh copy of the code: its database and set-up start over too
    sh(vm, f"rm -rf {base}/app {base}/dyn/initialized {base}/dyn/running-source && mkdir -p {base}/app {base}/dyn ~/vx/aegis")
    # code only: no secrets, no data folders, no logs (they may hold real users' data)
    push_tar(vm, Path(source).expanduser(), f"{base}/app", (*SECRET_GLOBS, ".git", "node_modules", "venv", ".venv", "__pycache__",
                                                            "data", "data-*", "data_*", "*.log", "logs", "logs_*.txt"))
    push_tar(vm, HERE.parent, "~/vx/aegis", ("__pycache__", "*.pyc", "data*"))
    root = f"{base}/app/{prof['root']}".rstrip("/")
    minor = prof["python_minor"]
    venv = f"{base}/venv"
    system_minor = int(sh(vm, "python3 -c 'import sys;print(sys.version_info.minor)'").strip())
    if minor and minor > system_minor:
        # a newer interpreter than the OS ships: uv (from PyPI) installs the official standalone build
        sh(vm, f"[ -x ~/boot/bin/uv ] || (python3 -m venv ~/boot && ~/boot/bin/pip install -q uv) && ~/boot/bin/uv venv -q -p 3.{minor} {venv}")
        pip = f"~/boot/bin/uv pip install -q --python {venv}/bin/python"
    else:
        sh(vm, f"[ -x {venv}/bin/python ] || python3 -m venv {venv}")
        pip = f"{venv}/bin/pip install -q"
    reqs = list(prof["dependencies"])
    if prof["requirements"]:
        base_dir = Path(source).expanduser() / prof.get("deps_root", prof["root"])
        reqs += [ln.split("#", 1)[0].strip() for ln in (base_dir / "requirements.txt").read_text(errors="replace").splitlines()]
    reqs = [x for x in reqs if x]
    skipped = [x for x in reqs if not REQUIREMENT.match(x)]
    wanted = [x for x in reqs if REQUIREMENT.match(x)]
    if skipped:
        log(f"not installed (paths, options or direct references are never fetched): {skipped[:10]}")
    if wanted:
        sh(vm, f"{pip} " + " ".join(shlex.quote(x) for x in wanted))
    sh(vm, f"{pip} {'uvicorn' if prof['framework'] == 'fastapi' else 'werkzeug'}")
    if prof["database"] == "firebase":
        # the official emulators (Firestore, Auth) from npm; the Firestore emulator's own download happens now, too
        sh(vm, "mkdir -p ~/fb && cd ~/fb && ([ -f package.json ] || npm init -y >/dev/null) && "
               "npm install -q --no-fund --no-audit firebase-tools@14.27.0 >/dev/null 2>&1 && "
               "CI=1 NO_UPDATE_NOTIFIER=1 ~/fb/node_modules/.bin/firebase setup:emulators:firestore >/dev/null 2>&1; "
               "ls ~/.cache/firebase/emulators/ | grep -q cloud-firestore-emulator")
    timings["dependencies_s"] = time.time() - t0
    # --- synthetic configuration (written before the network is closed; values are synthetic) -------------------
    # synthetic secrets stay the same across rebuilds of this slot: the test database keeps the accounts made with them
    try:
        previous = json.loads(sh(vm, f"cat {base}/dyn/app.json 2>/dev/null || true") or "{}")
    except (ValueError, BuildError):
        previous = {}
    db_pw = previous.get("db_password") or secrets.token_hex(12)
    db_url = (f"postgresql+psycopg://vulnix:{db_pw}@127.0.0.1:5432/vx_{slot.replace('-', '_')}" if prof["database"] == "postgres"
              else f"sqlite:///{root.replace('~/', '~/')}/vulnix-synthetic.db")
    env, admin = synthetic_settings(prof["settings"], prof["database"], db_url)
    env.update(signing_secrets(prof.get("env_names", [])))
    if prof["database"] == "postgres":
        env.update(database_env(prof.get("env_names", []), db_url.replace("+psycopg", ""), "vulnix", db_pw, f"vx_{slot.replace('-', '_')}"))
    if prof["database"] == "firebase":
        env.update(emulator_settings(prof.get("env_names", [])))
        env["GOOGLE_APPLICATION_CREDENTIALS"] = f"{base}/dyn/synthetic-sa.json"
    for k, v in (previous.get("env") or {}).items():
        if k in env and k not in overrides and not re.search(r"(DATABASE|DB)_(URL|URI|DSN)$", k.upper()):
            env[k] = v
    if admin:
        admin = {"username": next((env[f["name"]] for f in prof["settings"] if env.get(f["name"]) == admin["username"] or
                                   (re.search(r"ADMIN|SUPERUSER", f["name"].upper()) and "@" in env.get(f["name"], ""))), admin["username"]),
                 "password": next((env[f["name"]] for f in prof["settings"] if re.search(r"ADMIN|SUPERUSER", f["name"].upper())
                                   and "PASSWORD" in f["name"].upper()), admin["password"])}
    env.update(overrides)
    app = {"framework": prof["framework"], "cwd": root, "entry": prof["entry"], "port": port, "venv": venv, "env": env,
           "database": prof["database"], "db_password": db_pw if prof["database"] == "postgres" else None, "db_name": f"vx_{slot.replace('-', '_')}",
           "alembic": prof["alembic"], "prestart": prof["prestart"], "source_prefix": prefix + (prof["root"] + "/" if prof["root"] else ""),
           **({"firebase": {"project": FIREBASE_PROJECT, "admin_uid": FIREBASE_ADMIN_UID, "rules": prof.get("rules")}} if prof["database"] == "firebase" else {})}
    write_remote(vm, f"{base}/dyn/app.json", json.dumps(app))
    write_remote(vm, f"{base}/dyn/hints.json", json.dumps({"_enums": prof.get("enums") or {}}))
    if not admin:
        # no administrator in the settings: the test account comes from a privileged account of the start-up data
        seeded = test_admin_from_code(Path(source).expanduser().resolve() / prof["root"])
        if seeded:
            admin = {"username": seeded["username"], "password": seeded["password"]}
            log(f"administrator test account for the isolated copy: {seeded['username']} ({seeded['from']})")
    if admin:
        write_remote(vm, f"{base}/dyn/admin.json", json.dumps(admin))
    # --- isolate and prepare ---------------------------------------------------------------------------------------
    if docker:
        nets = rdocker("inspect", "-f", "{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}", name, timeout=60).stdout.split()
        for n in nets:
            rdocker("network", "disconnect", "-f", n, name, timeout=60)
        if rdocker("inspect", "-f", "{{len .NetworkSettings.Networks}}", name, timeout=60).stdout.strip() != "0":
            raise BuildError("the container could not be detached from its networks")
    out = sh(vm, f"cd ~/vx && python3 -m aegis.local_validation.vmprep prepare --slot {slot}", timeout=900)
    timings["prepare_s"] = time.time() - t0
    result = json.loads(out.strip().splitlines()[-1])
    return {"profile": {k: v for k, v in prof.items() if k != "settings"}, "settings": [f["name"] for f in prof["settings"]],
            "admin_from_settings": bool(admin), "prepare": result, "timings": {k: round(v, 1) for k, v in timings.items()}}


def fix_variant(source: str, patch_file: str, vm: str, slot: str, registry: str, env_id: str, org: str = "default", log=print) -> dict:
    """A disposable copy of an environment's application with a proposed fix applied (never the original code): same
    container, its own slot, port and database, prepared and planned the same way. Registered as <env_id>-fix with the
    original code and the patch, so the screen can show "the selected code + this fix" and compare the runs."""
    import hashlib
    import shutil
    import tempfile
    if not SAFE_NAME.match(slot) or not SAFE_NAME.match(env_id) or not (SAFE_NAME.match(vm) or DOCKER_VM.match(vm)):
        raise BuildError("unsafe VM, slot or id")
    patch = Path(patch_file).read_text()
    rels = sorted(set(re.findall(r"^\+\+\+ b/(\S+)$", patch, re.M)))
    if not rels or any(not SAFE_REL.match(r) or ".." in r for r in rels) or len(patch) > 300000:
        raise BuildError("the patch must change plain relative files")
    src = Path(source).expanduser().resolve()
    with tempfile.TemporaryDirectory() as tmp:
        for r in rels:
            (Path(tmp) / r).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src / r, Path(tmp) / r)
        p = subprocess.run(["patch", "-p1", "-d", tmp, "--batch", "--forward", "--silent"], input=patch, text=True, capture_output=True)
        if p.returncode != 0:
            raise BuildError("the patch does not apply to the selected code")
        fixed = {r: (Path(tmp) / r).read_text() for r in rels}
    app = json.loads(sh(vm, f"cat ~/slots/{slot}/dyn/app.json"))
    base, fix = f"~/slots/{slot}", f"~/slots/{slot}-fix"
    busy_check(vm)
    sh(vm, f"for f in {fix}/dyn/app.pid; do [ -f $f ] && kill -TERM -$(cat $f) 2>/dev/null; done; rm -rf {fix}/app {fix}/dyn/running-source {fix}/dyn/initialized; "
           f"mkdir -p {fix}/dyn && cp -a {base}/app {fix}/app && (cp {base}/dyn/hints.json {base}/dyn/admin.json {fix}/dyn/ 2>/dev/null; true)")
    cwd = app["cwd"].replace(f"/slots/{slot}/", f"/slots/{slot}-fix/")
    for r in rels:
        # the copy must hold exactly the code the fix was made from
        theirs = sh(vm, f"sha256sum {cwd}/{r} | cut -c1-64").strip()
        if theirs != hashlib.sha256((src / r).read_bytes()).hexdigest():
            raise BuildError(f"the environment's {r} is not the selected code")
        write_remote(vm, f"{cwd}/{r}", fixed[r])
    write_remote(vm, f"{fix}/dyn/fix.patch", patch)
    # the copy now holds exactly the selected code plus this patch, by the same definition the approval uses
    from .attest import patched_manifest
    prefix = app.get("source_prefix", "")
    expected = patched_manifest(str(src), prefix, patch)
    there = sh(vm, f"cd ~/vx && python3 -c 'import sys; from aegis.local_validation.attest import source_manifest as m; "
                   f"print(m(sys.argv[1], sys.argv[2])[\"sha256\"])' {cwd} '{prefix}'").strip()
    if not expected or there != expected["sha256"]:
        raise BuildError("the copy's code is not the selected code plus the patch")
    text = json.dumps(app).replace(f"/slots/{slot}/", f"/slots/{slot}-fix/")
    if app.get("db_name"):
        text = text.replace(app["db_name"], app["db_name"] + "_fix")
    variant = json.loads(text)
    variant.update({"venv": app["venv"], "port": int(app["port"]) + 10})
    write_remote(vm, f"{fix}/dyn/app.json", json.dumps(variant))
    out = sh(vm, f"cd ~/vx && python3 -m aegis.local_validation.vmprep prepare --slot {slot}-fix", timeout=900)
    items = json.loads(Path(registry).expanduser().read_text())
    orig = next((e for e in items if e["org"] == org and e["id"] == env_id), None)
    if not orig:
        raise BuildError("the original environment is not registered")
    try:
        entry = fix_entry(orig, slot, f"{fix}/dyn/fix.patch")
    except ValueError as e:
        raise BuildError(str(e)) from None
    register(registry, entry)
    return {"files": rels, "prepare": json.loads(out.strip().splitlines()[-1])}


def fix_entry(orig: dict, slot: str, patch_path: str) -> dict:
    """The fixed copy's registry entry: every path and the reset command point at its own slot, so each run starts
    from a freshly prepared copy (as the original's runs do) and never resets the original instead."""
    swap = lambda v: v.replace(f"/slots/{slot}/", f"/slots/{slot}-fix/")
    prepare = orig.get("prepare") or ""
    if prepare:
        retargeted, n = re.subn(rf"(--slot\s+){re.escape(slot)}(?=\s|$)", rf"\g<1>{slot}-fix", prepare)
        if n != 1:
            raise ValueError("the original's prepare command does not name its slot; the copy's reset cannot be derived")
        prepare = retargeted
    return {**{k: orig[k] for k in ("org", "vm", "workdir", "source_prefix")},
            "id": f"{orig['id']}-fix", "title": f"{orig['title']}＋修正案（隔離環境のコピーに適用）",
            "plan": swap(orig["plan"]), "source": swap(orig["source"]), "seed": swap(orig["seed"]), "tokens": swap(orig["tokens"]),
            "prepare": prepare, "base_source": orig["source"], "patch": patch_path}


def register(registry: str, entry: dict) -> None:
    p = Path(registry).expanduser()
    items = json.loads(p.read_text()) if p.exists() else []
    items = [e for e in items if not (e["org"] == entry["org"] and e["id"] == entry["id"])] + [entry]
    old = os.umask(0o077)
    try:
        p.write_text(json.dumps(items, ensure_ascii=False, indent=1))
        os.chmod(p, 0o600)
    finally:
        os.umask(old)


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--source", required=True)
    ap.add_argument("--prefix", required=True, help="the folder's path prefix as the browser sees it, e.g. VAmPI/")
    ap.add_argument("--vm", required=True)
    ap.add_argument("--slot", required=True)
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--registry", required=True)
    ap.add_argument("--org", default="default")
    ap.add_argument("--id", required=True)
    ap.add_argument("--title", required=True)
    ap.add_argument("--set", action="append", default=[], help="NAME=VALUE configuration of the app (e.g. a feature switch)")
    ap.add_argument("--detect-only", action="store_true")
    ap.add_argument("--fix-patch", help="build <id>-fix: a copy of the environment with this patch applied (the code it was made from is --source)")
    a = ap.parse_args(argv)
    if a.detect_only:
        print(json.dumps(detect(a.source), ensure_ascii=False, indent=1))
        return
    if a.fix_patch:
        print(json.dumps(fix_variant(a.source, a.fix_patch, a.vm, a.slot, a.registry, a.id, a.org, log=lambda m: print(m, file=sys.stderr)),
                         ensure_ascii=False, indent=1))
        return
    overrides = dict(s.split("=", 1) for s in a.set)
    report = build(a.source, a.vm, a.slot, a.port, overrides, a.prefix, log=lambda m: print(m, file=sys.stderr))
    root = report["profile"]["root"]
    register(a.registry, {"org": a.org, "id": a.id, "title": a.title, "vm": a.vm, "workdir": "~/vx",
                          "plan": f"~/slots/{a.slot}/dyn/plan.json", "source": f"~/slots/{a.slot}/app/{root}".rstrip("/"),
                          "source_prefix": a.prefix + (root + "/" if root else ""), "seed": f"~/slots/{a.slot}/dyn/seed.json",
                          "tokens": f"~/slots/{a.slot}/dyn/tokens.env",
                          "prepare": f"python3 -m aegis.local_validation.vmprep prepare --slot {a.slot}"})
    print(json.dumps(report, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
