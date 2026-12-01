"""Per-run preparation inside the isolated VM (standard library only), for any environment envbuild made:

1. block outbound traffic (nftables) and confirm it is blocked;
2. start the test database (PostgreSQL on loopback) and create the synthetic database once;
3. (re)start the application when it is down or its code changed, with migrations first;
4. generate the plan, fresh test accounts and fresh synthetic records (autoplan).

    python3 -m aegis.local_validation.vmprep prepare --slot <slot>
"""

from __future__ import annotations

import argparse
import json
import os
import re
import signal
import subprocess
import sys
import time
from pathlib import Path

from . import attest, autoplan

HERE = Path(__file__).resolve().parent
ROOT = os.geteuid() == 0  # inside a container the preparation runs as root, in a VM as a sudo-capable user
SUDO = [] if ROOT else ["sudo"]


def _run(cmd, **kw):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, stdin=subprocess.DEVNULL, **kw)
    except FileNotFoundError:  # a tool this machine does not have (nft in a container, systemctl, ...)
        return subprocess.CompletedProcess(cmd, 127, "", "not found")


def isolate() -> dict:
    # a VM blocks outbound traffic with nftables; a container has been detached from every network (only loopback
    # is left), where nft is not available. Either way the probes below must all fail before anything runs.
    r = _run([*SUDO, "nft", "-f", str(HERE / "egress.nft")])
    if r.returncode != 0 and not ROOT:
        raise SystemExit("the outbound block could not be applied")
    if ROOT:
        # a container: it must have no network interface but loopback (detached from every network)
        nics = sorted(os.listdir("/sys/class/net")) if os.path.isdir("/sys/class/net") else []
        if nics != ["lo"]:
            raise SystemExit(f"the container still has network interfaces: {nics}")
    state = attest.egress_blocked(timeout=1.0)
    if not state["ok"]:
        raise SystemExit("outbound traffic is not blocked")
    return state


def _port_open(port: int) -> bool:
    import socket
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1):
            return True
    except OSError:
        return False


def emulators(app: dict, dyn: Path) -> None:
    """Firestore and Firebase Auth: the official emulators on loopback for a demo-* project (never a real project),
    and a synthetic service-account file (its key is generated here and signs nothing outside this container)."""
    fb = app["firebase"]
    if not re.fullmatch(r"demo-[a-z0-9-]{1,30}", fb["project"]):
        raise SystemExit("only demo-* (emulator-only) projects")
    sa = Path(app["env"]["GOOGLE_APPLICATION_CREDENTIALS"])
    if not sa.exists():
        key = _run(["openssl", "genrsa", "2048"]).stdout
        if "PRIVATE KEY" not in key:
            raise SystemExit("the synthetic service-account key could not be made")
        old = os.umask(0o077)
        try:
            sa.write_text(json.dumps({"type": "service_account", "project_id": fb["project"], "private_key_id": "synthetic", "private_key": key,
                                      "client_email": f"synthetic@{fb['project']}.iam.gserviceaccount.com", "client_id": "0",
                                      "token_uri": "http://127.0.0.1:9/token"}))
        finally:
            os.umask(old)
    if not _port_open(9023):  # Cloud Storage: a stand-in that answers at once (no retries against a closed port)
        with open(dyn / "stub_storage.log", "ab") as log:
            subprocess.Popen([sys.executable, "-m", "aegis.local_validation.stub_storage", "9023"], cwd=str(HERE.parent.parent), stdout=log,
                             stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, start_new_session=True)
        for _ in range(20):
            if _port_open(9023):
                break
            time.sleep(0.2)
    if _port_open(8080) and _port_open(9099):
        return
    emu = dyn.parent / "emu"
    emu.mkdir(exist_ok=True)
    conf = {"emulators": {"firestore": {"host": "127.0.0.1", "port": 8080}, "auth": {"host": "127.0.0.1", "port": 9099},
                          "ui": {"enabled": False}, "hub": {"host": "127.0.0.1", "port": 4400}, "logging": {"host": "127.0.0.1", "port": 4500}}}
    rules = fb.get("rules")
    if rules and not rules.startswith("/") and ".." not in rules and (Path(app["cwd"]) / rules).is_file():
        (emu / "firestore.rules").write_text((Path(app["cwd"]) / rules).read_text())
        conf["firestore"] = {"rules": "firestore.rules"}
    (emu / "firebase.json").write_text(json.dumps(conf))
    env = {"HOME": os.environ.get("HOME", "/root"), "PATH": "/usr/bin:/bin", "CI": "1", "NO_UPDATE_NOTIFIER": "1", "LANG": "C.UTF-8"}
    with open(dyn / "emulators.log", "ab") as log:
        p = subprocess.Popen([os.path.expanduser("~/fb/node_modules/.bin/firebase"), "emulators:start", "--only", "firestore,auth",
                              "--project", fb["project"]], cwd=emu, env=env, stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                             start_new_session=True)
    (dyn / "emulators.pid").write_text(str(p.pid))
    for _ in range(120):
        if _port_open(8080) and _port_open(9099):
            return
        if p.poll() is not None:
            raise SystemExit("the Firebase emulators exited on start (see emulators.log)")
        time.sleep(1)
    raise SystemExit("the Firebase emulators did not start within 120 s")


def database(app: dict, dyn: Path | None = None) -> None:
    if app["database"] == "firebase":
        emulators(app, dyn)
        return
    if app["database"] != "postgres":
        return
    if _run([*SUDO, "systemctl", "start", "postgresql"]).returncode != 0:
        _run([*SUDO, "service", "postgresql", "start"])
    for _ in range(30):
        if _run(["pg_isready", "-h", "127.0.0.1"]).returncode == 0:
            break
        time.sleep(1)
    name, pw = app["db_name"], app["db_password"]
    if not re.fullmatch(r"[a-z0-9_]{1,40}", name) or not re.fullmatch(r"[0-9a-f]{24}", pw):
        raise SystemExit("bad synthetic database settings")
    sql = (f"DO $$BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='vulnix') THEN CREATE ROLE vulnix LOGIN PASSWORD '{pw}'; "
           f"ELSE ALTER ROLE vulnix PASSWORD '{pw}'; END IF; END$$;")
    as_pg = ["runuser", "-u", "postgres", "--"] if ROOT else ["sudo", "-u", "postgres"]
    _run([*as_pg, "psql", "-q", "-c", sql])
    if name not in _run([*as_pg, "psql", "-Atc", "SELECT datname FROM pg_database"]).stdout.split():
        _run([*as_pg, "createdb", "-O", "vulnix", name])


def _env(app: dict) -> dict:
    # only synthetic settings: nothing inherited from the shell, no proxy for test traffic
    # the project folder is importable, as when the project is installed into its own environment
    return {"HOME": os.environ.get("HOME", "/tmp"), "PATH": f"{app['venv']}/bin:/usr/bin:/bin", "NO_PROXY": "*", "LANG": "C.UTF-8",
            "PYTHONPATH": app["cwd"], **app["env"]}


def _up(port: int) -> bool:
    import urllib.request
    try:
        urllib.request.build_opener(urllib.request.ProxyHandler({})).open(f"http://127.0.0.1:{port}/", timeout=2)
        return True
    except Exception as e:  # an HTTP error still means the app answers
        return hasattr(e, "code")


def stop_app(dyn: Path) -> None:
    pid_file = dyn / "app.pid"
    if pid_file.exists():
        try:
            os.killpg(int(pid_file.read_text()), signal.SIGTERM)
        except (ProcessLookupError, ValueError, PermissionError):
            pass
        time.sleep(1.5)


def start_app(app: dict, dyn: Path, retried: bool = False) -> None:
    env, cwd = _env(app), app["cwd"]
    if retried:
        r = None
    elif app.get("prestart"):
        r = _run(["bash", "scripts/prestart.sh"], cwd=cwd, env=env, timeout=600)
    elif app.get("alembic"):
        r = _run([f"{app['venv']}/bin/alembic", "upgrade", "head"], cwd=cwd, env=env, timeout=600)
    else:
        r = None
    if r is not None and r.returncode != 0:
        (dyn / "init.log").write_text(r.stdout[-4000:] + r.stderr[-4000:])
        raise SystemExit("the database migration failed (see init.log)")
    if app["framework"] == "fastapi":
        cmd = [f"{app['venv']}/bin/python", "-m", "uvicorn", app["entry"], "--host", "127.0.0.1", "--port", str(app["port"])]
    else:
        cmd = [f"{app['venv']}/bin/python", str(HERE / "serve_wsgi.py"), app["entry"], str(app["port"])]
    with open(dyn / "app.log", "ab") as log:
        p = subprocess.Popen(cmd, cwd=cwd, env=env, stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, start_new_session=True)
    (dyn / "app.pid").write_text(str(p.pid))
    for _ in range(120):
        if _up(app["port"]):
            return
        if p.poll() is not None:
            # a built frontend the backend serves (static files) is not part of the API check: an empty folder in its
            # place lets the API start; recorded, and tried once
            tail = (dyn / "app.log").read_text(errors="replace")[-3000:]
            m = re.search(r"[Dd]irectory '([^']+)' does not exist", tail)
            if m and not retried and m.group(1).startswith(app["cwd"] + "/") and ".." not in m.group(1):
                Path(m.group(1)).mkdir(parents=True, exist_ok=True)
                (dyn / "notes.txt").open("a").write(f"empty static folder created: {m.group(1)[len(app['cwd']) + 1:]}\n")
                return start_app(app, dyn, retried=True)
            raise SystemExit("the application exited on start (see app.log)")
        time.sleep(1)
    raise SystemExit("the application did not answer within 120 s")


def init_endpoints(target: str, spec: dict, dyn: Path) -> list[str]:
    """Database set-up endpoints the app declares (GET .../createdb, .../init_db): called once, as the app intends."""
    done = dyn / "initialized"
    if done.exists():
        return []
    called = []
    for o in autoplan.operations(spec):
        if o["method"] == "GET" and not o["params"] and re.search(r"/(?:create|init)[-_]?(?:db|database)/?$", o["path"], re.I):
            status, _, _ = autoplan._call(target + o["path"])
            called.append(f"{o['path']} {status}")
    done.write_text("\n".join(called))
    return called


def _as_pg() -> list[str]:
    return ["runuser", "-u", "postgres", "--"] if ROOT else ["sudo", "-u", "postgres"]


def _env_sqlite(app: dict) -> Path | None:
    for v in app.get("env", {}).values():
        if isinstance(v, str) and v.startswith("sqlite:///"):
            return Path(os.path.expanduser(v[len("sqlite:///"):]))
    return None


def _sqlite_path(app: dict) -> Path | None:
    if _env_sqlite(app):
        return _env_sqlite(app)
    found = app.get("sqlite_file")  # discovered in the copy's code (discover_sqlite), never configured by hand
    return Path(found) if found else None


SQLITE_NAME = re.compile(r"""['"]([\w./-]{1,200}\.(?:db|sqlite3?))['"]""")


def discover_sqlite(root: Path) -> Path | None:
    """The application's SQLite file when its code names it (e.g. 'sqlite:///' + join(root, 'database/database.db')):
    the named file must exist inside this isolated copy (no link leading out of it) and be an SQLite database, and it
    must be the only such file. Anything less certain is None: the state is then not reset and nothing is proven."""
    root = Path(root).resolve()
    found = set()
    for f in root.rglob("*.py"):
        if any(part.startswith(".") or part in ("venv", ".venv", "node_modules", "tests", "test") for part in f.relative_to(root).parts):
            continue
        try:
            text = f.read_text(errors="replace")
        except OSError:
            continue
        if "sqlite" not in text.lower():
            continue
        for name in SQLITE_NAME.findall(text):
            for base in (root, f.parent, root / "instance"):
                cand = base / name.lstrip("/") if not name.startswith("/") else Path(name)
                if not cand.exists() or cand.is_symlink() or any(p.is_symlink() for p in cand.parents if p != p.parent and root in (p, *p.parents)):
                    continue
                real = cand.resolve()
                try:
                    real.relative_to(root)
                except ValueError:
                    continue  # outside the isolated copy
                try:
                    with open(real, "rb") as fh:
                        if fh.read(16) != b"SQLite format 3\x00":
                            continue
                except OSError:
                    continue
                found.add(real)
    return found.pop() if len(found) == 1 else None


def check_identity(slot: str, app: dict, slots: Path | None = None) -> None:
    """This slot's database and port belong to it alone: resetting or testing one copy can never touch another."""
    slots = slots or Path.home() / "slots"
    mine = (app.get("database"), app.get("db_name") or str(_sqlite_path(app) or ""), int(app["port"]))
    for other in sorted(slots.glob("*/dyn/app.json")):
        if other.parent.parent.name == slot:
            continue
        try:
            o = json.loads(other.read_text())
        except (OSError, ValueError):
            continue
        if int(o.get("port", -1)) == mine[2]:
            raise SystemExit(f"slot {other.parent.parent.name} uses the same port")
        theirs = o.get("db_name") or str(_sqlite_path(o) or "")
        if mine[1] and o.get("database") == mine[0] and theirs and os.path.expanduser(theirs) == os.path.expanduser(mine[1]):
            raise SystemExit(f"slot {other.parent.parent.name} uses the same database")


def snapshots_supported(app: dict) -> bool:
    return app.get("database") == "postgres" or _sqlite_path(app) is not None


def fresh_database(app: dict) -> None:
    """An empty database for code started for the first time (no state from earlier code or runs)."""
    if app["database"] == "postgres":
        name = app["db_name"]
        _run([*_as_pg(), "dropdb", "--if-exists", name])
        _run([*_as_pg(), "createdb", "-O", "vulnix", name])
    elif _sqlite_path(app) and _sqlite_path(app).exists():
        _sqlite_path(app).unlink()


def save_snapshot(app: dict, dyn: Path, name: str) -> bool:
    """The test database as it is now, kept so every request can start from exactly this state."""
    out = dyn / f"db-{name}.snapshot"
    if app["database"] == "postgres":
        with open(out, "wb") as f:
            try:
                r = subprocess.run([*_as_pg(), "pg_dump", "-Fc", app["db_name"]], stdout=f, stderr=subprocess.DEVNULL,
                                   stdin=subprocess.DEVNULL, timeout=120)
            except subprocess.TimeoutExpired:
                r = None
        if r is None or r.returncode != 0 or out.stat().st_size == 0:
            out.unlink(missing_ok=True)  # never a partial snapshot to reset to
            return False
        return True
    db = _sqlite_path(app)
    if db and db.exists():
        import sqlite3
        src, dst = sqlite3.connect(db), sqlite3.connect(out)
        try:
            src.backup(dst)
        finally:
            src.close(), dst.close()
        return True
    out.unlink(missing_ok=True)
    return False


def restore_snapshot(app: dict, dyn: Path, name: str) -> bool:
    snap = dyn / f"db-{name}.snapshot"
    if not snap.exists():
        return False
    if app["database"] == "postgres":
        with open(snap, "rb") as f:
            r = subprocess.run([*_as_pg(), "pg_restore", "--clean", "--if-exists", "--single-transaction", "-d", app["db_name"]],
                               stdin=f, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)
        return r.returncode == 0
    db = _sqlite_path(app)
    if db:
        import sqlite3
        src, dst = sqlite3.connect(snap), sqlite3.connect(db)
        try:
            src.backup(dst)
        finally:
            src.close(), dst.close()
        return True
    return False


def load_app(dyn: Path) -> dict:
    app = json.loads((dyn / "app.json").read_text())
    found = (dyn / "sqlite-file").read_text().strip() if (dyn / "sqlite-file").exists() else ""
    app["sqlite_file"] = found or None
    app["cwd"], app["venv"] = os.path.expanduser(app["cwd"]), os.path.expanduser(app["venv"])
    app["env"] = {k: os.path.expanduser(v) if v.startswith("~/") else v.replace("sqlite:///~/", f"sqlite:///{Path.home()}/") for k, v in app["env"].items()}
    return app


def reset(dyn: str) -> bool:
    """For the runner: put the test database back to the state right after the synthetic data was created."""
    d = Path(dyn)
    return restore_snapshot(load_app(d), d, "seeded")


def prepare(slot: str) -> dict:
    base = Path.home() / "slots" / slot
    dyn = base / "dyn"
    app = load_app(dyn)
    t0 = time.time()
    check_identity(slot, app)
    isolate()
    database(app, dyn)
    root = app["cwd"]
    # the same digest the runner checks (same prefix), so "the running app was started from this code" holds
    now = attest.source_manifest(root, app.get("source_prefix", ""))["sha256"]
    running = dyn / "running-source"
    base = f"base-{now[:16]}"
    restarted = False
    undiscovered = app["database"] == "sqlite" and not _env_sqlite(app) and not (dyn / "sqlite-file").exists()
    if _up(app["port"]) and (running.read_text().strip() if running.exists() else "") == now and snapshots_supported(app) \
            and (dyn / f"db-{base}.snapshot").exists() and not restore_snapshot(app, dyn, base):
        (dyn / f"db-{base}.snapshot").unlink()  # the clean state could not be restored: start over from an empty database
    if not _up(app["port"]) or (running.read_text().strip() if running.exists() else "") != now \
            or (snapshots_supported(app) and not (dyn / f"db-{base}.snapshot").exists()) or undiscovered:
        # new code (or no clean state recorded for it): an empty database, nothing left from earlier code or runs
        stop_app(dyn)
        fresh_database(app)
        (dyn / "initialized").unlink(missing_ok=True)
        for old in dyn.glob("db-*.snapshot"):
            old.unlink()
        start_app(app, dyn)
        restarted = True
    running.write_text(now)
    target = f"http://127.0.0.1:{app['port']}"
    where, spec = autoplan.discover(target)
    if spec is None:
        raise SystemExit("the application serves no API description (OpenAPI) at the usual paths")
    if restarted:
        inits = init_endpoints(target, spec, dyn)
        if app["database"] == "sqlite" and not _env_sqlite(app):  # found again on every clean start (the code may have changed)
            db = discover_sqlite(Path(app["cwd"]))
            (dyn / "sqlite-file").write_text(str(db) if db else "")
            app["sqlite_file"] = str(db) if db else None
        clean = save_snapshot(app, dyn, base)
    else:
        # every run starts from the same clean state of this code (restored just above), not from earlier runs
        inits, clean = [], snapshots_supported(app)
    args = ["--target", target, "--out-dir", str(dyn), "--openapi", where, "--title", f"{slot} (isolated copy) A2B"]
    if (dyn / "hints.json").exists():  # what static analysis found in the code (role names)
        args += ["--hints", str(dyn / "hints.json")]
    if app.get("firebase"):
        fb = app["firebase"]
        args += ["--firebase-auth", "127.0.0.1:9099", "--project", fb["project"], "--admin-uid", fb["admin_uid"]]
    elif (dyn / "admin.json").exists():
        args += ["--admin-login", str(dyn / "admin.json")]
    import contextlib
    import io
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        autoplan.main(args)
    summary = json.loads(buf.getvalue().strip().splitlines()[-1])
    (dyn / "db-seeded.snapshot").unlink(missing_ok=True)
    seeded = clean and save_snapshot(app, dyn, "seeded")  # no reset point unless the run started from the clean state
    return {"restarted": restarted, "init_endpoints": inits, "seconds": round(time.time() - t0, 1),
            "state_reset": "snapshot" if clean and seeded else "unavailable", **summary}


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("action", choices=["prepare"])
    ap.add_argument("--slot", required=True)
    a = ap.parse_args(argv)
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,40}", a.slot):
        raise SystemExit("bad slot")
    print(json.dumps(prepare(a.slot), ensure_ascii=False))


if __name__ == "__main__":
    main()
