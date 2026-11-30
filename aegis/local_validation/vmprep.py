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


def database(app: dict) -> None:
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


def prepare(slot: str) -> dict:
    base = Path.home() / "slots" / slot
    dyn = base / "dyn"
    app = json.loads((dyn / "app.json").read_text())
    app["cwd"], app["venv"] = os.path.expanduser(app["cwd"]), os.path.expanduser(app["venv"])
    app["env"] = {k: v.replace("sqlite:///~/", f"sqlite:///{Path.home()}/") for k, v in app["env"].items()}
    t0 = time.time()
    isolate()
    database(app)
    root = app["cwd"]
    # the same digest the runner checks (same prefix), so "the running app was started from this code" holds
    now = attest.source_manifest(root, app.get("source_prefix", ""))["sha256"]
    running = dyn / "running-source"
    restarted = False
    if not _up(app["port"]) or (running.read_text().strip() if running.exists() else "") != now:
        stop_app(dyn)
        start_app(app, dyn)
        restarted = True
    running.write_text(now)
    target = f"http://127.0.0.1:{app['port']}"
    where, spec = autoplan.discover(target)
    if spec is None:
        raise SystemExit("the application serves no API description (OpenAPI) at the usual paths")
    inits = init_endpoints(target, spec, dyn)
    args = ["--target", target, "--out-dir", str(dyn), "--openapi", where, "--title", f"{slot} (isolated copy) A2B"]
    if (dyn / "admin.json").exists():
        args += ["--admin-login", str(dyn / "admin.json")]
    import contextlib
    import io
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        autoplan.main(args)
    summary = json.loads(buf.getvalue().strip().splitlines()[-1])
    return {"restarted": restarted, "init_endpoints": inits, "seconds": round(time.time() - t0, 1), **summary}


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
