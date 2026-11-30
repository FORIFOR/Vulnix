"""Self-checks of the isolated machine, recorded with every run. A run whose environment cannot be confirmed as
isolated never produces "defended": its checks are reported as unverified.

- outbound traffic: connections to public addresses must fail (the VM firewall drops them);
- the application process: its environment must point databases and auth at loopback emulators, use a demo-*
  project, and carry no credential that names a non-loopback host.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import socket
from pathlib import Path

PUBLIC_PROBES = (("198.51.100.1", 443), ("1.1.1.1", 53), ("8.8.8.8", 443))
EMULATOR_VARS = ("FIRESTORE_EMULATOR_HOST", "FIREBASE_AUTH_EMULATOR_HOST", "STORAGE_EMULATOR_HOST", "DATASTORE_EMULATOR_HOST", "PUBSUB_EMULATOR_HOST")
URLISH = re.compile(r"(?:[a-z][a-z0-9+.-]*://)?(?:[^\s:/@]+(?::[^\s/@]*)?@)?([A-Za-z0-9.-]+\.[A-Za-z]{2,}|\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?")
LOOPBACK = re.compile(r"^(?:127\.\d+\.\d+\.\d+|localhost|::1)$")
# names whose value is a database / service address
ADDRESS_VARS = re.compile(r"(?:DATABASE_URL|DB_HOST|DB_URL|REDIS_URL|MONGO\w*URI|POSTGRES\w*|MYSQL\w*|_HOST|_URL|_URI|_ENDPOINT)$")


def egress_blocked(timeout: float = 2.0) -> dict:
    results = {}
    for host, port in PUBLIC_PROBES:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            s.connect((host, port))
            results[f"{host}:{port}"] = "connected"
        except OSError:
            results[f"{host}:{port}"] = "blocked"
        finally:
            s.close()
    return {"ok": all(v == "blocked" for v in results.values()), "probes": results}


def _listener_pid(port: int) -> int | None:
    """The process listening on 127.0.0.1:port (Linux /proc only)."""
    inode = None
    for table in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            for line in Path(table).read_text().splitlines()[1:]:
                f = line.split()
                if int(f[1].split(":")[1], 16) == port and f[3] == "0A":
                    inode = f[9]
                    break
        except OSError:
            continue
        if inode:
            break
    if not inode:
        return None
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            for fd in os.listdir(f"/proc/{pid}/fd"):
                if os.readlink(f"/proc/{pid}/fd/{fd}") == f"socket:[{inode}]":
                    return int(pid)
        except OSError:
            continue
    return None


def app_environment(port: int) -> dict:
    pid = _listener_pid(port)
    if pid is None:
        return {"ok": False, "reason": "the application process could not be identified (Linux /proc needed)"}
    try:
        raw = Path(f"/proc/{pid}/environ").read_bytes().split(b"\0")
    except OSError:
        return {"ok": False, "reason": "the application environment could not be read"}
    env = dict(x.decode(errors="replace").split("=", 1) for x in raw if b"=" in x)
    problems = []
    for name in EMULATOR_VARS:
        v = env.get(name)
        if v:
            host = (URLISH.search(v) or [None, v.split(":")[0]])[1] if "://" in v else v.split(":")[0]
            if not LOOPBACK.match(host or ""):
                problems.append(f"{name} is not a loopback emulator")
    project = env.get("GOOGLE_CLOUD_PROJECT") or env.get("GCP_PROJECT") or ""
    if project and not project.startswith("demo-"):
        problems.append("the cloud project is not a demo-* (emulator-only) project")
    if env.get("GOOGLE_CLOUD_PROJECT") and not env.get("FIRESTORE_EMULATOR_HOST"):
        problems.append("Firestore is not pointed at the emulator")
    for name, v in env.items():
        if ADDRESS_VARS.search(name) and name not in EMULATOR_VARS and name not in ("NO_PROXY",):
            m = URLISH.search(v)
            if m and not LOOPBACK.match(m.group(1)):
                problems.append(f"{name} names a non-loopback host")
    cred = env.get("GOOGLE_APPLICATION_CREDENTIALS")
    if cred:
        try:
            c = json.loads(Path(cred).read_text())
            if not str(c.get("project_id", "")).startswith("demo-"):
                problems.append("the service account file is not a synthetic demo-* credential")
        except (OSError, ValueError):
            problems.append("the credential file could not be checked")
    names = sorted(env)  # names only: values are never recorded
    return {"ok": not problems, "problems": problems, "pid": pid, "variables": names, "project": project,
            "emulators": {n: env[n] for n in EMULATOR_VARS if n in env}}


def source_manifest(root: str, prefix: str = "") -> dict:
    """SHA-256 over the application's Python sources: sorted 'path<TAB>sha256(content)' lines. The browser computes the
    same value over the folder it scanned, so a result is only shown for the code it was measured on."""
    base = Path(root)
    entries = []
    for p in base.rglob("*.py"):
        parts = p.relative_to(base).parts
        if "__pycache__" in parts or any(part.startswith(".") for part in parts):
            continue
        entries.append((prefix + p.relative_to(base).as_posix(), p))
    # sorted by the path string (code-point order), the same order the browser uses
    lines = [f"{rel}\t{hashlib.sha256(p.read_bytes()).hexdigest()}" for rel, p in sorted(entries, key=lambda e: e[0])]
    text = "\n".join(lines)
    return {"sha256": hashlib.sha256(text.encode()).hexdigest(), "files": len(lines), "prefix": prefix}


def file_sha256(path: str | None) -> str | None:
    if not path:
        return None
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()
