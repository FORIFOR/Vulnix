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

PUBLIC_PROBES = (("198.51.100.1", 443), ("1.1.1.1", 53), ("8.8.8.8", 443), ("2001:4860:4860::8888", 443))
EMULATOR_VARS = ("FIRESTORE_EMULATOR_HOST", "FIREBASE_AUTH_EMULATOR_HOST", "STORAGE_EMULATOR_HOST", "DATASTORE_EMULATOR_HOST", "PUBSUB_EMULATOR_HOST")
URLISH = re.compile(r"(?:[a-z][a-z0-9+.-]*://)?(?:[^\s:/@]+(?::[^\s/@]*)?@)?([A-Za-z0-9.-]+\.[A-Za-z]{2,}|\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?")
LOOPBACK = re.compile(r"^(?:127\.\d+\.\d+\.\d+|localhost|::1|0:0:0:0:0:0:0:1)$")
# names whose value is a database / service address
ADDRESS_VARS = re.compile(r"(?:DATABASE_URL|DB_HOST|DB_URL|REDIS_URL|MONGO\w*URI|POSTGRES\w*|MYSQL\w*|_HOST|_URL|_URI|_ENDPOINT)$")


def egress_blocked(timeout: float = 2.0) -> dict:
    results = {}
    for host, port in PUBLIC_PROBES:
        s = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_STREAM)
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


def _host_of(value: str) -> str | None:
    """The host a variable's value points at: a URL, or host:port. Plain words are not addresses."""
    from urllib.parse import urlsplit
    v = value.strip()
    if "://" in v:
        try:
            return urlsplit(v).hostname or None
        except ValueError:
            return "unparseable"
    m = re.fullmatch(r"\[?([A-Za-z0-9_.:-]+?)\]?:(\d{1,5})", v)
    return m.group(1) if m else None


def _related_pids(pid: int) -> list[int]:
    """The listener, its ancestors (a launcher or proxy may sit in front of the app) and its descendants (workers)."""
    parents = {}
    for p in filter(str.isdigit, os.listdir("/proc")):
        try:
            stat_ = Path(f"/proc/{p}/stat").read_text()
            parents[int(p)] = int(stat_.rsplit(")", 1)[1].split()[1])
        except (OSError, ValueError, IndexError):
            continue
    out, cur = [pid], parents.get(pid)
    while cur and cur > 1 and cur not in out:
        out.append(cur); cur = parents.get(cur)
    frontier = [pid]
    while frontier:
        nxt = [c for c, par in parents.items() if par in frontier and c not in out]
        out.extend(nxt); frontier = nxt
    return out


def _environ(pid: int) -> dict[str, str] | None:
    try:
        raw = Path(f"/proc/{pid}/environ").read_bytes().split(b"\0")
    except OSError:
        return None
    return dict(x.decode(errors="replace").split("=", 1) for x in raw if b"=" in x)


def app_environment(port: int) -> dict:
    pid = _listener_pid(port)
    if pid is None:
        return {"ok": False, "reason": "the application process could not be identified (Linux /proc needed)"}
    env = _environ(pid)
    if env is None:
        return {"ok": False, "reason": "the application environment could not be read"}
    problems = []
    # every related process the user can read: a front process must not hide the app's real settings
    for other in _related_pids(pid)[1:]:
        e = _environ(other)
        if e is None:
            continue
        for name, v in e.items():
            if (ADDRESS_VARS.search(name) or name in EMULATOR_VARS) and name not in ("NO_PROXY",):
                h = _host_of(v)
                if h and not LOOPBACK.match(h):
                    problems.append(f"a related process ({other}) has {name} pointing at a non-loopback host")
    for name in EMULATOR_VARS:
        v = env.get(name)
        if v:
            host = _host_of(v) if (":" in v) else v
            if not LOOPBACK.match(host or ""):
                problems.append(f"{name} is not a loopback emulator")
    project = env.get("GOOGLE_CLOUD_PROJECT") or env.get("GCP_PROJECT") or ""
    if project and not project.startswith("demo-"):
        problems.append("the cloud project is not a demo-* (emulator-only) project")
    if env.get("GOOGLE_CLOUD_PROJECT") and not env.get("FIRESTORE_EMULATOR_HOST"):
        problems.append("Firestore is not pointed at the emulator")
    for name, v in env.items():
        if ADDRESS_VARS.search(name) and name not in EMULATOR_VARS and name not in ("NO_PROXY",):
            h = _host_of(v)
            if h and not LOOPBACK.match(h):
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


# what the evidence covers: code, templates, rules and configuration; the same names are left out as when the code is
# copied into the isolated machine (secrets are never copied), and the browser applies the same rules
CODE_EXT = (".py", ".html", ".htm", ".jinja", ".jinja2", ".j2", ".json", ".yaml", ".yml", ".toml", ".rules", ".cfg", ".ini")
EXCLUDED = re.compile(r"^(?:\.env.*|.*\.key|.*\.pem|.*credential.*|.*api-key.*)$", re.I)


DATA_DIR = re.compile(r"^data(?:[-_.].*)?$", re.I)


def included(parts: tuple[str, ...]) -> bool:
    # "data", "data-*", "data_*" folders hold data (and Vulnix's own secrets), not code; "database/" packages are code
    if any(p == "__pycache__" or p.startswith(".") or DATA_DIR.match(p) for p in parts[:-1]) or parts[-1].startswith("."):
        return False
    name = parts[-1]
    return name.lower().endswith(CODE_EXT) and not EXCLUDED.match(name)


def source_manifest(root: str, prefix: str = "") -> dict:
    """SHA-256 over the application's Python sources: sorted 'path<TAB>sha256(content)' lines. The browser computes the
    same value over the folder it scanned, so a result is only shown for the code it was measured on."""
    base = Path(root)
    entries = []
    for p in base.rglob("*"):
        if not p.is_file():
            continue
        parts = p.relative_to(base).parts
        if not included(parts):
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


def patched_manifest(base: str, prefix: str, patch: str) -> dict | None:
    """The manifest the original code would have with the patch applied (computed on a temporary copy of its code
    files; the original is never written), or None when the patch does not apply. The one definition of "the approved
    code": the fixed copy, the approval and the comparison all use it."""
    import shutil
    import subprocess
    import tempfile
    root = Path(base)
    with tempfile.TemporaryDirectory() as tmp:
        for p in root.rglob("*"):
            if p.is_file() and included(p.relative_to(root).parts):
                (Path(tmp) / p.relative_to(root)).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(p, Path(tmp) / p.relative_to(root))
        r = subprocess.run(["patch", "-p1", "-d", tmp, "--batch", "--forward", "--silent"], input=patch, text=True, capture_output=True)
        if r.returncode != 0:
            return None
        return source_manifest(tmp, prefix)


def fix_info(base: str, prefix: str, patch: str) -> dict:
    """For a copy of the code with a proposed fix: the manifest of the original code, the patch text, and the manifest
    the original plus that patch must have."""
    import os
    with open(os.path.expanduser(patch), encoding="utf-8", errors="replace") as f:
        text = f.read(300000)
    base = os.path.expanduser(base)
    return {"base": source_manifest(base, prefix), "patch": text, "patched": patched_manifest(base, prefix, text)}
