"""Per-organization approval, execution and stop of runtime A2B verification in a registered isolated environment.

The same rules as the reviewed local defence checks:
- a request is bound to the plan digest and the source digest the environment holds right now;
- a different, registered approver must approve it; only the requester starts it, within the approval window;
- every step is written to the audit log first; the approval is single use;
- the run stops when the requester cancels, an approver cancels, the assessment is paused/stopped (emergency stop)
  or either authority ends.
Environments are registered by the operator in a 0600 JSON file (never from a request): which VM, which plan,
which source folder. Requests only carry digests and identifiers.
"""

from __future__ import annotations

import json
import sys
import os
import re
import shlex
import secrets
import signal
import stat
import subprocess
import threading
import time
from contextlib import contextmanager
from copy import deepcopy
from pathlib import Path

from ..policy import PolicyError
from ..runtime import RuntimeLimitError
from . import assertions
from .plan import PlanError, digest as plan_digest, validate as validate_plan

MAX_OUTPUT = 4 * 1024 * 1024

ACTION_PREFIX = "runtime_validation:"
APPROVAL_TTL = 600
RUN_LIMIT = 900
ACTIVE_RUNS = threading.BoundedSemaphore(1)
HEX64 = re.compile(r"^[0-9a-f]{64}$")
SAFE = re.compile(r"^[A-Za-z0-9_./~-]{1,200}$")
FIELDS = ("org", "id", "title", "vm", "workdir", "plan", "source", "source_prefix", "seed", "tokens", "prepare")
# a copy of an environment's code with a proposed fix applied: the original code it was made from, and the patch
OPTIONAL_FIELDS = ("base_source", "patch")


def load_environments(path: Path) -> dict[str, dict[str, dict]]:
    """{org: {env_id: env}} from an operator-owned 0600 file."""
    st = path.stat()
    if stat.S_IMODE(st.st_mode) & 0o077:
        raise ValueError("runtime validation registry must not be readable by other users (chmod 600)")
    out: dict[str, dict[str, dict]] = {}
    for e in json.loads(path.read_text()):
        if not set(FIELDS) <= set(e) <= set(FIELDS) | set(OPTIONAL_FIELDS) or ("base_source" in e) != ("patch" in e):
            raise ValueError("runtime validation environment has unexpected fields")
        for k in ("vm", "workdir", "plan", "source", "seed", "tokens", *(k for k in OPTIONAL_FIELDS if k in e)):
            if not SAFE.match(str(e[k])):
                raise ValueError(f"unsafe {k} in runtime validation environment")
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,40}", e["id"]) or not re.fullmatch(r"[\w./-]{0,40}", e["source_prefix"]):
            raise ValueError("bad environment id or prefix")
        if not re.fullmatch(r"[A-Za-z0-9_./~ -]{0,200}", e["prepare"]):
            raise ValueError("unsafe prepare command")
        # the reset before each run must prepare this environment's own slot (never another copy's)
        slots = {m.group(1) for k in ("plan", "source", "seed", "tokens") for m in [re.search(r"/slots/([^/]+)/", str(e[k]))] if m}
        named = re.findall(r"--slot\s+(\S+)", e["prepare"])
        if named and (len(named) != 1 or slots != {named[0]}):
            # e.g. a fixed copy registered before its reset was retargeted: never used (it would reset another copy),
            # and the other environments still load
            print(f"runtime validation: environment {e['id']} skipped: its reset prepares another slot", file=sys.stderr)
            continue
        out.setdefault(e["org"], {})[e["id"]] = e
    return out


DOCKER_VM = re.compile(r"^docker/([a-z_][a-z0-9_-]{0,31})/(\d{1,3}(?:\.\d{1,3}){3}|[a-z0-9][a-z0-9.-]{0,62})/(vx-[a-z0-9_-]{1,40})$")


def _managed_hosts_file() -> str:
    return os.path.expanduser(os.environ.get("VULNIX_MANAGED_HOSTS", "~/.vulnix/managed-hosts.json"))


def ssh_command(user: str, host: str) -> list[str]:
    """SSH to a machine the operator registered as managed: listed in the managed-hosts file (owner-only, 0600) with
    its pinned host key. Key authentication only, the host key checked strictly against the pinned one (never learned
    on first use), so code and evidence travel only, encrypted, between the operator's own registered machines."""
    path = _managed_hosts_file()
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        raise ValueError("no managed-hosts registry: register the machine first") from None
    with os.fdopen(fd, encoding="utf-8") as f:
        st = os.fstat(f.fileno())
        if st.st_mode & 0o077 or st.st_uid != os.getuid():
            raise ValueError("the managed-hosts registry must be the operator's own file, unreadable by others (chmod 600)")
        try:
            listed = json.load(f).get("hosts") or []
        except (ValueError, AttributeError):
            raise ValueError("the managed-hosts registry is not valid JSON") from None
    entry = next((h for h in listed if isinstance(h, dict) and h.get("user") == user and h.get("host") == host), None)
    key = str((entry or {}).get("host_key", ""))
    if not entry or not re.fullmatch(r"(ssh-ed25519|ecdsa-sha2-nistp256|ssh-rsa) [A-Za-z0-9+/=]{40,800}", key):
        raise ValueError(f"{user}@{host} is not a registered managed machine with a pinned host key")
    known = f"{path}.{re.sub(r'[^A-Za-z0-9.-]', '_', host)}.known_hosts"  # one per host: concurrent runs never race
    line = f"{host} {key}\n"
    try:
        current = open(known, encoding="utf-8").read()
    except OSError:
        current = ""
    if current != line:
        fd = os.open(known, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(line)
    return ["ssh", "-F", "/dev/null", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={known}",
            "-o", "GlobalKnownHostsFile=/dev/null", "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no",
            f"{user}@{host}"]


def vm_command(vm: str, script: str) -> list[str]:
    """How a registered environment is reached: a local Lima VM by name, or a container on another machine of the
    operator's ("docker/<user>/<host>/<container>", reached over SSH with key auth; the container itself has no
    network during verification)."""
    m = DOCKER_VM.match(vm)
    if m:
        user, host, container = m.groups()
        remote = " ".join(shlex.quote(x) for x in ("docker", "exec", "-i", container, "bash", "-lc", script))
        return [*ssh_command(user, host), remote]
    return ["limactl", "shell", vm, "--", "bash", "-lc", script]


def limactl_shell(vm: str, script: str, timeout: float) -> tuple[int, str]:
    try:
        p = subprocess.run(vm_command(vm, script), capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        return 124, ""
    return p.returncode, p.stdout[:MAX_OUTPUT]


def limactl_spawn(vm: str, script: str) -> subprocess.Popen:
    return subprocess.Popen(vm_command(vm, script), stdout=subprocess.PIPE, stdin=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, text=True, start_new_session=True)


class RuntimeValidationControl:
    def __init__(self, service, environments: dict[str, dict], *, shell=None, spawn=None):
        self.service = service
        self.environments = environments
        # looked up at call time so a deployment (or a test) can replace how the VM is reached
        self.shell = shell or (lambda *a: limactl_shell(*a))
        self.spawn = spawn or (lambda *a: limactl_spawn(*a))
        self.described: dict[str, dict] = {}
        self.job = None
        # a run whose stop could not be confirmed inside the VM: nothing new starts until it is confirmed gone
        self.unstopped: set[str] = set()

    # ---- what the environment holds now -------------------------------------------------------------------------
    def describe(self, env_id: str, refresh: bool = False, actor: str | None = None) -> dict:
        env = self.environments[env_id]
        if not refresh and env_id in self.described:
            return self.described[env_id]
        if actor is not None:
            svc = self.service
            with svc._lock:
                if not self._enabled():
                    raise ValueError("停止中か、前の検証の回収を確認できません")
                if self.job is not None and self.job["status"] in ("running", "cancelling"):
                    raise ValueError("検証の実行中は確認できません")
                svc._audit_first("runtime_validation.described", actor=actor, environment=env_id)
            self._confirm_stopped(env)
        script = (f"cd {env['workdir']} && python3 -m aegis.local_validation.runner {env['plan']} && "
                  f"python3 -c 'import json,sys; from aegis.local_validation.attest import source_manifest; "
                  f"print(json.dumps(source_manifest(sys.argv[1], sys.argv[2])))' {env['source']} '{env['source_prefix']}'")
        rc, out = self.shell(env["vm"], script, 120)
        if rc != 0:
            raise ValueError("隔離環境に接続できないか、検証計画が用意されていません")
        # the VM's output is untrusted data: re-validate the plan and recompute its digest here
        try:
            decoder = json.JSONDecoder()
            shown, end = decoder.raw_decode(out.strip())
            source = json.loads(out.strip()[end:].strip())
            plan = validate_plan(shown["plan"])
            if not (isinstance(source, dict) and re.fullmatch(r"[0-9a-f]{64}", str(source.get("sha256", "")))
                    and isinstance(source.get("files"), int) and source.get("prefix") == env["source_prefix"]):
                raise ValueError("bad source digest")
        except (ValueError, KeyError, TypeError, PlanError):
            raise ValueError("隔離環境から読み取った検証計画またはコードの情報が不正です") from None
        d = {"plan": plan, "plan_sha256": plan_digest(plan), "source": {"sha256": source["sha256"], "files": source["files"], "prefix": source["prefix"]},
             "checked_at": time.time()}
        if env.get("base_source"):
            # a fixed copy: the code it was made from (must be the code selected on the screen) and the proposed patch
            rc, more = self.shell(env["vm"], (f"cd {env['workdir']} && python3 -c 'import json,sys; from aegis.local_validation.attest import fix_info; "
                                              f"print(json.dumps(fix_info(*sys.argv[1:4])))' {env['base_source']} '{env['source_prefix']}' {env['patch']}"), 120)
            try:
                extra = json.loads(more.strip()) if rc == 0 else None
                base, patch = extra["base"], extra["patch"]
                if not (re.fullmatch(r"[0-9a-f]{64}", str(base.get("sha256", ""))) and isinstance(base.get("files"), int)
                        and isinstance(patch, str) and len(patch) <= 300000):
                    raise ValueError
            except (ValueError, KeyError, TypeError, AttributeError):
                raise ValueError("修正案を適用したコピーの元のコードを確認できません") from None
            import hashlib
            d["base"] = {"sha256": base["sha256"], "files": base["files"], "prefix": env["source_prefix"]}
            d["patch"] = patch
            d["patch_sha256"] = hashlib.sha256(patch.encode()).hexdigest()
            # the copy must hold exactly the original code plus this patch (recomputed from the original's files)
            patched = extra.get("patched")
            if not (isinstance(patched, dict) and patched.get("sha256") == d["source"]["sha256"]):
                raise ValueError("修正案を適用したコピーのコードが、元のコードに修正案を適用したものと一致しません")
            d["patched_sha256"] = patched["sha256"]
        self.described[env_id] = d
        return d

    def _enabled(self):
        svc = self.service
        return (svc.gateway.state.value == "running" and svc.a.state not in ("paused", "stopped")
                and not svc._persist_error and not svc.system_status()["unstopped_workers"] and not self.unstopped)

    def view(self):
        svc = self.service
        with svc._lock:
            job = self.job
            public = None
            if job is not None:
                public = {k: job[k] for k in ("id", "environment", "requester", "status", "receipt", "plan_sha256", "source_sha256", "started_at", "finished_at")}
                approval = svc.a.approvals.get(job["id"])
                public["approval"] = deepcopy(approval)
                if job["status"] == "waiting" and (not approval or approval["status"] == "rejected"
                        or time.monotonic() >= job["deadline"] or job["generation"] != svc._run_generation):
                    public["status"] = "expired"
            # the folder prefix lets the screen offer the environments that hold the selected folder's code
            envs = [{"id": e["id"], "title": e["title"], "source_prefix": e["source_prefix"], "described": self.described.get(e["id"])}
                    for e in self.environments.values()]
            return {"environments": envs, "job": public, "available": self._enabled(), "assessment": svc.a.id,
                    "unstopped": sorted(self.unstopped)}

    # ---- lifecycle ------------------------------------------------------------------------------------------------
    def request(self, env_id, plan_sha256, source_sha256, actor, authority):
        if env_id not in self.environments or not HEX64.match(str(plan_sha256)) or not HEX64.match(str(source_sha256)):
            raise ValueError("対応する隔離検証環境がありません")
        now = self.describe(env_id, refresh=True, actor=actor)
        if now["plan_sha256"] != plan_sha256 or now["source"]["sha256"] != source_sha256:
            raise ValueError("隔離環境の検証計画または対象コードが、表示した内容と一致しません")
        svc = self.service
        with authority.lease(), svc._lock:
            if not self._enabled():
                raise ValueError("停止中か、前の検証の回収を確認できません")
            if self.job is not None:
                old = self.job
                approval = svc.a.approvals.get(old["id"], {})
                active = old["status"] in ("running", "cancelling") or (
                    old["status"] == "waiting" and old["generation"] == svc._run_generation
                    and approval.get("status") != "rejected" and time.monotonic() < old["deadline"])
                if active:
                    raise ValueError("既存の検証依頼を完了または中断してください")
                if approval.get("approval_ref"):
                    svc.approval_store.revoke(approval["approval_ref"])
                svc.a.approvals.pop(old["id"], None)
            aid = "req_" + secrets.token_hex(16)
            action = ACTION_PREFIX + plan_sha256
            svc._audit_first("runtime_validation.requested", request=aid, actor=actor, environment=env_id,
                             plan_sha256=plan_sha256, source_sha256=source_sha256)
            svc.a.approvals[aid] = {"id": aid, "action": action, "risk_level": "L2", "title": "隔離環境での実行時検証（A2B）",
                                    "description": f"{self.environments[env_id]['title']} ／ 計画 SHA-256 {plan_sha256} ／ コード SHA-256 {source_sha256} ／ "
                                                   f"{len(now['plan']['checks'])}項目・合成データ・外部通信遮断",
                                    "status": "pending", "decided_by": None, "decided_at": None, "approval_ref": None,
                                    "local_requester": actor, "runtime_validation": True}
            self.job = {"id": aid, "environment": env_id, "requester": actor, "authority": authority, "approver_authority": None,
                        "status": "waiting", "receipt": None, "plan_sha256": plan_sha256, "source_sha256": source_sha256,
                        "deadline": time.monotonic() + APPROVAL_TTL, "generation": svc._run_generation,
                        "cancel": threading.Event(), "proc": None, "started_at": None, "finished_at": None}
            svc._publish_approval(aid)

    def _waiting(self, aid):
        job = self.job
        if (not job or aid != job["id"] or job["status"] != "waiting" or not self._enabled()
                or job["generation"] != self.service._run_generation or time.monotonic() >= job["deadline"]):
            raise ValueError("実行依頼が失効しました")
        return job

    def decide(self, aid, decision, actor, approver_class, authority):
        svc = self.service
        with authority.lease(), svc._lock:
            job = self._waiting(aid)
            svc.decide_approval(aid, decision, actor, approver_class=approver_class, local=True)
            if decision == "approve":
                job["approver_authority"] = authority

    def start(self, aid, actor, authority):
        svc = self.service
        with authority.lease(), svc._lock:
            job = self._waiting(aid)
            record = svc.a.approvals[aid]
            if actor != job["requester"] or record["status"] != "approved" or not job["approver_authority"]:
                raise ValueError("依頼者と独立した承認責任者の承認が必要です")
            with job["authority"].lease(), job["approver_authority"].lease():
                approval = record["approval_ref"]
                svc.approval_store.check(approval, "eng_demo", "lab", record["action"])
                if not ACTIVE_RUNS.acquire(blocking=False):
                    raise ValueError("隔離検証が実行中です")
                try:
                    svc._audit_first("runtime_validation.started", request=aid, actor=actor, approval=approval,
                                     approver=record["decided_by"], action=record["action"])
                    job["run_id"] = secrets.token_hex(16)
                    job["status"] = "running"
                    job["started_at"] = time.time()
                    threading.Thread(target=self._execute, args=(job, authority, approval), name="runtime-validation", daemon=True).start()
                except BaseException:
                    ACTIVE_RUNS.release()
                    job["status"] = "failed"
                    svc.approval_store.revoke(approval)
                    raise

    def cancel(self, aid, actor, approver):
        svc = self.service
        with svc._lock:
            job = self.job
            if not job or aid != job["id"] or (actor != job["requester"] and not approver):
                raise ValueError("中断できる実行がありません")
            if job["status"] not in ("waiting", "running", "cancelling"):
                return
            approval = svc.a.approvals.get(aid, {})
            if approval.get("approval_ref"):
                svc.approval_store.revoke(approval["approval_ref"])
            was_waiting = job["status"] == "waiting"
            job["status"] = "cancelled" if was_waiting else "cancelling"
            job["cancel"].set()
            audit_error = svc._audit_reduction("runtime_validation.cancelled", request=aid, actor=actor)
            if was_waiting and approval.get("status") == "pending":
                audit_error = svc._decide(aid, "reject", actor) or audit_error
        self._kill(job)
        if audit_error:
            raise audit_error

    def _kill(self, job):
        """Stop the run on the host and inside the VM, and confirm it. The VM side: a stop file the runner checks before
        every request, then every process tagged with this run id is killed and the absence is confirmed. An unconfirmed
        stop keeps new runs refused (view() shows it) until a later check finds no tagged process."""
        proc = job.get("proc")
        if proc is not None and proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass
        env = self.environments.get(job["environment"])
        run_id = job.get("run_id")
        if not env or not run_id:
            return
        tag = f"vx-run-{run_id}"
        # "[v]x-run-…" matches the tag but not this command line itself
        script = (f"touch /tmp/vx-stop-{run_id}; for i in $(seq 1 20); do pkill -KILL -f '[v]{tag[1:]}'; "
                  f"pgrep -f '[v]{tag[1:]}' > /dev/null || exit 0; sleep 0.5; done; exit 1")
        try:
            rc, _ = self.shell(env["vm"], script, 30)
        except (OSError, subprocess.SubprocessError):
            rc = 1
        if rc != 0:
            self.unstopped.add(run_id)

    def _confirm_stopped(self, env):
        """Clear unconfirmed stops once no tagged run process is left in the VM."""
        if not self.unstopped:
            return
        rc, _ = self.shell(env["vm"], "pgrep -f '[v]x-run-' > /dev/null && exit 1 || exit 0", 30)
        if rc == 0:
            self.unstopped.clear()

    def _accept(self, raw, job) -> dict:
        """Keep only the evidence fields, and recompute every verdict here from the observations (the VM is not trusted
        to judge): role verdicts from status / marker / database change, check verdicts, and "defended" only with a
        confirmed isolated environment."""
        env = self.environments[job["environment"]]
        plan = self.described.get(job["environment"], {}).get("plan")
        if not isinstance(raw, dict) or raw.get("kind") != "vulnix.runtime_a2b.v1" or not plan:
            raise ValueError("unexpected report")
        att = raw.get("attestation") if isinstance(raw.get("attestation"), dict) else {}
        isolated = (att.get("ok") is True and (att.get("egress") or {}).get("ok") is True and (att.get("application") or {}).get("ok") is True
                    and (att.get("code_loaded") or {}).get("ok") is True)
        checks = {c["id"]: c for c in plan["checks"]}
        results = []
        for r in raw.get("results") or []:
            c = checks.get(r.get("id")) if isinstance(r, dict) else None
            if c is None:
                continue
            roles = {}
            # allowed callers first: a refused caller's validation-style answer counts as a refusal only next to the
            # owner's identical request that worked (its change observed)
            for role, expect in sorted(c["expect"].items(), key=lambda kv: kv[1] != "allow"):
                o = (r.get("roles") or {}).get(role) or {}
                status = o.get("status") if isinstance(o.get("status"), int) else None
                seen, changed = o.get("marker_seen") is True, o.get("state_changed") if o.get("state_changed") in (True, False) else None
                secret = o.get("secret_seen") is True and bool(c.get("secret")) and expect == "deny"
                own = next(((r.get("roles") or {}).get(k) or {} for k, e in c["expect"].items() if e == "allow"), {})
                ghost = (o.get("same_as_missing") is True and c["method"] == "GET" and expect == "deny" and bool(c["params"])
                         and status is not None and 200 <= status < 300 and isinstance(o.get("missing_sha256"), str)
                         and o.get("missing_sha256") == o.get("body_sha256") and own.get("body_sha256") not in (None, o.get("missing_sha256")))
                own_changed = o.get("own_changed") if o.get("own_changed") in (True, False) else None
                owner_ok = any(v["expect"] == "allow" and v["verdict"] == assertions.ALLOWED and v["state_changed"] is True for v in roles.values())
                v = assertions.role_verdict(expect, role, status, seen, c["allow_proof"], changed, secret, c.get("exposure"),
                                            c.get("declared_auth", False), ghost, own_changed, owner_ok and c["method"] not in ("GET", "HEAD"))
                if c.get("state") and changed is None and not (seen or secret):  # the database effect was not observed
                    v = assertions.BASELINE_FAILED if expect == "allow" else (v if v == assertions.EXPLOITED else assertions.INCONCLUSIVE)
                roles[role] = {"expect": expect, "status": status, "marker_seen": seen, "secret_seen": secret, "state_changed": changed,
                               **({"same_as_missing": True} if ghost else {}),
                               **({"own_changed": own_changed} if own_changed is not None else {}),
                               **({"reset": o["reset"]} if o.get("reset") in (True, False) else {}), "verdict": v}
            verdict = assertions.check_verdict({k: v["verdict"] for k, v in roles.items()})
            if verdict == assertions.CHECK_DEFENDED and not isolated:
                verdict = assertions.CHECK_UNVERIFIED
            results.append({"id": c["id"], "kind": c["kind"], "method": c["method"], "path": c["path"], "verdict": verdict, "roles": roles,
                            **({"exposure": c["exposure"], "declared_auth": c.get("declared_auth", False)} if c.get("exposure") else {})})
        # a planned check the VM did not report is unverified, never silently absent
        reported = {r["id"] for r in results}
        results += [{"id": c["id"], "kind": c["kind"], "method": c["method"], "path": c["path"], "verdict": assertions.CHECK_UNVERIFIED, "roles": {}}
                    for c in plan["checks"] if c["id"] not in reported]
        b = raw.get("bindings") if isinstance(raw.get("bindings"), dict) else {}
        src = b.get("source") if isinstance(b.get("source"), dict) else {}
        summary = {}
        for r in results:
            summary[r["verdict"]] = summary.get(r["verdict"], 0) + 1
        return {"kind": "vulnix.runtime_a2b.v1", "state_reset": raw.get("state_reset") if raw.get("state_reset") in ("snapshot", "none") else "none",
                "plan_sha256": str(raw.get("plan_sha256", ""))[:64], "report_sha256": str(raw.get("report_sha256", ""))[:64],
                "target": plan["target"], "environment": plan["environment"], "finished_at": str(raw.get("finished_at", ""))[:40],
                "attestation": {"ok": isolated, "egress": {"ok": (att.get("egress") or {}).get("ok") is True},
                                "application": {"ok": (att.get("application") or {}).get("ok") is True,
                                                "problems": [str(x)[:200] for x in ((att.get("application") or {}).get("problems") or [])][:20]},
                                "code_loaded": {"ok": (att.get("code_loaded") or {}).get("ok") is True}},
                "bindings": {"source": {"sha256": str(src.get("sha256", ""))[:64], "files": src.get("files") if isinstance(src.get("files"), int) else 0,
                                        "prefix": env["source_prefix"]},
                             "seed_sha256": str(b.get("seed_sha256") or "")[:64], "plan_sha256": str(raw.get("plan_sha256", ""))[:64]},
                "summary": summary, "results": results, "unplanned": plan.get("unplanned", [])}

    def _execute(self, job, starter, approval):
        svc = self.service
        env = self.environments[job["environment"]]
        done = threading.Event()
        requester, approver = job["authority"], job["approver_authority"]

        def permit():
            if (job["cancel"].is_set() or job["generation"] != svc._run_generation
                    or svc.gateway.state.value != "running" or svc.a.state in ("paused", "stopped")
                    or time.monotonic() >= job["deadline"] + RUN_LIMIT):
                raise RuntimeLimitError("runtime validation authority ended")

        @contextmanager
        def lease():
            with requester.lease(), starter.lease(), approver.lease():
                permit()
                yield

        def watch():
            while not done.wait(0.2):
                try:
                    with lease():
                        pass
                except (PolicyError, RuntimeLimitError, PermissionError, RuntimeError, ValueError):
                    job["cancel"].set()
                    self._kill(job)
                    return

        report, out = None, ""
        monitor = threading.Thread(target=watch, name="runtime-validation-authority", daemon=True)
        try:
            monitor.start()
            with lease():
                pass
            rid = job["run_id"]
            tmp, stop = f"/tmp/vx-run-{rid}.json", f"/tmp/vx-stop-{rid}"
            # every process of this run carries the tag vx-run-<id> in its command line (see _kill)
            script = (f"[ -e {stop} ] && exit 3; cd {env['workdir']} && {env['prepare'] or 'true'} > /dev/null 2>&1 && [ ! -e {stop} ] && "
                      f"set -a && . {env['tokens']} && set +a && "
                      f"python3 -m aegis.local_validation.runner {env['plan']} --approve {job['plan_sha256']} --source {env['source']} "
                      f"--source-prefix '{env['source_prefix']}' --seed {env['seed']} --stop-file {stop} "
                      f"--running-source {env['seed'].rsplit('/', 1)[0]}/running-source --reset-dyn {env['seed'].rsplit('/', 1)[0]} --out {tmp} > /dev/null; head -c {MAX_OUTPUT} {tmp}; rm -f {tmp} {stop}")
            with svc._lock:
                permit()
                proc = self.spawn(env["vm"], script)
                job["proc"] = proc
            if job["cancel"].is_set():  # cancelled while the process was being started
                self._kill(job)
            try:
                out, _ = proc.communicate(timeout=RUN_LIMIT)
            except subprocess.TimeoutExpired:
                self._kill(job)
                out = ""
            out = (out or "")[:MAX_OUTPUT]
            if not job["cancel"].is_set() and out.strip():
                report = self._accept(json.loads(out), job)
        except (PolicyError, RuntimeLimitError, PermissionError, RuntimeError, ValueError, OSError):
            report = None
        finally:
            done.set()
            try:
                with lease(), svc._lock:
                    record = svc.a.approvals.get(job["id"], {})
                    svc.approval_store.check(approval, "eng_demo", "lab", record["action"])
                    if report is None:
                        raise ValueError("no report")
                    src = (report.get("bindings") or {}).get("source") or {}
                    if report.get("plan_sha256") != job["plan_sha256"] or src.get("sha256") != job["source_sha256"]:
                        raise ValueError("observed plan or code differs from the approval")
                    receipt = {"run_id": job["run_id"], "request": job["id"], "approval": approval, "approved_by": record["decided_by"],
                               "requester": job["requester"], "assessment": svc.a.id, "environment": job["environment"], "result": report}
                    import hashlib
                    digest = hashlib.sha256(json.dumps(receipt, sort_keys=True).encode()).hexdigest()
                    svc._audit_first("runtime_validation.finished", request=job["id"], run=job["run_id"], approval=approval,
                                     receipt_sha256=digest, summary=report.get("summary"), isolated=bool((report.get("attestation") or {}).get("ok")))
                    job["receipt"] = {**receipt, "receipt_sha256": digest}
                    job["status"] = "completed"
            except Exception:
                with svc._lock:
                    job["status"] = "cancelled" if (job["cancel"].is_set() or job["generation"] != svc._run_generation
                                                    or svc.a.state in ("paused", "stopped")) else "failed"
            finally:
                ACTIVE_RUNS.release()
                with svc._lock:
                    job["finished_at"] = time.time()
                    job["proc"] = None
                    svc.approval_store.revoke(approval)
                    job["authority"] = None
                    job["approver_authority"] = None
