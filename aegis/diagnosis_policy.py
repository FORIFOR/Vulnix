"""Operator-approved, per-target permission to diagnose a real site.

The process-wide switch (VULNIX_REAL_SERVICE_DIAGNOSIS) only says whether real-site
diagnosis exists in this environment at all. When VULNIX_DIAGNOSIS_POLICY_FILE is set,
a diagnosis of a real site additionally needs one entry in that operator-owned file
for exactly this organization and origin: a time window of at most 7 days, a run
budget, a requester and a different approver, and whom to call to stop it.
Everything else is refused: a missing, unreadable, writable-by-others or invalid file,
an unknown organization or origin, a window not yet open or already over, a spent
budget. Ownership proof and the person's own scope review are still required; this
narrows them, it never replaces them.
"""
from __future__ import annotations

import contextlib
import json
import os
import re
import sqlite3
import stat
from dataclasses import dataclass
from pathlib import Path

from .ownership import parse_service_target
from .tenancy import valid_org_id

_MAX_FILE = 64 * 1024
_MAX_WINDOW = 7 * 86400
_NAME = re.compile(r"[A-Za-z0-9._-]{1,64}")


@dataclass(frozen=True)
class Permit:
    id: str
    org: str
    url: str
    not_before: int
    expires_at: int
    max_runs: int
    requested_by: str
    approved_by: str
    stop_contact: str


def required() -> bool:
    """True when this environment diagnoses real sites only under a per-target permit."""
    return bool((os.environ.get("VULNIX_DIAGNOSIS_POLICY_FILE") or "").strip())


def _path() -> Path | None:
    name = (os.environ.get("VULNIX_DIAGNOSIS_POLICY_FILE") or "").strip()
    return Path(name) if name and Path(name).is_absolute() else None


def load() -> dict[tuple[str, str], Permit]:
    """The permits in the operator file; any defect in the file yields none at all."""
    path = _path()
    if path is None:
        return {}
    try:
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.geteuid())
                    or info.st_mode & 0o022):
                return {}
            raw = stream.read(_MAX_FILE + 1)
        rows = json.loads(raw) if len(raw) <= _MAX_FILE else None
        if not isinstance(rows, list) or len(rows) > 50:
            return {}
        permits: dict[tuple[str, str], Permit] = {}
        ids = set()
        for row in rows:
            permit = Permit(**row)
            target = parse_service_target(permit.url)
            if (not isinstance(permit.id, str) or not _NAME.fullmatch(permit.id) or permit.id in ids
                    or not isinstance(permit.org, str) or not valid_org_id(permit.org)
                    or permit.url != target["target_url"] or target["is_local_lab"]
                    or type(permit.not_before) is not int or type(permit.expires_at) is not int
                    or not 0 < permit.expires_at - permit.not_before <= _MAX_WINDOW
                    or type(permit.max_runs) is not int or not 1 <= permit.max_runs <= 20
                    or not isinstance(permit.requested_by, str) or not _NAME.fullmatch(permit.requested_by)
                    or not isinstance(permit.approved_by, str) or not _NAME.fullmatch(permit.approved_by)
                    or permit.requested_by == permit.approved_by
                    or not isinstance(permit.stop_contact, str) or not 1 <= len(permit.stop_contact.strip()) <= 200):
                return {}
            key = (permit.org, permit.url)
            if key in permits:
                return {}
            permits[key] = permit
            ids.add(permit.id)
        return permits
    except (OSError, UnicodeError, ValueError, TypeError, AttributeError, OverflowError):
        return {}


def find(org: str, url: str, now: float) -> Permit | None:
    """The permit for this organization and origin that is open at `now`, if any."""
    permit = load().get((org, url))
    if permit is None or not permit.not_before <= now < permit.expires_at:
        return None
    return permit


def use(permit: Permit) -> bool:
    """Spend one run of the permit; False (nothing spent) when none is left or the
    ledger beside the policy file cannot be trusted."""
    path = _path()
    if path is None:
        return False
    ledger = path.parent / "diagnosis-runs.sqlite3"
    try:
        try:
            os.close(os.open(ledger, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
        except FileExistsError:
            pass
        info = ledger.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            return False
        with contextlib.closing(sqlite3.connect(ledger, timeout=3)) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE IF NOT EXISTS runs (permit_id TEXT PRIMARY KEY, used INTEGER NOT NULL)")
            row = db.execute("SELECT used FROM runs WHERE permit_id = ?", (permit.id,)).fetchone()
            if row and row[0] >= permit.max_runs:
                db.rollback()
                return False
            db.execute("INSERT INTO runs VALUES (?, 1) ON CONFLICT(permit_id) DO UPDATE SET used = used + 1",
                       (permit.id,))
            db.commit()
        return True
    except (sqlite3.Error, OSError):
        return False
