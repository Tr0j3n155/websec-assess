"""Browser lease manager (serial browser discovery ownership).

One authenticated browser session per target/cycle/owner: parallel
investigation fans out AFTER browser discovery produces leads, never during
the walk itself. Leases are owner-scoped (run + cycle + role); release is by
exact owner or owner prefix, never by slot number.

Intervention states for human-required situations (CAPTCHA, MFA, email
confirmation, blocked flow, unavailable environment, missing integration):
  BLOCKED | HUMAN_INTERVENTION_REQUIRED | NOT_CONFIGURED
An incomplete flow is never converted into a false negative.

Persistence: workspace/browser-leases.json
"""

from __future__ import annotations

from common import WS, fail, now_iso, read_json, write_json

LEASES_FILE = WS / "browser-leases.json"

ROLES = ["recon", "access-a", "access-b", "sweep-unauth", "browser-walk",
         "critical", "escalate-unauth", "proof"]
INTERVENTIONS = ["BLOCKED", "HUMAN_INTERVENTION_REQUIRED", "NOT_CONFIGURED"]


def _leases() -> dict:
    if LEASES_FILE.exists():
        return read_json(LEASES_FILE)
    return {"leases": [], "updated_at": now_iso()}


def _save(lg: dict) -> dict:
    lg["updated_at"] = now_iso()
    write_json(LEASES_FILE, lg)
    return lg


def acquire(owner: str, role: str, origins: list[str] | None = None) -> dict:
    if not owner or ":" not in owner:
        fail("lease owner must be run-scoped (e.g. '<prefix>:<cycle>:<role>'); never a bare profile number")
    lg = _leases()
    active = [x for x in lg["leases"] if x["owner"] == owner and x["status"] == "ACTIVE"]
    if active:
        fail(f"owner '{owner}' already holds an active lease; release it first")
    lease = {"owner": owner, "role": role, "origins": origins or [],
             "status": "ACTIVE", "acquired_at": now_iso()}
    lg["leases"].append(lease)
    _save(lg)
    return lease


def release(owner: str, role: str = "") -> dict:
    lg = _leases()
    hit = False
    for lease in lg["leases"]:
        if lease["owner"] == owner and lease["status"] == "ACTIVE":
            if role and lease["role"] != role:
                continue
            lease["status"] = "RELEASED"
            lease["released_at"] = now_iso()
            hit = True
    if not hit:
        fail(f"no active lease for owner '{owner}'")
    _save(lg)
    return {"owner": owner, "released": True}


def release_prefix(prefix: str) -> dict:
    lg = _leases()
    count = 0
    for lease in lg["leases"]:
        if lease["owner"].startswith(prefix) and lease["status"] == "ACTIVE":
            lease["status"] = "RELEASED"
            lease["released_at"] = now_iso()
            count += 1
    _save(lg)
    return {"prefix": prefix, "released": count}


def intervene(owner: str, kind: str, detail: str = "") -> dict:
    """Record a human-required situation. Never a negative result."""
    if kind not in INTERVENTIONS:
        fail(f"unknown intervention '{kind}', expected one of {INTERVENTIONS}")
    lg = _leases()
    rec = {"owner": owner, "intervention": kind, "detail": detail, "recorded_at": now_iso()}
    lg.setdefault("interventions", []).append(rec)
    _save(lg)
    return rec


def active() -> list[dict]:
    return [x for x in _leases()["leases"] if x["status"] == "ACTIVE"]


def audit() -> dict:
    lg = _leases()
    act = active()
    return {"active_leases": [x["owner"] for x in act],
            "active_count": len(act),
            "clean": not act,
            "interventions": lg.get("interventions", [])}
