"""Coverage contract enforcement (code-gated completion).

Adds a reusable coverage contract abstraction tied to existing Coverage Engine
and Accountability. No second coverage system is created.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from typing import Any

from common import WS, fail, now_iso, read_json, write_json
from accountability import is_legacy

CONTRACTS_FILE = WS / "coverage-contracts.json"


@dataclass
class RequiredCheck:
    key: str  # e.g. "idor_read", "xss_dom"
    category: str | None = None  # canonical vuln category
    operation_ids: list[str] | None = None
    identity: str | None = None
    auth_state: str | None = None
    evidence_required: bool = True
    reason_required_if_blocked: bool = True
    must_be_tested_or_blocked_or_excluded_or_pending: bool = True

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["operation_ids"] = d.get("operation_ids") or []
        return d


def _contracts() -> dict[str, Any]:
    if CONTRACTS_FILE.exists():
        return read_json(CONTRACTS_FILE)
    return {"contracts": [], "updated_at": now_iso()}


def _save(c: dict[str, Any]) -> None:
    c["updated_at"] = now_iso()
    write_json(CONTRACTS_FILE, c)


def slug(key: str) -> str:
    return re.sub(r"[^a-z0-9_]+", "_", key.lower()).strip("_") or "check"


def build_contract(
    task_id: str,
    required_checks: list[dict[str, Any]] | None = None,
    operation_ids: list[str] | None = None,
) -> dict[str, Any]:
    task_path = None
    from task_queue import get_task, task_path

    task = get_task(task_id)
    if task is None:
        fail(f"task {task_id} not found")
    if is_legacy(task):
        fail(f"cannot build coverage contract for legacy task {task_id}")

    checks: list[dict[str, Any]] = []
    for rc in required_checks or []:
        checks.append(
            {
                "key": rc.get("key") or slug(rc.get("category") or "check"),
                "category": rc.get("category"),
                "operation_ids": rc.get("operation_ids") or operation_ids or [],
                "identity": rc.get("identity"),
                "auth_state": rc.get("auth_state"),
                "evidence_required": rc.get("evidence_required", True),
                "reason_required_if_blocked": rc.get("reason_required_if_blocked", True),
            }
        )
    contract = {
        "contract_id": f"CC-{task_id}",
        "task_id": task_id,
        "agent": task.get("agent"),
        "operation_ids": operation_ids or [],
        "required_checks": checks,
        "created_at": now_iso(),
        "satisfied": False,
        "satisfaction_reason": "",
    }
    c = _contracts()
    # replace if exists
    c["contracts"] = [x for x in c["contracts"] if x["contract_id"] != contract["contract_id"]]
    c["contracts"].append(contract)
    _save(c)
    return contract


def get_contract(contract_id: str | None = None, task_id: str | None = None) -> dict[str, Any] | None:
    c = _contracts()
    for cc in c["contracts"]:
        if contract_id and cc["contract_id"] == contract_id:
            return cc
        if task_id and cc["task_id"] == task_id:
            return cc
    return None


def evaluate_contract(task_id: str) -> dict[str, Any]:
    from task_queue import get_task

    task = get_task(task_id)
    if task is None:
        fail(f"task {task_id} not found")
    if is_legacy(task):
        return {"task_id": task_id, "legacy": True, "satisfied": True, "missing": []}

    cc = get_contract(task_id=task_id)
    if cc is None:
        return {"task_id": task_id, "legacy": False, "satisfied": True, "missing": [], "no_contract": True}

    import coverage_engine as ce

    missing: list[dict[str, Any]] = []
    for rc in cc.get("required_checks", []):
        cat = rc.get("category")
        opids = rc.get("operation_ids") or cc.get("operation_ids") or []
        # find any coverage event for this check context
        has = False
        if cat:
            try:
                cat_c = ce.canonical_category(cat)
            except Exception:
                missing.append({"key": rc["key"], "reason": "unknown_category"})
                continue
            for oid in opids:
                evs = ce.events_for(oid, cat_c)
                if evs:
                    has = True
                    break
            if not has and not opids:
                # no opids specified, look for any event of this category tied to task
                for ev in ce._ledger().get("events", []):  # type: ignore[attr-defined]
                    if ev.get("category") == cat_c and ev.get("task_id") == task_id:
                        has = True
                        break
        else:
            # no category specified - consider satisfied if any coverage event tied to task exists for this key context
            for ev in ce._ledger().get("events", []):  # type: ignore[attr-defined]
                if ev.get("task_id") == task_id:
                    has = True
                    break
        if not has:
            missing.append({"key": rc["key"], "category": rc.get("category"), "operation_ids": opids})
    satisfied = len(missing) == 0
    cc["satisfied"] = satisfied
    cc["satisfaction_reason"] = "all required checks have coverage events" if satisfied else "missing coverage events"
    c = _contracts()
    c["contracts"] = [x if x["contract_id"] != cc["contract_id"] else cc for x in c["contracts"]]
    _save(c)
    return {"task_id": task_id, "satisfied": satisfied, "missing": missing, "contract_id": cc["contract_id"]}


def ensure_coverage_contract_satisfied(task_id: str) -> None:
    ev = evaluate_contract(task_id)
    if ev.get("legacy") or ev.get("no_contract"):
        return
    if not ev.get("satisfied"):
        miss = ", ".join(m["key"] for m in ev.get("missing", []))
        fail(f"coverage contract not satisfied for task {task_id}: missing required coverage ({miss})")
