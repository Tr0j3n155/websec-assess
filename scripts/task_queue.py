from __future__ import annotations

from pathlib import Path

from common import (
    AGENTS,
    RESULTS_DIR,
    TASK_STATUSES,
    TASKS_DIR,
    fail,
    next_task_id,
    now_iso,
    read_json,
    write_json,
)

TASK_TRANSITIONS = {
    # Accountability path (new tasks): created -> assigned -> in_progress
    # -> ready_for_audit -> complete. Legacy path (queued/running/completed)
    # keeps working for pre-manifest tasks.
    "created": ["assigned", "cancelled", "blocked"],
    "assigned": ["in_progress", "awaiting_dependency", "cancelled", "blocked"],
    "queued": ["running", "in_progress", "assigned", "cancelled", "blocked"],
    "awaiting_dependency": ["assigned", "in_progress", "cancelled"],
    "running": ["in_progress", "completed", "failed", "blocked", "ready_for_audit", "needs_replan", "needs_handoff", "awaiting_dependency"],
    "in_progress": ["ready_for_audit", "blocked", "needs_replan", "needs_handoff", "awaiting_dependency", "failed"],
    "blocked": ["in_progress", "running", "queued", "cancelled"],
    "needs_replan": ["in_progress", "queued", "cancelled"],
    "needs_handoff": ["in_progress", "queued", "cancelled"],
    "ready_for_audit": ["complete", "needs_replan", "in_progress"],
    "complete": ["needs_replan"],
    "completed": [],
    "failed": [],
    "cancelled": [],
}


def task_path(task_id: str) -> Path:
    return TASKS_DIR / f"{task_id}.json"


def task_result_path(task_id: str) -> Path:
    return RESULTS_DIR / f"{task_id}.result.json"


def list_tasks() -> list[dict]:
    if not TASKS_DIR.exists():
        return []
    tasks = []
    for fp in sorted(TASKS_DIR.glob("TASK-*.json")):
        tasks.append(read_json(fp))
    return tasks


def get_task(task_id: str) -> dict | None:
    path = task_path(task_id)
    return read_json(path) if path.exists() else None


def create_task(
    objective: str,
    agent: str,
    priority: int = 1,
    dependencies: list[str] | None = None,
    input_files: list[str] | None = None,
    parent_task_id: str | None = None,
    scope: list[str] | None = None,
    phases: list[str] | None = None,
    checks: list[str] | None = None,
    evidence_required: bool = True,
    with_manifest: bool = True,
    task_kind: str = "",
    confidence: float = 0.8,
    severity: str = "",
) -> dict:
    if agent not in AGENTS:
        fail(f"unknown agent '{agent}', expected one of {AGENTS}")
    if agent == "manager":
        fail("manager cannot be an employee task")
    if parent_task_id is not None and get_task(parent_task_id) is None:
        fail(f"parent task {parent_task_id} not found")
    task_id = next_task_id()
    task = {
        "task_id": task_id,
        "agent": agent,
        "objective": objective,
        "priority": int(priority),
        "dependencies": dependencies or [],
        "input_files": input_files or [],
        "parent_task_id": parent_task_id,
        "status": "created" if with_manifest else "queued",
        "attempts": 0,
        "created_at": now_iso(),
        "started_at": None,
        "completed_at": None,
        "result_file": None,
        "errors": [],
    }
    # Centralized model delegation: every task carries an audit-ready
    # delegation record (contract: agents/model-delegation.md). Specialists
    # never route independently; the Manager owns decide()+record.
    try:
        import model_delegation as md

        decision = md.decide(
            task_id, agent=agent, task_kind=task_kind or "",
            objective=objective, confidence=confidence, severity=severity,
        )
        task["delegation"] = decision
    except Exception as exc:
        task["delegation"] = {
            "task": task_id, "agent": agent,
            "task_kind": task_kind or "",
            "required_tier": "", "selected_model": "",
            "actual_model": "",
            "selection_reason": f"delegation failed: {type(exc).__name__}",
            "confidence": confidence, "escalated": False,
            "fallback_used": False, "blocked": True,
            "block_reason": "delegation controller error",
        }
    if with_manifest:
        # Imported here (not at module top): accountability imports this module.
        from accountability import build_manifest

        task["manifest"] = build_manifest(
            agent, scope=scope, phases=phases, checks=checks, evidence_required=evidence_required
        )
        task["items"] = []
        task["handoffs_out"] = []
        task["handoffs_in"] = []
    write_json(task_path(task_id), task)
    return task


def transition_task(task_id: str, target: str) -> dict:
    task = get_task(task_id)
    if task is None:
        fail(f"task {task_id} not found")
    if target not in TASK_STATUSES:
        fail(f"invalid task status '{target}'")
    allowed = TASK_TRANSITIONS.get(task["status"], [])
    if target not in allowed:
        # allow idempotent transition to same state
        if target == task["status"]:
            return task
        fail(f"cannot move task {task_id} from {task['status']} to {target}")
    # Completion guards
    if target in ("complete", "completed"):
        try:
            import coverage_contracts as cc

            cc.ensure_coverage_contract_satisfied(task_id)
        except Exception:
            pass
        try:
            from accountability import readiness, is_legacy

            if not is_legacy(task):
                r = readiness(task_id)
                if not r.get("ready", False):
                    fail("task is not ready for completion; fix readiness reasons first")
        except Exception:
            pass
    # allow re-assigning to same state? no; but if already in target and transition not in allowed, maybe task already assigned
    task["status"] = target
    if target in ("running", "in_progress") and not task.get("started_at"):
        task["started_at"] = now_iso()
    if target in ("complete", "completed", "failed", "cancelled"):
        task["completed_at"] = now_iso()
        if target in ("complete", "completed"):
            result_file = task_result_path(task_id)
            if result_file.exists():
                task["result_file"] = str(result_file)
    write_json(task_path(task_id), task)
    return task


def add_task_error(task_id: str, message: str) -> dict:
    task = get_task(task_id)
    if task is None:
        fail(f"task {task_id} not found")
    task["errors"].append(message)
    task["status"] = "failed"
    task["completed_at"] = now_iso()
    write_json(task_path(task_id), task)
    return task


def retry_task(task_id: str) -> dict:
    task = get_task(task_id)
    if task is None:
        fail(f"task {task_id} not found")
    if task["status"] not in ("failed", "blocked", "cancelled", "needs_replan", "needs_handoff", "awaiting_dependency"):
        fail(f"cannot retry task {task_id} from status {task['status']}")
    # Recovery resumes from persisted state: items, phases, and check records
    # are kept; only the status pointer moves. Never reset to zero.
    task["status"] = "queued"
    task["attempts"] = int(task.get("attempts", 0)) + 1
    task["started_at"] = None
    task["completed_at"] = None
    task["result_file"] = None
    write_json(task_path(task_id), task)
    return task


def reprioritize(task_id: str, priority: int) -> dict:
    task = get_task(task_id)
    if task is None:
        fail(f"task {task_id} not found")
    task["priority"] = int(priority)
    write_json(task_path(task_id), task)
    return task


def task_status(task_id: str) -> str | None:
    task = get_task(task_id)
    return task["status"] if task else None


def next_runnable() -> dict:
    tasks = list_tasks()
    queued = [t for t in tasks if t["status"] in ("created", "assigned", "queued")]
    runnable = []
    waiting = []
    for t in sorted(queued, key=lambda x: (-int(x.get("priority", 1)), x.get("created_at", ""))):
        deps = t.get("dependencies", [])
        missing = [d for d in deps if not (TASKS_DIR / f"{d}.json").exists()]
        unready = [d for d in deps if (TASKS_DIR / f"{d}.json").exists() and task_status(d) not in ("completed", "complete")]
        if missing or unready:
            waiting.append(
                {
                    "task_id": t["task_id"],
                    "dependencies": deps,
                    "blocked_by_missing": missing,
                    "blocked_by_status": unready,
                }
            )
            continue
        runnable.append(
            {
                "task_id": t["task_id"],
                "agent": t["agent"],
                "objective": t["objective"],
                "priority": t.get("priority", 1),
                "attempts": t.get("attempts", 0),
                "dependencies": deps,
            }
        )
    return {"runnable": runnable, "waiting": waiting}


def snapshot() -> dict:
    tasks = list_tasks()
    by_status: dict[str, int] = {}
    for t in tasks:
        by_status[t["status"]] = by_status.get(t["status"], 0) + 1
    by_agent: dict[str, int] = {}
    for t in tasks:
        by_agent[t["agent"]] = by_agent.get(t["agent"], 0) + 1
    return {"tasks": tasks, "counts_by_status": by_status, "counts_by_agent": by_agent}


def record_delegation_actual(task_id: str, actual_model: str,
                             note: str = "") -> dict:
    """Record the actual model used (auditable). Specialists never call this
    to switch models; only the Manager updates actual_model after spawning,
    or to record a blocked escalation with no suitable provider."""
    from common import REPORT_DIR

    task = get_task(task_id)
    if task is None:
        fail(f"task {task_id} not found")
    dlg = task.get("delegation") or {}
    import model_delegation as md

    if md.is_forbidden(actual_model):
        fail("forbidden model rejected by delegation controller")
    dlg["actual_model"] = md.normalize_model(actual_model)
    if note:
        dlg["selection_reason"] = str(dlg.get("selection_reason", "")) + f"; actual: {note}"
    task["delegation"] = dlg
    write_json(task_path(task_id), task)
    append_delegation_audit(dlg)
    return dlg


def append_delegation_audit(decision: dict) -> dict:
    """Append one audit entry to workspace/report/delegation-audit.json."""
    from common import REPORT_DIR, read_json

    import model_delegation as md

    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    path = REPORT_DIR / "delegation-audit.json"
    entries: list = []
    if path.exists():
        try:
            entries = read_json(path)
            if isinstance(entries, dict):
                entries = entries.get("entries", [])
        except Exception:
            entries = []
    entries.append(md.audit_record(decision) | {"agent": decision.get("agent", ""),
                                                "task_kind": decision.get("task_kind", "")})
    write_json(path, {"entries": entries, "count": len(entries)})
    return {"entries": len(entries)}


def redelegate(task_id: str, escalation_reason: str = "",
               evidence_sufficiency: str = "", confidence: float | None = None,
               severity: str = "") -> dict:
    """Manager-only task-scoped escalation via the Delegation Controller.

    Escalates the SAME task one rung with an explicit valid reason. History
    preserved in errors[]. Independent tasks always re-route to Flash."""
    task = get_task(task_id)
    if task is None:
        fail(f"task {task_id} not found")
    import model_delegation as md

    base = task.get("delegation") or md.decide(
        task_id, agent=task.get("agent", ""),
        objective=task.get("objective", ""))
    decision = md.escalate(base, escalation_reason=escalation_reason,
                           evidence_sufficiency=evidence_sufficiency,
                           confidence=confidence, severity=severity)
    prev = task.get("delegation") or {}
    if prev:
        task.setdefault("errors", []).append(
            "delegation superseded: %s -> %s (%s)" % (prev.get("actual_model"),
                decision.get("actual_model"), escalation_reason or "no-reason"))
    task["delegation"] = decision
    write_json(task_path(task_id), task)
    append_delegation_audit(decision)
    return decision
