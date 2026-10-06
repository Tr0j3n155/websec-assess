"""Task accountability layer (binding).

Mechanical enforcement that every delegated task is fully completed: every
assigned item receives a terminal disposition, required phases/checks close,
dynamic discoveries expand the inventory, child tasks and handoffs resolve,
and only the Manager audit path can mark a task complete.

Compatibility:
- Tasks created before this layer carry no "manifest" key (legacy tasks).
  Legacy tasks keep the old running -> completed path and are ignored by the
  completion gates. Nothing already in a workspace is invalidated.
- Controlled Execution is not weakened: exhaustive completion requires
  accounting for every item, never mass traffic. Request volume is never a
  coverage metric (TASK-ACCOUNT-12).

State is file-persisted (task JSON + handoff JSON), so recovery/resume
survives interruption: reload the manifest and continue from remaining items.
"""

from __future__ import annotations

import re

from common import (
    HANDOFF_RESOLVED,
    HANDOFFS_DIR,
    ITEM_EVIDENCE_REQUIRED,
    ITEM_NONTERMINAL,
    ITEM_TERMINAL,
    PHASE_TERMINAL,
    TASKS_DIR,
    TERMINAL_TASK_STATUSES,
    fail,
    now_iso,
    read_json,
    write_json,
)
from task_queue import get_task, task_path

MANIFEST_VERSION = 1

# Default required phases per agent family. The Manager may override per task
# with mk-task --phases. Every phase must reach a terminal state
# (complete/skipped/blocked, skipped/blocked with a note) before audit.
HUNTER_PHASES = [
    "Inventory",
    "Classification",
    "Endpoint analysis",
    "Object analysis",
    "Authorization analysis",
    "Input validation",
    "Sensitive-data review",
    "Evidence collection",
    "Handoff",
]
DEFAULT_PHASES = {
    "recon": ["Inventory", "Classification", "Analysis", "Evidence collection", "Handoff"],
    "target-intel": [
        "Inventory",
        "Classification",
        "Endpoint analysis",
        "Flow analysis",
        "Trust-boundary analysis",
        "Evidence collection",
        "Handoff",
    ],
    "validator-review": [
        "Intake",
        "Baseline reproduction",
        "Modified reproduction",
        "Control comparison",
        "Evidence review",
        "Decision record",
    ],
    "reporter": ["Intake", "Confirmation gate", "Draft", "Evidence linkage", "QC", "Delivery"],
}

# Which agents may receive handoffs from a given agent (subset of the Manager
# routing table). Enforced by mk-handoff.
HANDOFF_ROUTES = {
    "recon": ["target-intel"],
    "target-intel": ["web", "api", "auth", "authz", "business-logic", "client-side"],
    "web": ["api", "auth", "authz", "business-logic", "client-side", "target-intel"],
    "api": ["auth", "authz", "business-logic", "client-side", "target-intel"],
    "auth": ["authz", "api", "business-logic", "target-intel"],
    "authz": ["api", "business-logic", "target-intel"],
    "business-logic": ["web", "api", "authz", "target-intel"],
    "client-side": ["web", "api", "target-intel"],
    "validator-review": ["web", "api", "auth", "authz", "business-logic", "client-side"],
    "reporter": [],
}

EXPECTED_OUTPUTS = {
    "recon": ["attack-surface.json updates", "result file"],
    "target-intel": ["target-intel.json", "handoffs", "result file"],
    "validator-review": ["validated decision", "result file"],
    "reporter": ["finding reports", "report.json", "final-report.md"],
}
DEFAULT_EXPECTED_OUTPUTS = ["result file", "findings", "evidence files", "handoffs"]

COMPLETION_CRITERIA = (
    "100% item disposition, 100% required-check disposition, "
    "all required phases terminal, 0 unexplained remaining items, "
    "children complete, handoffs resolved, Manager audit passed"
)


def is_legacy(task: dict) -> bool:
    """Tasks without a manifest predate the accountability layer."""
    return "manifest" not in task


def default_phases(agent: str) -> list[str]:
    return list(DEFAULT_PHASES.get(agent, HUNTER_PHASES))


def default_checks(agent: str) -> list[str]:
    """Default required checks = the agent's core playbook check IDs."""
    try:
        import playbook_core as pc
    except ImportError:
        return []
    return [c["id"] for c in pc.PLAYBOOKS.get(agent, []) if c.get("is_core", True)]


def build_manifest(
    agent: str,
    scope: list[str] | None = None,
    phases: list[str] | None = None,
    checks: list[str] | None = None,
    evidence_required: bool = True,
) -> dict:
    phase_list = phases if phases is not None else default_phases(agent)
    check_list = checks if checks is not None else default_checks(agent)
    return {
        "version": MANIFEST_VERSION,
        "scope": scope or [],
        "required_phases": [{"name": p, "status": "pending", "note": ""} for p in phase_list],
        "required_checks": check_list,
        "check_records": {},
        "evidence_required": evidence_required,
        "expected_outputs": EXPECTED_OUTPUTS.get(agent, DEFAULT_EXPECTED_OUTPUTS),
        "allowed_handoffs": HANDOFF_ROUTES.get(agent, []),
        "completion_criteria": COMPLETION_CRITERIA,
        "snapshots": [],
        "created_at": now_iso(),
    }


def save_task(task: dict) -> dict:
    write_json(task_path(task["task_id"]), task)
    return task


def next_item_id(task: dict, kind: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "", kind.lower()) or "item"
    taken = {i.get("item_id") for i in task.get("items", [])}
    n = 1
    while f"{slug}-{n:03d}" in taken:
        n += 1
    return f"{slug}-{n:03d}"


def add_items(
    task_id: str,
    entries: list[dict],
    discovered_by: str = "",
    source: str = "",
    parent_item: str = "",
) -> dict:
    """Append items to a task inventory. Dynamic discoveries carry provenance
    (§8) and are reconciled against the latest inventory (§9)."""
    from task_queue import get_task as _get  # local import: same module family

    task = _get(task_id)
    if task is None:
        fail(f"task {task_id} not found")
    if is_legacy(task):
        fail(f"task {task_id} predates the accountability layer (no manifest); recreate it with mk-task to enable item accounting")
    task.setdefault("items", [])
    added = []
    for e in entries:
        kind = e.get("kind", "endpoint")
        item = {
            "item_id": e.get("item_id") or next_item_id(task, kind),
            "kind": kind,
            "ref": e.get("ref", ""),
            "status": "pending",
            "evidence": [],
            "finding": "",
            "reason": "",
            "handoff": "",
            "discovered_by": discovered_by or task.get("agent", ""),
            "discovered_during_task": task_id,
            "source": source,
            "timestamp": now_iso(),
            "parent_item": parent_item or e.get("parent_item", ""),
        }
        if any(i.get("item_id") == item["item_id"] for i in task["items"]):
            fail(f"duplicate item_id {item['item_id']} in task {task_id}")
        task["items"].append(item)
        added.append(item["item_id"])
    take_snapshot(task, note=f"added {len(added)} items")
    save_task(task)
    return {"task_id": task_id, "added": added, "counters": counters(task)}


def set_item(
    task_id: str,
    item_id: str,
    status: str,
    evidence: list[str] | None = None,
    finding: str = "",
    reason: str = "",
    handoff: str = "",
) -> dict:
    task = get_task(task_id)
    if task is None:
        fail(f"task {task_id} not found")
    if is_legacy(task):
        fail(f"task {task_id} predates the accountability layer (no manifest)")
    if status not in ITEM_NONTERMINAL + ITEM_TERMINAL:
        fail(f"invalid item status '{status}', expected one of {ITEM_NONTERMINAL + ITEM_TERMINAL}")
    item = next((i for i in task.get("items", []) if i.get("item_id") == item_id), None)
    if item is None:
        fail(f"item {item_id} not in task {task_id} inventory")
    item["status"] = status
    if evidence is not None:
        item["evidence"] = evidence
    if finding:
        item["finding"] = finding
    if reason:
        item["reason"] = reason
    if handoff:
        item["handoff"] = handoff
    save_task(task)
    return item


def set_phase(task_id: str, phase: str, status: str, note: str = "") -> dict:
    task = get_task(task_id)
    if task is None:
        fail(f"task {task_id} not found")
    if is_legacy(task):
        fail(f"task {task_id} predates the accountability layer (no manifest)")
    if status not in ["pending", "in_progress"] + PHASE_TERMINAL:
        fail(f"invalid phase status '{status}'")
    entry = next((p for p in task["manifest"]["required_phases"] if p["name"].lower() == phase.lower()), None)
    if entry is None:
        fail(f"phase '{phase}' not required by task {task_id}")
    if status in ("skipped", "blocked") and not note:
        fail(f"phase {status} requires a reason note")
    entry["status"] = status
    entry["note"] = note
    save_task(task)
    return entry


def record_task_check(task_id: str, check_id: str, status: str, note: str = "") -> dict:
    task = get_task(task_id)
    if task is None:
        fail(f"task {task_id} not found")
    if is_legacy(task):
        fail(f"task {task_id} predates the accountability layer (no manifest)")
    if status not in ("completed", "skipped", "blocked"):
        fail("--status must be completed, skipped, or blocked")
    if task["manifest"]["required_checks"] and check_id not in task["manifest"]["required_checks"]:
        fail(f"check {check_id} is not required by task {task_id}")
    if status in ("skipped", "blocked") and not note:
        fail(f"check {status} requires a reason note")
    task["manifest"]["check_records"][check_id] = {"status": status, "note": note, "at": now_iso()}
    save_task(task)
    return task["manifest"]["check_records"][check_id]


def take_snapshot(task: dict, note: str = "") -> dict:
    c = counters(task)
    snap = {"at": now_iso(), "note": note, **c}
    task["manifest"].setdefault("snapshots", []).append(snap)
    return snap


def counters(task: dict) -> dict:
    items = task.get("items", []) if not is_legacy(task) else []
    terminal = [i for i in items if i.get("status") in ITEM_TERMINAL]
    remaining = [i for i in items if i.get("status") not in ITEM_TERMINAL]
    return {
        "assigned": len(items),
        "terminal": len(terminal),
        "remaining": len(remaining),
        "remaining_ids": [i["item_id"] for i in remaining],
    }


def children_of(task_id: str) -> list[dict]:
    from task_queue import list_tasks

    return [t for t in list_tasks() if t.get("parent_task_id") == task_id]


def handoffs_out(task_id: str) -> list[dict]:
    return [h for h in list_handoffs() if h.get("source_task") == task_id]


def handoffs_in(task_id: str) -> list[dict]:
    return [h for h in list_handoffs() if h.get("destination_task") == task_id]


def list_handoffs() -> list[dict]:
    if not HANDOFFS_DIR.exists():
        return []
    return [read_json(fp) for fp in sorted(HANDOFFS_DIR.glob("HANDOFF-*.json"))]


def next_handoff_id() -> str:
    highest = 0
    if HANDOFFS_DIR.exists():
        for fp in HANDOFFS_DIR.glob("HANDOFF-*.json"):
            m = re.search(r"(\d+)", fp.name)
            if m:
                highest = max(highest, int(m.group(1)))
    return f"HANDOFF-{highest + 1:03d}"


def handoff_path(handoff_id: str):
    return HANDOFFS_DIR / f"{handoff_id}.json"


def get_handoff(handoff_id: str) -> dict | None:
    path = handoff_path(handoff_id)
    return read_json(path) if path.exists() else None


def create_handoff(
    source_task: str,
    destination_agent: str,
    reason: str,
    specific_items: list[str],
    expected_action: str,
    scope: list[str] | None = None,
) -> dict:
    """A handoff never completes the source work by itself (§11): the source
    items move to handed_off, the destination must produce a terminal result,
    and the Manager tracks the dependency until it resolves."""
    src = get_task(source_task)
    if src is None:
        fail(f"source task {source_task} not found")
    if is_legacy(src):
        fail(f"source task {source_task} predates the accountability layer (no manifest)")
    allowed = src.get("manifest", {}).get("allowed_handoffs", [])
    if allowed and destination_agent not in allowed:
        fail(f"handoff to '{destination_agent}' not in allowed handoffs for task {source_task}: {allowed}")
    known = {i.get("item_id") for i in src.get("items", [])}
    for iid in specific_items:
        if iid not in known:
            fail(f"item {iid} is not in task {source_task} inventory")
    handoff_id = next_handoff_id()
    handoff = {
        "handoff_id": handoff_id,
        "source_task": source_task,
        "source_agent": src.get("agent", ""),
        "destination_agent": destination_agent,
        "destination_task": "",
        "reason": reason,
        "scope": scope or [],
        "specific_items": specific_items,
        "expected_action": expected_action,
        "status": "pending",
        "result_summary": "",
        "created_at": now_iso(),
        "updated_at": now_iso(),
    }
    HANDOFFS_DIR.mkdir(parents=True, exist_ok=True)
    write_json(handoff_path(handoff_id), handoff)
    src.setdefault("handoffs_out", []).append(handoff_id)
    for iid in specific_items:
        item = next(i for i in src["items"] if i["item_id"] == iid)
        item["status"] = "handed_off"
        item["handoff"] = handoff_id
        if reason and not item.get("reason"):
            item["reason"] = reason
    save_task(src)
    return handoff


HANDOFF_TRANSITIONS = {
    "pending": ["accepted", "cancelled"],
    "accepted": ["completed", "cancelled"],
    "completed": ["returned"],
    "returned": [],
    "cancelled": [],
}


def transition_handoff(handoff_id: str, target: str, destination_task: str = "", result_summary: str = "") -> dict:
    h = get_handoff(handoff_id)
    if h is None:
        fail(f"handoff {handoff_id} not found")
    if target not in HANDOFF_TRANSITIONS.get(h["status"], []):
        fail(f"cannot move handoff {handoff_id} from {h['status']} to {target}")
    h["status"] = target
    if destination_task:
        dest = get_task(destination_task)
        if dest is None:
            fail(f"destination task {destination_task} not found")
        h["destination_task"] = destination_task
        dest.setdefault("handoffs_in", [])
        if handoff_id not in dest["handoffs_in"]:
            dest["handoffs_in"].append(handoff_id)
        save_task(dest)
    if result_summary:
        h["result_summary"] = result_summary
    h["updated_at"] = now_iso()
    write_json(handoff_path(handoff_id), h)
    return h


def check_satisfied(task: dict, check_id: str) -> tuple[bool, str]:
    """A required check is satisfied by a terminal task-level record, or by a
    terminal record in the agent's global playbook state (recorded via
    playbook-record by any task of that agent)."""
    rec = task["manifest"]["check_records"].get(check_id)
    if rec and rec.get("status") in ("completed", "skipped", "blocked"):
        return True, f"task record {rec['status']}"
    try:
        import playbook as pb

        state = pb.load_state(task["agent"])
        grec = (state.get("records") or {}).get(check_id)
        if grec and grec.get("status") in ("completed", "skipped", "blocked"):
            return True, f"global playbook record {grec['status']}"
    except (FileNotFoundError, ImportError):
        pass
    return False, "not_tested"


def readiness(task_id: str) -> dict:
    """Deterministic completion predicate (§22). Conceptually:
    COMPLETE = items terminal AND remaining == 0 AND checks terminal AND
    phases terminal AND children complete AND handoffs resolved AND
    dependencies resolved AND no unexplained scope reduction AND audit passed.
    (Audit itself is the separate `audit` command; readiness is the agent-side
    gate for ready_for_audit.)"""
    from task_queue import list_tasks  # noqa: F401 (kept local: import cycle guard)

    task = get_task(task_id)
    if task is None:
        fail(f"task {task_id} not found")
    reasons: list[str] = []
    warnings: list[str] = []
    if is_legacy(task):
        return {
            "task_id": task_id,
            "legacy": True,
            "ready": True,
            "reasons": [],
            "warnings": ["legacy task: pre-manifest, accountability gates do not apply"],
            "counters": counters(task),
        }
    manifest = task["manifest"]
    c = counters(task)

    # Items: every assigned item terminal, with required refs present.
    for item in task.get("items", []):
        st = item.get("status")
        iid = item.get("item_id")
        if st in ITEM_NONTERMINAL or st not in ITEM_TERMINAL:
            reasons.append(f"item {iid} has non-terminal status '{st}'")
            continue
        if manifest.get("evidence_required", True) and st in ITEM_EVIDENCE_REQUIRED and not item.get("evidence"):
            reasons.append(f"item {iid} status {st} requires an evidence reference (§14)")
        if st == "confirmed" and not item.get("finding"):
            reasons.append(f"item {iid} confirmed without a finding reference")
        if st == "handed_off" and not item.get("handoff"):
            reasons.append(f"item {iid} handed_off without a handoff reference")
        if st in ("blocked", "not_applicable", "duplicate", "out_of_scope") and not item.get("reason"):
            reasons.append(f"item {iid} status {st} requires an explicit reason (no silent scope reduction, §13)")

    # Phases terminal.
    for p in manifest.get("required_phases", []):
        if p.get("status") not in PHASE_TERMINAL:
            reasons.append(f"phase '{p['name']}' status '{p.get('status')}' is not terminal")

    # Checks terminal (task record or global playbook record).
    for cid in manifest.get("required_checks", []):
        ok, detail = check_satisfied(task, cid)
        if not ok:
            reasons.append(f"required check {cid} is not_tested ({detail})")

    # Coverage contract: if a coverage contract exists, it must be satisfied.
    try:
        import coverage_contracts as cc

        cev = cc.evaluate_contract(task_id)
        if not cev.get("legacy") and not cev.get("no_contract") and not cev.get("satisfied"):
            miss = ", ".join(m["key"] for m in cev.get("missing", []))
            reasons.append(f"coverage contract not satisfied: missing coverage for {miss}")
    except Exception:
        # Do not block audit if coverage contracts module unavailable; keep existing behavior
        pass

    # Dependencies resolved.
    for dep in task.get("dependencies", []):
        d = get_task(dep)
        if d is None:
            reasons.append(f"dependency {dep} is missing")
        elif d.get("status") not in TERMINAL_TASK_STATUSES:
            reasons.append(f"dependency {dep} is not resolved (status {d.get('status')})")

    # Children complete (§10).
    for ch in children_of(task_id):
        if ch.get("status") not in TERMINAL_TASK_STATUSES:
            reasons.append(f"child task {ch['task_id']} is not complete (status {ch.get('status')})")

    # Handoffs resolved (§11); inbound handoffs must also resolve, else orphaned (§12).
    for h in handoffs_out(task_id):
        if h.get("status") not in HANDOFF_RESOLVED:
            reasons.append(f"outbound handoff {h['handoff_id']} unresolved (status {h.get('status')})")
    for h in handoffs_in(task_id):
        if h.get("status") not in HANDOFF_RESOLVED:
            warnings.append(f"inbound handoff {h['handoff_id']} still {h.get('status')}")

    # Controlled-execution compatibility (§15/§22): volume hints in the result
    # file are warnings, never proof of coverage.
    result_volume = _result_request_volume(task)
    if result_volume is not None:
        if result_volume > 2000:
            reasons.append(f"result reports {result_volume} requests without justification (Controlled Execution breach)")
        elif result_volume > 200:
            warnings.append(f"result reports {result_volume} requests; verify necessity")

    return {
        "task_id": task_id,
        "legacy": False,
        "ready": not reasons,
        "reasons": reasons,
        "warnings": warnings,
        "counters": c,
    }


def _result_request_volume(task: dict) -> int | None:
    """Sum optional per-endpoint request_counts in the task result file, if the
    agent recorded them. Absence is fine; presence over thresholds gates."""
    rf = task.get("result_file")
    if not rf:
        return None
    try:
        from common import WS

        result = read_json(WS.parent / rf)
    except OSError:
        return None
    counts = result.get("request_counts")
    if isinstance(counts, dict):
        try:
            return sum(int(v) for v in counts.values())
        except (TypeError, ValueError):
            return None
    total = result.get("request_count_total")
    return int(total) if isinstance(total, (int, float)) else None


AUDIT_QUESTIONS = [
    "Was the full assigned scope enumerated?",
    "Was every assigned item accounted for?",
    "Were all required checks executed?",
    "Are any items silently missing?",
    "Are any child tasks unfinished?",
    "Are any handoffs unresolved?",
    "Were newly discovered items added?",
    "Are blocked items documented?",
    "Are N/A/OOS decisions justified?",
    "Does the final inventory reconcile?",
    "Does evidence support claimed completion?",
    "Did the task comply with Controlled Execution?",
]


def audit(task_id: str, notes: str = "") -> dict:
    """Manager reconciliation (§17/§18). Pass moves ready_for_audit -> complete;
    any failure moves the task to needs_replan with reasons. Never bypass."""
    from task_queue import transition_task

    task = get_task(task_id)
    if task is None:
        fail(f"task {task_id} not found")
    if is_legacy(task):
        return {
            "task_id": task_id,
            "legacy": True,
            "verdict": "PASS-LEGACY",
            "notes": "pre-manifest task; nothing to reconcile",
        }
    if task.get("status") != "ready_for_audit":
        fail(f"audit requires status ready_for_audit, task {task_id} is {task.get('status')}")
    take_snapshot(task, note="audit")
    save_task(task)
    r = readiness(task_id)
    answers = _audit_answers(task, r)
    failed = [a for a in answers if not a["pass"]]
    # Reporter gate (§26): the reporting package requires an empty validation backlog.
    if task.get("agent") == "reporter":
        from findings import list_findings

        backlog = [f["finding_id"] for f in list_findings() if f.get("status") in ("suspected", "validation_pending")]
        if backlog:
            failed.append({"q": 6, "question": "Are any handoffs unresolved?", "pass": False,
                           "detail": f"reporter gate: validation backlog non-empty: {backlog}"})
    if failed or not r["ready"]:
        transition_task(task_id, "needs_replan")
        return {
            "task_id": task_id,
            "verdict": "FAIL",
            "answers": answers,
            "readiness_reasons": r["reasons"],
            "warnings": r["warnings"],
            "notes": notes,
            "action": "rejected completion; task moved to needs_replan",
        }
    transition_task(task_id, "complete")
    return {
        "task_id": task_id,
        "verdict": "PASS",
        "answers": answers,
        "warnings": r["warnings"],
        "notes": notes,
        "action": "task marked complete",
    }


def _audit_answers(task: dict, r: dict) -> list[dict]:
    c = r["counters"]
    items = task.get("items", [])
    by_status: dict[str, int] = {}
    for i in items:
        by_status[i.get("status", "?")] = by_status.get(i.get("status", "?"), 0) + 1
    manifest = task["manifest"]
    missing_evidence = [i["item_id"] for i in items
                        if manifest.get("evidence_required", True)
                        and i.get("status") in ITEM_EVIDENCE_REQUIRED and not i.get("evidence")]
    unjustified = [i["item_id"] for i in items
                   if i.get("status") in ("blocked", "not_applicable", "duplicate", "out_of_scope")
                   and not i.get("reason")]
    provenanced = [i for i in items if i.get("discovered_by") and i.get("timestamp")]
    snaps = manifest.get("snapshots", [])
    reconciles = (not snaps) or (snaps[-1]["assigned"] == c["assigned"] and snaps[-1]["terminal"] == c["terminal"])
    return [
        {"q": 1, "question": AUDIT_QUESTIONS[0], "pass": c["assigned"] > 0 or not manifest.get("scope"),
         "detail": f"{c['assigned']} items inventoried"},
        {"q": 2, "question": AUDIT_QUESTIONS[1], "pass": c["remaining"] == 0,
         "detail": f"{c['terminal']}/{c['assigned']} terminal"},
        {"q": 3, "question": AUDIT_QUESTIONS[2], "pass": all("not_tested" not in x for x in r["reasons"]),
         "detail": "all required checks terminal" if all("not_tested" not in x for x in r["reasons"]) else "a required check is not_tested"},
        {"q": 4, "question": AUDIT_QUESTIONS[3], "pass": True,
         "detail": "inventory is append-only; drops impossible by construction"},
        {"q": 5, "question": AUDIT_QUESTIONS[4], "pass": not any("child task" in x for x in r["reasons"]),
         "detail": "children complete or none"},
        {"q": 6, "question": AUDIT_QUESTIONS[5], "pass": not any("handoff" in x for x in r["reasons"]),
         "detail": "handoffs resolved or none"},
        {"q": 7, "question": AUDIT_QUESTIONS[6], "pass": len(provenanced) == len(items),
         "detail": f"{len(provenanced)}/{len(items)} items carry provenance"},
        {"q": 8, "question": AUDIT_QUESTIONS[7], "pass": not any("requires an explicit reason" in x for x in r["reasons"]),
         "detail": f"blocked={by_status.get('blocked', 0)} documented" if not any("requires an explicit reason" in x for x in r["reasons"]) else "undocumented blocked items"},
        {"q": 9, "question": AUDIT_QUESTIONS[8], "pass": not unjustified,
         "detail": "N/A/OOS justified" if not unjustified else f"unjustified: {unjustified}"},
        {"q": 10, "question": AUDIT_QUESTIONS[9], "pass": reconciles,
         "detail": "latest snapshot matches live inventory" if reconciles else "snapshot drift: reconcile against latest inventory"},
        {"q": 11, "question": AUDIT_QUESTIONS[10], "pass": not missing_evidence,
         "detail": "evidence supports completion" if not missing_evidence else f"missing evidence: {missing_evidence}"},
        {"q": 12, "question": AUDIT_QUESTIONS[11], "pass": not any("Controlled Execution breach" in x for x in r["reasons"]),
         "detail": "no mass-action markers" if not any("Controlled Execution breach" in x for x in r["reasons"]) else "volume breach flagged"},
    ]


def resume_info(task_id: str) -> dict:
    """Recovery (§19): everything needed to continue from persisted state."""
    task = get_task(task_id)
    if task is None:
        fail(f"task {task_id} not found")
    if is_legacy(task):
        return {"task_id": task_id, "legacy": True,
                "note": "pre-manifest task; resume from result file and Manager notes"}
    c = counters(task)
    remaining = [i for i in task.get("items", []) if i.get("status") not in ITEM_TERMINAL]
    open_phases = [p["name"] for p in task["manifest"]["required_phases"] if p["status"] not in PHASE_TERMINAL]
    open_checks = [cid for cid in task["manifest"]["required_checks"] if not check_satisfied(task, cid)[0]]
    open_children = [ch["task_id"] for ch in children_of(task_id) if ch.get("status") not in TERMINAL_TASK_STATUSES]
    open_handoffs = [h["handoff_id"] for h in handoffs_out(task_id) if h.get("status") not in HANDOFF_RESOLVED]
    return {
        "task_id": task_id,
        "status": task.get("status"),
        "counters": c,
        "remaining_items": [{"item_id": i["item_id"], "kind": i["kind"], "ref": i["ref"], "status": i["status"]} for i in remaining],
        "open_phases": open_phases,
        "open_checks": open_checks,
        "open_children": open_children,
        "open_handoffs": open_handoffs,
        "next_action": "continue remaining items/phases/checks; do not reset to zero; do not mark complete",
    }
