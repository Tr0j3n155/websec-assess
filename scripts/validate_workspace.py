from __future__ import annotations

import json
from pathlib import Path

from common import (
    AGENTS,
    ASSESS,
    CAPABILITIES_DIR,
    EVIDENCE_DIR,
    FINDING_STATUSES,
    FINDINGS_DIR,
    HANDOFFS_DIR,
    ITEM_NONTERMINAL,
    ITEM_TERMINAL,
    REPORT_DIR,
    RESULTS_DIR,
    ROOT,
    TASKS_DIR,
    TASK_STATUSES,
    VALIDATED_DIR,
    WS,
    read_json,
)
from capabilities import get_capability
from surface import validate_surface


def _valid_json(fp: Path) -> list[str]:
    errors = []
    try:
        data = read_json(fp)
        if not isinstance(data, dict):
            errors.append(f"{fp.name}: top-level JSON is not an object")
        return errors
    except json.JSONDecodeError as exc:
        return [f"{fp.name}: invalid JSON ({exc})"]


def validate_workspace() -> list[str]:
    errors = []
    required_dirs = [TASKS_DIR, RESULTS_DIR, FINDINGS_DIR, EVIDENCE_DIR, VALIDATED_DIR, CAPABILITIES_DIR, REPORT_DIR]
    for d in required_dirs:
        if not d.exists():
            errors.append(f"missing workspace directory: {d.relative_to(WS)}")
            continue
        for fp in sorted(d.glob("*.json")):
            errors.extend(_valid_json(fp))

    surface_file = WS / "attack-surface.json"
    if surface_file.exists():
        surface = read_json(surface_file)
        errors.extend(validate_surface(surface))

    for fp in sorted(FINDINGS_DIR.glob("FINDING-*.json")):
        finding = read_json(fp)
        if "finding_id" not in finding or "status" not in finding:
            errors.append(f"{fp.name}: missing required finding fields")
        elif finding["status"] not in FINDING_STATUSES:
            errors.append(f"{fp.name}: invalid finding status {finding['status']}")
        for item in finding.get("evidence", []):
            for path in item.get("files", []):
                if Path(ASSESS, path).exists() or Path(path).exists():
                    continue
                errors.append(f"{fp.name}: referenced evidence file missing: {path}")
        for ref in ("capability_before", "capability_after"):
            capability_id = finding.get(ref)
            if capability_id and get_capability(capability_id) is None:
                errors.append(f"{fp.name}: referenced capability record missing: {capability_id}")

    for fp in sorted(TASKS_DIR.glob("TASK-*.json")):
        task = read_json(fp)
        if task.get("agent") not in AGENTS:
            errors.append(f"{fp.name}: unknown agent {task.get('agent')}")
        if task.get("status") not in TASK_STATUSES:
            errors.append(f"{fp.name}: invalid task status {task.get('status')}")
        for dep in task.get("dependencies", []):
            if not (TASKS_DIR / f"{dep}.json").exists():
                errors.append(f"{fp.name}: dependency {dep} missing")
        parent = task.get("parent_task_id")
        if parent and not (TASKS_DIR / f"{parent}.json").exists():
            errors.append(f"{fp.name}: parent task {parent} missing")
        errors.extend(_validate_manifest(fp.name, task))

    for fp in sorted(HANDOFFS_DIR.glob("HANDOFF-*.json")) if HANDOFFS_DIR.exists() else []:
        h = read_json(fp)
        for field in ("handoff_id", "source_task", "source_agent", "destination_agent",
                      "reason", "specific_items", "expected_action", "status"):
            if field not in h:
                errors.append(f"{fp.name}: missing handoff field {field}")
        if h.get("status") not in ("pending", "accepted", "completed", "returned", "cancelled"):
            errors.append(f"{fp.name}: invalid handoff status {h.get('status')}")
        if not (TASKS_DIR / f"{h.get('source_task')}.json").exists():
            errors.append(f"{fp.name}: source task {h.get('source_task')} missing")

    for fp in sorted(VALIDATED_DIR.glob("*.validated.json")):
        decision = read_json(fp).get("decision")
        if decision not in ("CONFIRMED", "REJECTED", "INCONCLUSIVE"):
            errors.append(f"{fp.name}: invalid validator decision {decision}")

    try:
        import askg

        errors.extend(askg.validate_graph())
    except ImportError:
        pass

    report = REPORT_DIR / "report.json"
    if report.exists():
        data = read_json(report)
        for item in data.get("findings", []):
            ref = item.get("finding_id")
            if ref and not (VALIDATED_DIR / f"{ref}.validated.json").exists():
                errors.append(f"{REPORT_DIR.name}/report.json: finding {ref} missing validation record")
            if ref:
                validated = read_json(VALIDATED_DIR / f"{ref}.validated.json")
                if validated.get("decision") != "CONFIRMED":
                    errors.append(f"{REPORT_DIR.name}/report.json: finding {ref} not CONFIRMED before reporting")
    return errors


def _validate_manifest(name: str, task: dict) -> list[str]:
    """Structural manifest validation plus stale-completion protection (§20):
    a complete task with non-terminal items, unresolved handoffs, or
    unfinished children is an error, not a warning."""
    errors = []
    if "manifest" not in task:
        return errors  # legacy task: pre-accountability, nothing to reconcile
    manifest = task["manifest"] or {}
    for field in ("required_phases", "required_checks", "completion_criteria"):
        if field not in manifest:
            errors.append(f"{name}: manifest missing field {field}")
    seen = set()
    for item in task.get("items", []):
        iid = item.get("item_id", "?")
        if iid in seen:
            errors.append(f"{name}: duplicate item_id {iid}")
        seen.add(iid)
        st = item.get("status")
        if st not in ITEM_NONTERMINAL + ITEM_TERMINAL:
            errors.append(f"{name}: item {iid} has invalid status {st}")
    for hid in task.get("handoffs_out", []) + task.get("handoffs_in", []):
        if not (HANDOFFS_DIR / f"{hid}.json").exists():
            errors.append(f"{name}: referenced handoff {hid} missing")
    if task.get("status") in ("complete", "completed"):
        from accountability import readiness

        try:
            gate = readiness(task["task_id"])
        except SystemExit:
            errors.append(f"{name}: readiness evaluation failed")
        else:
            if not gate.get("ready"):
                errors.append(f"{name}: stale completion — task is {task.get('status')} with unresolved work: "
                              + "; ".join(gate.get("reasons", [])[:5]))
    return errors


def inspect_agents() -> list[str]:
    errors = []
    agent_dir = ROOT / ".opencode" / "agent"
    expected = ["manager", "recon", "target-intel", "web", "api", "auth", "authz", "business-logic", "client-side", "browser-walker", "validator-review", "reporter"]
    found = []
    for fp in sorted(agent_dir.glob("*.md")):
        text = fp.read_text(encoding="utf-8")
        name = None
        mode = "subagent"
        task_perm = None
        question_perm = None
        for line in text.splitlines()[:15]:
            if line.startswith("name:"):
                name = line.split(":", 1)[1].strip()
            elif line.startswith("mode:"):
                mode = line.split(":", 1)[1].strip()
            elif line.strip() in ("task: deny", "task: allow"):
                task_perm = line.strip().split(":", 1)[1].strip()
            elif line.strip() in ("question: deny", "question: allow"):
                question_perm = line.strip().split(":", 1)[1].strip()
        if name:
            found.append(name)
        if name == "manager":
            if mode != "primary":
                errors.append(f"manager: mode is {mode}, expected primary")
            if task_perm != "allow":
                errors.append("manager: task permission is not allow")
        else:
            if mode != "subagent":
                errors.append(f"{name}: mode is {mode}, expected subagent")
            if task_perm != "deny":
                errors.append(f"{name}: task permission is not deny (delegation must be blocked)")
            if question_perm not in ("deny", None):
                errors.append(f"{name}: question permission should be deny")
    missing = [a for a in expected if a not in found]
    if missing:
        errors.append(f"missing agent files: {missing}")
    duplicates = {a for a in found if found.count(a) > 1}
    if duplicates:
        errors.append(f"duplicate agent names: {duplicates}")
    return errors


def run_all() -> dict:
    import knowledge
    import playbook

    results = {}
    results["agent_integrity"] = inspect_agents()
    results["workspace_errors"] = validate_workspace()
    results["knowledge_errors"] = knowledge.validate_knowledge()
    results["playbook_errors"] = playbook.validate_playbooks()
    surface_file = WS / "attack-surface.json"
    results["has_assessment"] = (WS / "assessment.json").exists()
    results["has_surface"] = surface_file.exists()
    results["has_report"] = (REPORT_DIR / "report.json").exists() or (WS / "final-report.md").exists()
    return results