from __future__ import annotations

import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ASSESS = Path(os.environ.get("ASSESS_ROOT", os.getcwd())).resolve()
WS = ASSESS / "workspace"
TASKS_DIR = WS / "tasks"
RESULTS_DIR = WS / "results"
FINDINGS_DIR = WS / "findings"
EVIDENCE_DIR = WS / "evidence"
VALIDATED_DIR = WS / "validated"
CAPABILITIES_DIR = WS / "capabilities"
HANDOFFS_DIR = WS / "handoffs"
REPORT_DIR = WS / "report"
SCHEMAS_DIR = WS / "schemas"

TASK_STATUSES = [
    "created",
    "assigned",
    "queued",
    "awaiting_dependency",
    "running",
    "in_progress",
    "blocked",
    "needs_replan",
    "needs_handoff",
    "ready_for_audit",
    "complete",
    "completed",
    "failed",
    "cancelled",
]
# Legacy statuses predate the accountability layer; new tasks use the
# created -> assigned -> in_progress -> ready_for_audit -> complete path.
LEGACY_TASK_STATUSES = ["queued", "running", "completed"]
TERMINAL_TASK_STATUSES = ["complete", "completed", "failed", "cancelled"]
# Item-level dispositions. Terminal dispositions close an item; anything else
# (pending/in_progress) means work remains and blocks task completion.
ITEM_NONTERMINAL = ["pending", "in_progress"]
ITEM_TERMINAL = [
    "tested_negative",
    "confirmed",
    "potential",
    "needs_validation",
    "blocked",
    "not_applicable",
    "duplicate",
    "out_of_scope",
    "handed_off",
]
# Terminal item dispositions that must carry an evidence reference when the
# task manifest requires evidence (accountability §14).
ITEM_EVIDENCE_REQUIRED = ["tested_negative", "confirmed", "potential", "needs_validation"]
# Phase states; complete/skipped/blocked are terminal (skipped/blocked need notes).
PHASE_TERMINAL = ["complete", "skipped", "blocked"]
# Handoff states; completed/returned resolve a handoff for completion gates.
HANDOFF_RESOLVED = ["completed", "returned"]
FINDING_STATUSES = [
    "discovered",
    "suspected",
    "validation_pending",
    "confirmed",
    "rejected",
    "inconclusive",
    "reported",
]
SEVERITIES = ["low", "medium", "high", "critical"]
AGENTS = [
    "manager",
    "recon",
    "target-intel",
    "web",
    "api",
    "auth",
    "authz",
    "business-logic",
    "client-side",
    "browser-walker",
    "validator-review",
    "reporter",
]


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def read_json(path: Path) -> dict:
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def write_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, sort_keys=True)
    tmp.replace(path)


def _max_index(pattern: str, directory: Path) -> int:
    highest = 0
    files = directory.glob(pattern) if directory.exists() else []
    for fp in files:
        match = re.search(r"(\d+)", fp.name)
        if match:
            highest = max(highest, int(match.group(1)))
    return highest


def next_task_id() -> str:
    index = _max_index("TASK-*.json", TASKS_DIR)
    for i in range(1, index + 2):
        candidate = f"TASK-{i:03d}.json"
        if not (TASKS_DIR / candidate).exists():
            return f"TASK-{i:03d}"
    return f"TASK-{index + 1:03d}"


def next_finding_id() -> str:
    index = _max_index("FINDING-*.json", FINDINGS_DIR)
    for i in range(1, index + 2):
        candidate = f"FINDING-{i:03d}.json"
        if not (FINDINGS_DIR / candidate).exists():
            return f"FINDING-{i:03d}"
    return f"FINDING-{index + 1:03d}"


def load_assessment() -> dict | None:
    path = WS / "assessment.json"
    if not path.exists():
        return None
    return read_json(path)


def ensure_workspace() -> None:
    for d in [TASKS_DIR, RESULTS_DIR, FINDINGS_DIR, EVIDENCE_DIR, VALIDATED_DIR, CAPABILITIES_DIR, HANDOFFS_DIR, REPORT_DIR, SCHEMAS_DIR]:
        d.mkdir(parents=True, exist_ok=True)


def fail(message: str) -> None:
    sys.stderr.write(f"error: {message}\n")
    sys.exit(1)