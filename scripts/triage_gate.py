"""P09 hard submission gate (strict final gate before Reporter).

Verifies: fresh reproduction, valid scope, valid attacker model,
prerequisite ledger, business/security distinction, evidence,
reproduction steps, impact proof, classification, severity inputs,
screenshots/logs where appropriate, cleanup, duplicate status.

Outcomes: PASS | REJECTED | NEEDS-EVIDENCE
Reporter must not treat REJECTED as report-ready: the gate writes its
verdict to workspace/gate/<FINDING-id>.gate.json and only PASS findings
are reporter-eligible.

Also hosts the P08a independent escalation record: a second-pass
assessment stored separately from the original finding
(workspace/gate/<FINDING-id>.independent.json) that challenges
prerequisites, attacker assumptions, authorization assumptions, impact,
reproducibility, evidence, alternative explanations and duplicates.
"""

from __future__ import annotations

from common import FINDINGS_DIR, WS, fail, now_iso, read_json, write_json

GATE_DIR = WS / "gate"

CHECKS = [
    "fresh-reproduction", "valid-scope", "valid-attacker-model",
    "prerequisite-ledger", "business-security-distinction", "evidence",
    "reproduction-steps", "impact-proof", "classification", "severity-inputs",
    "screenshots-logs", "cleanup", "duplicate-status",
]

VERDICTS = ["PASS", "REJECTED", "NEEDS-EVIDENCE"]


def _finding_or_fail(finding_id: str) -> dict:
    path = FINDINGS_DIR / f"{finding_id}.json"
    if not path.exists():
        fail(f"finding '{finding_id}' not found")
    return read_json(path)


def evaluate(finding_id: str, checks: dict, notes: str = "") -> dict:
    """Evaluate the P09 gate. checks: {check-name: pass|fail|na}."""
    finding = _finding_or_fail(finding_id)
    unknown = [k for k in checks if k not in CHECKS]
    if unknown:
        fail(f"unknown gate checks: {unknown}; expected subset of {CHECKS}")
    missing = [c for c in CHECKS if c not in checks]
    if missing:
        fail(f"gate requires all {len(CHECKS)} checks; missing: {missing}")
    bad = [k for k, v in checks.items() if v not in ("pass", "fail", "na")]
    if bad:
        fail(f"check values must be pass|fail|na; bad: {bad}")
    failed = [k for k, v in checks.items() if v == "fail"]
    if not failed:
        verdict = "PASS"
    elif checks.get("valid-scope") == "fail":
        verdict = "REJECTED"
    elif checks.get("business-security-distinction") == "fail":
        verdict = "REJECTED"
    else:
        needs = [k for k in ("fresh-reproduction", "evidence", "impact-proof",
                             "reproduction-steps") if checks.get(k) != "pass"]
        verdict = "NEEDS-EVIDENCE" if needs else "REJECTED"
    GATE_DIR.mkdir(parents=True, exist_ok=True)
    record = {
        "finding_id": finding_id, "verdict": verdict, "checks": checks,
        "failed_checks": failed, "notes": notes,
        "finding_status": finding.get("status"),
        "evaluated_at": now_iso(),
    }
    write_json(GATE_DIR / f"{finding_id}.gate.json", record)
    return record


def get(finding_id: str) -> dict:
    path = GATE_DIR / f"{finding_id}.gate.json"
    if not path.exists():
        fail(f"no P09 gate record for '{finding_id}'")
    return read_json(path)


def reporter_eligible(finding_id: str) -> bool:
    """Reporter may only consume PASS findings."""
    try:
        return get(finding_id).get("verdict") == "PASS"
    except SystemExit:
        return False


def record_independent(finding_id: str, assessment: str, severity: str = "",
                       challenges: list | None = None, notes: str = "") -> dict:
    """Store the P08a independent escalation pass separately (read-only,
    never edits the original finding)."""
    _finding_or_fail(finding_id)
    GATE_DIR.mkdir(parents=True, exist_ok=True)
    record = {
        "finding_id": finding_id, "assessment": assessment,
        "recommended_severity": severity,
        "challenges": challenges or [
            "prerequisites", "attacker-assumptions", "authorization-assumptions",
            "impact", "reproducibility", "evidence",
            "alternative-explanations", "duplicate-possibility",
        ],
        "notes": notes, "recorded_at": now_iso(),
    }
    write_json(GATE_DIR / f"{finding_id}.independent.json", record)
    return record


def list_gate() -> list[dict]:
    if not GATE_DIR.exists():
        return []
    return [read_json(p) for p in sorted(GATE_DIR.glob("*.gate.json"))]
