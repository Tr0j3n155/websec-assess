"""Structured Flow-Issue Log (operational snags, never security findings).

Tracks blocked flows, unexpected redirects, broken state, auth failures,
missing prerequisites, browser issues, API inconsistencies, environment
problems, human-intervention needs. Infrastructure/test failures are NEVER
auto-converted into security findings.

Persistence: workspace/flow-issues.json
"""

from __future__ import annotations

from common import WS, fail, now_iso, read_json, write_json

FLOW_FILE = WS / "flow-issues.json"

SYMPTOMS = ["blocked-flow", "unexpected-redirect", "broken-state",
            "auth-failure", "missing-prerequisite", "browser-issue",
            "api-inconsistency", "environment-problem", "human-intervention",
            "blocked-test", "tool-defect", "capture-failure"]
STATUSES = ["OPEN", "WORKED-AROUND", "RESOLVED", "BLOCKED"]


def _log() -> dict:
    if FLOW_FILE.exists():
        return read_json(FLOW_FILE)
    return {"issues": [], "counter": 0, "updated_at": now_iso()}


def _save(log: dict) -> dict:
    log["updated_at"] = now_iso()
    write_json(FLOW_FILE, log)
    return log


def record(phase: str, finding: str = "", symptom: str = "", cause: str = "UNKNOWN",
           workaround: str = "", evidence_impact: str = "NONE",
           permanent_fix: str = "", status: str = "OPEN") -> dict:
    if symptom not in SYMPTOMS:
        fail(f"unknown symptom '{symptom}', expected one of {SYMPTOMS}")
    if status not in STATUSES:
        fail(f"unknown status '{status}', expected one of {STATUSES}")
    log = _log()
    log["counter"] += 1
    issue = {
        "issue_id": f"FLOW-{log['counter']:03d}", "phase": phase,
        "finding": finding, "symptom": symptom, "cause": cause,
        "workaround": workaround, "evidence_impact": evidence_impact,
        "permanent_fix": permanent_fix, "status": status,
        "recorded_at": now_iso(),
    }
    log["issues"].append(issue)
    _save(log)
    return issue


def set_status(issue_id: str, status: str) -> dict:
    if status not in STATUSES:
        fail(f"unknown status '{status}'")
    log = _log()
    for issue in log["issues"]:
        if issue["issue_id"] == issue_id:
            issue["status"] = status
            _save(log)
            return issue
    fail(f"flow issue '{issue_id}' not found")


def list_issues(status: str = "", phase: str = "") -> list[dict]:
    issues = _log().get("issues", [])
    if status:
        issues = [i for i in issues if i.get("status") == status]
    if phase:
        issues = [i for i in issues if i.get("phase") == phase]
    return issues
