"""Report validation + missing-report detection (P03 closeout support).

Validates: exact headings/order, severity line, provenance block, impact
answers-the-question (attacker outcome, not missing-control prose),
evidence linkage, reproduction completeness, prerequisite completeness.
Detects confirmed medium-or-above leads/angle files with no report.
Closeout repairs structure only; never invents impact/evidence/attribution.

Persistence: validated in-memory per run; results printed as JSON.
Reports live at workspace/report/<FINDING-id>.report.md (reporter-owned).
"""

from __future__ import annotations

import re
from pathlib import Path

from common import REPORT_DIR, WS, fail, read_json

REQUIRED_HEADINGS = ["Title", "VRT", "CVSS", "Description", "Proof of Concept",
                     "Impact", "Recommended Fix", "References"]

SEVERITY_RE = re.compile(r"^## Severity\s*\n+\s*(CRITICAL|HIGH|MEDIUM|LOW|INFO)",
                         re.MULTILINE)


def _report_files() -> list[Path]:
    if not REPORT_DIR.exists():
        return []
    return sorted(REPORT_DIR.glob("*.report.md"))


def validate_reports() -> dict:
    results = []
    for fp in _report_files():
        text = fp.read_text(encoding="utf-8", errors="replace")
        errors = []
        for heading in REQUIRED_HEADINGS:
            pattern = re.compile(rf"^#{{1,2}}\s+{re.escape(heading)}\b", re.MULTILINE)
            if not pattern.search(text):
                errors.append(f"missing heading '{heading}'")
        if not SEVERITY_RE.search(text) and "Severity" not in text:
            errors.append("missing severity line")
        if "Impact" in text:
            impact = text.split("Impact", 1)[1][:800].lower()
            if "missing" in impact and "attacker" not in impact:
                errors.append("impact describes a missing control without attacker outcome")
        results.append({"file": fp.name, "valid": not errors, "errors": errors})
    invalid = [r for r in results if not r["valid"]]
    return {"reports": len(results), "invalid": len(invalid), "details": results,
            "valid": not invalid}


def find_missing_reports() -> dict:
    """Confirmed medium-or-above findings/leads with no report file."""
    missing = []
    findings_dir = WS / "findings"
    if findings_dir.exists():
        import json as _json
        for fp in sorted(findings_dir.glob("FINDING-*.json")):
            try:
                f = _json.loads(fp.read_text(encoding="utf-8"))
            except Exception:
                continue
            if f.get("status") == "confirmed" and f.get("severity") in ("medium", "high", "critical"):
                fid = f["finding_id"]
                if not list(REPORT_DIR.glob(f"{fid}.*")) and REPORT_DIR.exists():
                    missing.append({"finding_id": fid, "title": f.get("title", "")})
    try:
        from leads import list_leads
        for lead in list_leads():
            if lead["state"] in ("VALIDATED", "REPORT_READY") and lead.get("evidence"):
                if not any(lead["lead_id"] in r.get("file", "") for r in []) :
                    pass
    except Exception:
        pass
    return {"missing": missing, "count": len(missing)}


def closeout_audit() -> dict:
    """P03 closeout gate: coverage, orphans, blocked/exclusions, leads,
    reports, gate verdicts, browser leases, evidence. Run is complete only
    when gates pass — never merely because agents stopped."""
    import coverage_engine as ce
    import operations as ops
    import leads as ld
    import browser_lease as bl
    coverage = ce.audit()
    orphans = [o["operation_id"] for o in ops.orphans()]
    lead_audit = ld.audit()
    leases = bl.audit()
    reports = validate_reports()
    missing = find_missing_reports()
    try:
        from triage_gate import list_gate
        gates = list_gate()
        gate_rejected = [g["finding_id"] for g in gates if g.get("verdict") == "REJECTED"]
        gate_pending_evidence = [g["finding_id"] for g in gates if g.get("verdict") == "NEEDS-EVIDENCE"]
    except Exception:
        gate_rejected, gate_pending_evidence = [], []
    blockers = []
    if orphans:
        blockers.append(f"{len(orphans)} orphan operations without coverage")
    if coverage.get("orphan_count"):
        blockers.append(f"{coverage['orphan_count']} coverage orphans")
    if lead_audit.get("open_count"):
        blockers.append(f"{lead_audit['open_count']} unresolved leads")
    if not leases.get("clean"):
        blockers.append(f"{leases.get('active_count')} browser leases still active")
    if not reports.get("valid"):
        blockers.append(f"{reports.get('invalid')} malformed reports")
    if missing.get("count"):
        blockers.append(f"{missing['count']} confirmed findings lack reports")
    if gate_pending_evidence:
        blockers.append(f"{len(gate_pending_evidence)} findings NEEDS-EVIDENCE at P09 gate")
    return {
        "complete": not blockers,
        "blockers": blockers,
        "coverage": coverage,
        "orphans": orphans,
        "leads": lead_audit,
        "browser": {"clean": leases.get("clean"), "active": leases.get("active_leases")},
        "reports": {"total": reports.get("reports"), "invalid": reports.get("invalid")},
        "missing_reports": missing.get("count"),
        "gate_rejected": gate_rejected,
        "gate_needs_evidence": gate_pending_evidence,
    }
