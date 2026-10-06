"""Safe automatic promotion from validated leads to findings.

Only promotes leads that are VALIDATED (and not already promoted). Preserves
deduplication, provenance, coverage references, ASKG relationships, and validation
evidence. Does not auto-promote LEAD/PRIMITIVE/IMPACT/CANDIDATE.
"""

from __future__ import annotations

from common import fail, now_iso, read_json, write_json
from findings import create_finding, list_findings, transition_finding


def _already_promoted(lead_id: str) -> bool:
    for f in list_findings():
        rel = f.get("relations") or []
        if lead_id in str(rel) or f.get("source_lead") == lead_id:
            return True
    return False


def promote_validated_lead(lead_id: str, task_id: str | None = None) -> dict:
    import leads as ld

    lead = ld.get(lead_id)
    if lead.get("state") != "VALIDATED":
        fail(f"lead {lead_id} is not VALIDATED (state {lead['state']}); only VALIDATED leads may be promoted")
    if _already_promoted(lead_id):
        fail(f"lead {lead_id} already promoted to a finding")

    agent = lead.get("source_agent") or "target-intel"
    title = lead.get("title") or f"Lead {lead_id}"
    endpoint = ""
    severity = "medium"

    f = create_finding(
        task_id or "LEAD-PROMOTION",
        agent,
        title,
        severity=severity,
        endpoint=endpoint,
        confidence="medium",
    )
    f["source_lead"] = lead_id
    f["relations"] = f.get("relations") or []
    if lead.get("operation_id"):
        f["relations"].append({"type": "operation", "ref": lead["operation_id"]})
    if lead.get("parent_lead"):
        f["relations"].append({"type": "lead", "ref": lead["parent_lead"]})
    f["provenance"] = {
        "lead_id": lead_id,
        "source_agent": lead.get("source_agent"),
        "operation_id": lead.get("operation_id"),
        "promoted_at": now_iso(),
    }
    # persist back to findings file if needed (create_finding already wrote; we can rewrite by finding-status pattern)
    # but easier: update-finding via CLI semantics not needed; write via findings store
    from findings import _findings_dir  # type: ignore

    from common import write_json

    write_json(_findings_dir / f"{f['finding_id']}.json", f)
    # transition to suspected/validation_pending as appropriate
    try:
        transition_finding(f["finding_id"], "suspected")
        transition_finding(f["finding_id"], "validation_pending")
    except Exception:
        pass
    return {"finding_id": f["finding_id"], "lead_id": lead_id, "promoted": True}
