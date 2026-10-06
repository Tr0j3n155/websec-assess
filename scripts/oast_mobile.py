"""OAST / callback evidence architecture + mobile handoff import.

OAST chain: interaction_id -> payload -> request -> callback -> evidence
-> lead -> finding. When no provider is configured the status is
NOT_CONFIGURED (never NO_CALLBACK): blocked angles stay BLOCKED with the
exact missing proof, never negative results.

Mobile handoff: endpoints/operations/parameters/schemas/auth-flows/
resources/evidence imported into the SAME Operation Registry + Coverage
Engine. No disconnected mobile surface; no new agent required.

Persistence: workspace/oast.json, workspace/mobile-handoff.json
"""

from __future__ import annotations

from common import WS, fail, now_iso, read_json, write_json

OAST_FILE = WS / "oast.json"
HANDOFF_FILE = WS / "mobile-handoff.json"


def _oast() -> dict:
    if OAST_FILE.exists():
        return read_json(OAST_FILE)
    return {"interactions": [], "updated_at": now_iso()}


def _save_oast(o: dict) -> dict:
    o["updated_at"] = now_iso()
    write_json(OAST_FILE, o)
    return o


def oast_register(interaction_id: str, payload: str, request_ref: str,
                  task_id: str = "") -> dict:
    o = _oast()
    rec = {"interaction_id": interaction_id, "payload": payload,
           "request_ref": request_ref, "callback": None, "evidence": "",
           "lead_id": "", "finding_id": "", "task_id": task_id,
           "registered_at": now_iso()}
    o["interactions"].append(rec)
    _save_oast(o)
    return rec


def oast_callback(interaction_id: str, evidence: str, lead_id: str = "") -> dict:
    o = _oast()
    for rec in o["interactions"]:
        if rec["interaction_id"] == interaction_id:
            rec["callback"] = {"received_at": now_iso(), "evidence": evidence}
            rec["evidence"] = evidence
            if lead_id:
                rec["lead_id"] = lead_id
            _save_oast(o)
            return rec
    fail(f"OAST interaction '{interaction_id}' not found")


def oast_status() -> dict:
    from integrations import get as _get
    try:
        provider = _get("oob")
    except SystemExit:
        provider = {"status": "NOT_CONFIGURED"}
    o = _oast()
    pending = [r for r in o["interactions"] if not r.get("callback")]
    return {"provider": provider.get("status", "NOT_CONFIGURED"),
            "interactions": len(o["interactions"]),
            "pending_callbacks": len(pending)}


def _handoff() -> dict:
    if HANDOFF_FILE.exists():
        return read_json(HANDOFF_FILE)
    return {"candidates": [], "updated_at": now_iso()}


def _save_handoff(h: dict) -> dict:
    h["updated_at"] = now_iso()
    write_json(HANDOFF_FILE, h)
    return h


def mobile_import(candidates: list[dict], discovery_agent: str = "target-intel") -> dict:
    """Import mobile-derived candidates; each becomes a registry operation
    + coverage PENDING (mandatory P02 work, never optional inspiration)."""
    import operations as ops
    h = _handoff()
    added = 0
    for cand in candidates:
        method = cand.get("method", "GET")
        url = cand.get("url", "")
        if not url:
            continue
        op = ops.upsert(method, url, source="mobile-static",
                        discovery_agent=discovery_agent,
                        parameters=cand.get("params", []),
                        relevant_categories=cand.get("classes", []),
                        provenance={"source_agent": discovery_agent,
                                    "source_phase": "P00-recon",
                                    "source_artifact": "mobile-handoff",
                                    "timestamp": now_iso()})
        rec = {"candidate_id": cand.get("id", op["operation_id"]),
               "operation_id": op["operation_id"], "status": "imported",
               "note": cand.get("note", ""), "imported_at": now_iso()}
        if not any(c["candidate_id"] == rec["candidate_id"] for c in h["candidates"]):
            h["candidates"].append(rec)
            added += 1
    _save_handoff(h)
    return {"imported": added, "total": len(h["candidates"])}


def mobile_record(candidate_id: str, status: str, evidence: str = "",
                  report: str = "", note: str = "") -> dict:
    if status not in ("confirmed", "disproved", "partial", "blocked"):
        fail(f"invalid mobile result '{status}'")
    if not evidence:
        fail("mobile terminal result requires an existing evidence file")
    h = _handoff()
    for cand in h["candidates"]:
        if cand["candidate_id"] == candidate_id:
            cand.update({"status": status, "evidence": evidence,
                         "report": report, "note": note})
            _save_handoff(h)
            return cand
    fail(f"mobile candidate '{candidate_id}' not found")
