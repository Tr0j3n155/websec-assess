"""Lead Ledger (P05b/P07/P08 pipeline, strengthens existing lead tracking).

Lifecycle:
  LEAD -> PRIMITIVE_PROVEN -> IMPACT_UNPROVEN -> CANDIDATE
       -> PREREQUISITE_PROVEN -> DIG -> VALIDATED -> REPORT_READY
Terminal: DEAD | NA | MERGED

Every lead carries provenance. No lead disappears silently: terminal states
require reason + evidence, MERGED requires a canonical target, and the
audit reports orphans (leads stuck in non-terminal states).

Persistence: workspace/leads.json
"""

from __future__ import annotations

from common import WS, fail, now_iso, read_json, write_json

LEADS_FILE = WS / "leads.json"

STATES = ["LEAD", "PRIMITIVE_PROVEN", "IMPACT_UNPROVEN", "CANDIDATE",
          "PREREQUISITE_PROVEN", "DIG", "VALIDATED", "REPORT_READY"]
TERMINAL = ["DEAD", "NA", "MERGED"]
ALL = STATES + TERMINAL

TRANSITIONS = {
    "LEAD": ["PRIMITIVE_PROVEN", "DEAD", "NA", "MERGED"],
    "PRIMITIVE_PROVEN": ["IMPACT_UNPROVEN", "DEAD", "NA", "MERGED"],
    "IMPACT_UNPROVEN": ["CANDIDATE", "DEAD", "NA", "MERGED"],
    "CANDIDATE": ["PREREQUISITE_PROVEN", "DEAD", "NA", "MERGED"],
    "PREREQUISITE_PROVEN": ["DIG", "DEAD", "NA", "MERGED"],
    "DIG": ["VALIDATED", "DEAD", "NA", "MERGED"],
    "VALIDATED": ["REPORT_READY", "DEAD", "NA", "MERGED"],
    "REPORT_READY": ["DEAD", "NA", "MERGED"],
    "DEAD": [], "NA": [], "MERGED": [],
}


def _ledger() -> dict:
    if LEADS_FILE.exists():
        return read_json(LEADS_FILE)
    return {"leads": [], "counter": 0, "updated_at": now_iso()}


def _save(ledger: dict) -> dict:
    ledger["updated_at"] = now_iso()
    write_json(LEADS_FILE, ledger)
    return ledger


def create(title: str, source_agent: str = "", source_phase: str = "",
           operation_id: str = "", category: str = "", hypothesis: str = "",
           evidence: str = "", parent: str = "", tool: str = "") -> dict:
    ledger = _ledger()
    ledger["counter"] += 1
    lid = f"LEAD-{ledger['counter']:03d}"
    now = now_iso()
    lead = {
        "lead_id": lid, "title": title, "state": "LEAD",
        "source_agent": source_agent, "source_phase": source_phase,
        "operation_id": operation_id, "category": category,
        "hypothesis": hypothesis, "parent_lead": parent,
        "history": [{"state": "LEAD", "timestamp": now, "note": "created"}],
        "evidence": [evidence] if evidence else [],
        "provenance": {
            "source_agent": source_agent, "source_phase": source_phase,
            "operation_id": operation_id, "parent_lead": parent,
            "tool": tool, "timestamp": now,
        },
        "created_at": now, "updated_at": now,
    }
    ledger["leads"].append(lead)
    _save(ledger)
    return lead


def transition(lead_id: str, target: str, note: str = "", evidence: str = "",
               merged_into: str = "") -> dict:
    if target not in ALL:
        fail(f"unknown lead state '{target}', expected one of {ALL}")
    ledger = _ledger()
    lead = next((x for x in ledger["leads"] if x["lead_id"] == lead_id), None)
    if lead is None:
        fail(f"lead '{lead_id}' not found")
    allowed = TRANSITIONS.get(lead["state"], [])
    if target not in allowed:
        fail(f"cannot move lead {lead_id} from {lead['state']} to {target}")
    if target in TERMINAL and not note:
        fail(f"terminal state {target} requires --note (reason)")
    if target == "MERGED" and not merged_into:
        fail("MERGED requires --merged-into <canonical lead/finding>")
    lead["state"] = target
    lead["updated_at"] = now_iso()
    lead["history"].append({"state": target, "timestamp": now_iso(), "note": note})
    if evidence:
        lead.setdefault("evidence", []).append(evidence)
    if merged_into:
        lead["merged_into"] = merged_into
    _save(ledger)
    return lead


def get(lead_id: str) -> dict:
    for lead in _ledger().get("leads", []):
        if lead["lead_id"] == lead_id:
            return lead
    fail(f"lead '{lead_id}' not found")


def list_leads(state: str = "") -> list[dict]:
    leads = _ledger().get("leads", [])
    if state:
        if state not in ALL:
            fail(f"unknown lead state '{state}'")
        leads = [x for x in leads if x["state"] == state]
    return leads


def audit() -> dict:
    leads = _ledger().get("leads", [])
    open_leads = [x for x in leads if x["state"] not in TERMINAL + ["REPORT_READY"]]
    by_state: dict[str, int] = {}
    for x in leads:
        by_state[x["state"]] = by_state.get(x["state"], 0) + 1
    return {"total": len(leads), "by_state": by_state,
            "open_unresolved": [x["lead_id"] for x in open_leads],
            "open_count": len(open_leads)}
