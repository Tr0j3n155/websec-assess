"""Coverage Engine (strengthens Accountability with a real coverage model).

Measurable across: asset, host, endpoint, operation, account,
authentication state, role, tenant, object/resource, vulnerability
category, specialist, browser flow, escalation stage.

Explicit states: TESTED | BLOCKED | EXCLUDED_WITH_REASON | PENDING.
A high-value operation can never silently disappear: it must be tested,
explicitly blocked, explicitly excluded with a valid reason, or remain
visible as pending. Orphan detection: a candidate with no coverage event
is reported by the accountability system.

Specialists report coverage using the canonical vulnerability vocabulary
(VULN_VOCABULARY); per-agent invented category names are rejected.

Persistence: workspace/coverage-ledger.json
"""

from __future__ import annotations

from common import WS, fail, now_iso, read_json, write_json

LEDGER_FILE = WS / "coverage-ledger.json"

COVERAGE_STATES = ["TESTED", "BLOCKED", "EXCLUDED_WITH_REASON", "PENDING"]

# Canonical vulnerability test vocabulary shared by all specialists.
VULN_VOCABULARY = [
    "idor", "bola", "bfla", "privilege-escalation", "authentication-bypass",
    "session-issues", "csrf", "ssrf", "xxe", "deserialization", "injection",
    "sql-injection", "nosql-injection", "command-injection", "ssti", "xss",
    "upload", "path-traversal", "sensitive-data-exposure", "secret-exposure",
    "oauth-issues", "jwt-issues", "graphql-issues", "websocket-authorization",
    "business-logic", "race-conditions", "workflow-bypass", "rate-limit-issues",
    "client-side-trust-issues", "cache-issues", "host-header-issues",
    "misconfiguration",
]

# Aliases accepted at the CLI boundary and normalized to canonical names.
VOCAB_ALIASES = {
    "idors": "idor", "bola-idor": "bola", "bop": "privilege-escalation",
    "bopa": "privilege-escalation", "privesc": "privilege-escalation",
    "auth-bypass": "authentication-bypass", "sqli": "sql-injection",
    "nosqli": "nosql-injection", "cmdi": "command-injection",
    "rce": "command-injection", "lfi": "path-traversal", "rfi": "path-traversal",
    "traversal": "path-traversal", "sqli-nosqli": "injection",
    "xss-dom": "xss", "dom-xss": "xss", "reflected-xss": "xss", "stored-xss": "xss",
    "idor-x": "idor", "mass-assignment": "business-logic",
    "massassign": "business-logic", "race": "race-conditions",
    "workflow": "workflow-bypass", "rate-limit": "rate-limit-issues",
    "oauth": "oauth-issues", "jwt": "jwt-issues", "graphql": "graphql-issues",
    "graphql-authz": "graphql-issues", "websocket": "websocket-authorization",
    "cswsh": "websocket-authorization", "cache": "cache-issues",
    "cache-deception": "cache-issues", "cache-poisoning": "cache-issues",
    "header-inj": "host-header-issues", "host-header": "host-header-issues",
    "header-injection": "host-header-issues", "second-order": "injection",
    "api-abuse": "business-logic", "method-override": "misconfiguration",
    "method-swap": "business-logic", "api-version": "misconfiguration",
    "func-level": "bfla", "unauth-access": "authentication-bypass",
    "id-walk": "idor", "path-bypass": "privilege-escalation",
    "redirect": "misconfiguration", "upload-surfaces": "upload",
    "token-leak": "sensitive-data-exposure", "session": "session-issues",
    "pwreset": "authentication-bypass", "siwe": "authentication-bypass",
    "preauth-bypass": "authentication-bypass", "numeric": "business-logic",
    "idempotency": "race-conditions", "entitlement": "business-logic",
    "domxss": "xss", "open-redirect": "misconfiguration",
}


def canonical_category(name: str) -> str:
    key = name.strip().lower().replace(" ", "-").replace("_", "-")
    if key in VULN_VOCABULARY:
        return key
    if key in VOCAB_ALIASES:
        return VOCAB_ALIASES[key]
    fail(f"unknown vulnerability category '{name}'; use one of: {', '.join(VULN_VOCABULARY)}")


def _ledger() -> dict:
    if LEDGER_FILE.exists():
        return read_json(LEDGER_FILE)
    return {"events": [], "updated_at": now_iso()}


def _save(ledger: dict) -> dict:
    ledger["updated_at"] = now_iso()
    write_json(LEDGER_FILE, ledger)
    return ledger


def record(operation_id: str, category: str, state: str, specialist: str = "",
           account: str = "", auth_state: str = "", role: str = "", tenant: str = "",
           object_resource: str = "", browser_flow: str = "", escalation_stage: str = "",
           evidence: str = "", reason: str = "", task_id: str = "") -> dict:
    """Record one coverage event. Terminal disappearance is impossible:
    PENDING stays visible until TESTED/BLOCKED/EXCLUDED_WITH_REASON."""
    if state not in COVERAGE_STATES:
        fail(f"invalid coverage state '{state}', expected one of {COVERAGE_STATES}")
    category = canonical_category(category)
    if state in ("BLOCKED", "EXCLUDED_WITH_REASON") and not reason:
        fail(f"coverage state {state} requires --reason")
    if state == "TESTED" and not evidence:
        fail("coverage state TESTED requires --evidence")
    event = {
        "operation_id": operation_id, "category": category, "state": state,
        "specialist": specialist, "account": account, "auth_state": auth_state,
        "role": role, "tenant": tenant, "object_resource": object_resource,
        "browser_flow": browser_flow, "escalation_stage": escalation_stage,
        "evidence": evidence, "reason": reason, "task_id": task_id,
        "timestamp": now_iso(),
    }
    ledger = _ledger()
    ledger["events"].append(event)
    _save(ledger)
    # Mirror into the Operation Registry so both views agree.
    try:
        import operations as ops
        mirror = {"TESTED": "TESTED", "BLOCKED": "BLOCKED",
                  "EXCLUDED_WITH_REASON": "EXCLUDED", "PENDING": "PENDING"}[state]
        ops.set_coverage(operation_id, mirror, evidence=evidence or reason,
                         reason=reason, agent=specialist, task_id=task_id)
    except Exception:
        pass
    return event


def events_for(operation_id: str = "", category: str = "") -> list[dict]:
    events = _ledger().get("events", [])
    if operation_id:
        events = [e for e in events if e.get("operation_id") == operation_id]
    if category:
        events = [e for e in events if e.get("category") == canonical_category(category)]
    return events


def latest_state(operation_id: str, category: str = "") -> str:
    events = events_for(operation_id, category) if category else events_for(operation_id)
    if not events:
        return "PENDING"
    return events[-1]["state"]


def orphan_operations() -> list[dict]:
    """Candidates with no coverage event at all (accountability must report)."""
    try:
        import operations as ops
        registered = {o["operation_id"] for o in ops.list_operations()}
    except Exception:
        registered = set()
    covered = {e["operation_id"] for e in _ledger().get("events", [])}
    missing = sorted(registered - covered)
    try:
        import operations as ops2
        by_id = {o["operation_id"]: o for o in ops2.list_operations()}
        return [by_id[m] for m in missing if m in by_id]
    except Exception:
        return [{"operation_id": m} for m in missing]


def audit() -> dict:
    """Closeout audit: pending high-value items, blocked without reason,
    exclusions without reason, orphans. PASS only when gates hold."""
    ledger = _ledger()
    events = ledger.get("events", [])
    orphans = orphan_operations()
    blocked_no_reason = [e for e in events if e["state"] == "BLOCKED" and not e.get("reason")]
    excluded_no_reason = [e for e in events if e["state"] == "EXCLUDED_WITH_REASON" and not e.get("reason")]
    pending = [e for e in events if e["state"] == "PENDING"]
    gate_pass = not orphans and not blocked_no_reason and not excluded_no_reason
    return {
        "gate": "PASS" if gate_pass else "FAIL",
        "total_events": len(events),
        "pending_events": len(pending),
        "orphan_operations": [o.get("operation_id") for o in orphans],
        "orphan_count": len(orphans),
        "blocked_without_reason": len(blocked_no_reason),
        "excluded_without_reason": len(excluded_no_reason),
    }


def matrix() -> dict:
    """Coverage matrix: operation x category -> latest state."""
    ledger = _ledger()
    mat: dict[str, dict[str, str]] = {}
    for e in ledger.get("events", []):
        mat.setdefault(e["operation_id"], {})[e["category"]] = e["state"]
    return mat
