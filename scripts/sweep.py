"""P02 Sweep Controller: eligibility engine + staged sweep + disruptive tail.

Eligibility answers: "should this operation be tested for this category
under this identity/state?" DISCOVERED != ELIGIBLE != TESTED.

Stage model (P02):
  Stage A — controller-owned coordination + state-sensitive discovery
            (browser walk, auth'd replay, cross-account matrix).
  Stage B — stateless/isolated specialist fan-out against explicit contracts.
  Stage C — chaining/escalation/cross-feature analysis AFTER baseline
            coverage. Stage C never substitutes for missing baseline.

Disruptive/state-changing testing is separated from normal coverage:
it requires explicit task authorization + account awareness.

Captured requests (Burp/browser/approved capture) link to operation_id +
account + auth state + browser flow + evidence + lead + provenance, and
replay only under explicit task contracts.

Persistence: workspace/sweep.json
"""

from __future__ import annotations

from common import WS, fail, now_iso, read_json, write_json

SWEEP_FILE = WS / "sweep.json"

STAGES = ["A", "B", "C"]

# Category -> minimum conditions for eligibility.
# method_classes: which HTTP method groups carry state worth testing.
CATEGORY_RULES = {
    "idor": {"needs_object": True, "methods": ["GET", "PUT", "PATCH", "DELETE", "POST"]},
    "bola": {"needs_object": True, "methods": ["GET", "PUT", "PATCH", "DELETE", "POST"]},
    "bfla": {"needs_role": True, "methods": ["GET", "POST", "PUT", "PATCH", "DELETE"]},
    "privilege-escalation": {"needs_role": True, "methods": ["GET", "POST", "PUT", "PATCH", "DELETE"]},
    "authentication-bypass": {"auth_states": ["unauthenticated"], "methods": ["GET", "POST", "PUT", "PATCH", "DELETE"]},
    "session-issues": {"needs_auth": True},
    "csrf": {"needs_auth": True, "methods": ["POST", "PUT", "PATCH", "DELETE"]},
    "ssrf": {"needs_input": True},
    "xxe": {"needs_input": True},
    "deserialization": {"needs_input": True},
    "sql-injection": {"needs_input": True},
    "nosql-injection": {"needs_input": True},
    "command-injection": {"needs_input": True},
    "ssti": {"needs_input": True},
    "injection": {"needs_input": True},
    "xss": {"needs_input": True},
    "upload": {"needs_upload": True},
    "path-traversal": {"needs_input": True},
    "sensitive-data-exposure": {"needs_auth": False},
    "secret-exposure": {"needs_auth": False},
    "oauth-issues": {"needs_auth_flow": True},
    "jwt-issues": {"needs_token": True},
    "graphql-issues": {"needs_graphql": True},
    "websocket-authorization": {"needs_websocket": True},
    "business-logic": {"needs_auth": True},
    "race-conditions": {"needs_auth": True, "disruptive": True},
    "workflow-bypass": {"needs_auth": True},
    "rate-limit-issues": {"needs_auth": False, "disruptive": True},
    "client-side-trust-issues": {"needs_browser": True},
    "cache-issues": {"needs_auth": False},
    "host-header-issues": {"needs_auth": False},
    "misconfiguration": {"needs_auth": False},
}

STATIC_SUFFIXES = (".png", ".jpg", ".jpeg", ".gif", ".css", ".ico", ".svg",
                   ".woff", ".woff2", ".ttf", ".map")


def _sweep() -> dict:
    if SWEEP_FILE.exists():
        return read_json(SWEEP_FILE)
    return {"contracts": [], "captured": [], "disruptive_tail": {}, "updated_at": now_iso()}


def _save(sw: dict) -> dict:
    sw["updated_at"] = now_iso()
    write_json(SWEEP_FILE, sw)
    return sw


def is_static(endpoint: str) -> bool:
    return endpoint.lower().split("?")[0].endswith(STATIC_SUFFIXES)


def check_eligibility(operation: dict, category: str, auth_state: str = "",
                      role: str = "", account: str = "") -> dict:
    """Eligibility verdict for one operation x category x identity."""
    from coverage_engine import canonical_category
    category = canonical_category(category)
    rule = CATEGORY_RULES.get(category, {})
    reasons = []
    eligible = True

    endpoint = operation.get("endpoint", "")
    method = operation.get("method", "GET").upper()
    if rule.get("methods") and method not in rule["methods"]:
        eligible = False
        reasons.append(f"method {method} not in scope for {category}")
    if rule.get("needs_object") and not operation.get("object_resource") and "{id}" not in endpoint and "/:id" not in endpoint:
        # Object refs may live in params; check there before ruling out.
        params = operation.get("parameters", []) or []
        blob = " ".join(p if isinstance(p, str) else str(p.get("name", "")) for p in params).lower()
        if not any(k in blob for k in ("id", "uuid", "guid", "slug", "key", "name", "owner", "account", "tenant", "order", "invoice", "project")):
            eligible = False
            reasons.append("no object/resource reference for object-level test")
    if is_static(endpoint) and category not in ("misconfiguration", "sensitive-data-exposure", "cache-issues"):
        eligible = False
        reasons.append("static asset: not eligible for this category")
    if rule.get("needs_auth") and (auth_state or operation.get("authentication_state")) == "unauthenticated" and not account:
        eligible = False
        reasons.append("authenticated state required; route to UNAUTH behavior instead")
    if rule.get("disruptive"):
        reasons.append("disruptive class: requires explicit tail authorization")
    if not reasons:
        reasons.append("meets category preconditions")
    return {"eligible": eligible, "category": category,
            "operation_id": operation.get("operation_id"),
            "auth_state": auth_state or operation.get("authentication_state", ""),
            "reasons": reasons,
            "needs_tail_authorization": bool(rule.get("disruptive"))}


def build_contract(operation_ids: list[str], specialist: str, categories: list[str],
                   accounts: list[str] | None = None, auth_states: list[str] | None = None,
                   stage: str = "B", constraints: str = "",
                   expected_evidence: str = "baseline vs modified + request IDs",
                   task_id: str = "") -> dict:
    """Specialist contract: explicit operation set + identities + categories +
    expected evidence + constraints + prior coverage. Specialists never
    invent a separate attack surface outside their contract."""
    from coverage_engine import canonical_category
    if stage not in STAGES:
        fail(f"invalid stage '{stage}', expected one of {STAGES}")
    cats = [canonical_category(c) for c in categories]
    import operations as ops
    by_id = {o["operation_id"]: o for o in ops.list_operations()}
    unknown = [oid for oid in operation_ids if oid not in by_id]
    if unknown:
        fail(f"contract references unknown operations: {unknown}")
    import coverage_engine as ce
    prior = {oid: {c: ce.latest_state(oid, c) for c in cats} for oid in operation_ids}
    sw = _sweep()
    contract = {
        "contract_id": f"SWEEP-{len(sw['contracts']) + 1:03d}",
        "specialist": specialist, "stage": stage, "operation_ids": operation_ids,
        "categories": cats, "accounts": accounts or [],
        "auth_states": auth_states or [], "constraints": constraints,
        "expected_evidence": expected_evidence, "prior_coverage": prior,
        "task_id": task_id, "created_at": now_iso(),
    }
    sw["contracts"].append(contract)
    _save(sw)
    return contract


def record_disruptive_tail(checks: list[dict], status: str, reason: str,
                            identity_lane: str = "single") -> dict:
    """Disruptive-tail record: logout/revocation/credential-change/reset/
    OTP-MFA counters/resend/race/idempotency/scale checks. Separated from
    normal coverage; requires reason + per-check disposition."""
    allowed = ("completed", "partial", "not-applicable", "policy-excluded")
    if status not in allowed:
        fail(f"invalid tail status '{status}'")
    for check in checks:
        if check.get("status") not in allowed:
            fail(f"tail check '{check.get('name')}' has invalid status")
        if not check.get("reason"):
            fail(f"tail check '{check.get('name')}' requires a reason")
    sw = _sweep()
    sw["disruptive_tail"] = {"status": status, "reason": reason,
                             "identity_lane": identity_lane, "checks": checks,
                             "recorded_at": now_iso()}
    _save(sw)
    return sw["disruptive_tail"]


def link_captured(request_ref: str, operation_id: str, account: str = "",
                  auth_state: str = "", browser_flow: str = "",
                  evidence: str = "", lead_id: str = "",
                  provenance: dict | None = None) -> dict:
    """Link a captured (Burp/browser) request to the registry with full
    provenance. Replay happens only under explicit task contracts."""
    sw = _sweep()
    rec = {"request_ref": request_ref, "operation_id": operation_id,
           "account": account, "auth_state": auth_state,
           "browser_flow": browser_flow, "evidence": evidence,
           "lead_id": lead_id,
           "provenance": provenance or {"timestamp": now_iso()},
           "linked_at": now_iso()}
    sw["captured"].append(rec)
    _save(sw)
    return rec


def validate_prerequisites() -> dict:
    """Pre-routing validation: scope, assets, operations, identities,
    resource graph. Returns blockers; routing proceeds only when clean."""
    blockers = []
    from common import WS as _WS
    if not (_WS / "assessment.json").exists():
        blockers.append("assessment.json missing: scope undefined")
    try:
        import asset_inventory as ai
        if ai.needs_review():
            blockers.append(f"{len(ai.needs_review())} assets NEEDS_SCOPE_REVIEW")
    except Exception:
        blockers.append("asset inventory unavailable")
    try:
        import operations as ops
        if not ops.list_operations():
            blockers.append("operation registry empty; seed from surface first")
    except Exception:
        blockers.append("operation registry unavailable")
    try:
        import identity_graph as ig
        st = ig.stats()
        if st["nodes"] == 0:
            blockers.append("identity/resource graph empty")
    except Exception:
        blockers.append("identity graph unavailable")
    return {"routable": not blockers, "blockers": blockers}
