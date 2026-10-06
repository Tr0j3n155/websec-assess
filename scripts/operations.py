"""Canonical Operation Registry (operation-centric attack surface).

Every specialist consumes this registry instead of independently
rediscovering the same endpoints. Prevents duplicate work and coverage gaps.

Each operation:
  operation_id, endpoint, method, source, discovery_agent,
  authentication_state, account, role, tenant, object/resource,
  parameters, state_transition, relevant_categories, eligibility,
  coverage_state, evidence, provenance

coverage_state (operation-level): PENDING | TESTED | BLOCKED | EXCLUDED
eligibility: eligible | needs_identity | needs_prerequisite | excluded

Persistence: workspace/operations.json
"""

from __future__ import annotations

import hashlib

from common import WS, fail, now_iso, read_json, write_json

OPS_FILE = WS / "operations.json"

COVERAGE_STATES = ["PENDING", "TESTED", "BLOCKED", "EXCLUDED"]
ELIGIBILITY = ["eligible", "needs_identity", "needs_prerequisite", "excluded"]


def _registry() -> dict:
    if OPS_FILE.exists():
        return read_json(OPS_FILE)
    return {"operations": [], "updated_at": now_iso()}


def _save(reg: dict) -> dict:
    reg["updated_at"] = now_iso()
    write_json(OPS_FILE, reg)
    return reg


def operation_id(method: str, endpoint: str) -> str:
    digest = hashlib.sha256(f"{method.upper()} {endpoint}".encode()).hexdigest()[:12]
    return f"OP-{digest}"


def upsert(
    method: str,
    endpoint: str,
    source: str = "recon",
    discovery_agent: str = "recon",
    authentication_state: str = "unauthenticated",
    account: str = "",
    role: str = "",
    tenant: str = "",
    object_resource: str = "",
    parameters: list | None = None,
    state_transition: str = "",
    relevant_categories: list | None = None,
    eligibility: str = "eligible",
    provenance: dict | None = None,
) -> dict:
    if eligibility not in ELIGIBILITY:
        fail(f"invalid eligibility '{eligibility}', expected one of {ELIGIBILITY}")
    reg = _registry()
    oid = operation_id(method, endpoint)
    existing = next((o for o in reg["operations"] if o["operation_id"] == oid), None)
    now = now_iso()
    if existing:
        existing["last_seen"] = now
        for key, val in {
            "source": source, "authentication_state": authentication_state,
            "account": account, "role": role, "tenant": tenant,
            "object_resource": object_resource,
        }.items():
            if val:
                existing[key] = val
        if parameters:
            known = {p if isinstance(p, str) else p.get("name") for p in existing.get("parameters", [])}
            for p in parameters:
                name = p if isinstance(p, str) else p.get("name")
                if name not in known:
                    existing.setdefault("parameters", []).append(p)
        if relevant_categories:
            existing["relevant_categories"] = sorted(set(existing.get("relevant_categories", [])) | set(relevant_categories))
        if state_transition:
            existing["state_transition"] = state_transition
        _save(reg)
        return existing
    op = {
        "operation_id": oid,
        "endpoint": endpoint,
        "method": method.upper(),
        "source": source,
        "discovery_agent": discovery_agent,
        "authentication_state": authentication_state,
        "account": account,
        "role": role,
        "tenant": tenant,
        "object_resource": object_resource,
        "parameters": parameters or [],
        "state_transition": state_transition,
        "relevant_categories": relevant_categories or [],
        "eligibility": eligibility,
        "coverage_state": "PENDING",
        "evidence": [],
        "provenance": provenance or {
            "source_agent": discovery_agent,
            "source_phase": "P00-recon",
            "timestamp": now,
        },
        "first_seen": now,
        "last_seen": now,
    }
    reg["operations"].append(op)
    _save(reg)
    return op


def set_coverage(operation_id_: str, state: str, evidence: str = "", reason: str = "",
                 agent: str = "", task_id: str = "") -> dict:
    if state not in COVERAGE_STATES:
        fail(f"invalid coverage_state '{state}', expected one of {COVERAGE_STATES}")
    reg = _registry()
    for op in reg["operations"]:
        if op["operation_id"] == operation_id_:
            op["coverage_state"] = state
            op["last_seen"] = now_iso()
            if evidence or reason:
                op.setdefault("evidence", []).append({
                    "state": state, "evidence": evidence, "reason": reason,
                    "agent": agent, "task_id": task_id, "timestamp": now_iso(),
                })
            _save(reg)
            return op
    fail(f"operation '{operation_id_}' not found")


def seed_from_surface(authentication_state: str = "unauthenticated",
                      discovery_agent: str = "target-intel") -> dict:
    """Seed operations from attack-surface.json endpoints (no traffic)."""
    from surface import load_surface
    surface = load_surface()
    if not surface:
        fail("attack-surface.json missing; run recon first")
    added = 0
    for ep in surface.get("endpoints", []) or []:
        url = ep.get("url", "")
        method = ep.get("method", "GET")
        oid = operation_id(method, url)
        reg = _registry()
        if any(o["operation_id"] == oid for o in reg["operations"]):
            continue
        upsert(method, url, source="attack-surface", discovery_agent=discovery_agent,
               authentication_state=ep.get("auth", authentication_state) or authentication_state,
               parameters=ep.get("params", []),
               provenance={"source_agent": discovery_agent, "source_phase": "P02-sweep",
                           "source_artifact": "attack-surface.json", "timestamp": now_iso()})
        added += 1
    reg = _registry()
    return {"added": added, "total": len(reg["operations"])}


def list_operations(coverage: str = "", category: str = "", eligibility_: str = "") -> list[dict]:
    ops = _registry().get("operations", [])
    if coverage:
        ops = [o for o in ops if o.get("coverage_state") == coverage]
    if category:
        ops = [o for o in ops if category in (o.get("relevant_categories") or [])]
    if eligibility_:
        ops = [o for o in ops if o.get("eligibility") == eligibility_]
    return ops


def orphans() -> list[dict]:
    """Operation candidates with PENDING coverage and no evidence (must stay visible)."""
    return [o for o in _registry().get("operations", [])
            if o.get("coverage_state") == "PENDING" and not o.get("evidence")]


def stats() -> dict:
    ops = _registry().get("operations", [])
    by_coverage: dict[str, int] = {}
    by_eligibility: dict[str, int] = {}
    for o in ops:
        by_coverage[o.get("coverage_state", "?")] = by_coverage.get(o.get("coverage_state", "?"), 0) + 1
        by_eligibility[o.get("eligibility", "?")] = by_eligibility.get(o.get("eligibility", "?"), 0) + 1
    return {"total": len(ops), "by_coverage": by_coverage,
            "by_eligibility": by_eligibility, "orphans": len(orphans())}
