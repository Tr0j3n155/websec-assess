"""Threat model (assets, identities, roles, trust boundaries, attack paths).

Connected to: Operation Registry, Identity/Resource Graph, Universal Hunter
(abuse-hypotheses signals), Coverage Engine, Lead Ledger. Updated whenever
major new attack-surface information is discovered (derive/amend with
attributed evidence, never silent rewrites).

Persistence: workspace/threat-model.json
"""

from __future__ import annotations

from common import WS, fail, now_iso, read_json, write_json

MODEL_FILE = WS / "threat-model.json"


def _model() -> dict:
    if MODEL_FILE.exists():
        return read_json(MODEL_FILE)
    return {"boundaries": [], "assets": [], "attack_paths": [],
            "amendments": [], "phase": "", "updated_at": now_iso()}


def _save(m: dict) -> dict:
    m["updated_at"] = now_iso()
    write_json(MODEL_FILE, m)
    return m


def derive(target: str, scope: list[str], phase: str,
           access_mode: str = "UNAUTH") -> dict:
    """Derive the initial model from scope + current registry/graph state."""
    import operations as ops
    import identity_graph as ig
    try:
        n_ops = len(ops.list_operations())
    except Exception:
        n_ops = 0
    try:
        gst = ig.stats()
    except Exception:
        gst = {}
    model = _model()
    model.update({
        "target": target, "scope": scope, "phase": phase,
        "access_mode": access_mode,
        "assets": sorted({o.get("endpoint", "").split("/")[2]
                          for o in ops.list_operations() if "://" in o.get("endpoint", "")}) if n_ops else [],
        "operation_count": n_ops, "identity_graph": gst,
        "boundaries": model.get("boundaries") or [
            {"boundary": "unauthenticated -> authenticated", "status": "inferred"},
            {"boundary": "user -> privileged role", "status": "inferred"},
            {"boundary": "tenant A -> tenant B", "status": "inferred"},
        ],
    })
    return _save(model)


def amend(text: str, evidence: list[str], phase: str) -> dict:
    if not evidence:
        fail("threat-model amend requires cited evidence paths")
    model = _model()
    model.setdefault("amendments", []).append(
        {"text": text, "evidence": evidence, "phase": phase, "recorded_at": now_iso()})
    return _save(model)


def add_attack_path(name: str, steps: list[str], prerequisites: list[str],
                    impact: str = "") -> dict:
    model = _model()
    model.setdefault("attack_paths", []).append(
        {"name": name, "steps": steps, "prerequisites": prerequisites,
         "impact": impact, "added_at": now_iso()})
    return _save(model)


def validate() -> dict:
    model = _model()
    errors = []
    if not model.get("target"):
        errors.append("threat model has no target; run derive first")
    if errors:
        fail("; ".join(errors))
    return {"valid": True, "attack_paths": len(model.get("attack_paths", [])),
            "amendments": len(model.get("amendments", [])),
            "boundaries": len(model.get("boundaries", []))}
