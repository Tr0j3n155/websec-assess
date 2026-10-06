from __future__ import annotations

from pathlib import Path

from capabilities import get_capability
from common import (
    FINDING_STATUSES,
    FINDINGS_DIR,
    SEVERITIES,
    VALIDATED_DIR,
    fail,
    next_finding_id,
    now_iso,
    read_json,
    write_json,
)

FINDING_TRANSITIONS = {
    "discovered": ["suspected", "rejected"],
    "suspected": ["validation_pending", "rejected"],
    "validation_pending": ["confirmed", "rejected", "inconclusive"],
    "confirmed": ["reported", "rejected"],
    "inconclusive": ["rejected", "validation_pending"],
    "rejected": [],
    "reported": [],
}


def finding_path(finding_id: str) -> Path:
    return FINDINGS_DIR / f"{finding_id}.json"


def validated_path(finding_id: str) -> Path:
    return VALIDATED_DIR / f"{finding_id}.validated.json"


def list_findings() -> list[dict]:
    if not FINDINGS_DIR.exists():
        return []
    findings = []
    for fp in sorted(FINDINGS_DIR.glob("FINDING-*.json")):
        findings.append(read_json(fp))
    return findings


def get_finding(finding_id: str) -> dict | None:
    path = finding_path(finding_id)
    return read_json(path) if path.exists() else None


def create_finding(
    task_id: str,
    agent: str,
    title: str,
    severity: str = "medium",
    endpoint: str = "",
    cwe: str = "",
    confidence: float = 0.5,
    summary: str = "",
    evidence: list | None = None,
) -> dict:
    if severity not in SEVERITIES:
        fail(f"invalid severity '{severity}', expected one of {SEVERITIES}")
    finding_id = next_finding_id()
    finding = {
        "finding_id": finding_id,
        "source_agent": agent,
        "source_task_id": task_id,
        "title": title,
        "status": "discovered",
        "confidence": float(confidence),
        "needs_validation": True,
        "severity": severity,
        "cwe": cwe,
        "summary": summary,
        "endpoint": endpoint,
        "method": "",
        "prerequisites": [],
        "steps_to_reproduce": [],
        "evidence": evidence or [{"type": "pending", "request_ids": [], "files": [], "description": ""}],
        "impact": "",
        "root_cause": "",
        "remediation": "",
        "limitations": [],
        "associations": [],
        "created_at": now_iso(),
        "updated_at": now_iso(),
    }
    write_json(finding_path(finding_id), finding)
    return finding


def transition_finding(finding_id: str, target: str) -> dict:
    finding = get_finding(finding_id)
    if finding is None:
        fail(f"finding {finding_id} not found")
    if target not in FINDING_STATUSES:
        fail(f"invalid finding status '{target}'")
    allowed = FINDING_TRANSITIONS.get(finding["status"], [])
    if target not in allowed:
        fail(f"cannot move finding {finding_id} from {finding['status']} to {target}")
    finding["status"] = target
    finding["updated_at"] = now_iso()
    if target == "rejected" and finding.get("status") != "reported":
        finding["needs_validation"] = False
    write_json(finding_path(finding_id), finding)
    return finding


def update_finding(finding_id: str, **fields) -> dict:
    finding = get_finding(finding_id)
    if finding is None:
        fail(f"finding {finding_id} not found")
    for key, value in fields.items():
        if key in ("finding_id", "created_at", "status", "source_agent", "source_task_id"):
            continue
        finding[key] = value
    finding["updated_at"] = now_iso()
    write_json(finding_path(finding_id), finding)
    return finding


def correlate(field: str = "endpoint") -> dict:
    findings = list_findings()
    active = [f for f in findings if f["status"] in ("discovered", "suspected", "validation_pending")]
    groups: dict[tuple, list[dict]] = {}
    for f in active:
        key = field if field in ("endpoint", "root_cause") else "endpoint"
        value = f.get(key) or f.get("endpoint") or "unknown"
        label = value.lower().strip() if isinstance(value, str) else "unknown"
        uri = f.get("endpoint", "").lower()
        groups.setdefault((label, uri), []).append(f)
    merged = []
    for (label, uri), members in groups.items():
        if len(members) < 2:
            continue
        members.sort(key=lambda m: (m.get("confidence") or 0), reverse=True)
        survivor = members[0]
        dupes = members[1:]
        evidence_union = list(survivor.get("evidence", []))
        relations_union = list(survivor.get("relations", []))
        for d in dupes:
            for item in d.get("evidence", []):
                if item not in evidence_union:
                    evidence_union.append(item)
            for item in d.get("relations", []):
                if item not in relations_union:
                    relations_union.append(item)
        update_finding(
            survivor["finding_id"],
            evidence=evidence_union,
            relations=relations_union,
            associations=list({s["finding_id"] for s in members}),
            summary=survivor.get("summary") or " ".join(d.get("summary", "") for d in dupes if d.get("summary")),
        )
        for d in dupes:
            transition_finding(d["finding_id"], "rejected")
            update_finding(d["finding_id"], summary=(d.get("summary") or "") + f" [duplicate of {survivor['finding_id']}]")
        merged.append({"primary": survivor["finding_id"], "merged": [d["finding_id"] for d in dupes], "field": field})
    return {"groups": merged, "merged_count": sum(1 for g in merged for _ in g["merged"])}


ENTITY_TYPES = ["endpoint", "identity", "role", "permission", "resource"]


def _entities(finding: dict, ftype: str) -> set[str]:
    nodes: set[str] = set()
    if ftype == "endpoint":
        endpoint = finding.get("endpoint") or ""
        if endpoint:
            nodes.add(endpoint.lower())
    for rel in finding.get("relations", []):
        if isinstance(rel, dict) and rel.get("type") == ftype and rel.get("target"):
            nodes.add(str(rel["target"]).lower())
    for ref in ("capability_before", "capability_after"):
        capability_id = finding.get(ref)
        if not capability_id:
            continue
        capability = get_capability(capability_id)
        if not capability:
            continue
        if ftype == "identity":
            nodes.add(str(capability.get("identity") or "").lower())
        elif ftype == "role":
            nodes.add(str(capability.get("role") or "").lower())
        elif ftype == "permission":
            nodes.update(str(x).lower() for x in capability.get("permissions", []))
        elif ftype == "resource":
            nodes.update(str(x).lower() for x in capability.get("resources", []))
    if not nodes:
        endpoint = finding.get("endpoint") or ""
        if endpoint:
            nodes.add(endpoint.lower())
    return {n for n in nodes if n}


def build_entity_groups() -> dict:
    findings = list_findings()
    active = [f for f in findings if f.get("status") in ("discovered", "suspected", "validation_pending", "confirmed")]
    groups: dict[str, dict[str, list[str]]] = {}
    for ftype in ENTITY_TYPES:
        buckets: dict[str, list[str]] = {}
        for f in active:
            for node in sorted(_entities(f, ftype)):
                buckets.setdefault(node, []).append(f["finding_id"])
        groups[ftype] = {k: sorted(set(v)) for k, v in sorted(buckets.items()) if len(set(v)) > 1}
    return groups


_RANK = {"confirmed": 0, "validation_pending": 1, "suspected": 2, "discovered": 3}


def suggest_chains() -> list[dict]:
    findings = {f["finding_id"]: f for f in list_findings()}
    active = [f for f in findings.values() if f.get("status") in ("discovered", "suspected", "validation_pending", "confirmed")]
    groups = build_entity_groups()
    chains: list[dict] = []
    seen_pairs: set[tuple[str, str]] = set()
    for ftype in ENTITY_TYPES:
        for node, member_ids in groups[ftype].items():
            if len(member_ids) < 2:
                continue
            members = [findings[i] for i in member_ids]
            members.sort(key=lambda f: (_RANK.get(f.get("status"), 9), -(SEVERITIES.index(f.get("severity", "low")) if f.get("severity") in SEVERITIES else 0)))
            head = members[0]
            pair_key = tuple(sorted(member_ids))
            if pair_key in seen_pairs:
                continue
            seen_pairs.add(pair_key)
            chains.append(
                {
                    "entity_type": ftype,
                    "shared_entity": node,
                    "member_findings": member_ids,
                    "rationale": f"multiple active findings share the {ftype} '{node}'; they may compose a multi-step chain",
                    "suggested_objective": (
                        f"After {head['finding_id']} ({head['title']}) is established on {node}, "
                        f"probe whether the same {ftype} grants the access claimed by the other findings in this group"
                    ),
                }
            )
    return chains


def escalated_identities() -> list[dict]:
    rows = []
    for f in list_findings():
        if f.get("status") != "confirmed":
            continue
        after_id = f.get("capability_after")
        if not after_id:
            continue
        capability = get_capability(after_id)
        if capability:
            rows.append({"finding_id": f["finding_id"], "capability_after": after_id, "identity": capability.get("identity"), "role": capability.get("role")})
    return rows