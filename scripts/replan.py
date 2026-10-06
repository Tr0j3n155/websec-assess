from __future__ import annotations

from accountability import children_of, handoffs_out, is_legacy, readiness
from common import (
    FINDINGS_DIR,
    REPORT_DIR,
    RESULTS_DIR,
    VALIDATED_DIR,
    WS,
    load_assessment,
    now_iso,
    read_json,
    write_json,
)
from findings import (
    build_entity_groups,
    escalated_identities,
    list_findings,
    suggest_chains,
)
from surface import load_surface, selected_agents
from task_queue import list_tasks

HUNT_AGENTS = ["recon", "target-intel", "web", "api", "auth", "authz", "business-logic", "client-side", "browser-walker"]


def _agent_for_entity(entity_type: str) -> str:
    return {
        "identity": "auth",
        "role": "authz",
        "permission": "authz",
        "resource": "api",
        "endpoint": "web",
    }.get(entity_type, "web")


def coverage_gaps(surface: dict) -> list[dict]:
    findings = list_findings()
    tasks = list_tasks()
    covered_endpoints: set[str] = set()
    for f in findings:
        endpoint = f.get("endpoint") or ""
        if endpoint:
            covered_endpoints.add(endpoint.lower())
    for task in tasks:
        result_file = task.get("result_file")
        if result_file:
            try:
                result = read_json(WS.parent / result_file)
            except OSError:
                result = {}
            for ep in result.get("endpoints_tested", []) or []:
                target = ep.get("endpoint") or ep.get("url") or ""
                if target:
                    covered_endpoints.add(str(target).lower())
    gaps = []
    for endpoint in surface.get("endpoints", []) or []:
        url = (endpoint.get("url") or "").lower()
        if url and url not in covered_endpoints:
            gaps.append(
                {
                    "endpoint": endpoint.get("url"),
                    "method": endpoint.get("method"),
                    "auth": endpoint.get("auth", "unknown"),
                    "params": endpoint.get("params", []),
                }
            )
    return gaps


def missing_agents(surface: dict) -> list[dict]:
    relevant = set(selected_agents(surface))
    active_or_done = (
        "created", "assigned", "queued", "running", "in_progress", "blocked",
        "needs_replan", "needs_handoff", "awaiting_dependency",
        "ready_for_audit", "complete", "completed",
    )
    tasked = {
        t["agent"]
        for t in list_tasks()
        if t["status"] in active_or_done and t["agent"] != "manager"
    }
    return [
        {"agent": agent, "reason": "surface signals indicate this employee class"}
        for agent in HUNT_AGENTS
        if (agent in relevant or agent == "recon") and agent not in tasked
    ]


def validation_backlog() -> list[str]:
    backlog = []
    for f in list_findings():
        if f.get("status") in ("suspected", "validation_pending"):
            if not (VALIDATED_DIR / f"{f['finding_id']}.validated.json").exists():
                backlog.append(f["finding_id"])
    return backlog


def untested_signal_endpoints(surface: dict) -> list[dict]:
    probes = []
    for gap in coverage_gaps(surface):
        auth = gap.get("auth")
        if auth in ("admin", "per_org", "authenticated"):
            probes.append(gap)
    return probes


def accountability_gaps() -> dict:
    """Anti-drop detection (§4): remaining items, pending handoffs, and
    parents blocked by unfinished children become continuation proposals."""
    from common import HANDOFF_RESOLVED, TERMINAL_TASK_STATUSES

    continuations, pending_handoffs, blocked_parents = [], [], []
    for t in list_tasks():
        if is_legacy(t) or t["status"] in TERMINAL_TASK_STATUSES:
            continue
        tid = t["task_id"]
        if t["status"] == "ready_for_audit":
            continue  # awaiting Manager audit, not continuation work
        gate = readiness(tid)
        if not gate["ready"]:
            c = gate["counters"]
            continuations.append(
                {
                    "agent": t["agent"],
                    "objective": f"continue {tid}: {c['remaining']} of {c['assigned']} items remain; "
                                 f"open work: {'; '.join(gate['reasons'][:4])}",
                    "priority": 2,
                    "dep": None,
                    "continuation_of": tid,
                    "remaining_ids": c["remaining_ids"],
                }
            )
        for h in handoffs_out(tid):
            if h.get("status") not in HANDOFF_RESOLVED:
                pending_handoffs.append(
                    {
                        "agent": h["destination_agent"],
                        "objective": f"resolve {h['handoff_id']} from {tid}: {h.get('expected_action', '')}",
                        "priority": 2,
                        "dep": None,
                        "handoff": h["handoff_id"],
                    }
                )
        open_children = [ch["task_id"] for ch in children_of(tid) if ch.get("status") not in TERMINAL_TASK_STATUSES]
        if open_children:
            blocked_parents.append({"task_id": tid, "blocked_by_children": open_children})
    return {
        "continuations": continuations,
        "pending_handoffs": pending_handoffs,
        "blocked_parents": blocked_parents,
    }


def capability_followups() -> list[dict]:
    """Escalation + chain proposals from the Manager-owned attack graph.
    Every proposal is evidence-gated follow-up work, never an assumed ladder:
    unconfirmed chain edges and capabilities without escalation disposition
    each become a targeted task proposal."""
    try:
        import universal_abuse as ua
    except ImportError:
        return []
    graph = ua.load_graph()
    proposals = []
    for cap in graph.get("capabilities", []):
        if cap.get("escalation_disposition"):
            continue
        for probe in ua.escalation_probes(cap):
            proposals.append(
                {
                    "agent": _capability_owner(probe["probe"]),
                    "objective": f"escalation probe for capability {cap['capability']} "
                                 f"(from {cap.get('source_finding_id', '?')}): {probe['probe']} — "
                                 f"{probe['question']} [{probe['requires']}]",
                    "priority": 2,
                    "dep": None,
                    "capability": cap["capability"],
                    "source_finding": cap.get("source_finding_id", ""),
                }
            )
    for edge in graph.get("chains", []):
        if edge.get("confirmed"):
            continue
        proposals.append(
            {
                "agent": _capability_owner(edge.get("to", "")),
                "objective": f"confirm causal chain edge {edge.get('from')} -> {edge.get('to')} "
                             f"(basis: {edge.get('causal_basis', '')}); validator must confirm causality",
                "priority": 2,
                "dep": None,
                "chain_edge": [edge.get("from"), edge.get("to")],
            }
        )
    return proposals


def _capability_owner(probe_text: str) -> str:
    text = probe_text.lower()
    if any(k in text for k in ("tenant", "role", "privilege", "admin", "object", "owner")):
        return "authz"
    if any(k in text for k in ("token", "session", "identity", "verification", "mfa", "oauth")):
        return "auth"
    if any(k in text for k in ("workflow", "state", "approval", "price", "amount", "business")):
        return "business-logic"
    if any(k in text for k in ("browser", "dom", "script", "sink")):
        return "client-side"
    return "web"


def graph_followups(limit: int = 20) -> list[dict]:
    """ASKG-driven follow-ups (§19): untested security-boundary edges become
    targeted tasks for the owning agent; stale edges become revalidation
    tasks. Proposals only — the Manager creates tasks through mk-task."""
    try:
        import askg
    except ImportError:
        return []
    proposals = []
    for e in askg.untested_boundaries(limit=limit):
        owner = askg.EDGE_OWNER.get(e["rel"], "web")
        proposals.append(
            {
                "agent": owner,
                "objective": f"graph boundary untested: {e['src']} -[{e['rel']}]-> {e['dst']} "
                             f"(status {e.get('status')}); probe minimally with evidence",
                "priority": 2,
                "dep": None,
                "graph_edge": [e["src"], e["rel"], e["dst"]],
            }
        )
    for item in askg.stale_items(limit=limit):
        if item["kind"] == "edge":
            owner = askg.EDGE_OWNER.get(item["rel"], "target-intel")
            proposals.append(
                {
                    "agent": owner,
                    "objective": f"revalidate stale graph edge {item['src']} -[{item['rel']}]-> "
                                 f"{item['dst']}; confirm, update, or invalidate with evidence",
                    "priority": 2,
                    "dep": None,
                    "graph_edge": [item["src"], item["rel"], item["dst"]],
                }
            )
        else:
            proposals.append(
                {
                    "agent": "target-intel",
                    "objective": f"revalidate stale graph node {item['id']}; confirm, update, or invalidate",
                    "priority": 2,
                    "dep": None,
                    "graph_node": item["id"],
                }
            )
    return proposals


def methodology_followups() -> dict:
    """Runtime wiring for the P00–P10 shared components.

    The Manager runs `replan` every round (OBSERVE→REPLAN loop), so anything
    surfaced here is consumed by real orchestration — not a manual utility:
    orphan operations, coverage orphans, open leads, P09 gate backlog,
    confirmed findings without a gate record, untested identity boundaries,
    sweep contracts with no coverage, and a missing threat model.
    """
    sections: dict[str, object] = {"orphan_operations": [], "open_leads": [],
                                   "gate_backlog": [], "confirmed_without_gate": [],
                                   "identity_boundaries": [], "contracts_without_coverage": [],
                                   "threat_model": {}}
    proposals: list[dict] = []
    try:
        import operations as _ops
        orphans = _ops.orphans()
        sections["orphan_operations"] = [o["operation_id"] for o in orphans]
        for o in orphans[:20]:
            proposals.append({
                "agent": "api" if "/api" in o.get("endpoint", "") else "web",
                "objective": f"cover orphan operation {o['operation_id']} "
                             f"{o.get('method')} {o.get('endpoint')}: test, block with reason, "
                             f"or exclude with reason (source: {o.get('source')})",
                "priority": 2, "dep": None, "operation": o["operation_id"],
            })
    except ImportError:
        pass
    try:
        import coverage_engine as _ce
        audit = _ce.audit()
        sections["coverage_audit"] = audit
        for oid in (audit.get("orphan_operations", []) or [])[:20]:
            if oid not in sections["orphan_operations"]:
                proposals.append({
                    "agent": "web",
                    "objective": f"record coverage for operation {oid} (no coverage event exists)",
                    "priority": 2, "dep": None, "operation": oid,
                })
    except ImportError:
        pass
    try:
        import leads as _ld
        lead_audit = _ld.audit()
        sections["open_leads"] = lead_audit.get("open_unresolved", [])
        for lid in sections["open_leads"][:20]:
            lead = _ld.get(lid)
            proposals.append({
                "agent": {"web": "web", "api": "api", "auth": "auth", "authz": "authz",
                          "business-logic": "business-logic",
                          "client-side": "client-side"}.get(lead.get("source_agent", ""), "web"),
                "objective": f"advance open lead {lid} ({lead.get('title')}) "
                             f"from {lead.get('state')}; terminal states need reason + evidence",
                "priority": 2, "dep": None, "lead": lid,
            })
    except ImportError:
        pass
    try:
        import triage_gate as _gate
        gates = {g["finding_id"]: g for g in _gate.list_gate()}
        needs = [fid for fid, g in gates.items() if g.get("verdict") == "NEEDS-EVIDENCE"]
        sections["gate_backlog"] = needs
        for fid in needs[:20]:
            proposals.append({
                "agent": "validator-review",
                "objective": f"resolve P09 NEEDS-EVIDENCE for {fid}: supply the missing proof, then re-run gate-eval",
                "priority": 3, "dep": None, "finding": fid,
            })
        from findings import list_findings as _list
        confirmed = [f for f in _list() if f.get("status") == "confirmed"]
        no_gate = [f["finding_id"] for f in confirmed if f["finding_id"] not in gates]
        sections["confirmed_without_gate"] = no_gate
        for fid in no_gate[:20]:
            proposals.append({
                "agent": "validator-review",
                "objective": f"run P09 gate-eval for confirmed {fid} (no gate record exists); "
                             f"only PASS is reporter-eligible",
                "priority": 3, "dep": None, "finding": fid,
            })
    except ImportError:
        pass
    try:
        import identity_graph as _ig
        bounds = _ig.boundaries()
        sections["identity_boundaries"] = [f"{b['src']} -[{b['edge']}]-> {b['dst']}" for b in bounds]
        for b in bounds[:20]:
            proposals.append({
                "agent": "authz",
                "objective": f"probe untested authorization boundary {b['src']} -[{b['edge']}]-> "
                             f"{b['dst']}: {b.get('test', '')}",
                "priority": 2, "dep": None,
            })
    except ImportError:
        pass
    try:
        import sweep as _sw
        sw_state = _sw._sweep()
        bare = []
        import coverage_engine as _ce2
        for c in sw_state.get("contracts", []):
            oids = c.get("operation_ids", [])
            if oids and not any(_ce2.events_for(oid) for oid in oids):
                bare.append(c["contract_id"])
        sections["contracts_without_coverage"] = bare
        for cid in bare[:10]:
            proposals.append({
                "agent": "manager",
                "objective": f"sweep contract {cid} has operations but zero coverage events; "
                             f"re-task the specialist or record BLOCKED with reason",
                "priority": 2, "dep": None, "contract": cid,
            })
    except ImportError:
        pass
    try:
        import threat_model as _tm
        from common import WS as _WS, read_json as _read
        _tmf = _WS / "threat-model.json"
        if _tmf.exists() and _read(_tmf).get("target"):
            v = _tm.validate()
            sections["threat_model"] = {"present": True, **v}
        else:
            raise FileNotFoundError("no derived threat model")
    except (SystemExit, FileNotFoundError):
        sections["threat_model"] = {"present": False}
        proposals.append({
            "agent": "target-intel",
            "objective": "derive the threat model (threat-derive) from current registry/graph state; "
                         "routing and prioritization need it",
            "priority": 1, "dep": None,
        })
    except ImportError:
        pass
    return {"sections": sections, "proposals": proposals}


def compute_replan() -> dict:
    surface = load_surface()
    surface = surface or {"endpoints": [], "api": {"graphql": [], "routes": [], "websockets": []}, "authorization": {"roles": []}, "features": {}, "js_assets": [], "auth": {"sso": []}}
    findings = list_findings()
    assessment = load_assessment() or {}
    chains = suggest_chains()
    escalations = escalated_identities()
    gaps = coverage_gaps(surface)
    missing = missing_agents(surface)
    backlog = validation_backlog()
    accountability = accountability_gaps()
    proposals = []
    for item in missing:
        proposals.append(
            {
                "agent": item["agent"],
                "objective": f"test the {item['agent']} surface of {assessment.get('target', 'target')} (evidence: {item['reason']})",
                "priority": 1,
                "dep": None,
            }
        )
    for chain in chains:
        proposals.append(
            {
                "agent": _agent_for_entity(chain["entity_type"]),
                "objective": chain["suggested_objective"],
                "priority": 2,
                "dep": None,
                "chain_members": chain["member_findings"],
            }
        )
    for finding_id in backlog:
        finding = next((f for f in findings if f["finding_id"] == finding_id), {})
        proposals.append(
            {
                "agent": "validator-review",
                "objective": f"validate finding {finding_id} ({finding.get('title')}) independently",
                "priority": 3,
                "dep": finding.get("source_task_id"),
                "finding": finding_id,
            }
        )
    for esc in escalations:
        finding = next((f for f in findings if f["finding_id"] == esc.get("finding_id")), {})
        proposals.append(
            {
                "agent": "authz",
                "objective": f"follow-up: identity {esc.get('identity')} gained capabilities after {esc['finding_id']}; probe escalation onto adjacent resources",
                "priority": 2,
                "dep": finding.get("source_task_id"),
                "escalated_identity": esc.get("identity"),
                "finding": esc.get("finding_id"),
            }
        )
    for probe in untested_signal_endpoints(surface):
        proposals.append(
            {
                "agent": "api" if "api." in str(probe.get("endpoint")) else "web",
                "objective": f"test untested endpoint {probe.get('method')} {probe.get('endpoint')} (auth boundary: {probe.get('auth')})",
                "priority": 1,
                "dep": None,
                "endpoint": probe.get("endpoint"),
            }
        )
    for cont in accountability["continuations"] + accountability["pending_handoffs"]:
        proposals.append(cont)
    capability_tasks = capability_followups()
    proposals.extend(capability_tasks)
    graph_tasks = graph_followups()
    proposals.extend(graph_tasks)
    methodology = methodology_followups()
    proposals.extend(methodology["proposals"])
    report = {
        "assessment_id": assessment.get("assessment_id"),
        "generated_at": now_iso(),
        "entity_groups": build_entity_groups(),
        "chains": chains,
        "escalated_identities": escalations,
        "coverage_gaps": gaps,
        "untested_signal_endpoints": untested_signal_endpoints(surface),
        "missing_agents": missing,
        "validation_backlog": backlog,
        "accountability": accountability,
        "graph_followups": graph_tasks,
        "methodology": methodology["sections"],
        "methodology_proposals": len(methodology["proposals"]),
        "new_task_proposals": proposals,
    }
    (REPORT_DIR).mkdir(parents=True, exist_ok=True)
    write_json(REPORT_DIR / "replan.json", report)
    return report