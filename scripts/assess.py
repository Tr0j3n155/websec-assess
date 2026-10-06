from __future__ import annotations

import argparse
import json
import sys

from capabilities import (
    create_capability,
    diff_capabilities,
    get_capability,
    list_capabilities,
)
from common import (
    AGENTS,
    EVIDENCE_DIR,
    FINDINGS_DIR,
    SEVERITIES,
    TASKS_DIR,
    WS,
    ensure_workspace,
    fail,
    now_iso,
    read_json,
    write_json,
)
from findings import (
    build_entity_groups,
    correlate as correlate_findings,
    create_finding,
    get_finding,
    list_findings,
    suggest_chains,
    transition_finding,
    update_finding,
    validated_path,
)
import knowledge as kb
import playbook as pb
import playbook_core as pbc
import asset_inventory as ai
import operations as ops
import coverage_engine as ce
import identity_graph as ig
import leads as ld
import triage_gate as gate
import flow_issues as fi
import integrations as itg
import sweep as sw
import threat_model as tm
import api_contract as ac
import browser_lease as bl
import oast_mobile as om
import report_validate as rv
from accountability import (
    add_items,
    audit as audit_task,
    create_handoff,
    is_legacy,
    list_handoffs,
    readiness,
    record_task_check,
    resume_info,
    set_item,
    set_phase,
    take_snapshot,
    transition_handoff,
)
from replan import compute_replan
from surface import load_surface, selected_agents, summarize, surface_stats, validate_surface
from task_queue import (
    add_task_error,
    create_task,
    get_task,
    list_tasks,
    next_runnable,
    reprioritize as reprioritize_task,
    retry_task,
    snapshot as task_snapshot,
    transition_task,
)
from validate_workspace import run_all

CONFIDENCE_LABELS = {"low": 0.3, "medium": 0.6, "high": 0.9}


def coerce_confidence(value) -> float:
    if isinstance(value, bool):
        fail(f"invalid confidence '{value}'")
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).strip()
    label = text.lower()
    if label in CONFIDENCE_LABELS:
        return CONFIDENCE_LABELS[label]
    try:
        return float(text)
    except ValueError:
        fail(f"invalid confidence '{text}', expected a number or one of {sorted(CONFIDENCE_LABELS)}")


def cmd_init(args: argparse.Namespace) -> None:
    ensure_workspace()
    if not args.target:
        fail("--target is required")
    scope = args.scope or [args.target.split("//")[-1].split("/")[0]]
    assessment = {
        "assessment_id": "ASMT-" + now_iso()[:10].replace("-", ""),
        "target": args.target,
        "authorized_scope": scope,
        "out_of_scope": args.oos or [],
        "mode": "dry-run" if args.dry_run else "live",
        "constraints": {"destructive_allowed": False, "window": args.window or "as-agreed"},
        "status": "initialized",
        "created_at": now_iso(),
        "updated_at": now_iso(),
        "credentials_refs": [],
    }
    write_json(WS / "assessment.json", assessment)
    print(json.dumps(assessment, indent=2, sort_keys=True))


def cmd_snapshot(_: argparse.Namespace) -> None:
    assessment = read_json(WS / "assessment.json") if (WS / "assessment.json").exists() else {}
    info = {
        "assessment": assessment,
        "tasks": task_snapshot(),
        "findings": list_findings(),
    }
    print(json.dumps(info, indent=2, sort_keys=True))


def cmd_mk_task(args: argparse.Namespace) -> None:
    task = create_task(
        args.objective,
        args.agent,
        priority=args.priority,
        dependencies=args.dep,
        parent_task_id=args.parent,
        scope=args.scope,
        phases=args.phases,
        checks=args.checks,
        evidence_required=not args.no_evidence,
        with_manifest=not args.no_manifest,
        task_kind=args.kind or "",
        confidence=args.confidence,
        severity=args.severity or "",
    )
    print(json.dumps(task, indent=2, sort_keys=True))


def cmd_assign(args: argparse.Namespace) -> None:
    print(json.dumps(transition_task(args.task_id, "assigned"), indent=2, sort_keys=True))


def cmd_start(args: argparse.Namespace) -> None:
    task = get_task(args.task_id)
    if task is None:
        fail(f"task {args.task_id} not found")
    # Accountability path starts work as in_progress; legacy tasks keep running.
    target = "in_progress" if not is_legacy(task) else "running"
    print(json.dumps(transition_task(args.task_id, target), indent=2, sort_keys=True))


def cmd_result(args: argparse.Namespace) -> None:
    if args.status not in ("completed", "no_findings", "failed", "ready_for_audit"):
        fail("--status must be completed, no_findings, failed, or ready_for_audit")
    task = get_task(args.task_id)
    if task is None:
        fail(f"task {args.task_id} not found")
    result_file = task.get("result_file") or f"workspace/results/{args.task_id}.result.json"
    if args.status == "failed":
        message = args.notes or "task failed"
        add_task_error(args.task_id, message)
        print(json.dumps(get_task(args.task_id), indent=2, sort_keys=True))
        return
    if not is_legacy(task):
        if args.status in ("completed", "no_findings"):
            fail(
                f"task {args.task_id} carries an accountability manifest: narrative "
                f"'{args.status}' is not accepted. Run the agent self-check, then "
                f"`result {args.task_id} --status ready_for_audit`; only `audit` may mark complete."
            )
        gate = readiness(args.task_id)
        if not gate["ready"]:
            print(json.dumps({"task_id": args.task_id, "gate": "ready_for_audit", "passed": False,
                              "reasons": gate["reasons"], "warnings": gate["warnings"],
                              "counters": gate["counters"]}, indent=2, sort_keys=True))
            fail(f"task {args.task_id} cannot enter ready_for_audit with unresolved work; continue, replan, or hand off the remainder")
        result = {"task_id": args.task_id, "status": args.status}
        if args.notes:
            result["note"] = args.notes
        write_json(WS / "results" / f"{args.task_id}.result.json", result)
        transition_task(args.task_id, "ready_for_audit")
        print(json.dumps(get_task(args.task_id), indent=2, sort_keys=True))
        return
    result = {"task_id": args.task_id, "status": args.status}
    if args.notes:
        result["note"] = args.notes
    write_json(WS / "results" / f"{args.task_id}.result.json", result)
    transition_task(args.task_id, "completed")
    print(json.dumps(get_task(args.task_id), indent=2, sort_keys=True))


def cmd_audit(args: argparse.Namespace) -> None:
    report = audit_task(args.task_id, notes=args.notes or "")
    print(json.dumps(report, indent=2, sort_keys=True))
    if report.get("verdict") == "FAIL":
        sys.exit(1)


def cmd_task_reopen(args: argparse.Namespace) -> None:
    task = get_task(args.task_id)
    if task is None:
        fail(f"task {args.task_id} not found")
    if is_legacy(task):
        fail(f"task {args.task_id} predates the accountability layer (no manifest to reopen)")
    updated = transition_task(args.task_id, "needs_replan")
    if args.notes:
        updated.setdefault("errors", []).append(f"reopened: {args.notes}")
        from task_queue import task_path
        from common import write_json as _wj
        _wj(task_path(args.task_id), updated)
    print(json.dumps(get_task(args.task_id), indent=2, sort_keys=True))


def cmd_task_resume(args: argparse.Namespace) -> None:
    print(json.dumps(resume_info(args.task_id), indent=2, sort_keys=True))


def cmd_task_add_items(args: argparse.Namespace) -> None:
    entries = [{"kind": args.kind, "ref": ref} for ref in args.refs]
    print(json.dumps(add_items(args.task_id, entries, discovered_by=args.discovered_by or "",
                              source=args.source or "", parent_item=args.parent_item or ""),
                     indent=2, sort_keys=True))


def cmd_task_seed_items(args: argparse.Namespace) -> None:
    surface = load_surface()
    if surface is None:
        fail("workspace/attack-surface.json not found")
    entries = []
    if args.kind == "endpoint":
        for e in surface.get("endpoints", []) or []:
            blob = json.dumps(e, sort_keys=True)
            if args.filter and args.filter.lower() not in blob.lower():
                continue
            entries.append({"kind": "endpoint",
                            "ref": f"{e.get('method', '')} {e.get('url', '')}".strip(),
                            "source": "attack-surface.json"})
    elif args.kind == "js_file":
        for js in surface.get("js_assets", []) or []:
            if args.filter and args.filter.lower() not in str(js).lower():
                continue
            entries.append({"kind": "js_file", "ref": str(js), "source": "attack-surface.json"})
    else:
        fail("seed supports --kind endpoint|js_file; add flows/objects with task-add-items")
    if not entries:
        fail("no matching surface entries to seed")
    print(json.dumps(add_items(args.task_id, entries, source="attack-surface.json"), indent=2, sort_keys=True))


def cmd_task_item(args: argparse.Namespace) -> None:
    print(json.dumps(set_item(args.task_id, args.item_id, args.status,
                              evidence=args.evidence, finding=args.finding or "",
                              reason=args.reason or "", handoff=args.handoff or ""),
                     indent=2, sort_keys=True))


def cmd_task_items(args: argparse.Namespace) -> None:
    task = get_task(args.task_id)
    if task is None:
        fail(f"task {args.task_id} not found")
    if is_legacy(task):
        fail(f"task {args.task_id} predates the accountability layer (no manifest)")
    from accountability import counters
    print(json.dumps({"task_id": args.task_id, "counters": counters(task),
                      "items": task.get("items", [])}, indent=2, sort_keys=True))


def cmd_task_phase(args: argparse.Namespace) -> None:
    print(json.dumps(set_phase(args.task_id, args.phase, args.status, note=args.note or ""),
                     indent=2, sort_keys=True))


def cmd_task_check(args: argparse.Namespace) -> None:
    print(json.dumps(record_task_check(args.task_id, args.check_id, args.status, note=args.note or ""),
                     indent=2, sort_keys=True))


def cmd_task_snapshot(args: argparse.Namespace) -> None:
    task = get_task(args.task_id)
    if task is None:
        fail(f"task {args.task_id} not found")
    if is_legacy(task):
        fail(f"task {args.task_id} predates the accountability layer (no manifest)")
    snap = take_snapshot(task, note=args.note or "manual snapshot")
    from task_queue import task_path
    write_json(task_path(args.task_id), task)
    print(json.dumps({"task_id": args.task_id, "snapshot": snap}, indent=2, sort_keys=True))


def cmd_mk_handoff(args: argparse.Namespace) -> None:
    print(json.dumps(create_handoff(args.source_task, args.to_agent, args.reason or "",
                                    args.items or [], args.expected_action or "",
                                    scope=args.scope or []), indent=2, sort_keys=True))


def cmd_handoff_status(args: argparse.Namespace) -> None:
    print(json.dumps(transition_handoff(args.handoff_id, args.status,
                                        destination_task=args.task or "",
                                        result_summary=args.result or ""),
                     indent=2, sort_keys=True))


def cmd_xss_capability(args: argparse.Namespace) -> None:
    import xss_specialist as xs

    print(json.dumps(xs.capability_status(), indent=2, sort_keys=True))


def _xss_assessment_scope() -> list[str]:
    assessment = read_json(WS / "assessment.json") if (WS / "assessment.json").exists() else {}
    scope = assessment.get("authorized_scope", []) or []
    if not scope:
        fail("assessment authorized_scope is empty; run init with --scope before xss-run")
    return scope


def cmd_xss_seed(args: argparse.Namespace) -> None:
    import xss_specialist as xs

    print(json.dumps(xs.seed_from_inventory(args.task_id, limit=args.limit),
                     indent=2, sort_keys=True))


def cmd_xss_run(args: argparse.Namespace) -> None:
    import xss_specialist as xs

    task = get_task(args.task)
    if task is None:
        fail(f"task {args.task} not found")
    if is_legacy(task):
        fail(f"task {args.task} predates the accountability layer (no manifest); xss-run requires a manifest task")
    item = next((i for i in task.get("items", []) if i.get("item_id") == args.item), None)
    if args.item and item is None:
        fail(f"item {args.item} not in task {args.task} inventory")
    if item is not None:
        candidate = xs.parse_candidate_ref(item.get("ref", ""))
    else:
        if not args.url:
            fail("provide --item from the task inventory or an explicit --url")
        candidate = {"url": args.url, "param": args.param, "method": args.method,
                     "delivery": args.delivery, "context": args.context,
                     "source": args.source, "sink": args.sink}
    try:
        allowed = xs.resolve_scope(args.allowed_host or [], _xss_assessment_scope())
    except xs.ToolRefused as e:
        fail(f"xss-run refused: {e}")
    try:
        cookies = json.loads(args.cookies) if args.cookies else []
        headers = json.loads(args.headers) if args.headers else {}
    except json.JSONDecodeError as e:
        fail(f"invalid --cookies/--headers JSON: {e}")
    try:
        result = xs.run_candidate(
            candidate,
            {"allowed_hosts": allowed, "allowed_prefixes": args.allowed_prefix,
             "excluded_paths": args.exclude or []},
            {"max_requests": args.max_requests, "timeout_ms": args.timeout_ms,
             "rate_limit_rps": args.rate},
            {"cookies": cookies, "headers": headers, "auth_state": args.auth_state},
            {"task_id": args.task, "item_id": args.item or ""},
        )
    except xs.ToolRefused as e:
        fail(f"xss-run refused: {e}")
    # Disposition the inventory item from the normalized result. A candidate
    # NEVER completes its parent task: remaining items still gate readiness.
    if args.item:
        kwargs: dict = {"evidence": result["evidence_files"]}
        if result["item_status"] == "blocked":
            kwargs["reason"] = result.get("blocked_reason", "tool failure")
        finding_id = ""
        if result.get("finding_draft") is not None:
            draft = result["finding_draft"]
            created = create_finding(args.task, task.get("agent", "client-side"),
                                     draft["title"], severity=draft["severity"],
                                     endpoint=draft["endpoint"], cwe=draft["cwe"],
                                     confidence=draft["confidence"], summary=draft["summary"])
            update_finding(created["finding_id"], limitations=draft["limitations"])
            finding_id = created["finding_id"]
            kwargs["finding"] = finding_id
        set_item(args.task, args.item, result["item_status"], **kwargs)
        result["finding_id"] = finding_id
    print(json.dumps(result, indent=2, sort_keys=True))


def cmd_abuse_hypotheses(args: argparse.Namespace) -> None:
    import universal_abuse as ua

    try:
        entry = json.loads(args.surface)
    except json.JSONDecodeError as e:
        fail(f"invalid --surface JSON: {e}")
    skills = args.skills.split(",") if args.skills else None
    hyps = ua.generate_hypotheses(entry, skills_active=skills)
    print(json.dumps({"surface": entry.get("path") or entry.get("url") or entry.get("flow"),
                      "classification": ua.classify_surface(entry),
                      "dimensions": ua.extract_dimensions(entry),
                      "forbidden": ua.find_the_no(entry),
                      "hypotheses": hyps}, indent=2, sort_keys=True))


def cmd_abuse_capability(args: argparse.Namespace) -> None:
    import universal_abuse as ua

    finding = get_finding(args.finding_id)
    if finding is None:
        fail(f"finding {args.finding_id} not found")
    finding = dict(finding)
    if args.primitive:
        finding["primitive"] = args.primitive
    if args.boundary:
        finding["boundary"] = args.boundary
    if args.scope:
        finding["scope"] = args.scope
    if args.asset_type:
        finding["asset_type"] = args.asset_type
    if args.actor:
        finding["actor"] = args.actor
    cap = ua.extract_capability(finding)
    ua.record_capability(cap)
    update_finding(args.finding_id, capability=cap["capability"],
                   dedup_fingerprint=ua.fingerprint(
                       cap["capability"], args.assumption or finding.get("root_cause", ""),
                       args.control or "unrecorded-control",
                       cap["boundary_crossed"], args.impact or finding.get("severity", "low")))
    print(json.dumps(cap, indent=2, sort_keys=True))


def cmd_abuse_escalate(args: argparse.Namespace) -> None:
    import universal_abuse as ua

    graph = ua.load_graph()
    cap = next((c for c in graph.get("capabilities", [])
                if c.get("capability") == args.capability), None)
    if cap is None:
        fail(f"capability {args.capability} not in attack graph; run abuse-capability first")
    print(json.dumps({"capability": cap, "escalation_probes": ua.escalation_probes(cap)},
                     indent=2, sort_keys=True))


def cmd_abuse_chains(args: argparse.Namespace) -> None:
    import universal_abuse as ua

    graph = ua.load_graph()
    edges = ua.propose_chains(graph.get("capabilities", []))
    if args.record:
        ua.record_chains(edges)
    print(json.dumps({"edges": edges, "recorded": bool(args.record)}, indent=2, sort_keys=True))


def cmd_abuse_skills(args: argparse.Namespace) -> None:
    import universal_abuse as ua

    if args.init_only:
        reg = ua.load_registry()
        print(json.dumps({"registry": ua.REGISTRY_PATH.name, "skills": reg["skills"]},
                         indent=2, sort_keys=True))
        return
    print(json.dumps(ua.apply_activation(args.signals or []), indent=2, sort_keys=True))


def cmd_abuse_dedup(args: argparse.Namespace) -> None:
    import universal_abuse as ua

    finding = get_finding(args.finding_id)
    if finding is None:
        fail(f"finding {args.finding_id} not found")
    new_fp = {"primitive": args.primitive, "assumption": args.assumption,
              "control": args.control, "boundary": args.boundary,
              "impact_class": args.impact}
    existing = []
    for f in list_findings():
        if f["finding_id"] == args.finding_id:
            continue
        fp = f.get("dedup_fingerprint")
        if fp:
            existing.append({"fingerprint": fp, "primitive": f.get("primitive", ""),
                             "boundary": f.get("boundary", ""),
                             "impact_class": f.get("severity", "low"),
                             "chain_linked": bool(f.get("chain_links"))})
    relation = ua.classify_relation(new_fp, existing)
    fp = ua.fingerprint(args.primitive, args.assumption, args.control, args.boundary, args.impact)
    update_finding(args.finding_id, dedup_fingerprint=fp, primitive=args.primitive,
                   boundary=args.boundary)
    print(json.dumps({"finding_id": args.finding_id, "fingerprint": fp,
                      "relation": relation}, indent=2, sort_keys=True))


def _graph_prov(args: argparse.Namespace) -> dict:
    return {"agent": args.agent, "task": args.task or "", "source": args.source,
            "evidence_ref": args.evidence_ref or "", "confidence": args.confidence,
            "status": args.status}


def cmd_graph_status(args: argparse.Namespace) -> None:
    import askg

    print(json.dumps(askg.graph_stats(), indent=2, sort_keys=True))


def cmd_graph_seed(args: argparse.Namespace) -> None:
    import askg

    out = {"attack_surface": askg.seed_from_attack_surface(task=args.task or ""),
           "target_intel": askg.seed_from_target_intel(task=args.task or "")}
    print(json.dumps(out, indent=2, sort_keys=True))


def cmd_graph_node(args: argparse.Namespace) -> None:
    import askg

    try:
        props = json.loads(args.props) if args.props else {}
    except json.JSONDecodeError as e:
        fail(f"invalid --props JSON: {e}")
    node = askg.upsert_node(args.type, args.key, props, _graph_prov(args))
    print(json.dumps(node, indent=2, sort_keys=True))


def cmd_graph_edge(args: argparse.Namespace) -> None:
    import askg

    edge = askg.add_edge(args.src, args.rel, args.dst, _graph_prov(args),
                         confidence=args.confidence, status=args.status)
    print(json.dumps(edge, indent=2, sort_keys=True))


def cmd_graph_query(args: argparse.Namespace) -> None:
    import askg

    filters = {}
    for pair in args.filter or []:
        if "=" not in pair:
            fail("--filter expects key=value")
        k, _, v = pair.partition("=")
        filters[k] = v
    print(json.dumps(askg.query_nodes(args.type or None, filters, limit=args.limit),
                     indent=2, sort_keys=True))


def cmd_graph_impact(args: argparse.Namespace) -> None:
    import askg

    if args.text:
        print(askg.render_text(args.node, depth=args.depth, limit=args.limit))
        return
    print(json.dumps(askg.impact_subgraph(args.node, depth=args.depth, limit=args.limit),
                     indent=2, sort_keys=True))


def cmd_graph_boundary(args: argparse.Namespace) -> None:
    import askg

    print(json.dumps(askg.untested_boundaries(limit=args.limit), indent=2, sort_keys=True))


def cmd_graph_expand(args: argparse.Namespace) -> None:
    import askg

    rec = askg.reconcile_task(args.task)
    proposals: dict[str, list] = {}
    for s in rec["suggestions"]:
        owner = "target-intel"
        for e in askg.neighbors(s["node_id"], direction="both"):
            if e["rel"] in askg.EDGE_OWNER:
                owner = askg.EDGE_OWNER[e["rel"]]
                break
        proposals.setdefault(owner, []).append(s)
    print(json.dumps({"task_id": args.task, "manifest_items": rec["manifest_items"],
                      "suggestions": rec["suggestions"],
                      "proposed_followups": [
                          {"agent": agent,
                           "objective": f"probe {len(items)} graph-discovered item(s): "
                                        + ", ".join(i["node_id"] for i in items[:5]),
                           "dep": args.task}
                          for agent, items in sorted(proposals.items())]},
                     indent=2, sort_keys=True))


def cmd_graph_stale(args: argparse.Namespace) -> None:
    import askg

    if args.revalidate:
        print(json.dumps(askg.revalidate(args.revalidate, task=args.task or "",
                                         evidence_ref=args.evidence_ref or ""),
                         indent=2, sort_keys=True))
        return
    if args.mark_node:
        print(json.dumps(askg.mark_stale_node(args.mark_node, args.reason or "superseded",
                                              task=args.task or ""),
                         indent=2, sort_keys=True))
        return
    print(json.dumps(askg.stale_items(limit=args.limit), indent=2, sort_keys=True))


def cmd_graph_reconcile(args: argparse.Namespace) -> None:
    import askg

    if args.task:
        print(json.dumps(askg.reconcile_task(args.task), indent=2, sort_keys=True))
        return
    print(json.dumps({"untested_edges": len(askg.untested_boundaries(limit=100000)),
                      "stale_items": len(askg.stale_items(limit=100000)),
                      "stats": askg.graph_stats()}, indent=2, sort_keys=True))


def cmd_graph_export(args: argparse.Namespace) -> None:
    import askg

    if args.node:
        print(json.dumps(askg.impact_subgraph(args.node, depth=args.depth, limit=args.limit),
                         indent=2, sort_keys=True))
        return
    print(json.dumps(askg.load_graph(), indent=2, sort_keys=True))


def cmd_mk_finding(args: argparse.Namespace) -> None:
    finding = create_finding(
        args.task_id,
        args.agent,
        args.title,
        severity=args.severity,
        endpoint=args.endpoint,
        cwe=args.cwe,
        confidence=coerce_confidence(args.confidence),
        summary=args.summary,
    )
    print(json.dumps(finding, indent=2, sort_keys=True))


def cmd_finding_status(args: argparse.Namespace) -> None:
    print(json.dumps(transition_finding(args.finding_id, args.status), indent=2, sort_keys=True))


def cmd_update_finding(args: argparse.Namespace) -> None:
    updates = {}
    for pair in args.set or []:
        if "=" not in pair:
            fail("--set expects key=value")
        key, _, value = pair.partition("=")
        updates[key] = json.loads(value) if value.startswith(("[", "{")) else value
    print(json.dumps(update_finding(args.finding_id, **updates), indent=2, sort_keys=True))


def cmd_correlate(args: argparse.Namespace) -> None:
    report = {"groups": [], "merged_count": 0}
    if args.field in ("endpoint", "root_cause"):
        report.update(correlate_findings(args.field))
    else:
        report["entity_groups_by_field"] = build_entity_groups().get(args.field, {})
    if args.chains:
        report["chains"] = suggest_chains()
    out = WS / "report" / "correlation.json"
    write_json(out, report)
    print(json.dumps(report, indent=2, sort_keys=True))


def cmd_validate(args: argparse.Namespace) -> None:
    decision = args.decision.upper()
    if decision not in ("CONFIRMED", "REJECTED", "INCONCLUSIVE"):
        fail("decision must be CONFIRMED, REJECTED, or INCONCLUSIVE")
    finding = get_finding(args.finding_id)
    if finding is None:
        fail(f"finding {args.finding_id} not found")
    status_map = {"CONFIRMED": "confirmed", "REJECTED": "rejected", "INCONCLUSIVE": "inconclusive"}
    if finding["status"] == "discovered":
        transition_finding(args.finding_id, "suspected")
    current = get_finding(args.finding_id)
    if current["status"] in ("suspected",):
        transition_finding(args.finding_id, "validation_pending")
    validated = {
        "finding_id": args.finding_id,
        "decision": decision,
        "reproduction": {"baseline": "", "modified": "", "minimized": ""},
        "verified_identity": "",
        "verified_authz_state": "",
        "verified_resource": "",
        "evidence_files": [],
        "request_ids_used": [],
        "validator_notes": args.notes or "",
        "validated_at": now_iso(),
    }
    write_json(validated_path(args.finding_id), validated)
    transition_finding(args.finding_id, status_map[decision])
    print(json.dumps(validated, indent=2, sort_keys=True))


def cmd_surface(args: argparse.Namespace) -> None:
    surface = load_surface()
    if surface is None:
        fail("workspace/attack-surface.json not found")
    if args.check:
        errors = validate_surface(surface)
        if errors:
            print(json.dumps({"valid": False, "errors": errors}, indent=2, sort_keys=True))
            sys.exit(1)
        print(json.dumps({"valid": True, "errors": []}, indent=2, sort_keys=True))
        return
    if args.select:
        print(json.dumps({"selected_agents": selected_agents(surface)}, indent=2, sort_keys=True))
        return
    if args.stats:
        print(json.dumps(surface_stats(surface), indent=2, sort_keys=True))
        return
    print(summarize(surface))


def cmd_next(_: argparse.Namespace) -> None:
    print(json.dumps(next_runnable(), indent=2, sort_keys=True))


def cmd_retry(args: argparse.Namespace) -> None:
    print(json.dumps(retry_task(args.task_id), indent=2, sort_keys=True))


def cmd_reprioritize(args: argparse.Namespace) -> None:
    print(json.dumps(reprioritize_task(args.task_id, args.priority), indent=2, sort_keys=True))


def cmd_status(_: argparse.Namespace) -> None:
    assessment = read_json(WS / "assessment.json") if (WS / "assessment.json").exists() else {}
    queue = next_runnable()
    findings = list_findings()
    backlog = [f["finding_id"] for f in findings if f.get("status") in ("suspected", "validation_pending")]
    accountability = _accountability_summary()
    print(
        json.dumps(
            {
                "assessment_id": assessment.get("assessment_id"),
                "assessment_status": assessment.get("status", "not-initialized"),
                "target": assessment.get("target"),
                "mode": assessment.get("mode"),
                "tasks_by_status": task_snapshot()["counts_by_status"],
                "findings_by_status": {s: sum(1 for f in findings if f["status"] == s) for s in ("discovered", "suspected", "validation_pending", "confirmed", "rejected", "inconclusive", "reported")},
                "next_runnable": queue["runnable"],
                "waiting_on_dependencies": queue["waiting"],
                "validation_backlog": backlog,
                "accountability": accountability,
                "report_ready": (WS / "final-report.md").exists(),
                "methodology": _methodology_status(),
            },
            indent=2,
            sort_keys=True,
        )
    )


def _methodology_status() -> dict:
    """Methodology runtime state for the Manager OBSERVE step: registry,
    orphans, open leads, gate verdicts, leases. Cheap reads, no traffic."""
    summary: dict[str, object] = {}
    try:
        summary["operations"] = ops.stats()
    except Exception as exc:
        summary["operations"] = {"error": str(exc)}
    try:
        summary["leads"] = ld.audit()
    except Exception as exc:
        summary["leads"] = {"error": str(exc)}
    try:
        gates = gate.list_gate()
        summary["gates"] = {g["finding_id"]: g.get("verdict") for g in gates}
    except Exception as exc:
        summary["gates"] = {"error": str(exc)}
    try:
        summary["leases"] = {"active": bl.audit().get("active_leases", [])}
    except Exception as exc:
        summary["leases"] = {"error": str(exc)}
    return summary


def _accountability_summary() -> dict:
    """Lightweight reconciliation overview: non-terminal manifest tasks,
    tasks awaiting audit, pending handoffs, and stale completions."""
    from accountability import counters as _counters
    from accountability import is_legacy as _is_legacy
    non_terminal, ready, stale, manifest_total = [], [], [], 0
    for t in list_tasks():
        if _is_legacy(t):
            continue
        manifest_total += 1
        st = t.get("status")
        if st == "ready_for_audit":
            ready.append(t["task_id"])
        elif st not in ("complete", "completed", "failed", "cancelled"):
            c = _counters(t)
            non_terminal.append({"task_id": t["task_id"], "status": st, **{k: c[k] for k in ("assigned", "terminal", "remaining")}})
        elif st in ("complete", "completed"):
            c = _counters(t)
            if c["remaining"]:
                stale.append({"task_id": t["task_id"], "remaining": c["remaining_ids"]})
    pending_handoffs = [h["handoff_id"] for h in list_handoffs() if h.get("status") not in ("completed", "returned", "cancelled")]
    return {
        "manifest_tasks": manifest_total,
        "non_terminal_tasks": non_terminal,
        "ready_for_audit": ready,
        "pending_handoffs": pending_handoffs,
        "stale_completions": stale,
    }


def cmd_capability_record(args: argparse.Namespace) -> None:
    ensure_workspace()
    capability = create_capability(
        identity=args.identity,
        role=args.role,
        labels=args.labels,
        permissions=json.loads(args.permissions) if args.permissions else None,
        resources=json.loads(args.resources) if args.resources else None,
        actions=json.loads(args.actions) if args.actions else None,
        tokens=json.loads(args.tokens) if args.tokens else None,
        scopes=json.loads(args.scopes) if args.scopes else None,
        source_task_id=args.source_task or "",
        source_finding_id=args.source_finding or "",
    )
    print(json.dumps(capability, indent=2, sort_keys=True))


def cmd_capability_diff(args: argparse.Namespace) -> None:
    print(json.dumps(diff_capabilities(args.before_id, args.after_id), indent=2, sort_keys=True))


def cmd_capability_list(_: argparse.Namespace) -> None:
    print(json.dumps(list_capabilities(), indent=2, sort_keys=True))


def cmd_replan(_: argparse.Namespace) -> None:
    report = compute_replan()
    print(json.dumps(report, indent=2, sort_keys=True))


def cmd_check(_: argparse.Namespace) -> None:
    results = run_all()
    clean = all(not v for v in results.values() if isinstance(v, list))
    print(json.dumps(results, indent=2, sort_keys=True))
    if clean:
        print("CHECK: PASS")
    else:
        print("CHECK: FAIL")
        sys.exit(1)


def cmd_kb_import(args: argparse.Namespace) -> None:
    try:
        result = kb.import_source(
            args.source,
            name=args.name,
            category_hint=args.category,
            scenarioize=not args.no_scenarioize,
            force=args.force,
            max_items=args.max_items,
        )
    except RuntimeError as exc:
        fail(str(exc))
    print(json.dumps(result, indent=2, sort_keys=True))


def cmd_kb_remove(args: argparse.Namespace) -> None:
    print(json.dumps(kb.remove_source(args.slug), indent=2, sort_keys=True))


def cmd_kb_search(args: argparse.Namespace) -> None:
    results = kb.search_items(
        args.query or "",
        category=args.category,
        vuln=args.vuln,
        tech=args.tech,
        agent=args.agent,
        content_type=args.content_type,
        limit=args.limit,
    )
    print(json.dumps({"query": args.query, "count": len(results), "results": results}, indent=2, sort_keys=True))


def cmd_kb_scenarios(args: argparse.Namespace) -> None:
    results = kb.search_scenarios(
        trigger=args.trigger or args.query,
        agent=args.agent,
        vuln=args.vuln,
        limit=args.limit,
    )
    print(json.dumps({"query": args.trigger or args.query, "count": len(results), "results": results}, indent=2, sort_keys=True))


def cmd_kb_item(args: argparse.Namespace) -> None:
    item = kb.get_item(args.item_id)
    if item is None:
        fail(f"knowledge item {args.item_id} not found")
    print(json.dumps(item, indent=2, sort_keys=True))
    body_rel = item.get("body_path")
    if body_rel:
        print(f"READ_FILE {kb.ROOT / body_rel}")


def cmd_kb_route(args: argparse.Namespace) -> None:
    if args.agent not in kb.ROUTE_AGENT_CATEGORIES:
        fail(f"no KB route for agent '{args.agent}'; known: {sorted(kb.ROUTE_AGENT_CATEGORIES)}")
    print(json.dumps(kb.route_agent(args.agent, limit=args.limit), indent=2, sort_keys=True))


def cmd_kb_refresh(_: argparse.Namespace) -> None:
    kb.refresh_index()
    print(json.dumps(kb.stats(), indent=2, sort_keys=True))


def cmd_kb_seed(_: argparse.Namespace) -> None:
    count = kb.seed_builtins(force=True)
    kb.refresh_index()
    print(json.dumps({"created": count, **kb.stats()}, indent=2, sort_keys=True))


def cmd_kb_stats(_: argparse.Namespace) -> None:
    print(json.dumps(kb.stats(), indent=2, sort_keys=True))


def cmd_kb_list(args: argparse.Namespace) -> None:
    items = kb.list_items(content_type=args.content_type, source=args.source)
    print(json.dumps({"count": len(items), "items": items}, indent=2, sort_keys=True))


def cmd_playbook_build(args: argparse.Namespace) -> None:
    if args.agent:
        if args.agent not in pbc.PLAYBOOKS:
            fail(f"unknown agent '{args.agent}'; known: {sorted(pbc.PLAYBOOKS)}")
        errs = pb.build_agent(args.agent)
        result = {"built": {args.agent: len(pbc.PLAYBOOKS[args.agent])}, "errors": errs}
    else:
        result = pb.build_all()
    print(json.dumps(result, indent=2, sort_keys=True))
    print(f"coverage -> {pbc.COVERAGE_MD.relative_to(pbc.ROOT)}")


def cmd_playbook_show(args: argparse.Namespace) -> None:
    if args.agent not in pbc.PLAYBOOKS:
        fail(f"unknown agent '{args.agent}'; known: {sorted(pbc.PLAYBOOKS)}")
    if args.json:
        print(json.dumps(pb.load_checks(args.agent), indent=2, sort_keys=True))
        return
    path = pbc.PLAYBOOKS_DIR / args.agent / "PLAYBOOK.md"
    if not path.exists():
        pb.build_agent(args.agent)
    print(path.read_text(encoding="utf-8"))


def cmd_playbook_check(args: argparse.Namespace) -> None:
    if args.agent not in pbc.PLAYBOOKS:
        fail(f"unknown agent '{args.agent}'; known: {sorted(pbc.PLAYBOOKS)}")
    try:
        checks = pb.load_checks(args.agent)
        state = pb.load_state(args.agent)
    except FileNotFoundError as exc:
        fail(str(exc))
    records = state.get("records", {})
    pending = [c["id"] for c in checks if records.get(c["id"], {}).get("status") not in ("completed", "skipped", "blocked")]
    skipped_blocked = [{"id": cid, **records[cid]} for cid, rec in records.items() if rec.get("status") in ("skipped", "blocked")]
    output = {
        "agent": args.agent,
        "checks": len(checks),
        "completed": sum(1 for c in checks if records.get(c["id"], {}).get("status") == "completed"),
        "skipped": sum(1 for c in checks if records.get(c["id"], {}).get("status") == "skipped"),
        "blocked": sum(1 for c in checks if records.get(c["id"], {}).get("status") == "blocked"),
        "pending": pending,
        "skipped_blocked": skipped_blocked,
        "confirmed_findings": state.get("confirmed_findings", []),
        "false_positives": state.get("false_positives", []),
    }
    print(json.dumps(output, indent=2, sort_keys=True))


def cmd_playbook_record(args: argparse.Namespace) -> None:
    try:
        state = pb.record(args.agent, args.id, args.status, note=args.note)
    except (ValueError, FileNotFoundError) as exc:
        fail(str(exc))
    print(json.dumps({"agent": args.agent, "id": args.id, "status": args.status, "note": args.note, "state": state}, indent=2, sort_keys=True))


def cmd_playbook_coverage(_: argparse.Namespace) -> None:
    report = pb.coverage()
    print(json.dumps(report, indent=2, sort_keys=True))


def cmd_playbook_stats(_: argparse.Namespace) -> None:
    core = pbc.core_stats()
    linked = {}
    for agent in pbc.PLAYBOOKS:
        try:
            checks = pb.load_checks(agent)
        except FileNotFoundError:
            linked[agent] = 0
            continue
        linked[agent] = sum(1 for c in checks if c.get("kb_items") or c.get("methodology_ids") or c.get("scenario_ids"))
    print(json.dumps({"core": core, "kb_linked_checks_per_agent": linked}, indent=2, sort_keys=True))


def cmd_playbook_validate(_: argparse.Namespace) -> None:
    errors = pb.validate_playbooks()
    print(json.dumps({"valid": not errors, "errors": errors}, indent=2, sort_keys=True))
    if errors:
        sys.exit(1)


def cmd_playbook_validate(args: argparse.Namespace) -> None:
    errors = pb.validate_playbooks()
    print(json.dumps({"valid": not errors, "errors": errors}, indent=2, sort_keys=True))
    if errors:
        sys.exit(1)


# ---- Canonical asset inventory (P00 recon upgrade) ----

def cmd_asset_merge(args: argparse.Namespace) -> None:
    hosts = []
    if args.hosts:
        hosts = [h.strip() for h in args.hosts.split(",") if h.strip()]
    if args.file:
        from pathlib import Path as _P
        hosts += [h.strip() for h in _P(args.file).read_text(encoding="utf-8").splitlines() if h.strip()]
    scope = args.scope or []
    if not scope:
        assess = read_json(WS / "assessment.json") if (WS / "assessment.json").exists() else {}
        scope = assess.get("authorized_scope", []) or assess.get("scope", [])
    print(json.dumps(ai.merge_assets(hosts, args.source, args.method, args.root, scope,
                                     exclusions=args.exclude, confidence=args.confidence,
                                     agent=args.agent, task_id=args.task), indent=2, sort_keys=True))


def cmd_asset_crt(args: argparse.Namespace) -> None:
    hosts = ai.fetch_crt(args.apex)
    print(json.dumps({"apex": args.apex, "hosts": hosts, "count": len(hosts)}, indent=2, sort_keys=True))


def cmd_asset_scope(args: argparse.Namespace) -> None:
    print(json.dumps(ai.set_scope(args.asset, args.status, reason=args.reason), indent=2, sort_keys=True))


def cmd_asset_list(args: argparse.Namespace) -> None:
    inv = ai._inventory()
    assets = inv.get("assets", [])
    if args.status:
        assets = [a for a in assets if a.get("scope_status") == args.status]
    print(json.dumps({"count": len(assets), "assets": assets, "stats": ai.stats()}, indent=2, sort_keys=True))


# ---- Operation Registry + Coverage Engine + Sweep ----

def cmd_op_upsert(args: argparse.Namespace) -> None:
    import json as _j
    params = _j.loads(args.params) if args.params else []
    cats = [c.strip() for c in args.categories.split(",") if c.strip()] if args.categories else []
    print(json.dumps(ops.upsert(args.method, args.endpoint, source=args.source,
                                discovery_agent=args.agent, authentication_state=args.auth_state,
                                account=args.account, role=args.role, tenant=args.tenant,
                                object_resource=args.object, parameters=params,
                                state_transition=args.transition, relevant_categories=cats,
                                eligibility=args.eligibility), indent=2, sort_keys=True))


def cmd_op_seed(_: argparse.Namespace) -> None:
    print(json.dumps(ops.seed_from_surface(), indent=2, sort_keys=True))


def cmd_op_list(args: argparse.Namespace) -> None:
    items = ops.list_operations(coverage=args.coverage, category=args.category, eligibility_=args.eligibility)
    print(json.dumps({"count": len(items), "operations": items, "stats": ops.stats()}, indent=2, sort_keys=True))


def cmd_op_cover(args: argparse.Namespace) -> None:
    print(json.dumps(ops.set_coverage(args.operation, args.state, evidence=args.evidence,
                                      reason=args.reason, agent=args.agent, task_id=args.task),
                     indent=2, sort_keys=True))


def cmd_cov_record(args: argparse.Namespace) -> None:
    print(json.dumps(ce.record(args.operation, args.category, args.state, specialist=args.specialist,
                               account=args.account, auth_state=args.auth_state, role=args.role,
                               tenant=args.tenant, object_resource=args.object,
                               browser_flow=args.flow, escalation_stage=args.stage,
                               evidence=args.evidence, reason=args.reason, task_id=args.task),
                     indent=2, sort_keys=True))


def cmd_cov_audit(_: argparse.Namespace) -> None:
    result = ce.audit()
    print(json.dumps(result, indent=2, sort_keys=True))
    if result["gate"] != "PASS":
        sys.exit(1)


def cmd_cov_matrix(_: argparse.Namespace) -> None:
    print(json.dumps(ce.matrix(), indent=2, sort_keys=True))


def cmd_cov_vocab(_: argparse.Namespace) -> None:
    print(json.dumps({"vocabulary": ce.VULN_VOCABULARY, "aliases": ce.VOCAB_ALIASES}, indent=2, sort_keys=True))


def cmd_sweep_elig(args: argparse.Namespace) -> None:
    reg = ops._registry()
    op = next((o for o in reg["operations"] if o["operation_id"] == args.operation), None)
    if op is None:
        fail(f"operation '{args.operation}' not found")
    print(json.dumps(sw.check_eligibility(op, args.category, auth_state=args.auth_state,
                                          role=args.role, account=args.account), indent=2, sort_keys=True))


def cmd_sweep_contract(args: argparse.Namespace) -> None:
    oids = [o.strip() for o in args.operations.split(",") if o.strip()]
    cats = [c.strip() for c in args.categories.split(",") if c.strip()]
    print(json.dumps(sw.build_contract(oids, args.specialist, cats,
                                       accounts=args.accounts, auth_states=args.auth_states,
                                       stage=args.stage, constraints=args.constraints,
                                       task_id=args.task), indent=2, sort_keys=True))


def cmd_sweep_validate(_: argparse.Namespace) -> None:
    result = sw.validate_prerequisites()
    print(json.dumps(result, indent=2, sort_keys=True))
    if not result["routable"]:
        sys.exit(1)


# ---- Identity graph / threat model / contracts / leases / oast / mobile ----

def cmd_ident_node(args: argparse.Namespace) -> None:
    import json as _j
    print(json.dumps(ig.add_node(args.type, args.name, properties=_j.loads(args.props) if args.props else {}),
                     indent=2, sort_keys=True))


def cmd_ident_edge(args: argparse.Namespace) -> None:
    print(json.dumps(ig.add_edge(args.src_type, args.src, args.edge, args.dst_type, args.dst),
                     indent=2, sort_keys=True))


def cmd_ident_auth(args: argparse.Namespace) -> None:
    print(json.dumps(ig.set_auth_state(args.account, args.state, evidence=args.evidence),
                     indent=2, sort_keys=True))


def cmd_ident_boundary(_: argparse.Namespace) -> None:
    bounds = ig.boundaries()
    print(json.dumps({"count": len(bounds), "boundaries": bounds, "stats": ig.stats()}, indent=2, sort_keys=True))


def cmd_threat_derive(args: argparse.Namespace) -> None:
    scope = args.scope or []
    print(json.dumps(tm.derive(args.target, scope, args.phase, access_mode=args.access_mode),
                     indent=2, sort_keys=True))


def cmd_threat_amend(args: argparse.Namespace) -> None:
    print(json.dumps(tm.amend(args.text, args.evidence, args.phase), indent=2, sort_keys=True))


def cmd_contract_import(args: argparse.Namespace) -> None:
    print(json.dumps(ac.import_spec(args.spec, base_url=args.base_url), indent=2, sort_keys=True))


def cmd_lease_acquire(args: argparse.Namespace) -> None:
    print(json.dumps(bl.acquire(args.owner, args.role,
                               origins=args.origins.split(",") if args.origins else []),
                     indent=2, sort_keys=True))


def cmd_lease_release(args: argparse.Namespace) -> None:
    if args.prefix:
        print(json.dumps(bl.release_prefix(args.prefix), indent=2, sort_keys=True))
    else:
        print(json.dumps(bl.release(args.owner, role=args.role), indent=2, sort_keys=True))


def cmd_lease_audit(_: argparse.Namespace) -> None:
    result = bl.audit()
    print(json.dumps(result, indent=2, sort_keys=True))
    if not result["clean"]:
        sys.exit(1)


def cmd_oast_register(args: argparse.Namespace) -> None:
    print(json.dumps(om.oast_register(args.interaction, args.payload, args.request, task_id=args.task),
                     indent=2, sort_keys=True))


def cmd_oast_callback(args: argparse.Namespace) -> None:
    print(json.dumps(om.oast_callback(args.interaction, args.evidence, lead_id=args.lead),
                     indent=2, sort_keys=True))


def cmd_oast_status(_: argparse.Namespace) -> None:
    print(json.dumps(om.oast_status(), indent=2, sort_keys=True))


def cmd_mobile_import(args: argparse.Namespace) -> None:
    import json as _j
    print(json.dumps(om.mobile_import(_j.loads(args.candidates)), indent=2, sort_keys=True))


# ---- Leads / gate / flow issues / integrations / reports / closeout ----

def cmd_lead_create(args: argparse.Namespace) -> None:
    print(json.dumps(ld.create(args.title, source_agent=args.agent, source_phase=args.phase,
                               operation_id=args.operation, category=args.category,
                               hypothesis=args.hypothesis, evidence=args.evidence,
                               parent=args.parent), indent=2, sort_keys=True))


def cmd_lead_move(args: argparse.Namespace) -> None:
    print(json.dumps(ld.transition(args.lead, args.state, note=args.note,
                                    evidence=args.evidence, merged_into=args.merged_into),
                     indent=2, sort_keys=True))


def cmd_lead_list(args: argparse.Namespace) -> None:
    items = ld.list_leads(state=args.state)
    print(json.dumps({"count": len(items), "leads": items, "audit": ld.audit()}, indent=2, sort_keys=True))


def cmd_gate_eval(args: argparse.Namespace) -> None:
    import json as _j
    print(json.dumps(gate.evaluate(args.finding, _j.loads(args.checks), notes=args.notes),
                     indent=2, sort_keys=True))


def cmd_gate_independent(args: argparse.Namespace) -> None:
    print(json.dumps(gate.record_independent(args.finding, args.assessment,
                                             severity=args.severity, notes=args.notes),
                     indent=2, sort_keys=True))


def cmd_gate_list(_: argparse.Namespace) -> None:
    print(json.dumps(gate.list_gate(), indent=2, sort_keys=True))


def cmd_gate_eligible(_: argparse.Namespace) -> None:
    """Reporter input package: ONLY P09 PASS findings are report-ready.

    Validator CONFIRMED alone is not enough — the finding must also pass
    the P09 hard gate. This is the single command the Manager uses to build
    the reporter task package; anything not listed here must not be reported.
    """
    from findings import list_findings as _list
    eligible, blocked = [], []
    for f in _list():
        if f.get("status") != "confirmed":
            continue
        if gate.reporter_eligible(f["finding_id"]):
            eligible.append({"finding_id": f["finding_id"], "title": f.get("title"),
                             "severity": f.get("severity"), "endpoint": f.get("endpoint")})
        else:
            blocked.append(f["finding_id"])
    print(json.dumps({"eligible": eligible, "eligible_count": len(eligible),
                      "confirmed_without_pass": blocked}, indent=2, sort_keys=True))


def cmd_flow_record(args: argparse.Namespace) -> None:
    print(json.dumps(fi.record(args.phase, finding=args.finding, symptom=args.symptom,
                               cause=args.cause, workaround=args.workaround,
                               evidence_impact=args.impact, permanent_fix=args.fix,
                               status=args.status), indent=2, sort_keys=True))


def cmd_integration_set(args: argparse.Namespace) -> None:
    print(json.dumps(itg.set_status(args.name, args.status, detail=args.detail),
                     indent=2, sort_keys=True))


def cmd_integration_list(_: argparse.Namespace) -> None:
    print(json.dumps(itg.status_all(), indent=2, sort_keys=True))


def cmd_report_check(_: argparse.Namespace) -> None:
    result = rv.validate_reports()
    print(json.dumps(result, indent=2, sort_keys=True))
    if not result["valid"]:
        sys.exit(1)


def cmd_closeout(_: argparse.Namespace) -> None:
    result = rv.closeout_audit()
    print(json.dumps(result, indent=2, sort_keys=True))
    if not result["complete"]:
        sys.exit(1)


def cmd_delegate(args: argparse.Namespace) -> None:
    import model_delegation as md
    from task_queue import get_task as _get

    task = _get(args.task_id)
    if task is None:
        fail(f"task {args.task_id} not found")
    if getattr(args, "escalate_reason", ""):
        from task_queue import redelegate as _red

        decision = _red(args.task_id,
                        escalation_reason=args.escalate_reason,
                        evidence_sufficiency=getattr(args, "evidence", "") or "",
                        confidence=args.confidence, severity=args.severity or "")
        print(json.dumps(decision, indent=2, sort_keys=True))
        if decision.get("blocked"):
            sys.exit(2)
        return
    decision = md.decide(
        args.task_id, agent=task.get("agent", ""),
        task_kind=args.kind or "", objective=task.get("objective", ""),
        confidence=args.confidence, severity=args.severity or "",
        flags=args.flags or "",
    )
    if args.available:
        decision = md.apply_fallback(
            decision, args.available.split(","),
            fallback_allowed=args.fallback_allowed,
            critical=(args.severity or "").lower() in ("critical", "high"),
            fallback_reason=getattr(args, "fallback_reason", "") or "provider limit exhausted")
    from task_queue import task_path as _tp
    task["delegation"] = decision
    write_json(_tp(args.task_id), task)
    print(json.dumps(decision, indent=2, sort_keys=True))
    if decision.get("blocked"):
        sys.exit(2)


def cmd_delegation_escalate(args: argparse.Namespace) -> None:
    from task_queue import redelegate as _red

    decision = _red(args.task_id, escalation_reason=args.reason,
                    evidence_sufficiency=args.evidence or "",
                    confidence=args.confidence if args.confidence is not None else None,
                    severity=args.severity or "")
    print(json.dumps(decision, indent=2, sort_keys=True))
    if not decision.get("escalated") or decision.get("blocked"):
        sys.exit(2)

def cmd_delegation_check(_: argparse.Namespace) -> None:
    import model_delegation as md

    result = md.validate_policy()
    print(json.dumps(result, indent=2, sort_keys=True))
    if not result.get("loaded"):
        sys.exit(1)


def cmd_delegation_audit(_: argparse.Namespace) -> None:
    from common import REPORT_DIR

    path = REPORT_DIR / "delegation-audit.json"
    if not path.exists():
        print(json.dumps({"entries": [], "count": 0}, indent=2, sort_keys=True))
        return
    print(json.dumps(read_json(path), indent=2, sort_keys=True))


def cmd_delegation_config(args: argparse.Namespace) -> None:
    import model_delegation as md

    if args.show:
        print(json.dumps(md.get_config(), indent=2, sort_keys=True))
        return
    cfg = md.set_config(
        delegation_mode=args.mode, fallback_mode=args.fallback,
        model_lock=args.lock)
    print(json.dumps(cfg, indent=2, sort_keys=True))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="assess", description="assessment workspace orchestration")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init")
    p_init.add_argument("--target", required=True)
    p_init.add_argument("--scope", nargs="*", default=[])
    p_init.add_argument("--oos", nargs="*", default=[])
    p_init.add_argument("--dry-run", action="store_true")
    p_init.add_argument("--window")
    p_init.set_defaults(func=cmd_init)

    p_snap = sub.add_parser("snapshot")
    p_snap.set_defaults(func=cmd_snapshot)

    p_mk = sub.add_parser("mk-task")
    p_mk.add_argument("objective")
    p_mk.add_argument("--agent", required=True)
    p_mk.add_argument("--priority", type=int, default=1)
    p_mk.add_argument("--dep", nargs="*", default=[])
    p_mk.add_argument("--parent", default=None, help="parent task id; parent cannot complete while this child is incomplete")
    p_mk.add_argument("--scope", nargs="*", default=[], help="in-scope hosts/paths for the manifest")
    p_mk.add_argument("--phases", nargs="*", default=None, help="required phases (default: per-agent baseline)")
    p_mk.add_argument("--checks", nargs="*", default=None, help="required check ids (default: agent core checks)")
    p_mk.add_argument("--no-evidence", action="store_true", help="terminal items do not require evidence refs")
    p_mk.add_argument("--no-manifest", action="store_true", help="create a legacy task without accountability manifest")
    p_mk.add_argument("--kind", default="", help="delegation task-kind e.g. RECON, AUTH_BYPASS, ATTACK_CHAIN")
    p_mk.add_argument("--confidence", type=float, default=0.8)
    p_mk.add_argument("--severity", default="")
    p_mk.set_defaults(func=cmd_mk_task)

    p_start = sub.add_parser("start")
    p_start.add_argument("task_id")
    p_start.set_defaults(func=cmd_start)

    p_asn = sub.add_parser("assign")
    p_asn.add_argument("task_id")
    p_asn.set_defaults(func=cmd_assign)

    p_audit = sub.add_parser("audit", help="Manager reconciliation: pass moves ready_for_audit to complete, fail moves to needs_replan")
    p_audit.add_argument("task_id")
    p_audit.add_argument("--notes", default="")
    p_audit.set_defaults(func=cmd_audit)

    p_reopen = sub.add_parser("task-reopen", help="reopen a complete task whose inventory expanded (stale completion)")
    p_reopen.add_argument("task_id")
    p_reopen.add_argument("--notes", default="")
    p_reopen.set_defaults(func=cmd_task_reopen)

    p_resume = sub.add_parser("task-resume", help="show persisted manifest state and remaining work for recovery")
    p_resume.add_argument("task_id")
    p_resume.set_defaults(func=cmd_task_resume)

    p_addi = sub.add_parser("task-add-items", help="append items to a task inventory (dynamic discoveries carry provenance)")
    p_addi.add_argument("task_id")
    p_addi.add_argument("--kind", required=True, help="endpoint|js_file|flow|object|... ")
    p_addi.add_argument("refs", nargs="+")
    p_addi.add_argument("--source", default="")
    p_addi.add_argument("--discovered-by", dest="discovered_by", default="")
    p_addi.add_argument("--parent-item", dest="parent_item", default="")
    p_addi.set_defaults(func=cmd_task_add_items)

    p_seedi = sub.add_parser("task-seed-items", help="seed a task inventory from attack-surface.json")
    p_seedi.add_argument("task_id")
    p_seedi.add_argument("--kind", required=True, choices=["endpoint", "js_file"])
    p_seedi.add_argument("--filter", default="")
    p_seedi.set_defaults(func=cmd_task_seed_items)

    p_item = sub.add_parser("task-item", help="set an item disposition (terminal dispositions close the item)")
    p_item.add_argument("task_id")
    p_item.add_argument("item_id")
    p_item.add_argument("status", choices=["pending", "in_progress", "tested_negative", "confirmed", "potential", "needs_validation", "blocked", "not_applicable", "duplicate", "out_of_scope", "handed_off"])
    p_item.add_argument("--evidence", nargs="*", default=None)
    p_item.add_argument("--finding", default="")
    p_item.add_argument("--reason", default="")
    p_item.add_argument("--handoff", default="")
    p_item.set_defaults(func=cmd_task_item)

    p_items = sub.add_parser("task-items", help="list a task inventory with coverage counters")
    p_items.add_argument("task_id")
    p_items.set_defaults(func=cmd_task_items)

    p_phase = sub.add_parser("task-phase", help="record a required-phase status")
    p_phase.add_argument("task_id")
    p_phase.add_argument("phase")
    p_phase.add_argument("status", choices=["pending", "in_progress", "complete", "skipped", "blocked"])
    p_phase.add_argument("--note", default="")
    p_phase.set_defaults(func=cmd_task_phase)

    p_tcheck = sub.add_parser("task-check", help="record a task-level required-check disposition")
    p_tcheck.add_argument("task_id")
    p_tcheck.add_argument("check_id")
    p_tcheck.add_argument("status", choices=["completed", "skipped", "blocked"])
    p_tcheck.add_argument("--note", default="")
    p_tcheck.set_defaults(func=cmd_task_check)

    p_snap = sub.add_parser("task-snapshot", help="record an inventory snapshot for reconciliation")
    p_snap.add_argument("task_id")
    p_snap.add_argument("--note", default="")
    p_snap.set_defaults(func=cmd_task_snapshot)

    p_mkh = sub.add_parser("mk-handoff", help="hand off items to another agent (does not complete source work)")
    p_mkh.add_argument("--source-task", dest="source_task", required=True)
    p_mkh.add_argument("--to-agent", dest="to_agent", required=True)
    p_mkh.add_argument("--reason", default="")
    p_mkh.add_argument("--items", nargs="*", default=[])
    p_mkh.add_argument("--expected-action", dest="expected_action", default="")
    p_mkh.add_argument("--scope", nargs="*", default=[])
    p_mkh.set_defaults(func=cmd_mk_handoff)

    p_hs = sub.add_parser("handoff-status", help="move a handoff pending->accepted->completed->returned")
    p_hs.add_argument("handoff_id")
    p_hs.add_argument("status", choices=["accepted", "completed", "returned", "cancelled"])
    p_hs.add_argument("--task", default="", help="destination task id handling the handoff")
    p_hs.add_argument("--result", default="", help="result summary returned to the originating task")
    p_hs.set_defaults(func=cmd_handoff_status)

    p_xcap = sub.add_parser("xss-capability", help="show XSS specialist registration: install, pin, playwright, browser")
    p_xcap.set_defaults(func=cmd_xss_capability)

    p_xseed = sub.add_parser("xss-seed", help="seed xss-input items into a task from target-intel + attack-surface (no requests)")
    p_xseed.add_argument("task_id")
    p_xseed.add_argument("--limit", type=int, default=200)
    p_xseed.set_defaults(func=cmd_xss_seed)

    p_xrun = sub.add_parser("xss-run", help="assess ONE XSS candidate via the specialist; dispositions one inventory item")
    p_xrun.add_argument("--task", required=True)
    p_xrun.add_argument("--item", default="", help="inventory item id (candidate parsed from its ref)")
    p_xrun.add_argument("--url", default="")
    p_xrun.add_argument("--param", default="q")
    p_xrun.add_argument("--method", default="GET")
    p_xrun.add_argument("--delivery", default="query", choices=["query", "hash", "form"])
    p_xrun.add_argument("--context", default="unknown")
    p_xrun.add_argument("--source", default="")
    p_xrun.add_argument("--sink", default="")
    p_xrun.add_argument("--allowed-host", dest="allowed_host", action="append", default=[],
                        help="in-scope host; must intersect assessment authorized_scope (repeatable)")
    p_xrun.add_argument("--allowed-prefix", dest="allowed_prefix", action="append", default=[])
    p_xrun.add_argument("--exclude", action="append", default=[])
    p_xrun.add_argument("--max-requests", dest="max_requests", type=int, default=20)
    p_xrun.add_argument("--timeout-ms", dest="timeout_ms", type=int, default=4000)
    p_xrun.add_argument("--rate", type=float, default=5.0)
    p_xrun.add_argument("--auth-state", dest="auth_state", default="anonymous")
    p_xrun.add_argument("--cookies", default="", help="explicit JSON cookie list for authorized authenticated testing")
    p_xrun.add_argument("--headers", default="", help="explicit JSON header dict for authorized authenticated testing")
    p_xrun.set_defaults(func=cmd_xss_run)

    p_ahyp = sub.add_parser("abuse-hypotheses", help="generate ranked abuse hypotheses for one surface entry (reasoning only, no traffic)")
    p_ahyp.add_argument("--surface", required=True, help="JSON surface entry {kind,method,path/url,params,roles,...}")
    p_ahyp.add_argument("--skills", default="", help="comma-separated active skills to filter patterns (omit for all)")
    p_ahyp.set_defaults(func=cmd_abuse_hypotheses)

    p_acap = sub.add_parser("abuse-capability", help="extract a machine-readable attacker capability from a confirmed finding")
    p_acap.add_argument("finding_id")
    p_acap.add_argument("--primitive", default="", help="canonical capability name (see universal_abuse CANONICAL_CAPABILITIES)")
    p_acap.add_argument("--boundary", default="")
    p_acap.add_argument("--scope", default="")
    p_acap.add_argument("--asset-type", dest="asset_type", default="")
    p_acap.add_argument("--actor", default="")
    p_acap.add_argument("--assumption", default="", help="security assumption that failed (for fingerprint)")
    p_acap.add_argument("--control", default="", help="broken control (for fingerprint)")
    p_acap.add_argument("--impact", default="", help="impact class low|medium|high|critical (for fingerprint)")
    p_acap.set_defaults(func=cmd_abuse_capability)

    p_aesc = sub.add_parser("abuse-escalate", help="list evidence-gated escalation probes for a recorded capability")
    p_aesc.add_argument("capability")
    p_aesc.set_defaults(func=cmd_abuse_escalate)

    p_achn = sub.add_parser("abuse-chains", help="propose causal capability chains (proposals need validator confirmation)")
    p_achn.add_argument("--record", action="store_true", help="persist proposals to workspace/report/attack-graph.json")
    p_achn.set_defaults(func=cmd_abuse_chains)

    p_askl = sub.add_parser("abuse-skills", help="activate skills from Target Intelligence signals (never blindly)")
    p_askl.add_argument("--signals", nargs="*", default=[], help="TI signals e.g. graphql websocket tenant oauth upload workflow")
    p_askl.add_argument("--init-only", dest="init_only", action="store_true", help="show current registry without changes")
    p_askl.set_defaults(func=cmd_abuse_skills)

    p_aded = sub.add_parser("abuse-dedup", help="fingerprint a finding and classify NEW/VARIANT/ESCALATION/CHAIN/DUPLICATE")
    p_aded.add_argument("finding_id")
    p_aded.add_argument("--primitive", required=True)
    p_aded.add_argument("--assumption", required=True)
    p_aded.add_argument("--control", required=True)
    p_aded.add_argument("--boundary", required=True)
    p_aded.add_argument("--impact", required=True)
    p_aded.set_defaults(func=cmd_abuse_dedup)

    p_gstat = sub.add_parser("graph-status", help="ASKG stats: node/edge counts, untested and stale edges")
    p_gstat.set_defaults(func=cmd_graph_status)

    p_gseed = sub.add_parser("graph-seed", help="build ASKG nodes/edges from attack-surface.json + target-intel.json (no traffic)")
    p_gseed.add_argument("--task", default="")
    p_gseed.set_defaults(func=cmd_graph_seed)

    p_gnode = sub.add_parser("graph-node", help="upsert one ASKG node with provenance")
    p_gnode.add_argument("--type", required=True)
    p_gnode.add_argument("--key", required=True)
    p_gnode.add_argument("--props", default="")
    p_gnode.add_argument("--agent", default="target-intel")
    p_gnode.add_argument("--task", default="")
    p_gnode.add_argument("--source", default="target-intel")
    p_gnode.add_argument("--evidence-ref", dest="evidence_ref", default="")
    p_gnode.add_argument("--confidence", type=float, default=0.6)
    p_gnode.add_argument("--status", default="observed")
    p_gnode.set_defaults(func=cmd_graph_node)

    p_gedge = sub.add_parser("graph-edge", help="add one ASKG relationship with provenance (nodes must exist)")
    p_gedge.add_argument("--src", required=True)
    p_gedge.add_argument("--rel", required=True)
    p_gedge.add_argument("--dst", required=True)
    p_gedge.add_argument("--agent", default="target-intel")
    p_gedge.add_argument("--task", default="")
    p_gedge.add_argument("--source", default="target-intel")
    p_gedge.add_argument("--evidence-ref", dest="evidence_ref", default="")
    p_gedge.add_argument("--confidence", type=float, default=0.5)
    p_gedge.add_argument("--status", default="hypothesized")
    p_gedge.set_defaults(func=cmd_graph_edge)

    p_gq = sub.add_parser("graph-query", help="query ASKG nodes by type and property filters")
    p_gq.add_argument("--type", default="")
    p_gq.add_argument("--filter", nargs="*", default=[])
    p_gq.add_argument("--limit", type=int, default=50)
    p_gq.set_defaults(func=cmd_graph_query)

    p_gimp = sub.add_parser("graph-impact", help="bounded neighborhood of a node (JSON or text tree)")
    p_gimp.add_argument("--node", required=True)
    p_gimp.add_argument("--depth", type=int, default=2)
    p_gimp.add_argument("--limit", type=int, default=100)
    p_gimp.add_argument("--text", action="store_true")
    p_gimp.set_defaults(func=cmd_graph_impact)

    p_gb = sub.add_parser("graph-boundary", help="list untested security-boundary edges needing follow-up tasks")
    p_gb.add_argument("--limit", type=int, default=50)
    p_gb.set_defaults(func=cmd_graph_boundary)

    p_gexp = sub.add_parser("graph-expand", help="reconcile graph discoveries against a task manifest; propose follow-ups (never executes tasks)")
    p_gexp.add_argument("--task", required=True)
    p_gexp.set_defaults(func=cmd_graph_expand)

    p_gstale = sub.add_parser("graph-stale", help="list stale nodes/edges, mark stale, or revalidate")
    p_gstale.add_argument("--limit", type=int, default=50)
    p_gstale.add_argument("--task", default="")
    p_gstale.add_argument("--mark-node", dest="mark_node", default="")
    p_gstale.add_argument("--reason", default="")
    p_gstale.add_argument("--revalidate", default="")
    p_gstale.add_argument("--evidence-ref", dest="evidence_ref", default="")
    p_gstale.set_defaults(func=cmd_graph_stale)

    p_grec = sub.add_parser("graph-reconcile", help="reconciliation state: per-task manifest deltas or global untested/stale counts")
    p_grec.add_argument("--task", default="")
    p_grec.set_defaults(func=cmd_graph_reconcile)

    p_gexp2 = sub.add_parser("graph-export", help="export the full graph or one bounded subtree as JSON")
    p_gexp2.add_argument("--node", default="")
    p_gexp2.add_argument("--depth", type=int, default=2)
    p_gexp2.add_argument("--limit", type=int, default=100)
    p_gexp2.set_defaults(func=cmd_graph_export)

    p_res = sub.add_parser("result")
    p_res.add_argument("task_id")
    p_res.add_argument("--status", required=True)
    p_res.add_argument("--notes")
    p_res.set_defaults(func=cmd_result)

    p_mkf = sub.add_parser("mk-finding")
    p_mkf.add_argument("task_id")
    p_mkf.add_argument("--agent", required=True)
    p_mkf.add_argument("--title", required=True)
    p_mkf.add_argument("--severity", default="medium", choices=SEVERITIES)
    p_mkf.add_argument("--endpoint", default="")
    p_mkf.add_argument("--cwe", default="")
    p_mkf.add_argument("--confidence", default="0.5")
    p_mkf.add_argument("--summary", default="")
    p_mkf.set_defaults(func=cmd_mk_finding)

    p_fs = sub.add_parser("finding-status")
    p_fs.add_argument("finding_id")
    p_fs.add_argument("status")
    p_fs.set_defaults(func=cmd_finding_status)

    p_uf = sub.add_parser("update-finding")
    p_uf.add_argument("finding_id")
    p_uf.add_argument("--set", nargs="*", default=[])
    p_uf.set_defaults(func=cmd_update_finding)

    p_cor = sub.add_parser("correlate")
    p_cor.add_argument("--field", default="endpoint", choices=["endpoint", "root_cause", "resource", "identity", "role", "permission"])
    p_cor.add_argument("--chains", action="store_true")
    p_cor.set_defaults(func=cmd_correlate)

    p_val = sub.add_parser("validate")
    p_val.add_argument("finding_id")
    p_val.add_argument("decision")
    p_val.add_argument("--notes", default="")
    p_val.set_defaults(func=cmd_validate)

    p_sfc = sub.add_parser("surface")
    p_sfc.add_argument("--check", action="store_true")
    p_sfc.add_argument("--select", action="store_true")
    p_sfc.add_argument("--stats", action="store_true")
    p_sfc.set_defaults(func=cmd_surface)

    p_next = sub.add_parser("next")
    p_next.set_defaults(func=cmd_next)

    p_retry = sub.add_parser("retry")
    p_retry.add_argument("task_id")
    p_retry.set_defaults(func=cmd_retry)

    p_reprio = sub.add_parser("reprioritize")
    p_reprio.add_argument("task_id")
    p_reprio.add_argument("--priority", type=int, required=True)
    p_reprio.set_defaults(func=cmd_reprioritize)

    p_st = sub.add_parser("status")
    p_st.set_defaults(func=cmd_status)

    p_cap = sub.add_parser("capability")
    cap_sub = p_cap.add_subparsers(dest="cap_command", required=True)
    p_cap_rec = cap_sub.add_parser("record")
    p_cap_rec.add_argument("--identity", required=True)
    p_cap_rec.add_argument("--role", default="")
    p_cap_rec.add_argument("--labels", nargs="*", default=[])
    p_cap_rec.add_argument("--permissions")
    p_cap_rec.add_argument("--resources")
    p_cap_rec.add_argument("--actions")
    p_cap_rec.add_argument("--tokens")
    p_cap_rec.add_argument("--scopes")
    p_cap_rec.add_argument("--source-task", dest="source_task", default="")
    p_cap_rec.add_argument("--source-finding", dest="source_finding", default="")
    p_cap_rec.set_defaults(func=cmd_capability_record)
    p_cap_diff = cap_sub.add_parser("diff")
    p_cap_diff.add_argument("before_id")
    p_cap_diff.add_argument("after_id")
    p_cap_diff.set_defaults(func=cmd_capability_diff)
    p_cap_list = cap_sub.add_parser("list")
    p_cap_list.set_defaults(func=cmd_capability_list)

    p_replan = sub.add_parser("replan")
    p_replan.set_defaults(func=cmd_replan)

    p_ck = sub.add_parser("check")
    p_ck.set_defaults(func=cmd_check)

    p_kbi = sub.add_parser("kb-import", help="import security knowledge from a URL or local directory")
    p_kbi.add_argument("source")
    p_kbi.add_argument("--name", default=None, help="source slug (default derived from source)")
    p_kbi.add_argument("--category", default=None, help="category override for the whole source")
    p_kbi.add_argument("--no-scenarioize", action="store_true", help="skip scenario generation")
    p_kbi.add_argument("--force", action="store_true", help="re-import (removes previous items of the source)")
    p_kbi.add_argument("--max-items", type=int, default=4000)
    p_kbi.set_defaults(func=cmd_kb_import)

    p_kbr = sub.add_parser("kb-remove", help="remove an imported source and its items/scenarios")
    p_kbr.add_argument("slug")
    p_kbr.set_defaults(func=cmd_kb_remove)

    p_kbs = sub.add_parser("kb-search", help="search knowledge items")
    p_kbs.add_argument("query", nargs="?")
    p_kbs.add_argument("--category")
    p_kbs.add_argument("--vuln")
    p_kbs.add_argument("--tech")
    p_kbs.add_argument("--agent")
    p_kbs.add_argument("--content-type")
    p_kbs.add_argument("--limit", type=int, default=kb.DEFAULT_LIMIT)
    p_kbs.set_defaults(func=cmd_kb_search)

    p_kbsc = sub.add_parser("kb-scenarios", help="retrieve security scenarios (trigger/driver match)")
    p_kbsc.add_argument("query", nargs="?")
    p_kbsc.add_argument("--trigger", default=None, help="application behavior to match")
    p_kbsc.add_argument("--agent")
    p_kbsc.add_argument("--vuln")
    p_kbsc.add_argument("--limit", type=int, default=kb.DEFAULT_LIMIT)
    p_kbsc.set_defaults(func=cmd_kb_scenarios)

    p_kbi2 = sub.add_parser("kb-item", help="show full metadata for a knowledge item")
    p_kbi2.add_argument("item_id")
    p_kbi2.set_defaults(func=cmd_kb_item)

    p_kbrt = sub.add_parser("kb-route", help="curated knowledge retrieval for an employee agent")
    p_kbrt.add_argument("--agent", required=True)
    p_kbrt.add_argument("--limit", type=int, default=kb.DEFAULT_LIMIT)
    p_kbrt.set_defaults(func=cmd_kb_route)

    p_kbrf = sub.add_parser("kb-refresh", help="rebuild the knowledge search index")
    p_kbrf.set_defaults(func=cmd_kb_refresh)

    p_kbsd = sub.add_parser("kb-seed", help="(re)create the builtin system references")
    p_kbsd.set_defaults(func=cmd_kb_seed)

    p_kbst = sub.add_parser("kb-stats", help="knowledge base statistics")
    p_kbst.set_defaults(func=cmd_kb_stats)

    p_kbl = sub.add_parser("kb-list", help="list knowledge items")
    p_kbl.add_argument("--content-type")
    p_kbl.add_argument("--source")
    p_kbl.set_defaults(func=cmd_kb_list)

    p_plb = sub.add_parser("playbook-build", help="build (or rebuild) agent playbooks from the core baseline + KB")
    p_plb.add_argument("--agent", default=None, help="build one agent only")
    p_plb.set_defaults(func=cmd_playbook_build)

    p_pls = sub.add_parser("playbook-show", help="show an agent's operational playbook")
    p_pls.add_argument("--agent", required=True)
    p_pls.add_argument("--json", action="store_true", help="dump merged checks.json instead of markdown")
    p_pls.set_defaults(func=cmd_playbook_show)

    p_plc = sub.add_parser("playbook-check", help="inspect an agent's check coverage state")
    p_plc.add_argument("--agent", required=True)
    p_plc.set_defaults(func=cmd_playbook_check)

    p_plr = sub.add_parser("playbook-record", help="record check coverage state")
    p_plr.add_argument("--agent", required=True)
    p_plr.add_argument("--id", dest="id", required=True, help="check id, e.g. WEB-13")
    p_plr.add_argument("--status", required=True, choices=["completed", "skipped", "blocked"])
    p_plr.add_argument("--note", default="")
    p_plr.set_defaults(func=cmd_playbook_record)

    p_plg = sub.add_parser("playbook-coverage", help="coverage / completeness report for all agents")
    p_plg.set_defaults(func=cmd_playbook_coverage)

    p_plst = sub.add_parser("playbook-stats", help="core vs KB-linked playbook statistics")
    p_plst.set_defaults(func=cmd_playbook_stats)

    p_plv = sub.add_parser("playbook-validate", help="validate built playbooks and coverage state")
    p_plv.set_defaults(func=cmd_playbook_validate)

    p_amerge = sub.add_parser("asset-merge", help="merge one passive source into the canonical asset inventory")
    p_amerge.add_argument("--hosts", default="")
    p_amerge.add_argument("--file", default="")
    p_amerge.add_argument("--source", default="subfinder", choices=["subfinder", "assetfinder", "crt.sh", "manual", "browser", "js", "api-contract"])
    p_amerge.add_argument("--method", default="passive-subdomain-enum")
    p_amerge.add_argument("--root", default="")
    p_amerge.add_argument("--scope", nargs="*", default=[])
    p_amerge.add_argument("--exclude", nargs="*", default=[])
    p_amerge.add_argument("--confidence", type=float, default=0.7)
    p_amerge.add_argument("--agent", default="recon")
    p_amerge.add_argument("--task", default="")
    p_amerge.set_defaults(func=cmd_asset_merge)

    p_acrt = sub.add_parser("asset-crt", help="query crt.name CT for an apex (read-only)")
    p_acrt.add_argument("apex")
    p_acrt.set_defaults(func=cmd_asset_crt)

    p_ascope = sub.add_parser("asset-scope", help="manager scope validation for one asset")
    p_ascope.add_argument("asset")
    p_ascope.add_argument("status", choices=["IN_SCOPE", "OUT_OF_SCOPE", "NEEDS_SCOPE_REVIEW"])
    p_ascope.add_argument("--reason", default="")
    p_ascope.set_defaults(func=cmd_asset_scope)

    p_alist = sub.add_parser("asset-list", help="canonical asset inventory + stats")
    p_alist.add_argument("--status", default="")
    p_alist.set_defaults(func=cmd_asset_list)

    p_opup = sub.add_parser("op-upsert", help="upsert one operation in the canonical registry")
    p_opup.add_argument("method")
    p_opup.add_argument("endpoint")
    p_opup.add_argument("--source", default="recon")
    p_opup.add_argument("--agent", default="target-intel")
    p_opup.add_argument("--auth-state", dest="auth_state", default="unauthenticated")
    p_opup.add_argument("--account", default="")
    p_opup.add_argument("--role", default="")
    p_opup.add_argument("--tenant", default="")
    p_opup.add_argument("--object", default="")
    p_opup.add_argument("--params", default="")
    p_opup.add_argument("--transition", default="")
    p_opup.add_argument("--categories", default="")
    p_opup.add_argument("--eligibility", default="eligible")
    p_opup.set_defaults(func=cmd_op_upsert)

    p_opseed = sub.add_parser("op-seed", help="seed operations from attack-surface.json (no traffic)")
    p_opseed.set_defaults(func=cmd_op_seed)

    p_oplist = sub.add_parser("op-list", help="list registry operations + stats")
    p_oplist.add_argument("--coverage", default="")
    p_oplist.add_argument("--category", default="")
    p_oplist.add_argument("--eligibility", default="")
    p_oplist.set_defaults(func=cmd_op_list)

    p_opcov = sub.add_parser("op-cover", help="set operation coverage state")
    p_opcov.add_argument("operation")
    p_opcov.add_argument("state", choices=["PENDING", "TESTED", "BLOCKED", "EXCLUDED"])
    p_opcov.add_argument("--evidence", default="")
    p_opcov.add_argument("--reason", default="")
    p_opcov.add_argument("--agent", default="")
    p_opcov.add_argument("--task", default="")
    p_opcov.set_defaults(func=cmd_op_cover)

    p_covr = sub.add_parser("cov-record", help="record one coverage event (canonical vocabulary)")
    p_covr.add_argument("operation")
    p_covr.add_argument("category")
    p_covr.add_argument("state", choices=["TESTED", "BLOCKED", "EXCLUDED_WITH_REASON", "PENDING"])
    p_covr.add_argument("--specialist", default="")
    p_covr.add_argument("--account", default="")
    p_covr.add_argument("--auth-state", dest="auth_state", default="")
    p_covr.add_argument("--role", default="")
    p_covr.add_argument("--tenant", default="")
    p_covr.add_argument("--object", default="")
    p_covr.add_argument("--flow", default="")
    p_covr.add_argument("--stage", default="")
    p_covr.add_argument("--evidence", default="")
    p_covr.add_argument("--reason", default="")
    p_covr.add_argument("--task", default="")
    p_covr.set_defaults(func=cmd_cov_record)

    p_cova = sub.add_parser("cov-audit", help="coverage/orphan audit (closeout gate)")
    p_cova.set_defaults(func=cmd_cov_audit)

    p_covm = sub.add_parser("cov-matrix", help="operation x category coverage matrix")
    p_covm.set_defaults(func=cmd_cov_matrix)

    p_covv = sub.add_parser("cov-vocab", help="canonical vulnerability test vocabulary")
    p_covv.set_defaults(func=cmd_cov_vocab)

    p_swe = sub.add_parser("sweep-eligibility", help="eligibility verdict for one operation x category")
    p_swe.add_argument("operation")
    p_swe.add_argument("category")
    p_swe.add_argument("--auth-state", dest="auth_state", default="")
    p_swe.add_argument("--role", default="")
    p_swe.add_argument("--account", default="")
    p_swe.set_defaults(func=cmd_sweep_elig)

    p_swc = sub.add_parser("sweep-contract", help="build an explicit specialist contract")
    p_swc.add_argument("--operations", required=True)
    p_swc.add_argument("--specialist", required=True)
    p_swc.add_argument("--categories", required=True)
    p_swc.add_argument("--accounts", nargs="*", default=[])
    p_swc.add_argument("--auth-states", dest="auth_states", nargs="*", default=[])
    p_swc.add_argument("--stage", default="B", choices=["A", "B", "C"])
    p_swc.add_argument("--constraints", default="")
    p_swc.add_argument("--task", default="")
    p_swc.set_defaults(func=cmd_sweep_contract)

    p_swv = sub.add_parser("sweep-validate", help="pre-routing validation (scope/assets/ops/identities)")
    p_swv.set_defaults(func=cmd_sweep_validate)

    p_in = sub.add_parser("ident-node", help="add an identity/resource graph node")
    p_in.add_argument("--type", required=True)
    p_in.add_argument("--name", required=True)
    p_in.add_argument("--props", default="")
    p_in.set_defaults(func=cmd_ident_node)

    p_ie = sub.add_parser("ident-edge", help="add an identity/resource graph edge")
    p_ie.add_argument("--src-type", dest="src_type", required=True)
    p_ie.add_argument("--src", required=True)
    p_ie.add_argument("--edge", required=True)
    p_ie.add_argument("--dst-type", dest="dst_type", required=True)
    p_ie.add_argument("--dst", required=True)
    p_ie.set_defaults(func=cmd_ident_edge)

    p_ia = sub.add_parser("ident-auth", help="set explicit authentication state for an account")
    p_ia.add_argument("--account", required=True)
    p_ia.add_argument("--state", required=True)
    p_ia.add_argument("--evidence", default="")
    p_ia.set_defaults(func=cmd_ident_auth)

    p_ib = sub.add_parser("ident-boundary", help="untested authorization boundaries")
    p_ib.set_defaults(func=cmd_ident_boundary)

    p_td = sub.add_parser("threat-derive", help="derive the threat model from current state")
    p_td.add_argument("--target", required=True)
    p_td.add_argument("--scope", nargs="*", default=[])
    p_td.add_argument("--phase", default="phase-02-sweep")
    p_td.add_argument("--access-mode", dest="access_mode", default="UNAUTH")
    p_td.set_defaults(func=cmd_threat_derive)

    p_ta = sub.add_parser("threat-amend", help="attributed threat-model amendment")
    p_ta.add_argument("--text", required=True)
    p_ta.add_argument("--evidence", nargs="*", default=[])
    p_ta.add_argument("--phase", default="phase-02-sweep")
    p_ta.set_defaults(func=cmd_threat_amend)

    p_ci = sub.add_parser("contract-import", help="import OpenAPI/Swagger/GraphQL into the registry")
    p_ci.add_argument("--spec", required=True)
    p_ci.add_argument("--base-url", dest="base_url", default="")
    p_ci.set_defaults(func=cmd_contract_import)

    p_la = sub.add_parser("lease-acquire", help="acquire a serial browser lease")
    p_la.add_argument("--owner", required=True)
    p_la.add_argument("--role", default="browser-walk")
    p_la.add_argument("--origins", default="")
    p_la.set_defaults(func=cmd_lease_acquire)

    p_lr = sub.add_parser("lease-release", help="release browser lease(s)")
    p_lr.add_argument("--owner", default="")
    p_lr.add_argument("--role", default="")
    p_lr.add_argument("--prefix", default="")
    p_lr.set_defaults(func=cmd_lease_release)

    p_lau = sub.add_parser("lease-audit", help="browser lease closeout audit")
    p_lau.set_defaults(func=cmd_lease_audit)

    p_or = sub.add_parser("oast-register", help="register an OAST interaction")
    p_or.add_argument("--interaction", required=True)
    p_or.add_argument("--payload", required=True)
    p_or.add_argument("--request", required=True)
    p_or.add_argument("--task", default="")
    p_or.set_defaults(func=cmd_oast_register)

    p_oc = sub.add_parser("oast-callback", help="record an OAST callback")
    p_oc.add_argument("--interaction", required=True)
    p_oc.add_argument("--evidence", required=True)
    p_oc.add_argument("--lead", default="")
    p_oc.set_defaults(func=cmd_oast_callback)

    p_os = sub.add_parser("oast-status", help="OAST provider + pending callbacks")
    p_os.set_defaults(func=cmd_oast_status)

    p_mi = sub.add_parser("mobile-import", help="import mobile handoff candidates (JSON array)")
    p_mi.add_argument("--candidates", required=True)
    p_mi.set_defaults(func=cmd_mobile_import)

    p_lc = sub.add_parser("lead-create", help="create a lead with provenance")
    p_lc.add_argument("--title", required=True)
    p_lc.add_argument("--agent", default="")
    p_lc.add_argument("--phase", default="")
    p_lc.add_argument("--operation", default="")
    p_lc.add_argument("--category", default="")
    p_lc.add_argument("--hypothesis", default="")
    p_lc.add_argument("--evidence", default="")
    p_lc.add_argument("--parent", default="")
    p_lc.set_defaults(func=cmd_lead_create)

    p_lm = sub.add_parser("lead-move", help="move a lead through its lifecycle")
    p_lm.add_argument("lead")
    p_lm.add_argument("state")
    p_lm.add_argument("--note", default="")
    p_lm.add_argument("--evidence", default="")
    p_lm.add_argument("--merged-into", dest="merged_into", default="")
    p_lm.set_defaults(func=cmd_lead_move)

    p_ll = sub.add_parser("lead-list", help="list leads + lifecycle audit")
    p_ll.add_argument("--state", default="")
    p_ll.set_defaults(func=cmd_lead_list)

    p_ge = sub.add_parser("gate-eval", help="evaluate the P09 hard submission gate")
    p_ge.add_argument("finding")
    p_ge.add_argument("--checks", required=True, help="JSON {check: pass|fail|na} for all 13 checks")
    p_ge.add_argument("--notes", default="")
    p_ge.set_defaults(func=cmd_gate_eval)

    p_gi = sub.add_parser("gate-independent", help="record the P08a independent escalation pass")
    p_gi.add_argument("finding")
    p_gi.add_argument("--assessment", required=True)
    p_gi.add_argument("--severity", default="")
    p_gi.add_argument("--notes", default="")
    p_gi.set_defaults(func=cmd_gate_independent)

    p_gl = sub.add_parser("gate-list", help="list P09 gate records")
    p_gl.set_defaults(func=cmd_gate_list)

    p_gelig = sub.add_parser("gate-eligible", help="reporter input package: P09 PASS findings only")
    p_gelig.set_defaults(func=cmd_gate_eligible)

    p_fr = sub.add_parser("flow-record", help="record a structured flow issue")
    p_fr.add_argument("--phase", required=True)
    p_fr.add_argument("--finding", default="")
    p_fr.add_argument("--symptom", required=True)
    p_fr.add_argument("--cause", default="UNKNOWN")
    p_fr.add_argument("--workaround", default="")
    p_fr.add_argument("--impact", default="NONE")
    p_fr.add_argument("--fix", default="")
    p_fr.add_argument("--status", default="OPEN")
    p_fr.set_defaults(func=cmd_flow_record)

    p_is = sub.add_parser("integration-set", help="set external integration status (never secrets)")
    p_is.add_argument("--name", required=True)
    p_is.add_argument("--status", required=True, choices=["AVAILABLE", "NOT_CONFIGURED", "BLOCKED"])
    p_is.add_argument("--detail", default="")
    p_is.set_defaults(func=cmd_integration_set)

    p_il = sub.add_parser("integration-list", help="external integration statuses")
    p_il.set_defaults(func=cmd_integration_list)

    p_rc = sub.add_parser("report-check", help="validate report structure")
    p_rc.set_defaults(func=cmd_report_check)

    p_co = sub.add_parser("closeout", help="P03 closeout audit (all gates)")
    p_co.set_defaults(func=cmd_closeout)

    p_dlg = sub.add_parser("delegate", help="per-task model delegation decision (Manager only)")
    p_dlg.add_argument("task_id")
    p_dlg.add_argument("--kind", default="")
    p_dlg.add_argument("--confidence", type=float, default=0.8)
    p_dlg.add_argument("--severity", default="")
    p_dlg.add_argument("--flags", default="")
    p_dlg.add_argument("--available", default="")
    p_dlg.add_argument("--fallback-allowed", dest="fallback_allowed", action="store_true")
    p_dlg.add_argument("--fallback-reason", dest="fallback_reason", default="")
    p_dlg.add_argument("--escalate-reason", dest="escalate_reason", default="")
    p_dlg.add_argument("--evidence", default="")
    p_dlg.set_defaults(func=cmd_delegate)

    p_esc = sub.add_parser("delegation-escalate", help="task-scoped escalation with explicit reason (Manager only)")
    p_esc.add_argument("task_id")
    p_esc.add_argument("--reason", required=True)
    p_esc.add_argument("--evidence", default="")
    p_esc.add_argument("--confidence", type=float, default=None)
    p_esc.add_argument("--severity", default="")
    p_esc.set_defaults(func=cmd_delegation_escalate)

    p_dck = sub.add_parser("delegation-check", help="startup validation: delegation policy loaded")
    p_dck.set_defaults(func=cmd_delegation_check)

    p_dau = sub.add_parser("delegation-audit", help="show per-task model selection audit")
    p_dau.set_defaults(func=cmd_delegation_audit)

    p_dcf = sub.add_parser("delegation-config", help="view/set delegation mode, fallback, model lock")
    p_dcf.add_argument("--show", action="store_true")
    p_dcf.add_argument("--mode", choices=["AUTO", "LOCKED", "FALLBACK"], default=None)
    p_dcf.add_argument("--fallback", choices=["ENABLED", "DISABLED"], default=None)
    p_dcf.add_argument("--lock", default=None)
    p_dcf.set_defaults(func=cmd_delegation_config)

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()