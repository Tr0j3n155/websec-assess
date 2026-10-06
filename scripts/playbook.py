"""
Playbook layer - builds per-agent playbooks by merging the static baseline
(scripts/playbook_core.py) with the imported security knowledge base
(scripts/knowledge.py), tracks check-level coverage state, and renders the
operational PLAYBOOK.md each employee follows.

Resolves from the repository root (ROOT), not cwd, so agent calls work from
any directory - same convention as scripts/knowledge.py.

Layout (all under <repo-root>/playbooks/):
  <agent>/checks.json       merged check definitions (baseline + KB links)
  <agent>/PLAYBOOK.md       rendered operational playbook for the employee
  state/<agent>.json        check coverage state (completed/skipped/blocked)
  coverage.json + coverage.md  the completeness/coverage report the Manager reads
"""

from __future__ import annotations

from pathlib import Path

import knowledge as kb
import playbook_core as pc

STATE_STATUSES = ("completed", "skipped", "blocked")

MAX_KB_LINKS = 8


def _match_score(check: dict, item: dict) -> int:
    """0 = no match; higher = stronger (vuln_key -> category -> tag overlap)."""
    score = 0
    vuln_key = check.get("vuln_key") or ""
    item_vuln = str(item.get("vulnerability") or "")
    if vuln_key and item_vuln == vuln_key:
        score += 4
    check_cat = (check.get("category") or "").lower()
    item_cat = str(item.get("category") or "").lower()
    if check_cat and check_cat == item_cat:
        score += 2
    check_tags = {t.lower() for t in check.get("tags") or []}
    item_tags = {t.lower() for t in item.get("tags") or []}
    if check_tags & item_tags:
        score += 1
    return score


def _link_items(check: dict) -> tuple[list[str], list[str], list[str]]:
    """Return (kb_items, checklist_sources, methodology_ids) for one check."""
    items = kb.list_items()
    matched: list[tuple[int, dict]] = []
    for item in items:
        score = _match_score(check, item)
        if score > 0:
            matched.append((score, item))
    matched.sort(key=lambda pair: -pair[0])
    top = [item for _score, item in matched[:MAX_KB_LINKS]]

    checklist_sources: list[str] = []
    methodology_ids: list[str] = []
    kb_items: list[str] = []
    seen: set[str] = set()
    for _score, item in matched:
        ctype = item.get("content_type", "")
        src = item.get("source", "")
        if ctype == "checklist" and src and src != "builtin" and src not in checklist_sources:
            checklist_sources.append(src)
        if ctype == "methodology":
            if item["item_id"] not in methodology_ids:
                methodology_ids.append(item["item_id"])
            continue
        if item["item_id"] not in seen:
            seen.add(item["item_id"])
            kb_items.append(item["item_id"])
    for item in top:
        if item["item_id"] not in seen:
            seen.add(item["item_id"])
            kb_items.append(item["item_id"])
    return kb_items[:MAX_KB_LINKS], checklist_sources, methodology_ids[:MAX_KB_LINKS]


def _link_scenarios(check: dict) -> list[str]:
    scenarios = kb.search_scenarios(agent=check.get("agent"), limit=MAX_KB_LINKS * 2)
    if check.get("vuln_key"):
        for sc in kb.search_scenarios(vuln=check["vuln_key"], limit=MAX_KB_LINKS):
            if sc["scenario_id"] not in {s["scenario_id"] for s in scenarios}:
                scenarios.append(sc)
    cat = check.get("category", "")
    if cat:
        for sc in kb.search_scenarios(query=cat, limit=MAX_KB_LINKS):
            if sc["scenario_id"] not in {s["scenario_id"] for s in scenarios}:
                scenarios.append(sc)
    return [sc["scenario_id"] for sc in scenarios[:MAX_KB_LINKS]]


def _unmapped_checklists() -> list[dict]:
    """Checklist items that align with NO core check - i.e. coverage gaps."""
    checks = [c for agent in pc.PLAYBOOKS for c in pc.PLAYBOOKS[agent] if c.get("is_core")]
    gaps: list[dict] = []
    for item in kb.list_items(content_type="checklist"):
        if item.get("source") == "builtin":
            continue
        if max((_match_score(c, item) for c in checks), default=0) == 0:
            gaps.append(
                {
                    "item_id": item["item_id"],
                    "title": item.get("title", ""),
                    "source": item.get("source"),
                    "source_path": item.get("source_path"),
                    "category": item.get("category", ""),
                    "vulnerability": item.get("vulnerability", ""),
                }
            )
    return gaps


def build_agent(agent: str) -> list[str]:
    """Merge KB links onto one agent's baseline checks and persist outputs."""
    if agent not in pc.PLAYBOOKS:
        return [f"unknown agent: {agent}"]
    errors = []
    checks = []
    for base in pc.PLAYBOOKS[agent]:
        check = dict(base)
        kb_items, checklist_sources, methodology_ids = _link_items(check)
        check["kb_items"] = kb_items
        check["checklist_sources"] = checklist_sources
        check["methodology_ids"] = methodology_ids
        check["scenario_ids"] = _link_scenarios(check)
        checks.append(check)

    agent_dir = pc.PLAYBOOKS_DIR / agent
    agent_dir.mkdir(parents=True, exist_ok=True)
    kb.write_json(agent_dir / "checks.json", {"agent": agent, "checks": checks, "built_at": kb.now_iso()})
    render_markdown(agent)
    return errors


def build_all() -> dict:
    results = {"built": {}, "errors": []}
    for agent in pc.PLAYBOOKS:
        errs = build_agent(agent)
        results["built"][agent] = len(pc.PLAYBOOKS[agent])
        results["errors"].extend(errs)
    return results


def load_checks(agent: str) -> list[dict]:
    path = pc.PLAYBOOKS_DIR / agent / "checks.json"
    if not path.exists():
        raise FileNotFoundError(f"playbook not built for agent {agent}; run 'assess.py playbook-build'")
    return kb.read_json(path)["checks"]


def load_state(agent: str) -> dict:
    path = pc.STATE_DIR / f"{agent}.json"
    if not path.exists():
        return {
            "agent": agent,
            "updated_at": kb.now_iso(),
            "records": {},
            "confirmed_findings": [],
            "false_positives": [],
        }
    return kb.read_json(path)


def record(agent: str, check_id: str, status: str, note: str = "") -> dict:
    if agent not in pc.PLAYBOOKS:
        raise ValueError(f"unknown agent: {agent}")
    if status not in STATE_STATUSES:
        raise ValueError(f"status must be one of {STATE_STATUSES}")
    known = {c["id"] for c in load_checks(agent)}
    if check_id not in known:
        raise ValueError(f"unknown check {check_id} for agent {agent} (known: {sorted(known)})")
    state = load_state(agent)
    state.setdefault("records", {})
    state["records"][check_id] = {"status": status, "note": note, "at": kb.now_iso()}
    state["updated_at"] = kb.now_iso()
    kb.write_json(pc.STATE_DIR / f"{agent}.json", state)
    return state


def _pending_state(agent: str) -> dict:
    checks = load_checks(agent)
    state = load_state(agent)
    applicable = [c["id"] for c in checks if c.get("is_core", True)]
    records = state.get("records", {})
    completed = [cid for cid in applicable if records.get(cid, {}).get("status") == "completed"]
    skipped = [cid for cid in applicable if records.get(cid, {}).get("status") == "skipped"]
    blocked = [cid for cid in applicable if records.get(cid, {}).get("status") == "blocked"]
    pending = [cid for cid in applicable if cid not in completed and cid not in skipped and cid not in blocked]
    return {
        "applicable": applicable,
        "completed": completed,
        "skipped": skipped,
        "blocked": blocked,
        "pending": pending,
        "confirmed_findings": state.get("confirmed_findings", []),
        "false_positives": state.get("false_positives", []),
        "last_updated": state.get("updated_at", ""),
    }


def coverage(silent: bool = False) -> dict:
    report: dict = {"agents": {}, "generated_at": kb.now_iso()}
    gaps = _unmapped_checklists()
    report["unmapped_checklists"] = gaps
    report["unmapped_checklist_count"] = len(gaps)
    for agent in pc.PLAYBOOKS:
        try:
            snap = _pending_state(agent)
            checks = load_checks(agent)
        except FileNotFoundError:
            snap = {"applicable": [], "completed": [], "skipped": [], "blocked": [], "pending": [], "confirmed_findings": [], "false_positives": []}
            checks = []
        kb_attached = sum(1 for c in checks if c.get("kb_items") or c.get("methodology_ids") or c.get("scenario_ids"))
        cats: dict[str, int] = {}
        for c in checks:
            cats[c.get("category", "other")] = cats.get(c.get("category", "other"), 0) + 1
        reports = load_state(agent).get("confirmed_findings", [])
        report["agents"][agent] = {
            "check_count": len(checks),
            "categories": cats,
            "coverage": {
                "applicable": len(snap["applicable"]),
                "completed": len(snap["completed"]),
                "skipped": len(snap["skipped"]),
                "blocked": len(snap["blocked"]),
                "pending": len(snap["pending"]),
                "pct": round(100 * len(snap["completed"]) / len(snap["applicable"]), 1) if snap["applicable"] else 0.0,
            },
            "kb_linked_checks": kb_attached,
            "linked_findings": {
                "confirmed": len([r for r in reports if r.get("status") == "confirmed"]),
                "false_positive": len([r for r in reports if r.get("status") == "false_positive"]),
            },
        }
    kb.write_json(pc.COVERAGE_JSON, report)
    _render_coverage_md(report)
    return report


def render_markdown(agent: str) -> None:
    checks = load_checks(agent)
    lines = [
        f"# {agent} - Security Playbook",
        "",
        f"Operational baseline, `{len(checks)}` owned checks. Built at {kb.now_iso()}.",
        "",
        "Loop: inspect surface -> match functionality to trigger_conditions -> activate",
        "checks -> execute checks -> record completed/skipped/blocked (with reasons) ->",
        "record candidate findings -> validate -> confirm to Manager.",
        "",
        "RAG note: this playbook is the baseline. For deeper detail (PoCs, case studies,",
        "methodology, tech variations, false-positive examples) retrieve from the Knowledge",
        "Base with `assess.py kb-route --agent <name>` / `kb-search`. Evidence about the live",
        "target always comes from Caido traffic, never from the KB.",
        "",
        "## Checks",
        "",
    ]
    for i, c in enumerate(checks, 1):
        lines.append(f"### {i}. {c['id']} - {c['name']}  [{c['category']}]")
        lines.append("")
        for label, field in [
            ("Trigger conditions", "trigger_conditions"),
            ("Objectives", "objectives"),
            ("Tests", "tests"),
            ("Variations", "variations"),
            ("Evidence", "evidence"),
            ("Validation", "validation"),
            ("Impact indicators", "impact_indicators"),
        ]:
            values = c.get(field)
            if not values:
                continue
            lines.append(f"**{label}:**")
            for v in values:
                lines.append(f"- {v}")
            lines.append("")
        refs = c.get("references") or []
        if refs:
            lines.append(f"**References:** {', '.join(refs)}")
            lines.append("")
        kb_links = c.get("kb_items") or []
        methodologies = c.get("methodology_ids") or []
        scenarios = c.get("scenario_ids") or []
        checklists = c.get("checklist_sources") or []
        if c.get("vuln_key"):
            lines.append(f"**Vulnerability key:** `{c['vuln_key']}`")
        if checklists:
            lines.append(f"**Imported checklists:** {', '.join(sorted(set(checklists)))}")
        if kb_links:
            links = ", ".join(f"`{k}`" for k in kb_links[:6])
            lines.append(f"**KB items:** {links}")
        if scenarios:
            lines.append(f"**Scenarios:** {', '.join(f'`{s}`' for s in scenarios[:6])}")
        if methodologies:
            lines.append(f"**Methodologies:** {', '.join(f'`{m}`' for m in methodologies[:6])}")
        lines.append("")
    (pc.PLAYBOOKS_DIR / agent / "PLAYBOOK.md").write_text("\n".join(lines), encoding="utf-8")


def _render_coverage_md(report: dict) -> None:
    lines = ["# Playbook Coverage Report", "", f"Generated: {report['generated_at']}", ""]
    lines.append("| Agent | Checks | Applicable | Completed | Skipped | Blocked | Pending | % |")
    lines.append("|---|---|---|---|---|---|---|---|")
    for agent, info in report["agents"].items():
        cov = info["coverage"]
        lines.append(f"| {agent} | {info['check_count']} | {cov['applicable']} | {cov['completed']} | {cov['skipped']} | {cov['blocked']} | {cov['pending']} | {cov['pct']} |")
    lines.append("")
    lines.append("## KB linkage")
    lines.append("")
    lines.append("| Agent | Checks with KB links | Linked findings (confirmed / FP) |")
    lines.append("|---|---|---|")
    for agent, info in report["agents"].items():
        lf = info["linked_findings"]
        lines.append(f"| {agent} | {info['kb_linked_checks']} | {lf['confirmed']} / {lf['false_positive']} |")
    lines.append("")
    lines.append("## Coverage gaps")
    lines.append("")
    if report["unmapped_checklists"]:
        for g in report["unmapped_checklists"]:
            lines.append(f"- `{g['item_id']}` {g['title']} (source `{g['source']}`, {g.get('vulnerability') or g.get('category') or 'no class'})")
    else:
        lines.append("- No imported checklist items are unmapped to a core check.")
    lines.append("")
    lines.append("## Notes")
    lines.append("")
    lines.append("- applicable = all `is_core` checks; pending = applicable - (completed+skipped+blocked).")
    lines.append("- skipped/blocked must carry a concrete reason in `playbooks/state/<agent>.json`.")
    lines.append("- Completeness is declared only when pending = 0 for every agent and the validation backlog is empty.")
    (pc.COVERAGE_MD).write_text("\n".join(lines), encoding="utf-8")


def validate_playbooks() -> list[str]:
    errors = list(pc.validate_core())
    for agent in pc.PLAYBOOKS:
        checks_path = pc.PLAYBOOKS_DIR / agent / "checks.json"
        if not checks_path.exists():
            errors.append(f"playbook not built for agent {agent} (run 'assess.py playbook-build')")
            continue
        checks = kb.read_json(checks_path).get("checks", [])
        ids = [c.get("id") for c in checks]
        if len(ids) != len(set(ids)):
            errors.append(f"{agent}: duplicate check ids in built playbook")
        for c in checks:
            for field in ("id", "name", "category", "agent", "trigger_conditions", "tests", "evidence", "validation"):
                if field not in c:
                    errors.append(f"{agent}/{c.get('id', '?')}: missing field {field}")
        state = load_state(agent)
        for cid, rec in (state.get("records") or {}).items():
            if cid not in ids:
                errors.append(f"{agent}: state references unknown check {cid}")
            if rec.get("status") not in STATE_STATUSES:
                errors.append(f"{agent}/{cid}: invalid record status {rec.get('status')}")
            if rec.get("status") in ("skipped", "blocked") and not rec.get("note"):
                errors.append(f"{agent}/{cid}: {rec['status']} without a reason note")
    return errors