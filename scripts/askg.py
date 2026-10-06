"""Attack Surface Knowledge Graph (ASKG) — persistent security model.

Nodes (endpoint/feature/actor/...) + typed relationships with provenance,
confidence, and lifecycle state. Target Intelligence is the primary
producer; every agent may add observed facts. The Universal Abuse Engine
consumes endpoint context from here; replan consumes untested/stale edges;
accountability consumes expansion deltas.

Conventions (follow existing architecture):
- JSON persistence, stdlib only, same read_json/write_json/fail helpers.
- Graph file: workspace/attack-surface-graph.json (nodes dict + edges list).
- Node ids are deterministic: "<type>:<slug>" so re-seeding is idempotent.
- Status ladder (merge keeps highest trust, never auto-upgrades to
  confirmed): hypothesized < inferred < observed < confirmed. Rejected is
  explicit only. Staleness is separate liveness, never deletion.
- No traffic, no side effects beyond workspace JSON writes.
"""

from __future__ import annotations

import re

from common import WS, fail, now_iso, read_json, write_json

GRAPH_PATH = WS / "attack-surface-graph.json"
GRAPH_VERSION = 1

NODE_TYPES = {
    "endpoint", "feature", "interface", "actor", "identity", "role",
    "permission", "tenant", "organization", "workspace", "object",
    "object_type", "state", "workflow", "parameter", "header", "cookie",
    "token", "scope", "security_control", "trust_boundary", "technology",
    "api_version", "integration", "webhook", "callback", "file", "url",
    "capability", "finding", "vulnerability", "asset",
}

REL_TYPES = {
    "exposes", "accepts", "references", "belongs_to", "owned_by",
    "controlled_by", "authorized_by", "requires_role", "requires_permission",
    "requires_scope", "operates_on", "changes", "transitions_to", "reads",
    "writes", "deletes", "creates", "exports", "imports", "calls",
    "redirects_to", "fetches", "triggers", "implements", "uses",
    "protected_by", "crosses", "trusts", "produces", "enables",
    "escalates", "chains_to", "validated_by", "duplicates", "variant_of",
    "flows_to", "transformed_by", "reaches", "establishes", "creates_session",
    "grants", "accesses", "requests", "exposed_by", "enforced_by",
    "reachable_by", "version",
}

PROV_AGENTS = {
    "recon", "target-intel", "auth", "authz", "web", "api",
    "business-logic", "client-side", "validator", "validator-review",
    "reporter", "manager",
}
PROV_SOURCES = {
    "browser", "burp", "MCP", "manual observation", "source code",
    "JavaScript", "OpenAPI", "GraphQL schema", "documentation",
    "runtime response", "attack-surface", "target-intel", "recon",
}

NODE_STATUS = ["hypothesized", "inferred", "observed", "confirmed", "rejected", "stale"]
_STATUS_RANK = {"hypothesized": 0, "inferred": 1, "observed": 2, "confirmed": 3}
LIVENESS = ["active", "stale", "revalidated", "invalidated"]

COVERAGE = [
    "not_tested", "tested_negative", "tested_blocked", "needs_validation",
    "potential", "confirmed", "duplicate", "out_of_scope",
]

EDGE_OWNER = {
    "requires_role": "authz", "requires_permission": "authz",
    "requires_scope": "authz", "owned_by": "authz", "belongs_to": "authz",
    "authorized_by": "authz", "controlled_by": "authz",
    "transitions_to": "business-logic", "changes": "business-logic",
    "accepts": "web", "fetches": "web", "redirects_to": "web",
    "flows_to": "client-side", "reaches": "client-side",
    "transformed_by": "client-side",
}


def _slug(text: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", str(text).lower()).strip("-")
    return slug[:120] or "unnamed"


def nid(ntype: str, key: str) -> str:
    if ntype not in NODE_TYPES:
        fail(f"unknown node type '{ntype}'; valid: {sorted(NODE_TYPES)}")
    return f"{ntype}:{_slug(key)}"


def _now() -> str:
    return now_iso()


def blank_graph() -> dict:
    return {"version": GRAPH_VERSION, "updated_at": _now(), "nodes": {}, "edges": []}


def load_graph() -> dict:
    if not GRAPH_PATH.exists():
        return blank_graph()
    g = read_json(GRAPH_PATH)
    g.setdefault("nodes", {})
    g.setdefault("edges", [])
    return g


def save_graph(graph: dict) -> dict:
    graph["updated_at"] = _now()
    graph.setdefault("version", GRAPH_VERSION)
    write_json(GRAPH_PATH, graph)
    return graph


def check_provenance(prov: dict) -> dict:
    p = {
        "agent": prov.get("agent", ""),
        "task": prov.get("task", ""),
        "timestamp": prov.get("timestamp", "") or _now(),
        "source": prov.get("source", ""),
        "evidence_ref": prov.get("evidence_ref", ""),
        "confidence": prov.get("confidence", 0.5),
        "status": prov.get("status", "observed"),
    }
    if p["agent"] and p["agent"] not in PROV_AGENTS:
        fail(f"unknown provenance agent '{p['agent']}'; valid: {sorted(PROV_AGENTS)}")
    if p["source"] and p["source"] not in PROV_SOURCES:
        fail(f"unknown provenance source '{p['source']}'; valid: {sorted(PROV_SOURCES)}")
    if p["status"] not in NODE_STATUS:
        fail(f"unknown provenance status '{p['status']}'; valid: {NODE_STATUS}")
    try:
        p["confidence"] = max(0.0, min(1.0, float(p["confidence"])))
    except (TypeError, ValueError):
        fail(f"confidence must be numeric, got {prov.get('confidence')!r}")
    if p["status"] == "confirmed" and not p["evidence_ref"]:
        fail("status confirmed requires an evidence_ref; record as observed instead")
    return p


def _merge_status(current: str, incoming: str) -> str:
    if current == "rejected" or incoming == "rejected":
        return "rejected"
    if current == "confirmed" or incoming == "confirmed":
        return "confirmed"
    cur = _STATUS_RANK.get(current, 0)
    new = _STATUS_RANK.get(incoming, 0)
    inv = {v: k for k, v in _STATUS_RANK.items()}
    return inv[max(cur, new)]


def upsert_node(ntype: str, key: str, properties: dict | None = None,
                provenance: dict | None = None) -> dict:
    graph = load_graph()
    node_id = nid(ntype, key)
    prov = check_provenance(provenance or {})
    node = graph["nodes"].get(node_id)
    if node is None:
        node = {"id": node_id, "type": ntype, "key": key,
                "properties": {}, "provenance": [],
                "status": "hypothesized", "liveness": "active",
                "first_seen": _now(), "updated_at": _now()}
        graph["nodes"][node_id] = node
    node["properties"].update(properties or {})
    node["provenance"].append(prov)
    node["status"] = _merge_status(node.get("status", "hypothesized"), prov["status"])
    if node.get("liveness") in (None, "", "stale") and prov["status"] in ("observed", "confirmed"):
        node["liveness"] = "active"
    node["updated_at"] = _now()
    save_graph(graph)
    return node


def get_node(node_id: str) -> dict | None:
    return load_graph()["nodes"].get(node_id)


def check_rel(rel: str) -> str:
    rel = str(rel).strip().lower().replace(" ", "_")
    if not re.fullmatch(r"[a-z][a-z0-9_]*", rel):
        fail(f"invalid relationship name '{rel}'; use snake_case")
    return rel


def add_edge(src: str, rel: str, dst: str, provenance: dict | None = None,
             confidence: float = 0.5, status: str = "hypothesized",
             evidence_required: bool = True) -> dict:
    rel = check_rel(rel)
    if status not in NODE_STATUS:
        fail(f"unknown edge status '{status}'; valid: {NODE_STATUS}")
    graph = load_graph()
    if src not in graph["nodes"]:
        fail(f"edge source node missing: {src}")
    if dst not in graph["nodes"]:
        fail(f"edge target node missing: {dst}")
    prov = check_provenance((provenance or {}) | {"status": status, "confidence": confidence})
    for e in graph["edges"]:
        if e["src"] == src and e["rel"] == rel and e["dst"] == dst:
            e["provenance"].append(prov)
            e["status"] = _merge_status(e.get("status", "hypothesized"), status)
            try:
                e["confidence"] = max(float(e.get("confidence", 0.0)), prov["confidence"])
            except (TypeError, ValueError):
                pass
            e["updated_at"] = _now()
            save_graph(graph)
            return e
    edge = {"src": src, "rel": rel, "dst": dst, "status": status,
            "custom_rel": rel not in REL_TYPES,
            "confidence": prov["confidence"],
            "evidence_required": bool(evidence_required),
            "evidence_refs": [prov["evidence_ref"]] if prov["evidence_ref"] else [],
            "coverage": "not_tested", "liveness": "active",
            "provenance": [prov], "created_at": _now(), "updated_at": _now()}
    graph["edges"].append(edge)
    save_graph(graph)
    return edge


def neighbors(node_id: str, rel: str | None = None, direction: str = "both") -> list[dict]:
    graph = load_graph()
    out = []
    for e in graph["edges"]:
        if rel is not None and e["rel"] != rel:
            continue
        if direction in ("out", "both") and e["src"] == node_id:
            out.append({**e, "_neighbor": e["dst"], "_direction": "out"})
        if direction in ("in", "both") and e["dst"] == node_id:
            out.append({**e, "_neighbor": e["src"], "_direction": "in"})
    return out


def query_nodes(ntype: str | None = None, filters: dict | None = None,
                limit: int = 50) -> list[dict]:
    graph = load_graph()
    filters = filters or {}
    out = []
    for node in graph["nodes"].values():
        if ntype is not None and node["type"] != ntype:
            continue
        ok = True
        for k, v in filters.items():
            prop = node["properties"].get(k, node.get(k, ""))
            if isinstance(v, list):
                if prop not in v:
                    ok = False
                    break
            elif str(prop).lower() != str(v).lower():
                ok = False
                break
        if ok:
            out.append(node)
        if len(out) >= limit:
            break
    return out

def _prov(agent: str, source: str, task: str = "", evidence_ref: str = "",
          confidence: float = 0.6, status: str = "observed") -> dict:
    return {"agent": agent, "task": task, "source": source,
            "evidence_ref": evidence_ref, "confidence": confidence, "status": status}


def seed_from_attack_surface(task: str = "") -> dict:
    """Build endpoint/parameter/technology/interface nodes from
    workspace/attack-surface.json. Idempotent; safe to re-run."""
    from common import WS
    path = WS / "attack-surface.json"
    if not path.exists():
        fail("workspace/attack-surface.json not found")
    surface = read_json(path)
    prov = _prov("recon", "attack-surface", task=task)
    added = {"nodes": 0, "edges": 0}
    graph = load_graph()
    n0, e0 = len(graph["nodes"]), len(graph["edges"])
    for ep in surface.get("endpoints", []) or []:
        method = ep.get("method", "GET")
        url = ep.get("url", "")
        if not url:
            continue
        ep_id = upsert_node("endpoint", f"{method} {url}",
                            {"method": method, "url": url,
                             "auth": ep.get("auth", "unknown")}, prov)["id"]
        for p in ep.get("params", []) or []:
            name = p.get("name") if isinstance(p, dict) else str(p)
            if not name:
                continue
            kind = (p.get("location", "parameter") if isinstance(p, dict) else "parameter")
            ntype = "parameter" if kind not in ("header", "cookie") else kind
            pid = upsert_node(ntype, f"{method} {url} {name}",
                              {"name": name, "location": kind,
                               "endpoint": ep_id}, prov)["id"]
            add_edge(ep_id, "accepts", pid, prov, status="observed")
        tech = ep.get("tech") or ep.get("technology", "")
        if tech:
            tid = upsert_node("technology", str(tech), {}, prov)["id"]
            add_edge(ep_id, "implements", tid, prov, status="inferred")
    for route in (surface.get("api", {}) or {}).get("routes", []) or []:
        if isinstance(route, dict):
            m, u = route.get("method", "GET"), route.get("url", "")
        else:
            parts = str(route).split(" ", 1)
            m, u = (parts + [""])[:2] if len(parts) > 1 else ("GET", parts[0])
        if not u:
            continue
        ep_id = upsert_node("endpoint", f"{m} {u}",
                            {"method": m, "url": u, "via": "api.routes"}, prov)["id"]
        upsert_node("interface", "rest-api", {"kind": "REST"}, prov)
        add_edge(ep_id, "implements", nid("interface", "rest-api"), prov, status="inferred")
    for gql in (surface.get("api", {}) or {}).get("graphql", []) or []:
        u = gql.get("url") if isinstance(gql, dict) else str(gql)
        if not u:
            continue
        ep_id = upsert_node("endpoint", f"POST {u}",
                            {"method": "POST", "url": u, "via": "graphql"}, prov)["id"]
        upsert_node("interface", "graphql", {"kind": "GraphQL"}, prov)
        add_edge(ep_id, "implements", nid("interface", "graphql"), prov, status="inferred")
    graph = load_graph()
    added["nodes"] = len(graph["nodes"]) - n0
    added["edges"] = len(graph["edges"]) - e0
    return added


def seed_from_target_intel(task: str = "") -> dict:
    """Build role/tenant/object/state/workflow/technology nodes from
    workspace/target-intel.json when present. Defensive: every field optional."""
    from common import WS
    path = WS / "target-intel.json"
    if not path.exists():
        return {"nodes": 0, "edges": 0, "skipped": "no target-intel.json"}
    intel = read_json(path)
    prov = _prov("target-intel", "target-intel", task=task)
    graph = load_graph()
    n0, e0 = len(graph["nodes"]), len(graph["edges"])
    for role in intel.get("roles", []) or []:
        name = role.get("name") if isinstance(role, dict) else str(role)
        if name:
            upsert_node("role", name, {"source": "target-intel"}, prov)
    for tenant in intel.get("tenants", []) or []:
        name = tenant.get("name") if isinstance(tenant, dict) else str(tenant)
        if name:
            upsert_node("tenant", name, {"source": "target-intel"}, prov)
    for obj in intel.get("objects", []) or []:
        name = obj.get("name") if isinstance(obj, dict) else str(obj)
        if not name:
            continue
        oid = upsert_node("object", name,
                          {"owner": (obj.get("owner") if isinstance(obj, dict) else "")}, prov)["id"]
        owner = (obj.get("owner") if isinstance(obj, dict) else "") or ""
        tenant = (obj.get("tenant") if isinstance(obj, dict) else "") or ""
        if owner:
            add_edge(oid, "owned_by", upsert_node("identity", owner, {}, prov)["id"],
                     prov, status="inferred")
        if tenant:
            add_edge(oid, "belongs_to", upsert_node("tenant", tenant, {}, prov)["id"],
                     prov, status="inferred")
    for flow in intel.get("flows", intel.get("workflows", [])) or []:
        name = flow.get("name") if isinstance(flow, dict) else str(flow)
        if not name:
            continue
        wid = upsert_node("workflow", name, {}, prov)["id"]
        states = (flow.get("states") if isinstance(flow, dict) else []) or []
        prev = None
        for st in states:
            sname = st.get("name") if isinstance(st, dict) else str(st)
            sid = upsert_node("state", f"{name}:{sname}", {"workflow": name}, prov)["id"]
            if prev is not None:
                add_edge(prev, "transitions_to", sid, prov, status="inferred")
            prev = sid
        if isinstance(flow, dict) and flow.get("endpoint"):
            try:
                add_edge(nid("endpoint", str(flow["endpoint"])), "triggers", wid,
                         prov, status="inferred")
            except SystemExit:
                pass
    for tech in intel.get("technologies", intel.get("tech_stack", [])) or []:
        name = tech.get("name") if isinstance(tech, dict) else str(tech)
        if not name:
            continue
        tid = upsert_node("technology", name, {}, prov)["id"]
        version = (tech.get("version") if isinstance(tech, dict) else "") or ""
        if version:
            vid = upsert_node("technology", f"{name} {version}",
                              {"name": name, "version": version}, prov)["id"]
            add_edge(tid, "version", vid, prov, status="observed")
    for integ in intel.get("integrations", []) or []:
        name = integ.get("name") if isinstance(integ, dict) else str(integ)
        if name:
            upsert_node("integration", name, {}, prov)
    for js in intel.get("js_findings", intel.get("javascript", [])) or []:
        ep = js.get("endpoint") if isinstance(js, dict) else None
        if ep:
            try:
                src = nid("endpoint", str(ep))
                if src in load_graph()["nodes"]:
                    for sink in (js.get("sinks") if isinstance(js, dict) else []) or []:
                        add_edge(src, "reaches",
                                 upsert_node("url", f"dom-sink:{sink}",
                                             {"sink": sink}, _prov("target-intel", "JavaScript",
                                                                  task=task))["id"],
                                 _prov("target-intel", "JavaScript", task=task),
                                 status="inferred")
            except SystemExit:
                pass
    graph = load_graph()
    return {"nodes": len(graph["nodes"]) - n0, "edges": len(graph["edges"]) - e0}


def endpoint_context(endpoint_id: str, depth: int = 2) -> dict:
    """Neighborhood of an endpoint grouped for the abuse engine:
    actors, roles, permissions, tenants, objects, states, workflows,
    controls, boundaries, interfaces, capabilities, findings."""
    graph = load_graph()
    if endpoint_id not in graph["nodes"]:
        fail(f"unknown endpoint node: {endpoint_id}")
    groups: dict[str, list[dict]] = {}
    seen = {endpoint_id}
    frontier = [endpoint_id]
    for _ in range(max(1, depth)):
        nxt = []
        for node_id in frontier:
            for e in neighbors(node_id):
                nb = e["_neighbor"]
                node = graph["nodes"].get(nb)
                if node is None:
                    continue
                groups.setdefault(node["type"], [])
                if not any(x["id"] == nb for x in groups[node["type"]]):
                    groups[node["type"]].append({
                        "id": nb, "key": node.get("key", ""),
                        "rel": e["rel"], "direction": e["_direction"],
                        "status": e.get("status", ""), "coverage": e.get("coverage", ""),
                        "confidence": e.get("confidence", 0.0)})
                if nb not in seen:
                    seen.add(nb)
                    nxt.append(nb)
        frontier = nxt
    return {"endpoint": endpoint_id, "groups": groups}


def enrich_entry(entry: dict) -> dict:
    """Merge ASKG endpoint context into a universal-abuse surface entry so
    matchers fire on related roles/tenants/states/sources/sinks. Pure merge:
    never invents dimensions the graph does not contain."""
    out = dict(entry)
    ref = entry.get("graph_endpoint") or entry.get("path") or entry.get("url") or ""
    if not ref:
        return out
    graph = load_graph()
    ep_id = None
    for node_id, node in graph["nodes"].items():
        if node["type"] != "endpoint":
            continue
        if ref == node_id or ref in (node.get("key", ""), node["properties"].get("url", ""),
                                     node["properties"].get("path", "")):
            ep_id = node_id
            break
    if ep_id is None:
        return out
    ctx = endpoint_context(ep_id, depth=2)["groups"]
    out["graph_endpoint"] = ep_id
    for n in ctx.get("role", []):
        out.setdefault("roles", [])
        if n["key"] not in out["roles"]:
            out["roles"].append(n["key"])
    for n in ctx.get("tenant", []) + ctx.get("organization", []) + ctx.get("workspace", []):
        out.setdefault("tenant_markers", [])
        if n["key"] not in out["tenant_markers"]:
            out["tenant_markers"].append(n["key"])
    for n in ctx.get("state", []):
        out.setdefault("states", [])
        if n["key"] not in out["states"]:
            out["states"].append(n["key"])
    for n in ctx.get("url", []):
        props = (get_node(n["id"]) or {}).get("properties", {})
        if props.get("sink"):
            out.setdefault("sinks", [])
            if props["sink"] not in out["sinks"]:
                out["sinks"].append(props["sink"])
    for n in ctx.get("parameter", []) + ctx.get("header", []) + ctx.get("cookie", []):
        props = (get_node(n["id"]) or {}).get("properties", {})
        nm = props.get("name", "")
        if nm:
            out.setdefault("params", [])
            if nm not in out["params"]:
                out["params"].append(nm)
    out["graph_interfaces"] = sorted({n["key"] for n in ctx.get("interface", [])})
    out["graph_boundaries"] = sorted({n["key"] for n in ctx.get("trust_boundary", [])})
    out["graph_capabilities"] = sorted({n["key"] for n in ctx.get("capability", [])})
    return out

def set_coverage(src: str, rel: str, dst: str, status: str, evidence_ref: str = "") -> dict:
    if status not in COVERAGE:
        fail(f"unknown coverage status '{status}'; valid: {COVERAGE}")
    graph = load_graph()
    for e in graph["edges"]:
        if e["src"] == src and e["rel"] == rel and e["dst"] == dst:
            e["coverage"] = status
            if evidence_ref and evidence_ref not in e.get("evidence_refs", []):
                e.setdefault("evidence_refs", []).append(evidence_ref)
            e["updated_at"] = _now()
            save_graph(graph)
            return e
    fail(f"edge not found: {src} -[{rel}]-> {dst}")


def mark_stale_node(node_id: str, reason: str, agent: str = "target-intel",
                    task: str = "") -> dict:
    graph = load_graph()
    node = graph["nodes"].get(node_id)
    if node is None:
        fail(f"unknown node: {node_id}")
    node["liveness"] = "stale"
    node.setdefault("stale_reasons", []).append({"reason": reason, "at": _now()})
    node["provenance"].append(check_provenance(
        {"agent": agent, "task": task, "source": "target-intel",
         "status": "observed", "confidence": 0.7,
         "evidence_ref": f"stale: {reason}"}))
    node["updated_at"] = _now()
    for e in graph["edges"]:
        if e["src"] == node_id or e["dst"] == node_id:
            e["liveness"] = "stale"
            e["updated_at"] = _now()
    save_graph(graph)
    return node


def mark_stale_edge(src: str, rel: str, dst: str, reason: str) -> dict:
    graph = load_graph()
    for e in graph["edges"]:
        if e["src"] == src and e["rel"] == rel and e["dst"] == dst:
            e["liveness"] = "stale"
            e.setdefault("stale_reasons", []).append({"reason": reason, "at": _now()})
            e["updated_at"] = _now()
            save_graph(graph)
            return e
    fail(f"edge not found: {src} -[{rel}]-> {dst}")


def revalidate(target: str, agent: str = "target-intel", task: str = "",
               evidence_ref: str = "") -> dict:
    graph = load_graph()
    node = graph["nodes"].get(target)
    if node is not None:
        node["liveness"] = "revalidated"
        node["provenance"].append(check_provenance(
            {"agent": agent, "task": task, "source": "runtime response",
             "status": "observed" if evidence_ref else "inferred",
             "evidence_ref": evidence_ref}))
        node["updated_at"] = _now()
        save_graph(graph)
        return node
    for e in graph["edges"]:
        if f"{e['src']} {e['rel']} {e['dst']}" == target:
            e["liveness"] = "revalidated"
            e["updated_at"] = _now()
            save_graph(graph)
            return e
    fail(f"nothing to revalidate: {target}")


def untested_boundaries(limit: int = 50) -> list[dict]:
    graph = load_graph()
    out = []
    for e in graph["edges"]:
        if (e.get("coverage") == "not_tested" and e.get("liveness") == "active"
                and e.get("status") in ("observed", "inferred", "hypothesized", "confirmed")):
            out.append(e)
        if len(out) >= limit:
            break
    return out


def stale_items(limit: int = 50) -> list[dict]:
    graph = load_graph()
    out = []
    for node in graph["nodes"].values():
        if node.get("liveness") == "stale":
            out.append({"kind": "node", **{k: node.get(k) for k in ("id", "type", "key", "status")}})
            if len(out) >= limit:
                return out
    for e in graph["edges"]:
        if e.get("liveness") == "stale":
            out.append({"kind": "edge", "src": e["src"], "rel": e["rel"], "dst": e["dst"],
                        "status": e.get("status"), "coverage": e.get("coverage")})
            if len(out) >= limit:
                break
    return out


def escalation_candidates(limit: int = 50) -> list[dict]:
    graph = load_graph()
    caps = [n for n in graph["nodes"].values() if n["type"] == "capability"]
    out = []
    for c in caps:
        esc = [e for e in neighbors(c["id"], direction="out") if e["rel"] in ("escalates", "enables")]
        out.append({"capability": c["id"], "key": c.get("key", ""),
                    "escalation_edges": len(esc),
                    "needs_analysis": not any(x.get("status") == "confirmed" for x in esc)})
        if len(out) >= limit:
            break
    return out


def alternate_interfaces(object_key: str = "", capability_key: str = "") -> list[dict]:
    graph = load_graph()
    endpoints: dict[str, list[str]] = {}
    if object_key:
        targets = [object_key] if object_key in graph["nodes"] else [
            n["id"] for n in graph["nodes"].values()
            if n["type"] == "object" and object_key.lower() in n.get("key", "").lower()]
        for t in targets:
            for e in neighbors(t, direction="in"):
                if e["rel"] in ("operates_on", "reads", "writes", "changes", "creates", "deletes", "exports"):
                    endpoints.setdefault(t, []).append(e["src"])
    if capability_key:
        targets = [capability_key] if capability_key in graph["nodes"] else [
            n["id"] for n in graph["nodes"].values()
            if n["type"] == "capability" and capability_key.lower() in n.get("key", "").lower()]
        for t in targets:
            for e in neighbors(t, direction="in"):
                if e["rel"] in ("produces", "enables", "exposes"):
                    endpoints.setdefault(t, []).append(e["src"])
    return [{"target": t, "interfaces": sorted(set(v)), "count": len(set(v))} for t, v in endpoints.items()]


def chains_to_asset(asset_key: str, limit: int = 20) -> list[dict]:
    graph = load_graph()
    assets = [n["id"] for n in graph["nodes"].values()
              if n["type"] in ("asset", "object", "file")
              and asset_key.lower() in n.get("key", "").lower()]
    out = []
    for a in assets:
        for e in neighbors(a, direction="in"):
            if e["rel"] in ("chains_to", "reaches", "escalates", "enables", "writes", "reads",
                            "operates_on", "changes", "creates", "deletes", "exports"):
                edge = {k: e[k] for k in ("src", "rel", "dst", "status", "coverage") if k in e}
                edge["asset"] = a
                out.append(edge)
                if len(out) >= limit:
                    return out
    return out


def findings_for_object(object_key: str, limit: int = 20) -> list[dict]:
    graph = load_graph()
    out = []
    for n in graph["nodes"].values():
        if n["type"] not in ("finding", "vulnerability"):
            continue
        linked = any(e["_neighbor"] == object_key or object_key.lower() in (e["_neighbor"].split(":", 1)[-1])
                     for e in neighbors(n["id"]))
        if linked:
            out.append(n)
            if len(out) >= limit:
                break
    return out


def impact_subgraph(node_id: str, depth: int = 2, limit: int = 100) -> dict:
    graph = load_graph()
    if node_id not in graph["nodes"]:
        fail(f"unknown node: {node_id}")
    seen_nodes = {node_id}
    edges = []
    frontier = [node_id]
    for _ in range(max(1, depth)):
        nxt = []
        for nid_ in frontier:
            for e in neighbors(nid_):
                if len(edges) >= limit:
                    break
                edges.append({k: e[k] for k in
                              ("src", "rel", "dst", "status", "coverage", "confidence", "liveness")
                              if k in e})
                if e["_neighbor"] not in seen_nodes:
                    seen_nodes.add(e["_neighbor"])
                    nxt.append(e["_neighbor"])
        frontier = nxt
    return {"root": node_id,
            "nodes": [graph["nodes"][i] for i in seen_nodes if i in graph["nodes"]],
            "edges": edges}


def render_text(node_id: str, depth: int = 1, limit: int = 30) -> str:
    graph = load_graph()
    if node_id not in graph["nodes"]:
        fail(f"unknown node: {node_id}")
    lines = []
    shown = 0

    def label(nid_: str) -> str:
        n = graph["nodes"].get(nid_, {})
        return f"{n.get('type', '?')}:{n.get('key', nid_)[:60]}"

    def walk(nid_: str, d: int, prefix: str, seen: set) -> None:
        nonlocal shown
        if d < 0 or shown >= limit or nid_ in seen:
            return
        seen.add(nid_)
        edges = neighbors(nid_, direction="out")[:8]
        for i, e in enumerate(edges):
            if shown >= limit:
                return
            last = i == len(edges) - 1
            branch = "└─ " if last else "├─ "
            lines.append(f"{prefix}{branch}{e['rel']} → {label(e['_neighbor'])} "
                         f"[{e.get('status', '')}/{e.get('coverage', '')}]")
            shown += 1
            walk(e["_neighbor"], d - 1, prefix + ("   " if last else "│  "), seen)

    lines.append(label(node_id))
    walk(node_id, depth, "", set())
    return "\n".join(lines)


def reconcile_task(task_id: str) -> dict:
    """Graph → accountability: nodes whose provenance names this task but
    whose refs are absent from the task manifest items become suggested
    additions (Manager runs task-add-items; the graph never writes tasks)."""
    from task_queue import get_task
    task = get_task(task_id)
    if task is None:
        fail(f"task {task_id} not found")
    manifest = task.get("manifest", {}) or {}
    have = set()
    for item in (task.get("items", []) or []) + (manifest.get("items", []) or []):
        ref = item.get("ref", "")
        have.add(ref)
        m = re.search(r"(endpoint:[a-z0-9-]+)", ref)
        if m:
            have.add(m.group(1))
    graph = load_graph()
    suggestions = []
    for node in graph["nodes"].values():
        for p in node.get("provenance", []):
            if p.get("task") != task_id:
                continue
            if node["id"] in have or node.get("key", "") in have:
                continue
            suggestions.append({"node_id": node["id"], "type": node["type"],
                                "ref": f"{node['id']}",
                                "suggested_item": {"kind": node["type"], "ref": node["id"]},
                                "reason": f"graph node from task {task_id} not in manifest"})
            break
    return {"task_id": task_id, "suggestions": suggestions,
            "manifest_items": len((task.get("items", []) or []) + (manifest.get("items", []) or []))}


def validate_graph() -> list[str]:
    errors = []
    if not GRAPH_PATH.exists():
        return errors
    try:
        graph = read_json(GRAPH_PATH)
    except Exception as e:
        return [f"attack-surface-graph.json: invalid JSON ({e})"]
    if not isinstance(graph, dict):
        return ["attack-surface-graph.json: top-level JSON is not an object"]
    nodes = graph.get("nodes", {})
    edges = graph.get("edges", [])
    if not isinstance(nodes, dict):
        errors.append("attack-surface-graph.json: nodes is not an object")
        nodes = {}
    if not isinstance(edges, list):
        errors.append("attack-surface-graph.json: edges is not a list")
        edges = []
    for node_id, node in nodes.items():
        if not isinstance(node, dict):
            errors.append(f"graph node {node_id}: not an object")
            continue
        if node.get("type") not in NODE_TYPES:
            errors.append(f"graph node {node_id}: unknown type {node.get('type')}")
        if node.get("status") not in NODE_STATUS + ["", None]:
            errors.append(f"graph node {node_id}: invalid status {node.get('status')}")
        if node.get("liveness", "active") not in LIVENESS:
            errors.append(f"graph node {node_id}: invalid liveness {node.get('liveness')}")
    seen_edges = set()
    for e in edges:
        if not isinstance(e, dict):
            errors.append("graph edge: not an object")
            continue
        key = (e.get("src"), e.get("rel"), e.get("dst"))
        if key in seen_edges:
            errors.append(f"graph edge {key}: duplicate")
        seen_edges.add(key)
        if e.get("src") not in nodes:
            errors.append(f"graph edge {key}: dangling source")
        if e.get("dst") not in nodes:
            errors.append(f"graph edge {key}: dangling target")
        if e.get("status") not in NODE_STATUS + ["", None]:
            errors.append(f"graph edge {key}: invalid status {e.get('status')}")
        if e.get("coverage", "not_tested") not in COVERAGE:
            errors.append(f"graph edge {key}: invalid coverage {e.get('coverage')}")
    return errors


def graph_stats() -> dict:
    graph = load_graph()
    by_type: dict[str, int] = {}
    for n in graph["nodes"].values():
        by_type[n["type"]] = by_type.get(n["type"], 0) + 1
    by_status: dict[str, int] = {}
    untested = 0
    stale = 0
    for e in graph["edges"]:
        by_status[e.get("status", "?")] = by_status.get(e.get("status", "?"), 0) + 1
        if e.get("coverage") == "not_tested":
            untested += 1
        if e.get("liveness") == "stale":
            stale += 1
    return {"nodes": len(graph["nodes"]), "edges": len(graph["edges"]),
            "by_type": by_type, "edge_status": by_status,
            "untested_edges": untested, "stale_edges": stale,
            "updated_at": graph.get("updated_at", "")}

