"""Authentication/identity model + Identity/Resource Graph (P01 + authz upgrade).

Authentication is NOT a single "logged in" state. Explicit states:
  unauthenticated, registered, email-verified, authenticated, mfa-enabled,
  mfa-disabled, session-expired, logged-out, account-a, account-b,
  privileged-account, low-privileged-account

The graph relates users/accounts/roles/tenants/organizations/teams/
objects/resources via ownership + permissions, so authorization boundaries
are systematically identified instead of randomly replayed:
  Account A -> resource owned by A | Account B -> resource owned by A
  Role A -> operation | Role B -> same operation

Persistence: workspace/identity-graph.json
"""

from __future__ import annotations

from common import WS, fail, now_iso, read_json, write_json

GRAPH_FILE = WS / "identity-graph.json"

AUTH_STATES = [
    "unauthenticated", "registered", "email-verified", "authenticated",
    "mfa-enabled", "mfa-disabled", "session-expired", "logged-out",
    "account-a", "account-b", "privileged-account", "low-privileged-account",
]

NODE_TYPES = ["user", "account", "role", "tenant", "organization", "team",
              "object", "resource", "operation"]
EDGE_TYPES = ["owns", "member-of", "has-role", "can-access", "denied",
              "belongs-to-tenant", "delegates-to"]


def _graph() -> dict:
    if GRAPH_FILE.exists():
        return read_json(GRAPH_FILE)
    return {"nodes": [], "edges": [], "auth_states": {}, "updated_at": now_iso()}


def _save(g: dict) -> dict:
    g["updated_at"] = now_iso()
    write_json(GRAPH_FILE, g)
    return g


def _node_key(ntype: str, name: str) -> str:
    return f"{ntype}:{name}"


def add_node(ntype: str, name: str, properties: dict | None = None,
             provenance: dict | None = None) -> dict:
    if ntype not in NODE_TYPES:
        fail(f"unknown node type '{ntype}', expected one of {NODE_TYPES}")
    g = _graph()
    key = _node_key(ntype, name)
    existing = next((n for n in g["nodes"] if n["key"] == key), None)
    now = now_iso()
    if existing:
        existing.setdefault("properties", {}).update(properties or {})
        existing["last_seen"] = now
        _save(g)
        return existing
    node = {"key": key, "type": ntype, "name": name,
            "properties": properties or {},
            "provenance": provenance or {"timestamp": now},
            "first_seen": now, "last_seen": now}
    g["nodes"].append(node)
    _save(g)
    return node


def add_edge(src_type: str, src: str, edge: str, dst_type: str, dst: str,
             provenance: dict | None = None) -> dict:
    if edge not in EDGE_TYPES:
        fail(f"unknown edge type '{edge}', expected one of {EDGE_TYPES}")
    g = _graph()
    skey, dkey = _node_key(src_type, src), _node_key(dst_type, dst)
    if not any(n["key"] == skey for n in g["nodes"]):
        fail(f"source node '{skey}' not found; add-node first")
    if not any(n["key"] == dkey for n in g["nodes"]):
        fail(f"dest node '{dkey}' not found; add-node first")
    now = now_iso()
    for e in g["edges"]:
        if e["src"] == skey and e["edge"] == edge and e["dst"] == dkey:
            e["last_seen"] = now
            _save(g)
            return e
    rec = {"src": skey, "edge": edge, "dst": dkey,
           "provenance": provenance or {"timestamp": now},
           "tested": False, "first_seen": now, "last_seen": now}
    g["edges"].append(rec)
    _save(g)
    return rec


def set_auth_state(account: str, state: str, evidence: str = "") -> dict:
    if state not in AUTH_STATES:
        fail(f"unknown auth state '{state}', expected one of {AUTH_STATES}")
    g = _graph()
    g.setdefault("auth_states", {})[account] = {
        "state": state, "evidence": evidence, "updated_at": now_iso()}
    _save(g)
    return g["auth_states"][account]


def mark_edge_tested(src_type: str, src: str, edge: str, dst_type: str, dst: str,
                     result: str = "tested") -> dict:
    g = _graph()
    skey, dkey = _node_key(src_type, src), _node_key(dst_type, dst)
    for e in g["edges"]:
        if e["src"] == skey and e["edge"] == edge and e["dst"] == dkey:
            e["tested"] = True
            e["test_result"] = result
            e["last_seen"] = now_iso()
            _save(g)
            return e
    fail(f"edge {skey} -[{edge}]-> {dkey} not found")


def boundaries() -> list[dict]:
    """Untested authorization boundaries: cross-account / cross-role edges.

    Systematically derives Account-B -> resource-owned-by-A and
    Role-B -> same-operation pairs from ownership + access edges."""
    g = _graph()
    out = []
    for e in g.get("edges", []):
        if e.get("tested"):
            continue
        if e["edge"] in ("can-access", "owns", "has-role"):
            out.append({"src": e["src"], "edge": e["edge"], "dst": e["dst"],
                        "test": _suggest_test(e)})
    return out


def _suggest_test(edge: dict) -> str:
    if edge["edge"] == "owns":
        return (f"cross-account: replay owner operation on {edge['dst']} "
                f"from a non-owner identity; expect denial")
    if edge["edge"] == "can-access":
        return (f"boundary: replay {edge['dst']} from lower-privileged role "
                f"and unauthenticated state; compare baseline vs modified")
    return f"role: exercise {edge['dst']} as each role holding {edge['src']}"


def stats() -> dict:
    g = _graph()
    by_type: dict[str, int] = {}
    for n in g.get("nodes", []):
        by_type[n["type"]] = by_type.get(n["type"], 0) + 1
    tested = sum(1 for e in g.get("edges", []) if e.get("tested"))
    return {"nodes": len(g.get("nodes", [])), "by_type": by_type,
            "edges": len(g.get("edges", [])), "edges_tested": tested,
            "edges_untested": len(g.get("edges", [])) - tested,
            "accounts": g.get("auth_states", {})}
