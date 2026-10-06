"""ASKG tests (§34). In-process, ASSESS_ROOT=TMP temp workspace, stdlib only.

Covers: node/edge creation, provenance, confidence, observed-vs-inferred,
stale/revalidate, reconciliation, endpoint→object, object→tenant,
role→permission, workflow→state, security-control, trust-boundary,
alternate paths, capability/escalation/chain integration, dedup integration,
TI integration, JS integration, CVE reachability, dynamic task expansion,
accountability integration, replan integration, graph-driven hypotheses
(relevant emitted, irrelevant suppressed), and CLI wiring.

Run: python3 scripts/test_askg.py
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TMP = tempfile.mkdtemp(prefix="askg-test-")
os.environ["ASSESS_ROOT"] = TMP
sys.path.insert(0, os.path.join(REPO, "scripts"))

import askg
import accountability as A
import task_queue as tq
import validate_workspace as vw
from common import ensure_workspace, write_json
from pathlib import Path  # noqa: E402
from findings import create_finding

ensure_workspace()
TMPWS = os.path.join(TMP, "workspace")

passed = []


def check(name, cond, detail=""):
    assert cond, f"FAIL: {name} {detail}"
    passed.append(name)
    print(f"ok: {name}", flush=True)


def expect_fail(fn, *args, **kwargs):
    try:
        fn(*args, **kwargs)
    except SystemExit as e:
        assert e.code != 0, "fail() must exit non-zero"
        return True
    raise AssertionError(f"expected failure, call succeeded: {fn.__name__}")


P = {"agent": "target-intel", "task": "TASK-001", "source": "target-intel", "confidence": 0.8}

# --- node creation: deterministic ids, idempotent --------------------------------
n1 = askg.upsert_node("endpoint", "GET /api/invoices/{id}",
                      {"method": "GET", "path": "/api/invoices/{id}"}, P)
n2 = askg.upsert_node("endpoint", "GET /api/invoices/{id}", {"extra": 1}, P)
check("node ids deterministic + idempotent", n1["id"] == n2["id"] == "endpoint:get-api-invoices-id"
      and n2["properties"]["extra"] == 1)
expect_fail(askg.upsert_node, "starship", "x", {}, P)
check("unknown node type refused", True)
expect_fail(askg.upsert_node, "endpoint", "x", {}, {**P, "agent": "hacker"})
check("unknown provenance agent refused", True)
expect_fail(askg.upsert_node, "endpoint", "x", {}, {**P, "status": "confirmed"})
check("confirmed without evidence refused", True)
expect_fail(askg.upsert_node, "endpoint", "x", {}, {**P, "confidence": "lots"})
check("non-numeric confidence refused", True)

# --- edge creation: dangling refused, merge preserves coverage --------------------
ob = askg.upsert_node("object", "Invoice", {}, P)["id"]
tn = askg.upsert_node("tenant", "acme", {}, P)["id"]
ep = n1["id"]
e1 = askg.add_edge(ep, "operates_on", ob, P, status="observed")
askg.set_coverage(ep, "operates_on", ob, "potential", "EV-1")
e2 = askg.add_edge(ep, "operates_on", ob, P, status="inferred")
check("edge re-add merges, coverage preserved",
      e2["coverage"] == "potential" and len([e for e in askg.load_graph()["edges"]
                                             if (e["src"], e["rel"], e["dst"]) == (ep, "operates_on", ob)]) == 1)
expect_fail(askg.add_edge, ep, "operates_on", "object:ghost", P)
check("dangling edge refused", True)
expect_fail(askg.add_edge, ep, "not a rel!", ob, P)
check("invalid rel name refused", True)
expect_fail(askg.set_coverage, ep, "operates_on", ob, "bogus")
check("invalid coverage refused", True)
ec = askg.add_edge(ep, "my_custom_link", ob, P)
check("custom rel allowed but flagged", ec["custom_rel"] is True)

# --- observed vs inferred: upward merge only ---------------------------------------
h = askg.upsert_node("role", "Manager", {}, {**P, "status": "hypothesized"})
check("new node starts hypothesized", h["status"] == "hypothesized")
askg.upsert_node("role", "Manager", {}, {**P, "status": "inferred"})
askg.upsert_node("role", "Manager", {}, {**P, "status": "hypothesized"})
check("status merges upward, never downward",
      askg.get_node("role:manager")["status"] == "inferred")
askg.upsert_node("role", "Manager", {}, {**P, "status": "observed"})
askg.upsert_node("role", "Manager", {}, {**P, "status": "inferred"})
check("hypothesis never becomes fact silently",
      askg.get_node("role:manager")["status"] == "observed")

# --- provenance recorded on every fact ------------------------------------------------
node = askg.get_node(ep)
check("node provenance recorded",
      any(p["agent"] == "target-intel" and p["task"] == "TASK-001" for p in node["provenance"]))
edge = next(e for e in askg.load_graph()["edges"]
            if (e["src"], e["rel"], e["dst"]) == (ep, "operates_on", ob))
check("edge provenance recorded", len(edge["provenance"]) >= 1
      and edge["provenance"][0]["source"] == "target-intel")

# --- mappings: object→tenant, role→permission, workflow→state, controls, boundaries ---
askg.add_edge(ob, "belongs_to", tn, P, status="inferred")
rl = askg.upsert_node("role", "Manager", {}, P)["id"]
pm = askg.upsert_node("permission", "invoice:approve", {}, P)["id"]
askg.add_edge(ep, "protected_by", pm, P, status="inferred")
askg.add_edge(pm, "requires_role", rl, P, status="inferred")
wid = askg.upsert_node("workflow", "invoice-approval", {}, P)["id"]
s1 = askg.upsert_node("state", "pending", {"workflow": "invoice-approval"}, P)["id"]
s2 = askg.upsert_node("state", "approved", {"workflow": "invoice-approval"}, P)["id"]
askg.add_edge(s1, "transitions_to", s2, P, status="inferred")
askg.add_edge(ep, "triggers", wid, P, status="inferred")
tb = askg.upsert_node("trust_boundary", "tenant-boundary", {}, P)["id"]
askg.add_edge(ob, "crosses", tb, P, status="hypothesized")
ctx = askg.endpoint_context(ep)["groups"]
check("endpoint context spans object/tenant/role/permission",
      "object" in ctx and "tenant" in ctx and "role" in ctx and "permission" in ctx)
check("object to tenant mapped",
      any(n["id"] == tn for n in ctx.get("tenant", [])))
check("role to permission mapped",
      any(n["id"] == rl for n in ctx.get("role", [])))
check("workflow states chained",
      any(e["rel"] == "transitions_to" for e in askg.neighbors(s1, direction="out")))

# --- alternate interfaces ---------------------------------------------------------------
ep2 = askg.upsert_node("endpoint", "POST /graphql",
                       {"method": "POST", "url": "/graphql"}, P)["id"]
askg.upsert_node("interface", "graphql", {"kind": "GraphQL"}, P)
askg.add_edge(ep2, "implements", askg.nid("interface", "graphql"), P, status="inferred")
askg.add_edge(ep2, "operates_on", ob, P, status="inferred")
alts = askg.alternate_interfaces(object_key=ob)
check("alternate interfaces share the object",
      any(ep in a["interfaces"] and ep2 in a["interfaces"] for a in alts),
      str(alts))

# --- stale + revalidate --------------------------------------------------------------------
askg.mark_stale_edge(ep, "operates_on", ob, "endpoint removed in v2")
stale = askg.stale_items()
check("stale edge listed", any(i["kind"] == "edge" and i["rel"] == "operates_on" for i in stale))
askg.revalidate(f"{ep} operates_on {ob}", evidence_ref="EV-9")
e = next(x for x in askg.load_graph()["edges"]
         if (x["src"], x["rel"], x["dst"]) == (ep, "operates_on", ob))
check("revalidated edge active", e["liveness"] == "revalidated")
askg.mark_stale_node(tn, "tenant renamed")
check("stale node flagged, history kept",
      askg.get_node(tn)["liveness"] == "stale"
      and any("renamed" in r.get("reason", "") for r in askg.get_node(tn).get("stale_reasons", [])))
expect_fail(askg.revalidate, "endpoint:nope")
check("revalidate unknown refused", True)

# --- TI seeding incl. JS + CVE reachability --------------------------------------------------
write_json(Path(TMPWS) / "attack-surface.json",
           {"assessment_id": "T", "target": "t", "scope": [], "hosts": [],
            "endpoints": [{"method": "GET", "url": "https://t/app?q=",
                           "params": [{"name": "q", "location": "query"}]}],
            "api": {}, "auth": {}, "authorization": {}, "features": {},
            "js_assets": [], "attack_surfaces": [], "source": {}})
write_json(Path(TMPWS) / "target-intel.json",
           {"roles": [{"name": "admin"}], "tenants": ["acme"],
            "objects": [{"name": "Report", "owner": "alice", "tenant": "acme"}],
            "flows": [{"name": "publish", "states": ["draft", "live"],
                       "endpoint": "GET https://t/app?q="}],
            "technologies": [{"name": "spring", "version": "5.3.30"}],
            "integrations": ["cdn"],
            "js_findings": [{"endpoint": "GET https://t/app?q=", "sinks": ["innerHTML"]}]})
s1r = askg.seed_from_attack_surface(task="TASK-002")
s2r = askg.seed_from_target_intel(task="TASK-002")
check("seeders create nodes+edges", s1r["nodes"] > 0 and s2r["nodes"] > 0, str((s1r, s2r)))
check("TI role/tenant/object seeded",
      askg.get_node("role:admin") is not None and askg.get_node("tenant:acme") is not None
      and askg.get_node("object:report") is not None)
check("object owner + tenant edges",
      any(e["rel"] == "owned_by" for e in askg.neighbors("object:report", direction="out"))
      and any(e["rel"] == "belongs_to" for e in askg.neighbors("object:report", direction="out")))
check("JS sink recorded with javascript provenance",
      any("JavaScript" in str(p.get("source")) for n in askg.query_nodes("url")
          for p in n.get("provenance", [])))
check("CVE reachability chain present",
      askg.get_node("technology:spring-5-3-30") is not None
      and any(e["rel"] == "version" for e in askg.neighbors("technology:spring", direction="out")))
before = (len(askg.load_graph()["nodes"]), len(askg.load_graph()["edges"]))
askg.seed_from_attack_surface(task="TASK-002")
askg.seed_from_target_intel(task="TASK-002")
after = (len(askg.load_graph()["nodes"]), len(askg.load_graph()["edges"]))
check("seeding is idempotent", before == after, str((before, after)))

# --- graph-driven hypotheses: relevant emitted, irrelevant suppressed -------------------------
import universal_abuse as ua  # noqa: E402

entry = {"kind": "endpoint", "method": "GET", "path": "/api/invoices/{id}", "params": ["id"]}
plain = ua.generate_hypotheses(entry)
gctx = askg.endpoint_context("endpoint:get-api-invoices-id")
enriched = ua.generate_hypotheses(askg.enrich_entry(dict(entry)), graph_ctx=gctx)
check("graph context enriches dimensions",
      len([h["pattern_id"] for h in enriched]) >= len([h["pattern_id"] for h in plain]))
check("authz hypotheses from graph roles/tenants",
      any(h["pattern_id"] in ("ownership-substitution", "tenant-substitution", "role-substitution")
          for h in enriched))
check("irrelevant file hypotheses suppressed",
      not any(h["pattern_id"] == "file-path" for h in enriched))

# --- capability / escalation / chain / dedup integration ------------------------------------------
cap = askg.upsert_node("capability", "read_other_user_object",
                       {"boundary": "object_ownership"}, P)["id"]
askg.add_edge("object:invoice", "produces", cap, P, status="observed")
askg.add_edge(cap, "escalates",
              askg.upsert_node("capability", "modify_other_user_object", {}, P)["id"],
              P, status="hypothesized")
check("endpoint context includes capabilities",
      "capability" in askg.endpoint_context(ep)["groups"])
esc = askg.escalation_candidates()
check("escalation candidates listed",
      any(c["capability"] == cap and c["needs_analysis"] for c in esc))
chains = askg.chains_to_asset("invoice")
check("chains to asset found", len(chains) > 0, str(chains))
rel = ua.classify_relation(
    {"primitive": "read_other_user_object", "assumption": "a", "control": "c",
     "boundary": "object_ownership", "impact_class": "low"},
    [{"fingerprint": "zzz", "primitive": "read_other_user_object",
      "boundary": "object_ownership", "impact_class": "low"}],
    graph_hint={"shared_control": True, "shared_boundary": True})
check("graph hint biases grouping without severity change", rel == "VARIANT")
rel2 = ua.classify_relation(
    {"primitive": "other", "assumption": "a", "control": "c",
     "boundary": "b2", "impact_class": "low"}, [])
check("no hint, no match stays NEW", rel2 == "NEW")

# --- dynamic task expansion + accountability ----------------------------------------------------------
t = tq.create_task("probe", "authz", phases=["Inventory", "Handoff"], checks=[])
tid = t["task_id"]
tq.transition_task(tid, "assigned")
tq.transition_task(tid, "in_progress")
A.add_items(tid, [{"kind": "endpoint", "ref": "endpoint:get-api-invoices-id"}])
rec = askg.reconcile_task(tid)
check("reconcile finds unmanifested graph nodes", rec["manifest_items"] == 1, str(rec))
A.add_items(tid, [{"kind": n["type"], "ref": n["id"]} for n in askg.query_nodes(limit=200)
                  if n["id"] not in ("endpoint:get-api-invoices-id",)],
            discovered_by="target-intel", source="graph-reconcile")
check("expansion grows manifest",
      A.counters(tq.get_task(tid))["assigned"] > 1)
g = A.readiness(tid)
check("expanded scope blocks premature readiness", not g["ready"])
errs = vw.validate_workspace()
check("workspace validates with graph present",
      not [e for e in errs if "attack-surface-graph" in e], str(errs))

# --- replan integration ----------------------------------------------------------------------------------
from replan import graph_followups, compute_replan  # noqa: E402

props = graph_followups()
check("untested boundary edges propose tasks", len(props) > 0, str(props)[:200])
check("proposals name owning agents",
      all("agent" in p and "objective" in p for p in props))
rep = compute_replan()
check("replan includes graph follow-ups",
      "graph_followups" in rep and len(rep["graph_followups"]) == len(props))

# --- queries: roles/permissions, findings, boundaries -------------------------------------------------------
askg.add_edge(rl, "requests",
              askg.upsert_node("scope", "invoice:write", {}, P)["id"], P, status="observed")
f = create_finding(tid, "authz", "bola", severity="high", endpoint="/api/invoices/9")
askg.upsert_node("finding", f["finding_id"], {"severity": "high"}, P)
askg.add_edge(askg.nid("finding", f["finding_id"]), "validated_by", ob,
              P, status="observed")
check("findings linked to objects",
      len(askg.findings_for_object(ob)) > 0)
check("untested boundaries listed",
      all(e["coverage"] == "not_tested" for e in askg.untested_boundaries()))
txt = askg.render_text(ep, depth=1)
check("text tree renders", "operates_on" in txt and "object:Invoice" in txt)
print("--- sample tree ---")
print(txt)

# --- CLI wiring (subprocess, real entry points) ------------------------------------------------------------------
import subprocess  # noqa: E402

env = dict(os.environ, ASSESS_ROOT=TMP)
r = subprocess.run([sys.executable, os.path.join(REPO, "scripts", "assess.py"),
                    "graph-status"], capture_output=True, text=True, env=env, cwd=REPO)
check("graph-status CLI works", r.returncode == 0 and "nodes" in r.stdout, r.stderr[:200])
r = subprocess.run([sys.executable, os.path.join(REPO, "scripts", "assess.py"),
                    "graph-query", "--type", "role"], capture_output=True, text=True, env=env, cwd=REPO)
check("graph-query CLI works", r.returncode == 0 and "manager" in r.stdout.lower(), r.stderr[:200])
r = subprocess.run([sys.executable, os.path.join(REPO, "scripts", "assess.py"),
                    "graph-node", "--type", "token", "--key", "sess", "--agent", "auth"],
                   capture_output=True, text=True, env=env, cwd=REPO)
check("graph-node CLI works", r.returncode == 0 and "token:sess" in r.stdout, r.stderr[:200])
r = subprocess.run([sys.executable, os.path.join(REPO, "scripts", "assess.py"),
                    "graph-edge", "--src", "token:sess", "--rel", "accesses", "--dst", ob],
                   capture_output=True, text=True, env=env, cwd=REPO)
check("graph-edge CLI works", r.returncode == 0 and "accesses" in r.stdout, r.stderr[:200])

# --- corrupt graph is caught, then restore ---------------------------------------------------------------------------
import json as _json  # noqa: E402

gpath = os.path.join(TMPWS, "attack-surface-graph.json")
good = open(gpath).read()
bad = _json.loads(good)
bad["edges"].append({"src": "endpoint:ghost", "rel": "reads", "dst": "object:ghost"})
open(gpath, "w").write(_json.dumps(bad))
errs = vw.validate_workspace()
check("dangling edges fail validation", any("dangling" in e for e in errs), str(errs))
open(gpath, "w").write(good)
check("restored graph validates", vw.validate_workspace() == [] or
      not [e for e in vw.validate_workspace() if "attack-surface-graph" in e])

print(f"\nALL {len(passed)} ASKG TESTS PASSED")
