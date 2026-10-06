"""Universal Hunter tests (§40 REQUIRED TESTING).

In-process (one interpreter; ASSESS_ROOT=TMP temp workspace), stdlib only.
Covers: semantic classification, dimension extraction, relevant hypothesis
generation, irrelevant suppression, controlled test plans, capability
extraction, endpoint-family examples (object/workflow/URL/template/role/
file/GraphQL/WebSocket), escalation (finding->capability->escalation->
cross-agent task->chain), dedup relations (DUPLICATE/NEW/ESCALATION/CHAIN/
VARIANT), and accountability integration (finding doesn't terminate task,
100/100 gate, dynamic expansion, handoffs tracked, parent waits for child,
validator backlog blocks).

Run: python3 scripts/test_universal_abuse.py
"""

from __future__ import annotations

import os
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TMP = tempfile.mkdtemp(prefix="uh-test-")
os.environ["ASSESS_ROOT"] = TMP
sys.path.insert(0, os.path.join(REPO, "scripts"))

import universal_abuse as ua
import accountability as A
import task_queue as tq
import validate_workspace as vw
from common import ensure_workspace
from findings import create_finding, transition_finding

ensure_workspace()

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


def mk(agent, **kw):
    kw.setdefault("phases", ["Inventory", "Handoff"])
    kw.setdefault("checks", [])
    return tq.create_task(f"probe-{agent}", agent, **kw)


def patterns(hyps):
    return {h["pattern_id"] for h in hyps}


# --- semantic classification ------------------------------------------------------
check("object endpoint classified",
      "object_access" in ua.classify_surface({"kind": "endpoint", "method": "GET",
                                              "path": "/api/users/{id}", "params": ["id"]}))
check("workflow endpoint classified",
      "workflow" in ua.classify_surface({"kind": "flow", "flow": "checkout payment refund",
                                         "params": ["amount"]}))
check("url processor classified",
      "url_processor" in ua.classify_surface({"kind": "endpoint", "path": "/api/fetch",
                                              "params": ["url"]}))

# --- dimension extraction -----------------------------------------------------------
dims = ua.extract_dimensions({"kind": "endpoint", "method": "GET", "path": "/api/users/{id}",
                              "params": ["id"], "roles": ["user"], "tenant_markers": ["org_id"]})
check("dimensions extracted (object/tenant/role signals)",
      {"object_id", "tenant"}.issubset(set(dims)), str(dims))
check("no dimensions on empty surface",
      ua.extract_dimensions({"kind": "endpoint", "path": "/healthz"}) == [])

# --- relevant hypothesis generation + irrelevant suppression --------------------------
obj = {"kind": "endpoint", "method": "GET", "path": "/api/users/{id}",
       "params": ["id"], "roles": ["user"], "tenant_markers": ["org_id"]}
hyps = ua.generate_hypotheses(obj)
pats = patterns(hyps)
check("object endpoint generates authorization hypotheses",
      {"ownership-substitution", "tenant-substitution"} <= pats, str(pats))
check("every hypothesis names assumption + forbidden + minimal test",
      all(h["assumption"] and h["forbidden"] and h["minimal_test"] for h in hyps))
check("role pattern suppressed without role dimension",
      "role-substitution" not in pats, str(pats))
check("file patterns suppressed on non-file surface",
      "file-path" not in pats)
check("bounded hypothesis list", len(hyps) <= ua.MAX_HYPOTHESES_PER_SURFACE)

wf = {"kind": "flow", "flow": "order approval payment",
      "params": ["status", "amount"], "states": ["draft", "approved", "paid"]}
check("workflow generates state hypotheses",
      "state-manipulation" in patterns(ua.generate_hypotheses(wf)))
check("workflow generates no tenant hypotheses",
      "tenant-substitution" not in patterns(ua.generate_hypotheses(wf)))

urlf = {"kind": "endpoint", "method": "POST", "path": "/api/thumbnail",
        "params": ["image_url"]}
check("url feature generates ssrf hypotheses",
      "ssrf-destination" in patterns(ua.generate_hypotheses(urlf)))
check("url feature generates no state hypotheses",
      "state-manipulation" not in patterns(ua.generate_hypotheses(urlf)))

tmpl = {"kind": "endpoint", "method": "POST", "path": "/api/render",
        "params": ["template"], "description": "server template render"}
check("template input generates injection hypotheses",
      "injection-context" in patterns(ua.generate_hypotheses(tmpl)))

rolem = {"kind": "endpoint", "method": "PUT", "path": "/api/admin/users/role",
         "params": ["role"], "roles": ["admin"]}
check("role endpoint generates privilege hypotheses",
      "role-substitution" in patterns(ua.generate_hypotheses(rolem)))

fup = {"kind": "endpoint", "method": "POST", "path": "/api/avatar/upload",
       "params": ["file"], "description": "multipart file upload"}
check("file endpoint generates file hypotheses",
      "file-path" in patterns(ua.generate_hypotheses(fup)))

gql = {"kind": "endpoint", "method": "POST", "path": "/graphql",
       "params": ["query"], "description": "graphql mutation updateUser"}
gh = ua.generate_hypotheses(gql)
check("graphql generates bulk-consistency hypotheses",
      "bulk-consistency" in patterns(gh), str(patterns(gh)))

wsm = {"kind": "message", "flow": "websocket chat", "params": ["message"],
       "description": "websocket subscription broadcast"}
check("websocket generates bulk-consistency hypotheses",
      "bulk-consistency" in patterns(ua.generate_hypotheses(wsm)))

# --- skill-filtered generation ---------------------------------------------------------
sf = ua.generate_hypotheses(obj, skills_active=["authorization"])
check("skill filter restricts patterns",
      patterns(sf) <= {"identity-substitution", "ownership-substitution",
                       "tenant-substitution", "role-substitution", "method-substitution"}
      and len(sf) > 0, str(patterns(sf)))

# --- controlled test plans ---------------------------------------------------------------
plan = ua.controlled_test_plan(hyps[0], budget=10)
check("controlled plan is minimal and evidenced",
      plan["max_probes"] <= 3 and plan["baseline_required"]
      and "evidence_required" in plan)

# --- find_the_no ----------------------------------------------------------------------------
nos = ua.find_the_no(obj)
check("forbidden capabilities enumerated", len(nos) > 0, str(nos))

# --- capability extraction ----------------------------------------------------------------------
f = {"finding_id": "FINDING-001", "source_task_id": "TASK-001",
     "primitive": "read_other_user_object", "actor": "authenticated_user",
     "boundary": "object_ownership", "scope": "same_tenant",
     "asset_type": "user_object", "evidence": ["EV-1"]}
cap = ua.extract_capability(f)
check("finding becomes machine capability",
      cap["capability"] == "read_other_user_object"
      and cap["boundary_crossed"] == "object_ownership"
      and cap["affected_scope"] == "same_tenant"
      and cap["source_finding_id"] == "FINDING-001")
check("no invented impact fields",
      set(cap) == {"capability", "actor", "boundary_crossed", "affected_scope",
                   "asset_type", "source_finding_id", "source_task_id",
                   "evidence", "confirmed_at"}, str(sorted(cap)))

# --- escalation: capability -> probes -> cross-agent task -> chain ------------------------------
probes = ua.escalation_probes(cap)
check("escalation probes generated with evidence gate",
      len(probes) >= 2 and all(p["requires"] for p in probes)
      and any("modify_other_user_object" in p["probe"] for p in probes))
ua.record_capability(cap)
graph = ua.load_graph()
check("capability recorded in attack graph",
      any(c["capability"] == "read_other_user_object" for c in graph["capabilities"]))

cap2 = dict(cap, capability="modify_other_user_object", source_finding_id="FINDING-002")
ua.record_capability(cap2)
edges = ua.propose_chains([c for c in ua.load_graph()["capabilities"]
                           if c["capability"] in ("read_other_user_object", "modify_other_user_object")])
check("causal chain proposed with shared basis",
      len(edges) == 1 and edges[0]["needs_evidence"] is True
      and not edges[0]["confirmed"], str(edges))
ua.record_chains(edges)
check("chain persisted unconfirmed",
      ua.load_graph()["chains"][0]["confirmed"] is False)
ua.set_escalation_disposition("read_other_user_object", "task:TASK-009")
check("escalation disposition recorded",
      next(c for c in ua.load_graph()["capabilities"]
           if c["capability"] == "read_other_user_object")["escalation_disposition"] == "task:TASK-009")

from replan import capability_followups  # noqa: E402

ua.set_escalation_disposition("modify_other_user_object", "")
props = capability_followups()
check("capabilities without disposition yield follow-up proposals",
      any(p.get("capability") == "modify_other_user_object" for p in props), str(props)[:200])
check("unconfirmed edges yield confirmation proposals",
      any(p.get("chain_edge") == ["read_other_user_object", "modify_other_user_object"]
          for p in props))

# --- dedup relations ------------------------------------------------------------------------------
base = {"primitive": "read_other_user_object", "assumption": "ownership checked",
        "control": "object authz", "boundary": "object_ownership", "impact_class": "high"}
fp = ua.fingerprint(**base)
check("fingerprint deterministic", ua.fingerprint(**base) == fp and len(fp) == 16)
check("same root cause groups as duplicate",
      ua.classify_relation(dict(base), [{"fingerprint": fp}]) == "DUPLICATE")
check("different root cause is new",
      ua.classify_relation(dict(base, primitive="invoke_admin_function"), [{"fingerprint": fp}]) == "NEW")
check("greater impact on same primitive+boundary escalates",
      ua.classify_relation(dict(base), [{"fingerprint": "other", "primitive": "read_other_user_object",
                                         "boundary": "object_ownership", "impact_class": "low"}]) == "ESCALATION")
check("chain-linked existing classifies chain",
      ua.classify_relation(dict(base, primitive="other"), [{"fingerprint": "x", "chain_linked": True}]) == "CHAIN")
check("same primitive+boundary, same impact is variant",
      ua.classify_relation(dict(base), [{"fingerprint": "y", "primitive": "read_other_user_object",
                                         "boundary": "object_ownership", "impact_class": "high"}]) == "VARIANT")

# --- skill registry -------------------------------------------------------------------------------
reg = ua.apply_activation(["graphql", "websocket", "tenant", "oauth", "upload", "workflow"])
check("TI signals activate matching skills",
      reg["skills"]["graphql"]["enabled"] and reg["skills"]["websocket"]["enabled"]
      and reg["skills"]["authorization"]["enabled"] and reg["skills"]["oauth"]["enabled"]
      and reg["skills"]["file_security"]["enabled"] and reg["skills"]["business_logic"]["enabled"])
check("no signal means no activation",
      not reg["skills"]["ssrf"]["enabled"] and not reg["skills"]["deserialization"]["enabled"])
check("core always on",
      reg["skills"]["universal_hunter"]["enabled"]
      and reg["skills"]["universal_abuse_engine"]["enabled"])

# --- accountability integration ----------------------------------------------------------------------
t = mk("authz", scope=["example.com"])
tid = t["task_id"]
tq.transition_task(tid, "assigned")
tq.transition_task(tid, "in_progress")
refs = [{"kind": "endpoint", "ref": f"GET https://example.com/obj/{i}"} for i in range(100)]
A.add_items(tid, refs)
A.set_phase(tid, "Inventory", "complete")
A.set_phase(tid, "Handoff", "complete")
created = create_finding(tid, "authz", "BOLA on object", severity="high",
                         endpoint="/api/obj/7", summary="cross-user read demonstrated")
A.set_item(tid, "endpoint-001", "confirmed", evidence=["EV-1"], finding=created["finding_id"])
g = A.readiness(tid)
check("finding does not terminate task (99 remaining)",
      not g["ready"] and g["counters"]["remaining"] == 99)
for i in range(1, 100):
    A.set_item(tid, f"endpoint-{i + 1:03d}", "tested_negative", evidence=[f"EV-{i + 1:03d}"])
g = A.readiness(tid)
check("100/100 terminal dispositions gate readiness", g["ready"], str(g["reasons"]))
A.add_items(tid, [{"kind": "endpoint", "ref": "GET https://example.com/obj/new"}],
            source="target-intel")
check("dynamic discovery expands scope",
      A.counters(tq.get_task(tid))["assigned"] == 101)
h = A.create_handoff(tid, "api", "bulk-path consistency check",
                     ["endpoint-002"], "repeat read as two-item bulk call")
check("handoffs remain tracked",
      h["status"] == "pending" and h["handoff_id"] in tq.get_task(tid)["handoffs_out"])
parent = mk("authz", scope=["example.com"])["task_id"]
child = tq.create_task("child probe", "api", parent_task_id=parent,
                       phases=["Inventory", "Handoff"], checks=[])["task_id"]
for x in (parent, child):
    tq.transition_task(x, "assigned")
    tq.transition_task(x, "in_progress")
g = A.readiness(parent)
check("parent waits for child tasks",
      not g["ready"] and any("child task" in r for r in g["reasons"]))

sus = create_finding(tid, "authz", "suspected privesc", severity="medium")
transition_finding(sus["finding_id"], "suspected")
from replan import validation_backlog  # noqa: E402

check("validator backlog blocks completion",
      sus["finding_id"] in validation_backlog())

errs = vw.validate_workspace()
check("workspace validates with universal artifacts",
      not [e for e in errs if "attack-graph" in e or "skill-registry" in e], str(errs))

print(f"\nALL {len(passed)} UNIVERSAL HUNTER TESTS PASSED")
