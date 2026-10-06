"""Runtime wiring tests: prove new components are CONSUMED by orchestration.

Unlike test_methodology.py (unit behavior), these assert caller→consumer
edges: replan consumes registry/coverage/leads/gates/graph; status
exposes methodology state; gate-eligible is the reporter package;
surface routing reaches browser-walker.

Run: python3 scripts/test_wiring.py (stdlib only, temp workspace).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TMP = tempfile.mkdtemp(prefix="wiring-test-")
os.environ["ASSESS_ROOT"] = TMP
sys.path.insert(0, os.path.join(REPO, "scripts"))

from common import WS, ensure_workspace, write_json

ensure_workspace()
write_json(WS / "assessment.json", {
    "assessment_id": "WIRE", "target": "https://app.example.com",
    "authorized_scope": ["example.com", "*.example.com"], "status": "hunting"})
write_json(WS / "attack-surface.json", {
    "assessment_id": "WIRE", "target": "https://app.example.com",
    "scope": ["example.com"], "hosts": ["app.example.com"],
    "endpoints": [{"method": "GET", "url": "https://app.example.com/",
                   "params": [], "auth": "permitted_anon"}],
    "api": {"routes": ["/api/v1"], "graphql": [], "websockets": []},
    "auth": {"login": ["/login"], "sso": [], "scheme": "cookie"},
    "authorization": {"roles": ["user", "admin"]},
    "features": {"registration": True}, "js_assets": ["https://app.example.com/app.js"],
    "attack_surfaces": [], "source": {"caido_available": False}})

passed = []


def check(name, cond, detail=""):
    assert cond, f"FAIL: {name} {detail}"
    passed.append(name)
    print(f"ok: {name}", flush=True)


def cli(*args):
    out = subprocess.run([sys.executable, os.path.join(REPO, "scripts", "assess.py"), *args],
                         capture_output=True, text=True, env={**os.environ})
    assert out.returncode == 0, f"CLI {' '.join(args)} failed: {out.stderr[:500]}"
    return json.loads(out.stdout)


import operations as ops
import leads as ld
from findings import create_finding, transition_finding

# 1. orphan operation -> replan proposal (registry consumed by orchestration)
op = ops.upsert("GET", "https://app.example.com/api/v1/orders/1",
                discovery_agent="target-intel",
                parameters=[{"name": "id", "location": "path"}],
                relevant_categories=["bola"])
replan = cli("replan")
meth = replan["methodology"]
check("w-replan-sees-orphan", op["operation_id"] in meth["orphan_operations"], str(meth))
check("w-replan-proposes-orphan",
      any(p.get("operation") == op["operation_id"] for p in replan["new_task_proposals"]))

# 2. open lead -> replan proposal (ledger consumed by orchestration)
lead = ld.create("possible bola", source_agent="api", operation_id=op["operation_id"])
replan = cli("replan")
check("w-replan-sees-lead", lead["lead_id"] in replan["methodology"]["open_leads"])
check("w-replan-proposes-lead",
      any(p.get("lead") == lead["lead_id"] for p in replan["new_task_proposals"]))

# 3. confirmed finding without gate -> validator proposal; gate-eligible empty
f = create_finding("TASK-001", "api", "BOLA orders", severity="high",
                   endpoint="https://app.example.com/api/v1/orders/1")
transition_finding(f["finding_id"], "suspected")
transition_finding(f["finding_id"], "validation_pending")
transition_finding(f["finding_id"], "confirmed")
replan = cli("replan")
check("w-replan-confirmed-without-gate",
      f["finding_id"] in replan["methodology"]["confirmed_without_gate"])
elig = cli("gate-eligible")
check("w-gate-eligible-empty", elig["eligible_count"] == 0 and not elig["eligible"])
checks = {c: "pass" for c in
          ["fresh-reproduction", "valid-scope", "valid-attacker-model",
           "prerequisite-ledger", "business-security-distinction", "evidence",
           "reproduction-steps", "impact-proof", "classification", "severity-inputs",
           "screenshots-logs", "cleanup", "duplicate-status"]}
cli("gate-eval", f["finding_id"], "--checks", json.dumps(checks))
elig = cli("gate-eligible")
check("w-gate-eligible-pass",
      elig["eligible_count"] == 1 and elig["eligible"][0]["finding_id"] == f["finding_id"])

# 4. status exposes methodology state (manager OBSERVE consumes it)
status = cli("status")
check("w-status-methodology", status["methodology"]["operations"]["total"] == 1 and
      status["methodology"]["leads"]["open_count"] == 1, str(status["methodology"]))

# 5. surface routing reaches browser-walker (orchestration invokes the walker)
sel = cli("surface", "--select")
check("w-surface-routes-walker", "browser-walker" in sel["selected_agents"], str(sel))

# 6. sweep contract with zero coverage events -> replan flags it
ops.set_coverage(op["operation_id"], "TESTED", evidence="e.json", reason="",
                 agent="api", task_id="TASK-001")
import coverage_engine as ce
ce._ledger()  # ensure ledger exists
contract = cli("sweep-contract", "--operations", op["operation_id"],
               "--specialist", "api", "--categories", "xss")
replan = cli("replan")
check("w-contract-without-coverage",
      contract["contract_id"] in replan["methodology"]["contracts_without_coverage"],
      str(replan["methodology"]))

# 7. missing threat model -> target-intel proposal (model consumed by routing)
check("w-threat-missing", replan["methodology"]["threat_model"] == {"present": False})
check("w-threat-proposal",
      any(p["agent"] == "target-intel" and "threat-derive" in p["objective"]
          for p in replan["new_task_proposals"]))
cli("threat-derive", "--target", "example.com", "--scope", "example.com")
replan = cli("replan")
check("w-threat-derived", replan["methodology"]["threat_model"].get("present") is True)

print(f"\nwiring tests: {len(passed)} passed", flush=True)
