"""Accountability layer tests (§28 REQUIRED VALIDATION).

In-process (one interpreter; subprocess CLI would cost ~2s per call due to
KB import). SystemExit from fail() is caught for expected rejections.

Covers: partial-coverage rejection, narrative-completion refusal,
missing-item detection, documented-blocked acceptance, dynamic expansion
reopen, silent-missing vs blocked, child blocking, handoff blocking+return,
restart/recovery resume, stale invalidation, Controlled Execution
compatibility, reporter gate, not_tested vs tested_negative, legacy backward
compatibility, full check on mixed workspace.

Run: python3 scripts/test_accountability.py (stdlib only, temp workspace).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import types

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TMP = tempfile.mkdtemp(prefix="acct-test-")
os.environ["ASSESS_ROOT"] = TMP
sys.path.insert(0, os.path.join(REPO, "scripts"))

import accountability as A
import task_queue as tq
import validate_workspace as vw
from common import ensure_workspace
from findings import create_finding, list_findings, transition_finding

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


def mk(agent, objective="probe", **kw):
    kw.setdefault("phases", ["Inventory", "Handoff"])
    kw.setdefault("checks", [])
    return tq.create_task(objective, agent, **kw)


def run_task(tid):
    tq.transition_task(tid, "assigned")
    tq.transition_task(tid, "in_progress")


# --- 1. manifest lifecycle ------------------------------------------------------
t = mk("web", scope=["example.com"], phases=["Inventory", "Handoff"], checks=["WEB-01", "WEB-02"])
tid = t["task_id"]
check("mk-task creates manifest in created state",
      t["status"] == "created" and t["manifest"]["required_checks"] == ["WEB-01", "WEB-02"])
run_task(tid)
check("assign/start reach in_progress", tq.get_task(tid)["status"] == "in_progress")

# --- 2. 100 assigned / 80 processed -> MUST FAIL ---------------------------------
refs = [{"kind": "endpoint", "ref": f"GET https://example.com/p{i}"} for i in range(100)]
A.add_items(tid, refs)
for i in range(80):
    A.set_item(tid, f"endpoint-{i + 1:03d}", "tested_negative", evidence=[f"EV-{i + 1:03d}"])
A.set_phase(tid, "Inventory", "complete")
A.set_phase(tid, "Handoff", "complete")
A.record_task_check(tid, "WEB-01", "completed")
A.record_task_check(tid, "WEB-02", "completed")
g = A.readiness(tid)
check("100/80 rejected with 20 remaining",
      not g["ready"] and g["counters"]["remaining"] == 20 and len(g["counters"]["remaining_ids"]) == 20)
check("task stays non-terminal", tq.get_task(tid)["status"] == "in_progress")

# narrative completion refused: emulate cmd_result guard
import assess as cli

argv = types.SimpleNamespace(task_id=tid, status="completed", notes="")
expect_fail(cli.cmd_result, argv)
check("narrative completed refused on manifest task", True)

# --- 3. 99 + 1 silently missing -> MUST FAIL --------------------------------------
for i in range(80, 99):
    A.set_item(tid, f"endpoint-{i + 1:03d}", "tested_negative", evidence=[f"EV-{i + 1:03d}"])
g = A.readiness(tid)
check("99/100 with one pending item rejected",
      not g["ready"] and g["counters"]["remaining_ids"] == ["endpoint-100"])

# --- 4. 99 + 1 documented blocked -> gate passes -----------------------------------
A.set_item(tid, "endpoint-100", "blocked", reason="auth prerequisite unavailable")
g = A.readiness(tid)
check("documented blocked item passes readiness", g["ready"], str(g["reasons"]))
tq.transition_task(tid, "ready_for_audit")
rep = A.audit(tid)
check("audit PASS marks complete", rep["verdict"] == "PASS" and tq.get_task(tid)["status"] == "complete")

# --- 5. dynamic expansion invalidates completion ------------------------------------
A.add_items(tid, [{"kind": "endpoint", "ref": "GET https://example.com/new1"}],
            source="js-bundle", parent_item="endpoint-001")
errs = vw.validate_workspace()
check("stale completion flagged", any("stale completion" in e for e in errs), str(errs))
tq.transition_task(tid, "needs_replan")
check("reopen moves to needs_replan", tq.get_task(tid)["status"] == "needs_replan")
A.set_item(tid, "endpoint-101", "tested_negative", evidence=["EV-999"])
tq.retry_task(tid)
tq.transition_task(tid, "in_progress")
tq.transition_task(tid, "ready_for_audit")
rep = A.audit(tid)
check("re-reconciled task completes again",
      rep["verdict"] == "PASS" and tq.get_task(tid)["status"] == "complete")

# --- 6. child task blocking ----------------------------------------------------------
parent = mk("api", "parent hunt", phases=["Inventory"], checks=["API-01"])["task_id"]
child = mk("api", "child probe", phases=["Inventory"], checks=["API-01"], parent_task_id=None)["task_id"]
# wire parent link (mk-task --parent path tested via create_task parent arg below)
ct = tq.get_task(child)
ct["parent_task_id"] = parent
A.save_task(ct)
run_task(parent)
run_task(child)
A.set_phase(parent, "Inventory", "complete")
A.record_task_check(parent, "API-01", "completed")
g = A.readiness(parent)
check("parent blocked by open child", not g["ready"] and any("child task" in r for r in g["reasons"]))
A.set_phase(child, "Inventory", "complete")
A.record_task_check(child, "API-01", "completed")
tq.transition_task(child, "ready_for_audit")
A.audit(child)
check("child completes", tq.get_task(child)["status"] == "complete")
tq.transition_task(parent, "ready_for_audit")
rep = A.audit(parent)
check("parent completes after child", rep["verdict"] == "PASS")

# mk-task --parent wiring
p2 = tq.create_task("p2", "api", phases=["Inventory"], checks=[], parent_task_id=parent)
check("parent_task_id persisted", p2["parent_task_id"] == parent)
tq.transition_task(p2["task_id"], "assigned")
tq.transition_task(p2["task_id"], "cancelled")

# --- 7. handoff blocking + return ------------------------------------------------------
src = mk("api", "api surface", phases=["Inventory"], checks=["API-01"])["task_id"]
run_task(src)
A.add_items(src, [{"kind": "endpoint", "ref": "GET https://example.com/admin"}])
h = A.create_handoff(src, "authz", "role comparison needed", ["endpoint-001"], "test cross-role access")
hid = h["handoff_id"]
si = [i for i in tq.get_task(src)["items"] if i["item_id"] == "endpoint-001"][0]
check("source item marked handed_off", si["status"] == "handed_off" and si["handoff"] == hid)
A.set_phase(src, "Inventory", "complete")
A.record_task_check(src, "API-01", "completed")
g = A.readiness(src)
check("pending handoff blocks dependent completion",
      not g["ready"] and any("handoff" in r for r in g["reasons"]))
expect_fail(A.create_handoff, src, "reporter", "bad route", [], "x")
check("disallowed handoff route refused", True)
A.transition_handoff(hid, "accepted", destination_task=child)
A.transition_handoff(hid, "completed")
A.transition_handoff(hid, "returned", result_summary="no cross-role access; boundary holds")
g = A.readiness(src)
check("resolved handoff unblocks", g["ready"], str(g["reasons"]))
tq.transition_task(src, "ready_for_audit")
check("handoff return recorded", A.get_handoff(hid)["status"] == "returned")
A.audit(src)
check("source completes after return", tq.get_task(src)["status"] == "complete")

# --- 8. recovery / resume ---------------------------------------------------------------
rec = mk("web", "recovery probe", checks=["WEB-01"])["task_id"]
run_task(rec)
A.add_items(rec, [{"kind": "endpoint", "ref": "GET https://example.com/a"},
                  {"kind": "endpoint", "ref": "GET https://example.com/b"}])
A.set_item(rec, "endpoint-001", "tested_negative", evidence=["EV-1"])
info = A.resume_info(rec)
check("resume shows remaining, not reset",
      info["counters"] == {"assigned": 2, "terminal": 1, "remaining": 1, "remaining_ids": ["endpoint-002"]}
      and info["open_phases"] == ["Inventory", "Handoff"]
      and info["next_action"].startswith("continue"))

# --- 9. Controlled Execution compatibility ------------------------------------------------
t2 = tq.get_task(rec)
t2["result_file"] = f"workspace/results/{rec}.result.json"
A.save_task(t2)
os.makedirs(os.path.join(TMP, "workspace", "results"), exist_ok=True)
with open(os.path.join(TMP, t2["result_file"]), "w") as fh:
    json.dump({"task_id": rec, "request_counts": {"a": 1500, "b": 1200}}, fh)
g = A.readiness(rec)
check("extreme volume breaches gate", any("Controlled Execution breach" in x for x in g["reasons"]))
with open(os.path.join(TMP, t2["result_file"]), "w") as fh:
    json.dump({"task_id": rec, "request_counts": {"a": 12}}, fh)
A.set_item(rec, "endpoint-002", "tested_negative", evidence=["EV-2"])
A.set_phase(rec, "Inventory", "complete")
A.set_phase(rec, "Handoff", "complete")
A.record_task_check(rec, "WEB-01", "completed")
g = A.readiness(rec)
check("minimal requests with full analysis passes", g["ready"], str(g["reasons"]))

# --- 10. reporter gate ---------------------------------------------------------------------
rep = mk("reporter", "write reports", phases=["Intake"], checks=["REP-01"])["task_id"]
run_task(rep)
A.set_phase(rep, "Intake", "complete")
A.record_task_check(rep, "REP-01", "completed")
f = create_finding(rep, "web", "suspected xss", endpoint="https://example.com/x")
transition_finding(f["finding_id"], "suspected")
tq.transition_task(rep, "ready_for_audit")
out = A.audit(rep)
check("reporter audit fails on validation backlog",
      out["verdict"] == "FAIL" and tq.get_task(rep)["status"] == "needs_replan")

# --- 11. not_tested vs tested_negative -------------------------------------------------------
# WEB-XX exists in no playbook state, so only a task record could satisfy it.
neg = mk("web", "neg check", phases=["Inventory"], checks=["WEB-01", "WEB-XX"])["task_id"]
run_task(neg)
A.add_items(neg, [{"kind": "endpoint", "ref": "GET https://example.com/n"}])
A.set_item(neg, "endpoint-001", "tested_negative", evidence=["EV-n"])
A.set_phase(neg, "Inventory", "complete")
A.record_task_check(neg, "WEB-01", "completed")
g = A.readiness(neg)
check("missing check record is not_tested and blocks",
      not g["ready"] and any("WEB-XX" in r and "not_tested" in r for r in g["reasons"]))

# --- 12. legacy backward compatibility ---------------------------------------------------------
legacy = tq.create_task("legacy hunt", "web", with_manifest=False)
tq.transition_task(legacy["task_id"], "running")
check("legacy start keeps running", tq.get_task(legacy["task_id"])["status"] == "running")
argv = types.SimpleNamespace(task_id=legacy["task_id"], status="completed", notes="")
cli.cmd_result(argv)
check("legacy narrative completion still works",
      tq.get_task(legacy["task_id"])["status"] == "completed")
g = A.readiness(legacy["task_id"])
check("legacy readiness passes through", g["ready"] and g["legacy"])

# --- 13. replan surfaces accountability gaps ------------------------------------------------------
from replan import compute_replan
rp = compute_replan()
acc = rp.get("accountability", {})
check("replan reports accountability gaps",
      "continuations" in acc and "pending_handoffs" in acc and "blocked_parents" in acc)
check("open task appears as continuation",
      any(c.get("continuation_of") == neg for c in acc["continuations"]))

# --- 14. full check on mixed workspace ---------------------------------------------------------------
p = subprocess.run([sys.executable, os.path.join(REPO, "scripts", "assess.py"), "check"],
                   capture_output=True, text=True, cwd=REPO,
                   env=dict(os.environ, ASSESS_ROOT=TMP))
check("framework check passes on mixed workspace", p.returncode == 0, p.stdout + p.stderr)

print(f"\nALL {len(passed)} ACCOUNTABILITY TESTS PASSED")
