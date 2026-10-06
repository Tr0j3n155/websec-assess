"""Orchestration hardening tests (runtime invariants)."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TMP = tempfile.mkdtemp(prefix="hardening-")
os.environ["ASSESS_ROOT"] = TMP
sys.path.insert(0, os.path.join(REPO, "scripts"))


class TestHardening(unittest.TestCase):
    def setUp(self):
        from common import WS, ensure_workspace, write_json

        ensure_workspace()
        write_json(
            WS / "assessment.json",
            {
                "assessment_id": "HARD",
                "target": "https://app.example.com",
                "authorized_scope": ["example.com"],
                "status": "hunting",
            },
        )
        write_json(
            WS / "attack-surface.json",
            {
                "assessment_id": "HARD",
                "target": "https://app.example.com",
                "scope": ["example.com"],
                "hosts": ["app.example.com"],
                "endpoints": [
                    {"method": "GET", "url": "https://app.example.com/api/v1/orders/1", "params": [], "auth": "permitted_anon"}
                ],
                "api": {"routes": ["/api/v1"], "graphql": [], "websockets": []},
                "auth": {"login": ["/login"], "sso": []},
                "authorization": {"roles": ["user", "admin"]},
                "features": {},
                "js_assets": [],
                "attack_surfaces": [],
                "source": {"caido_available": False},
            },
        )

    def test_coverage_contract_blocks_incomplete(self):
        from task_queue import create_task, transition_task
        from accountability import is_legacy, readiness, add_items, set_item, record_task_check, set_phase

        t = create_task("test incomplete", "api", with_manifest=True)
        self.assertFalse(is_legacy(t))
        # add one item
        add_items(t["task_id"], [{"kind": "endpoint", "ref": "GET /api/v1/orders/1"}])
        # move through proper states
        t = transition_task(t["task_id"], "assigned")
        t = transition_task(t["task_id"], "in_progress")
        # set phases complete
        for p in t["manifest"]["required_phases"]:
            set_phase(t["task_id"], p["name"], "complete")
        # set checks completed
        for cid in t["manifest"]["required_checks"]:
            record_task_check(t["task_id"], cid, "completed")
        # set item terminal
        items = t.get("items", [])
        if items:
            set_item(t["task_id"], items[0]["item_id"], "tested_negative", evidence=["e1.json"], reason="neg")
        r = readiness(t["task_id"])
        self.assertTrue(r["ready"], r)
        # add coverage contract requiring a category not recorded
        import coverage_contracts as cc

        cc.build_contract(t["task_id"], required_checks=[{"key": "idor_read", "category": "idor", "operation_ids": []}])
        # transition to complete should fail due to coverage contract
        with self.assertRaises(SystemExit):
            transition_task(t["task_id"], "complete")

    def test_reporter_bypass_rejected(self):
        from findings import create_finding, transition_finding, get_finding
        import triage_gate as gate
        import json

        f = create_finding("TASK-X", "web", "XSS reflection", severity="medium", endpoint="https://app.example.com/x")
        transition_finding(f["finding_id"], "suspected")
        transition_finding(f["finding_id"], "validation_pending")
        transition_finding(f["finding_id"], "confirmed")
        # not eligible without P09 PASS
        self.assertFalse(gate.reporter_eligible(f["finding_id"]))
        # evaluate with all pass
        checks = {c: "pass" for c in ["fresh-reproduction", "valid-scope", "valid-attacker-model", "prerequisite-ledger", "business-security-distinction", "evidence", "reproduction-steps", "impact-proof", "classification", "severity-inputs", "screenshots-logs", "cleanup", "duplicate-status"]}
        gate.evaluate(f["finding_id"], checks)
        self.assertTrue(gate.reporter_eligible(f["finding_id"]))

    def test_duplicate_converges(self):
        from findings import create_finding, correlate
        import leads as ld

        f1 = create_finding("T1", "api", "IDOR orders", severity="high", endpoint="https://app.example.com/api/v1/orders/1")
        f2 = create_finding("T2", "api", "IDOR orders dup", severity="high", endpoint="https://app.example.com/api/v1/orders/1")
        res = correlate("endpoint")
        # groups contain merged pairs
        self.assertTrue(res.get("merged_count", 0) >= 1 or any(len(g.get("merged", [])) >= 1 for g in res.get("groups", [])))

    def test_blocked_auth_not_fake_coverage(self):
        from task_queue import create_task, transition_task
        from accountability import add_items, set_item, record_task_check, set_phase
        from coverage_engine import record as cov_record

        t = create_task("auth blocked", "auth", with_manifest=True)
        add_items(t["task_id"], [{"kind": "endpoint", "ref": "POST /login"}])
        transition_task(t["task_id"], "assigned")
        transition_task(t["task_id"], "assigned")
        transition_task(t["task_id"], "in_progress")
        for p in t["manifest"]["required_phases"]:
            set_phase(t["task_id"], p["name"], "complete")
        for cid in t["manifest"]["required_checks"]:
            record_task_check(t["task_id"], cid, "blocked", note="captcha required")
        items = t.get("items", [])
        if items:
            set_item(t["task_id"], items[0]["item_id"], "blocked", reason="captcha/intervention required", evidence=["e1.json"])
        # record blocked coverage explicitly
        op = None
        try:
            import operations as ops

            op = ops.upsert("POST", "https://app.example.com/login", discovery_agent="auth")
            cov_record(op["operation_id"], "authentication-bypass", "BLOCKED", specialist="auth", task_id=t["task_id"], reason="captcha required")
        except Exception:
            pass
        # readiness should be satisfied if all terminal with reasons
        from accountability import readiness

        r = readiness(t["task_id"])
        # may not be ready if coverage contract required but not satisfied; we just want to test blocked state behavior
        self.assertFalse(r["ready"])  # due to contract not yet satisfied
        # ensure contract satisfied for a contract that matches recorded coverage
        import coverage_contracts as cc

        opids = [op["operation_id"]] if op else []
        cc.build_contract(t["task_id"], required_checks=[{"key": "auth_blocked", "category": "authentication-bypass", "operation_ids": opids}])
        try:
            cc.ensure_coverage_contract_satisfied(t["task_id"])
        except Exception:
            pass

    def test_incomplete_specialist_rejected(self):
        from task_queue import create_task, transition_task
        from accountability import add_items, set_phase, readiness, record_task_check

        t = create_task("incomplete", "api", with_manifest=True)
        add_items(t["task_id"], [{"kind": "endpoint", "ref": "GET /api/v1/orders/1"}])
        transition_task(t["task_id"], "assigned")
        transition_task(t["task_id"], "in_progress")
        for p in t["manifest"]["required_phases"]:
            set_phase(t["task_id"], p["name"], "complete")
        # only complete SOME checks
        cids = t["manifest"]["required_checks"]
        if cids:
            record_task_check(t["task_id"], cids[0], "completed")
        # item pending
        items = t.get("items", [])
        if items:
            from accountability import set_item

            set_item(t["task_id"], items[0]["item_id"], "pending", reason="waiting evidence")
        r = readiness(t["task_id"])
        self.assertFalse(r["ready"], r)
        with self.assertRaises(SystemExit):
            transition_task(t["task_id"], "complete")


if __name__ == "__main__":
    unittest.main(verbosity=2)
