"""Compliance tests for flash-first AUTO delegation (policy v2.0.0).

Covers the 30 required behaviors: flash-first starts, no category-driven
escalation, explicit-reason escalation only, task-scoped escalation with
return-to-Flash, two-stage validation annotation, free-bus limits, user locks,
separate fallback, full audit, fresh-session validation, single controller,
no silent switching, and mandatory-vs-unnecessary escalation discipline.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import model_delegation as md


class FlashFirstTest(unittest.TestCase):
    def test_01_recon_flash(self):
        d = md.decide("T-01", agent="recon", objective="enumerate subdomains")
        self.assertEqual(d["required_tier"], "T1")

    def test_02_js_flash(self):
        d = md.decide("T-02", task_kind="JS_ANALYSIS", objective="trace data flow in bundle")
        self.assertEqual(d["selected_model"], "glm-53-flash")

    def test_03_api_flash(self):
        d = md.decide("T-03", task_kind="API_ANALYSIS", objective="analyze REST behavior")
        self.assertEqual(d["required_tier"], "T1")

    def test_04_auth_flash(self):
        d = md.decide("T-04", task_kind="AUTH_MAPPING", objective="map login flow")
        self.assertEqual(d["required_tier"], "T1")

    def test_05_authz_flash(self):
        d = md.decide("T-05", task_kind="AUTHZ_MATRIX", objective="matrix roles")
        self.assertEqual(d["required_tier"], "T1")

    def test_06_business_logic_flash(self):
        d = md.decide("T-06", task_kind="BUSINESS_LOGIC", objective="review coupon workflow")
        self.assertEqual(d["required_tier"], "T1")

    def test_07_difficult_stays_flash(self):
        for kind in ("AUTH_BYPASS", "CROSS_TENANT_AUTHZ", "COMPLEX_JS",
                     "COMPLEX_API", "COMPLEX_BUSINESS_LOGIC", "ARCHITECTURE",
                     "ATTACK_CHAIN", "COMPLEX_VALIDATION", "COMPLEX_SERVER"):
            d = md.decide("T-07", task_kind=kind, objective=f"difficult {kind}",
                          severity="critical", confidence=0.95)
            self.assertEqual(d["required_tier"], "T1", kind)
            self.assertFalse(d["escalated"], kind)

    def test_08_complex_label_no_escalation(self):
        d = md.decide("T-08", task_kind="COMPLEX_API", objective="complex api", confidence=0.9)
        self.assertFalse(d["escalated"])

    def test_09_critical_alone_no_escalation(self):
        d = md.decide("T-09", task_kind="API_ANALYSIS", objective="routine check",
                      severity="critical", confidence=0.9)
        self.assertFalse(d["escalated"])
        self.assertEqual(d["required_tier"], "T1")

    def test_10_pro_exists_no_escalation(self):
        d = md.decide("T-10", agent="api", objective="normal analysis", confidence=0.9)
        self.assertEqual(d["required_tier"], "T1")

    def test_11_no_t2t3_without_reason(self):
        for kind in md.FLASH_ROUTES:
            self.assertIn(md.FLASH_ROUTES[kind],
                          [m for m, meta in md.MODELS.items() if meta["tier"] in ("T0", "T1")])

    def test_12_successful_flash_remains(self):
        d = md.decide("T-12", agent="recon", objective="parse", confidence=0.95)
        self.assertFalse(d["escalated"])
        self.assertEqual(d["actual_model"], d["selected_model"])


class EscalationTest(unittest.TestCase):
    def test_13_insufficiency_escalates_one_rung(self):
        d = md.decide("T-13", task_kind="RECON", objective="parse")
        e = md.escalate(d, escalation_reason="insufficient_reasoning",
                        evidence_sufficiency="thin")
        self.assertTrue(e["escalated"])
        self.assertEqual(e["actual_model"], "deepseek-v4-flash")
        self.assertEqual(e["escalation_level"], 1)

    def test_14_critical_gets_strong_validation_path(self):
        d = md.decide("T-14", task_kind="API_ANALYSIS",
                      objective="confirmed cross-tenant object read", severity="critical")
        self.assertEqual(d["required_tier"], "T1")  # still starts Flash
        self.assertIn("stage-2", d["selection_reason"])
        e = md.escalate(d, escalation_reason="stronger_validation_required",
                        evidence_sufficiency="needs independent repro")
        self.assertTrue(e["escalated"])

    def test_15_critical_no_silent_free_downgrade(self):
        d = md.decide("T-15", task_kind="AUTH_BYPASS",
                      objective="confirmed authentication bypass")
        out = md.apply_fallback(d, ["free-communication"], True, critical=True)
        self.assertTrue(out.get("blocked"))
        self.assertEqual(out["actual_model"], "")

    def test_16_escalation_task_scoped(self):
        a = md.decide("T-16A", task_kind="RECON", objective="a")
        ea = md.escalate(a, escalation_reason="insufficient_reasoning")
        self.assertTrue(ea["escalated"])
        b = md.decide("T-16B", agent="recon", objective="unrelated parse")
        self.assertFalse(b["escalated"])
        self.assertEqual(b["required_tier"], "T1")

    def test_17_next_task_returns_flash(self):
        md.escalate(md.decide("T-17A", task_kind="API_ANALYSIS", objective="a"),
                    escalation_reason="multistep_unresolved")
        b = md.decide("T-17B", task_kind="BUSINESS_LOGIC", objective="fresh coupon review")
        self.assertEqual(b["required_tier"], "T1")

    def test_28_unnecessary_escalation_rejected(self):
        d = md.decide("T-28", task_kind="RECON", objective="x")
        for bad in md.INVALID_ESCALATION_REASONS:
            e = md.escalate(dict(d), escalation_reason=bad)
            self.assertFalse(e["escalated"], bad)

    def test_29_mandatory_accepted(self):
        d = md.decide("T-29", task_kind="API_ANALYSIS",
                      objective="confirmed privilege escalation chain")
        e = md.escalate(d, escalation_reason="stronger_validation_required",
                        evidence_sufficiency="independent repro needed")
        self.assertTrue(e["escalated"])

    def test_30_pro_impossible_without_justification(self):
        d = md.decide("T-30", task_kind="ARCHITECTURE", objective="design review")
        self.assertNotEqual(d["required_tier"], "T3")
        e = md.escalate(dict(d), escalation_reason="")
        self.assertFalse(e["escalated"])


class BusLockFallbackAuditTest(unittest.TestCase):
    def test_18_comms_use_free(self):
        d = md.decide("T-18", task_kind="AGENT_COMM", objective="handoff summary")
        self.assertEqual(d["selected_model"], "free-communication")

    def test_19_free_bus_no_final_decision(self):
        h = md.build_handoff("recon", "target-intel", parent_task="TASK-1",
                             observations=["o"], evidence_references=["r1"])
        out = md.run_bus(h, generated_summary="short summary")
        self.assertEqual(out["original_observations"], ["o"])
        self.assertEqual(out["generated_summary"], "short summary")
        with self.assertRaises(ValueError):
            md.run_bus(dict(h, vulnerability_valid=True))

    def test_20_user_lock_prevents_switch(self):
        cfg = {"delegation_mode": "LOCKED", "fallback_mode": "DISABLED", "model_lock": "deepseek-v41-flash"}
        d = md.decide("T-20", agent="api", objective="cross-tenant", current_model="deepseek-v41-flash", cfg=cfg)
        self.assertEqual(d["actual_model"], "deepseek-v41-flash")
        self.assertFalse(d["escalated"])

    def test_21_fallback_separate(self):
        d = md.decide("T-21", agent="recon", objective="x")
        out = md.apply_fallback(d, ["glm-53-flash"], fallback_allowed=True,
                                fallback_reason="go limit exhausted")
        self.assertTrue(out["fallback_used"])
        self.assertEqual(out["fallback_reason"], "go limit exhausted")
        self.assertFalse(out["escalated"])

    def test_22_selected_and_actual_recorded(self):
        d = md.decide("T-22", agent="web", objective="triage")
        rec = md.audit_record(d)
        self.assertTrue(rec["selected_model"] and rec["actual_model"])
        for f in md.AUDIT_FIELDS:
            self.assertIn(f, rec)

    def test_23_startup_fresh(self):
        v = md.validate_policy()
        self.assertTrue(v["loaded"], v.get("errors"))
        self.assertTrue(v["checks"]["flash_first"])

    def test_24_policy_survives_reimport(self):
        import importlib
        m2 = importlib.reload(md)
        self.assertTrue(m2.validate_policy()["loaded"])

    def test_25_single_controller(self):
        import glob
        controllers = [p for p in glob.glob(os.path.join(
            os.path.dirname(os.path.abspath(__file__)), "*delegation*.py"))]
        self.assertEqual(len(controllers), 1, controllers)

    def test_26_manager_uses_controller(self):
        import inspect
        import task_queue
        src = inspect.getsource(task_queue.create_task)
        self.assertIn("model_delegation", src)
        self.assertIn("md.decide", src)

    def test_27_no_silent_switch(self):
        import inspect
        import task_queue
        self.assertTrue(hasattr(task_queue, "record_delegation_actual"))
        src = inspect.getsource(task_queue.record_delegation_actual)
        self.assertIn("is_forbidden", src)


if __name__ == "__main__":
    unittest.main()
