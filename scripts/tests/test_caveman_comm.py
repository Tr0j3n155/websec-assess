"""Tests for the Caveman communication layer helper.

Covers: employee->manager, manager->employee, manager->user, completed /
failed / blocked, finding + validation_pending, critical alert gating,
user-task vs internal-subtask suppression, multi-target identity,
duplicates, malformed envelopes, redaction, target isolation, and Telegram
transport failure. Telegram/network is fully mocked (injectable runner).
"""

import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import caveman_comm as cc

TARGET_A = "https://mohap.example.com"
TARGET_B = "https://other.example.com"


def employee_kwargs(**overrides):
    base = {
        "task_id": "TASK-023",
        "agent": "authz",
        "target": TARGET_A,
        "status": "completed",
        "what_was_done": "Cross-tenant authorization checks ran.",
        "what_was_found": "FINDING-12 candidate needs validation.",
        "what_was_not_found": "No privilege escalation proven.",
        "tests_completed": ["cross-tenant checks", "privesc checks", "member checks"],
        "findings": ["FINDING-12"],
        "evidence_paths": ["workspace/evidence/FINDING-12/"],
        "next_action": "validator-review",
        "summary": "Authorization testing completed.",
    }
    base.update(overrides)
    return base


def manager_task_kwargs(**overrides):
    base = {
        "task_id": "TASK-023",
        "recipient": "authz",
        "target": TARGET_A,
        "objective": "Test cross-tenant authorization boundaries.",
        "scope": ["https://mohap.example.com"],
        "required_tests": ["cross-tenant checks", "privesc checks"],
        "relevant_findings": ["FINDING-12"],
        "dependencies": ["TASK-002"],
    }
    base.update(overrides)
    return base


def user_update_kwargs(**overrides):
    base = {
        "task_id": "TASK-023",
        "target": TARGET_A,
        "summary": "Authorization testing completed.",
        "findings": ["FINDING-12 requires validation."],
        "evidence": ["workspace/evidence/FINDING-12/"],
        "next_action": "validator-review",
    }
    base.update(overrides)
    return base


class RunnerSpy:
    """Mock Telegram transport runner: records calls, never touches network."""

    def __init__(self, record=None):
        self.calls = []
        self.record = record or {"sent": True, "type": "TASK_COMPLETED",
                                 "dedup_key": "test-key"}

    def __call__(self, cmd):
        self.calls.append(cmd)
        # Prove we delegate to the existing sender, not a parallel transport.
        assert "telegram_notify.py" in cmd[1], cmd
        return 0, json.dumps(self.record) + "\n", ""


class CavemanCommTest(unittest.TestCase):
    def test_employee_to_manager_communication(self):
        env = cc.build_employee_report(**employee_kwargs())
        ok, errors = cc.validate_envelope(env)
        self.assertTrue(ok, errors)
        self.assertEqual(env["recipient"], "manager")
        self.assertEqual(env["message_type"], "EMPLOYEE_REPORT")
        body = cc.format_employee_caveman(env)
        self.assertIn("TASK-023", body)
        self.assertIn("completed", body)

    def test_manager_to_employee_communication(self):
        env = cc.build_manager_task(**manager_task_kwargs())
        ok, errors = cc.validate_envelope(env)
        self.assertTrue(ok, errors)
        self.assertEqual(env["sender"], "manager")
        for field in ("task_id", "target", "objective", "scope",
                      "required_tests", "relevant_findings", "dependencies",
                      "expected_completion"):
            self.assertIn(field, env)

    def test_manager_to_user_communication(self):
        env = cc.build_user_update(**user_update_kwargs())
        ok, errors = cc.validate_envelope(env)
        self.assertTrue(ok, errors)
        spy = RunnerSpy()
        record = cc.send_user_update(env, is_user_task=True, runner=spy)
        self.assertTrue(record["sent"])
        self.assertEqual(len(spy.calls), 1)
        cmd = spy.calls[0]
        self.assertIn("TASK_COMPLETED", cmd)

    def test_completed_task_communication(self):
        env = cc.build_employee_report(**employee_kwargs(status="completed"))
        ok, _ = cc.validate_envelope(env)
        self.assertTrue(ok)
        self.assertEqual(env["status"], "completed")
        for field in ("task_id", "agent", "target", "status", "what_was_done",
                      "what_was_found", "what_was_not_found", "tests_completed",
                      "findings", "evidence_paths", "next_action", "summary"):
            self.assertIn(field, env)

    def test_failed_task_communication(self):
        env = cc.build_employee_report(
            **employee_kwargs(status="failed",
                              what_was_not_found="Caido MCP down; probes failed.",
                              next_action="retry TASK-023"))
        ok, errors = cc.validate_envelope(env)
        self.assertTrue(ok, errors)
        self.assertEqual(env["status"], "failed")
        self.assertIn("retry", env["next_action"])

    def test_blocked_task_communication(self):
        env = cc.build_employee_report(
            **employee_kwargs(status="blocked",
                              what_was_not_found="Second identity missing.",
                              next_action="replan with second identity"))
        ok, errors = cc.validate_envelope(env)
        self.assertTrue(ok, errors)
        self.assertEqual(env["status"], "blocked")

    def test_invalid_employee_status_rejected(self):
        env = cc.build_employee_report(**employee_kwargs(status="done"))
        ok, errors = cc.validate_envelope(env)
        self.assertFalse(ok)
        self.assertTrue(any("status" in e for e in errors))

    def test_finding_communication_stays_suspected(self):
        notice = cc.build_finding_notice(
            task_id="TASK-023", agent="authz", target=TARGET_A,
            finding_id="FINDING-12", finding_status="suspected",
            title="Cross-tenant read", summary="Candidate needs validation.",
            evidence_paths=["workspace/evidence/FINDING-12/"])
        ok, errors = cc.validate_envelope(notice)
        self.assertTrue(ok, errors)
        # Suspected findings never authorize a user notification.
        self.assertFalse(cc.finding_may_notify_user(notice["status"]))
        # An employee must never claim confirmed.
        bad = cc.build_finding_notice(
            task_id="TASK-023", agent="authz", target=TARGET_A,
            finding_id="FINDING-12", finding_status="confirmed")
        ok, _ = cc.validate_envelope(bad)
        self.assertFalse(ok)

    def test_validation_pending_communication(self):
        notice = cc.build_finding_notice(
            task_id="TASK-023", agent="web", target=TARGET_A,
            finding_id="FINDING-12", finding_status="validation_pending")
        ok, errors = cc.validate_envelope(notice)
        self.assertTrue(ok, errors)
        self.assertFalse(cc.finding_may_notify_user("validation_pending"))
        decision = cc.build_validation_update(
            task_id="TASK-023", target=TARGET_A, finding_id="FINDING-12",
            decision="INCONCLUSIVE", notes="Need second identity.")
        ok, errors = cc.validate_envelope(decision)
        self.assertTrue(ok, errors)
        self.assertFalse(cc.finding_may_notify_user(decision["status"]))

    def test_critical_finding_notification_confirmed(self):
        env = cc.build_validation_update(
            task_id="TASK-023", target=TARGET_A, finding_id="FINDING-12",
            decision="CONFIRMED", notes="Baseline vs modified reproduced.")
        spy = RunnerSpy(record={"sent": True, "type": "CRITICAL_HIGH_ALERT"})
        record = cc.send_critical_alert(
            env, severity="High", title="Cross-tenant read",
            impact="Reads other tenant data.", evidence_summary="200 with victim data.",
            finding_id="FINDING-12",
            report="workspace/report/FINDING-12.report.md", runner=spy)
        self.assertTrue(record["sent"])
        self.assertEqual(len(spy.calls), 1)

    def test_critical_notification_suppressed_when_suspected(self):
        env = {"message_type": "CRITICAL_ALERT", "sender": "manager",
               "recipient": "user", "task_id": "TASK-023", "target": TARGET_A,
               "status": "suspected", "timestamp": cc.utcnow()}
        spy = RunnerSpy()
        record = cc.send_critical_alert(
            env, severity="High", title="X", impact="Y",
            evidence_summary="Z", finding_id="FINDING-12", runner=spy)
        self.assertFalse(record["sent"])
        self.assertIn("not-confirmed", record["reason"])
        self.assertEqual(spy.calls, [])

    def test_original_user_task_completion_notifies(self):
        env = cc.build_user_update(**user_update_kwargs())
        spy = RunnerSpy()
        record = cc.send_user_update(env, is_user_task=True, runner=spy,
                                     report="workspace/final-report.md")
        self.assertTrue(record["sent"])
        text = cc.format_task_completed(env)
        for needle in ("TASK COMPLETED", "Target:", "Task: TASK-023",
                       "Status:", "Summary:", "Findings:", "Next:",
                       "Evidence:"):
            self.assertIn(needle, text)

    def test_internal_subtask_user_notifications_suppressed(self):
        for subtask in ("TASK-002", "TASK-003", "TASK-004", "TASK-005"):
            env = cc.build_user_update(**user_update_kwargs(task_id=subtask))
            spy = RunnerSpy()
            record = cc.send_user_update(env, is_user_task=False, runner=spy)
            self.assertFalse(record["sent"])
            self.assertIn("internal-subtask", record["reason"])
            self.assertEqual(spy.calls, [])

    def test_multiple_targets_keep_identity(self):
        env_a = cc.build_employee_report(**employee_kwargs(target=TARGET_A))
        env_b = cc.build_employee_report(
            **employee_kwargs(task_id="TASK-031", target=TARGET_B))
        self.assertNotEqual(cc.dedup_key(env_a), cc.dedup_key(env_b))
        ok_a, _ = cc.validate_envelope(env_a)
        ok_b, _ = cc.validate_envelope(env_b)
        self.assertTrue(ok_a and ok_b)
        self.assertEqual(env_a["target"], TARGET_A)
        self.assertEqual(env_b["target"], TARGET_B)

    def test_message_identity_fields(self):
        env = cc.build_employee_report(**employee_kwargs())
        for field in ("sender", "recipient", "target", "task_id",
                      "message_type", "timestamp", "status"):
            self.assertTrue(env.get(field), field)
        key1 = cc.dedup_key(env)
        key2 = cc.dedup_key(dict(env))
        self.assertEqual(key1, key2)

    def test_duplicate_messages_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = os.path.join(tmp, "seen.json")
            env = cc.build_employee_report(**employee_kwargs())
            self.assertFalse(cc.is_duplicate(env, state))
            self.assertTrue(cc.mark_seen(env, state))
            self.assertTrue(cc.is_duplicate(env, state))
            other = cc.build_employee_report(
                **employee_kwargs(task_id="TASK-099"))
            self.assertFalse(cc.is_duplicate(other, state))

    def test_malformed_messages_rejected(self):
        ok, errors = cc.validate_envelope({"task_id": "TASK-1"})
        self.assertFalse(ok)
        self.assertTrue(errors)
        ok, _ = cc.validate_envelope("not-a-dict")
        self.assertFalse(ok)
        env = cc.build_employee_report(**employee_kwargs())
        del env["summary"]
        ok, errors = cc.validate_envelope(env)
        self.assertFalse(ok)
        env = cc.build_user_update(**user_update_kwargs())
        record = cc.send_user_update(env, is_user_task=True,
                                     runner=RunnerSpy())
        # well-formed user update still sends; malformed must not
        self.assertTrue(record["sent"])
        bad = dict(env)
        del bad["target"]
        record = cc.send_user_update(bad, is_user_task=True,
                                     runner=RunnerSpy())
        self.assertFalse(record["sent"])
        self.assertIn("malformed", record["reason"])

    def test_sensitive_data_redacted(self):
        secret_bearer = "Bearer supersecretbearermu563"
        secret_cookie = "Cookie: session=cookie-secret-42"
        secret_password = "password=hunter2hunter2"
        secret_jwt = ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0."
                      "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJVadQssw5c")
        joined = " ".join([secret_bearer, secret_cookie, secret_password, secret_jwt])
        env = cc.build_employee_report(**employee_kwargs(summary=joined))
        red = cc.redact_envelope(env)
        text = cc.format_employee_caveman(env) + cc.format_task_completed(
            cc.build_user_update(summary=joined, task_id="TASK-023",
                                 target=TARGET_A, findings=[], evidence=[],
                                 next_action="validator-review"))
        self.assertIn("[REDACTED]", text)
        for raw in ("supersecretbearer", "cookie-secret-42", "hunter2hunter2", secret_jwt):
            self.assertNotIn(raw, text)
            self.assertNotIn(raw, json.dumps(red))

    def test_telegram_transport_failure_is_non_critical(self):
        env = cc.build_user_update(**user_update_kwargs())

        def failing_runner(cmd):
            raise TimeoutError("network down")

        record = cc.send_user_update(env, is_user_task=True, runner=failing_runner)
        self.assertFalse(record["sent"])
        self.assertIn("transport-error", record["reason"])

    def test_target_isolation(self):
        env = cc.build_employee_report(**employee_kwargs())
        ok, errors = cc.check_target_isolation(env)
        self.assertTrue(ok, errors)
        bad = cc.build_employee_report(**employee_kwargs(
            evidence_paths=["/home/tr0j3n/websec-assess/workspace/x"]))
        ok, errors = cc.check_target_isolation(bad)
        self.assertFalse(ok)
        traversal = cc.build_employee_report(**employee_kwargs(
            evidence_paths=["workspace/../../etc/passwd"]))
        ok, _ = cc.check_target_isolation(traversal)
        self.assertFalse(ok)


if __name__ == "__main__":
    unittest.main()
