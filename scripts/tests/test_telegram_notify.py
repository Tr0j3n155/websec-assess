import io
import json
import os
import sys
import tempfile
import unittest
import urllib.error
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import telegram_notify

TOKEN = "test-token-abc123"
CHAT = "test-chat-999"


class FakeResponse:
    def __init__(self, payload):
        self.payload = payload

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self):
        return json.dumps(self.payload).encode("utf-8")


def finding_args(**overrides):
    base = {
        "--type": "CONFIRMED_FINDING",
        "--status": "CONFIRMED",
        "--title": "IDOR in orders endpoint",
        "--severity": "High",
        "--target": "https://target.example.com",
        "--impact": "Reads other user order data.",
        "--evidence": "Attacker session read victim order.",
        "--finding-id": "FINDING-001",
        "--report": "workspace/report/FINDING-001.report.md",
    }
    base.update(overrides)
    flat = []
    for key, value in base.items():
        flat.extend([key, value])
    return flat


class TelegramNotifyTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state = os.path.join(self.tmp.name, "notify.json")
        self.calls = []

    def tearDown(self):
        self.tmp.cleanup()

    def run_script(self, args, token=TOKEN, chat=CHAT):
        with mock.patch.object(telegram_notify, "BOT_TOKEN", token):
            with mock.patch.object(telegram_notify, "CHAT_ID", chat):
                out = io.StringIO()
                err = io.StringIO()
                with mock.patch.object(sys, "stdout", out):
                    with mock.patch.object(sys, "stderr", err):
                        code = telegram_notify.run(args + ["--state-file", self.state])
                return code, json.loads(out.getvalue()), err.getvalue()

    def fake_success(self, payload=None):
        def send(request, timeout=None):
            self.calls.append(request)
            return FakeResponse(payload or {"ok": True, "result": {"message_id": 7}})

        return mock.patch("urllib.request.urlopen", side_effect=send)

    def posted_text(self):
        request = self.calls[0]
        body = json.loads(request.data.decode("utf-8"))
        return request.get_full_url(), body

    def test_missing_token_fails_safely(self):
        with self.fake_success() as sender:
            code, payload, err = self.run_script(finding_args(), token="")
        self.assertEqual(code, 0)
        self.assertFalse(payload["sent"])
        self.assertIn("BOT_TOKEN", payload["reason"])
        sender.assert_not_called()

    def test_missing_chat_id_fails_safely(self):
        with self.fake_success() as sender:
            code, payload, err = self.run_script(finding_args(), chat="")
        self.assertEqual(code, 0)
        self.assertFalse(payload["sent"])
        self.assertIn("CHAT_ID", payload["reason"])
        sender.assert_not_called()

    def test_confirmed_triggers_notification(self):
        with self.fake_success():
            code, payload, err = self.run_script(finding_args())
        self.assertEqual(code, 0)
        self.assertTrue(payload["sent"])
        self.assertEqual(payload["type"], "CONFIRMED_FINDING")
        url, body = self.posted_text()
        self.assertIn(TOKEN, url)
        self.assertEqual(body["chat_id"], CHAT)
        self.assertIn("CONFIRMED SECURITY FINDING", body["text"])

    def test_api_failure_continues_workflow(self):

        failure = mock.patch(
            "urllib.request.urlopen",
            side_effect=urllib.error.URLError("unreachable"),
        )
        with failure:
            code, payload, err = self.run_script(finding_args())
        self.assertEqual(code, 0)
        self.assertFalse(payload["sent"])
        self.assertTrue(payload["reason"].startswith("api-error"))
        self.assertNotIn(TOKEN, err)

    def test_rejected_does_not_notify(self):

        with self.fake_success() as sender:
            code, payload, err = self.run_script(
                finding_args(**{"--status": "REJECTED"})
            )
        self.assertEqual(code, 0)
        self.assertFalse(payload["sent"])
        self.assertIn("rejected", payload["reason"])
        sender.assert_not_called()

    def test_inconclusive_does_not_notify(self):

        with self.fake_success() as sender:
            code, payload, err = self.run_script(
                finding_args(**{"--status": "INCONCLUSIVE"})
            )
        self.assertEqual(code, 0)
        self.assertFalse(payload["sent"])
        self.assertIn("inconclusive", payload["reason"])
        sender.assert_not_called()

    def test_duplicate_notifications_suppressed(self):

        with self.fake_success() as sender:
            first_code, first, err1 = self.run_script(finding_args())
            second_code, second, err2 = self.run_script(finding_args())
        self.assertTrue(first["sent"])
        self.assertFalse(second["sent"])
        self.assertEqual(second["reason"], "duplicate")
        self.assertEqual(first["dedup_key"], second["dedup_key"])
        self.assertEqual(sender.call_count, 1)

    def test_secrets_redacted_and_state_clean(self):
        secret_bearer = "Bearer supersecretbearermu563"
        secret_cookie = "Cookie: session=cookie-secret-42"
        secret_password = "password=hunter2hunter2"
        secret_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJVadQssw5c"

        args = finding_args(
            **{"--evidence": " ".join([secret_bearer, secret_cookie, secret_password, secret_jwt])}
        )
        with self.fake_success():
            code, payload, err = self.run_script(args)
        self.assertTrue(payload["sent"])
        url, body = self.posted_text()
        text = body["text"]
        self.assertIn("[REDACTED]", text)
        for raw in ["supersecretbearer", "cookie-secret-42", "hunter2hunter2", secret_jwt]:
            self.assertNotIn(raw, text)
        with open(self.state, "r", encoding="utf-8") as handle:
            state_raw = handle.read()
        for raw in ["supersecretbearer", "cookie-secret-42", "hunter2hunter2", secret_jwt]:
            self.assertNotIn(raw, state_raw)

    def test_token_never_in_output(self):
        with self.fake_success():
            code, payload, err = self.run_script(finding_args())
        out = io.StringIO()
        out.write(json.dumps(payload))
        self.assertNotIn(TOKEN, out.getvalue())
        self.assertNotIn(TOKEN, err)

    def test_critical_high_alert_gate(self):

        medium = finding_args(**{"--type": "CRITICAL_HIGH_ALERT", "--severity": "Medium"})
        with self.fake_success() as sender:
            code, payload, err = self.run_script(medium)
        self.assertFalse(payload["sent"])
        self.assertIn("severity", payload["reason"])
        sender.assert_not_called()
        critical = finding_args(
            **{
                "--type": "CRITICAL_HIGH_ALERT",
                "--severity": "Critical",
                "--finding-id": "FINDING-002",
            }
        )
        with self.fake_success():
            code, payload, err = self.run_script(critical)
        self.assertTrue(payload["sent"])
        url, body = self.posted_text()
        self.assertIn("CRITICAL/HIGH SECURITY ALERT", body["text"])

    def test_retest_fixed(self):

        args = [
            "--type", "RETEST_FIXED",
            "--title", "IDOR in orders endpoint",
            "--target", "https://target.example.com",
            "--finding-id", "FINDING-003",
            "--detail", "Retest returns 403 for cross-user access.",
        ]
        with self.fake_success():
            code, payload, err = self.run_script(args)
        self.assertTrue(payload["sent"])
        url, body = self.posted_text()
        self.assertTrue(body["text"].startswith("✅ RETEST FIXED"))

    def test_retest_still_vulnerable(self):

        args = [
            "--type", "RETEST_STILL_VULNERABLE",
            "--title", "IDOR in orders endpoint",
            "--target", "https://target.example.com",
            "--finding-id", "FINDING-004",
            "--detail", "Retest still returns victim data.",
        ]
        with self.fake_success():
            code, payload, err = self.run_script(args)
        self.assertTrue(payload["sent"])
        url, body = self.posted_text()
        self.assertTrue(body["text"].startswith("🚨 RETEST STILL VULNERABLE"))

    def test_retest_inconclusive(self):

        args = [
            "--type", "RETEST_INCONCLUSIVE",
            "--title", "IDOR in orders endpoint",
            "--target", "https://target.example.com",
            "--finding-id", "FINDING-005",
            "--detail", "Target unreachable during retest window.",
        ]
        with self.fake_success():
            code, payload, err = self.run_script(args)
        self.assertTrue(payload["sent"])
        url, body = self.posted_text()
        self.assertTrue(body["text"].startswith("⚠️ RETEST INCONCLUSIVE"))

    def test_hunt_completed(self):

        args = [
            "--type", "HUNT_COMPLETED",
            "--targets", "https://target.example.com",
            "--agents", "recon,web,api,authz",
            "--confirmed", "2",
            "--rejected", "5",
            "--inconclusive", "1",
            "--high-critical", "FINDING-001 (High)",
            "--reports", "workspace/final-report.md",
        ]
        with self.fake_success():
            code, payload, err = self.run_script(args)
        self.assertTrue(payload["sent"])
        url, body = self.posted_text()
        self.assertTrue(body["text"].startswith("🏁 HUNT COMPLETED"))
        self.assertIn("workspace/final-report.md", body["text"])


    def test_task_completed(self):

        args = [
            "--type", "TASK_COMPLETED",
            "--title", "Assess example target",
            "--target", "https://target.example.com",
            "--detail", "Hunt finished: 2 confirmed findings reported.",
            "--report", "workspace/final-report.md",
        ]
        with self.fake_success():
            code, payload, err = self.run_script(args)
        self.assertEqual(code, 0)
        self.assertTrue(payload["sent"])
        self.assertEqual(payload["type"], "TASK_COMPLETED")
        url, body = self.posted_text()
        self.assertTrue(body["text"].startswith("✅ TASK COMPLETED"))
        self.assertIn("Assess example target", body["text"])
        self.assertIn("Status: COMPLETED", body["text"])
        self.assertIn("workspace/final-report.md", body["text"])

    def test_task_completed_dedup(self):

        args = [
            "--type", "TASK_COMPLETED",
            "--title", "Assess example target",
            "--target", "https://target.example.com",
            "--detail", "Done.",
        ]
        with self.fake_success() as sender:
            first_code, first, err1 = self.run_script(args)
            second_code, second, err2 = self.run_script(args)
        self.assertTrue(first["sent"])
        self.assertFalse(second["sent"])
        self.assertEqual(second["reason"], "duplicate")
        self.assertEqual(sender.call_count, 1)


if __name__ == "__main__":
    unittest.main()
