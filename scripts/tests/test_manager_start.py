"""Deterministic tests for manager_start.py (Option A + B).

No network, no real listener processes (ensure_listener mocked), no real
HOME touched (targets_root + registry paths patched to temp dirs), no real
opencode CLI (session list stubbed with real-shaped IDs).
"""

import io
import json
import os
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import session_registry as reg
import telegram_commands as tcmd
import telegram_listener as tl
import manager_start as ms

REAL_A = "ses_aaaa1111bbbbCCCC2222"
REAL_B = "ses_bbbb2222ccccDDDD3333"


def stub_sessions(now_ms=None, second_gap_ms=3600000):
    now = now_ms if now_ms is not None else int(time.time() * 1000)
    return [
        {"id": REAL_A, "title": "current", "updated_ms": now,
         "directory": os.getcwd()},
        {"id": REAL_B, "title": "older", "updated_ms": now - second_gap_ms,
         "directory": os.getcwd()},
    ]


class ManagerStartTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.targets = os.path.join(self.tmp.name, "Targets")
        self.reg_path = os.path.join(self.tmp.name, "sessions.json")
        os.makedirs(self.targets, exist_ok=True)
        self.ensure_calls = []

        def fake_ensure():
            self.ensure_calls.append(1)
            return {"running": True, "pid": 123456, "started": False}

        p1 = mock.patch.object(tcmd, "targets_root", lambda: self.targets)
        p2 = mock.patch.object(reg, "registry_path", lambda: self.reg_path)
        p3 = mock.patch.object(reg, "selection_path",
                               lambda: os.path.join(self.tmp.name, "sel.json"))
        p4 = mock.patch.object(tl, "ensure_listener", fake_ensure)
        p5 = mock.patch.object(ms, "send_manager_reply",
                               lambda chat_id, text: True)
        p6 = mock.patch.object(ms.ocsess, "list_sessions",
                               lambda opencode_bin=None, limit=50,
                               timeout=30: (stub_sessions(), ""))
        self.addCleanup(p1.stop)
        self.addCleanup(p2.stop)
        self.addCleanup(p3.stop)
        self.addCleanup(p4.stop)
        self.addCleanup(p5.stop)
        self.addCleanup(p6.stop)
        p1.start()
        p2.start()
        p3.start()
        p4.start()
        p5.start()
        p6.start()

    def tearDown(self):
        self.tmp.cleanup()

    def start(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = ms.run(list(argv))
        try:
            record = json.loads(out.getvalue().strip().splitlines()[-1])
        except (ValueError, IndexError):
            record = {}
        return code, record, err.getvalue()

    def ws(self, target="mohap"):
        return os.path.join(self.targets, target, "workspace")

    def test_first_start_registers(self):
        code, rec, _ = self.start("--target", "mohap", "--current-task", "t")
        self.assertEqual(code, 0)
        self.assertTrue(rec["ok"])
        self.assertEqual(rec["session_id"], REAL_A)
        self.assertEqual(rec["open_code_session_id"], REAL_A)
        self.assertEqual(rec["identity_source"], "opencode-session-list:auto")
        self.assertEqual(rec["workspace"], self.ws("mohap"))
        self.assertTrue(rec["created_new"])
        self.assertEqual(len(self.ensure_calls), 1)
        with open(os.path.join(self.ws("mohap"), ".manager_session_id"),
                  encoding="utf-8") as fh:
            self.assertEqual(fh.read(), REAL_A)
        stored = reg.get_session(REAL_A, path=self.reg_path)
        self.assertEqual(stored["status"], "online")
        self.assertEqual(stored["target"], "mohap")
        self.assertEqual(stored["open_code_session_id"], REAL_A)

    def test_restart_reuses_persistent_id_but_collides_while_live(self):
        _, rec1, _ = self.start("--target", "mohap")
        code, rec2, _ = self.start("--target", "mohap")
        self.assertEqual(code, 3)
        self.assertFalse(rec2["ok"])
        self.assertIn("already active", rec2["error"])

    def test_stale_session_reused(self):
        _, rec1, _ = self.start("--target", "mohap")
        data = reg.load_registry(self.reg_path)
        data[rec1["session_id"]]["last_seen"] = "2000-01-01T00:00:00+00:00"
        reg.save_registry(data, self.reg_path)
        code, rec2, _ = self.start("--target", "mohap")
        self.assertEqual(code, 0)
        self.assertTrue(rec2["ok"])
        self.assertEqual(rec2["session_id"], rec1["session_id"])
        self.assertFalse(rec2["created_new"])

    def test_force_takeover(self):
        _, rec1, _ = self.start("--target", "mohap")
        code, rec2, _ = self.start("--target", "mohap", "--force")
        self.assertEqual(code, 0)
        self.assertEqual(rec2["session_id"], rec1["session_id"])

    def test_invalid_targets_rejected(self):
        for bad in ("../evil", "..", "/abs/path", "a/b", "has space",
                    "semi;colon", "dq\"q", "sq'q", "", "a" * 65):
            code, rec, _ = self.start("--target", bad)
            self.assertEqual(code, 2, bad)
            self.assertFalse(rec["ok"])

    def test_invalid_session_id_rejected(self):
        for bad in ("bad id", "../x", "a/b", "ab", "x" * 65,
                    "sess-custom0001"):
            code, rec, _ = self.start("--target", "mohap",
                                    "--session-id", bad)
            self.assertEqual(code, 2, bad)

    def test_unknown_real_shaped_id_rejected(self):
        code, rec, _ = self.start(
            "--target", "mohap", "--session-id", "ses_zzzz9999yyyyXXXX1111")
        self.assertEqual(code, 2)
        self.assertIn("not found", rec["error"])

    def test_explicit_session_id_accepted_and_persisted(self):
        code, rec, _ = self.start("--target", "mohap",
                                "--session-id", REAL_B)
        self.assertEqual(code, 0)
        self.assertEqual(rec["session_id"], REAL_B)
        self.assertEqual(rec["identity_source"],
                         "opencode-session-list:explicit")
        with open(os.path.join(self.ws("mohap"), ".manager_session_id"),
                  encoding="utf-8") as fh:
            self.assertEqual(fh.read(), REAL_B)

    def test_tampered_session_file_regenerates(self):
        self.start("--target", "mohap", "--force")
        with open(os.path.join(self.ws("mohap"), ".manager_session_id"),
                  "w", encoding="utf-8") as fh:
            fh.write("not a valid id!!")
        # stale the live record so the fresh id can register
        data = reg.load_registry(self.reg_path)
        for rec in data.values():
            rec["last_seen"] = "2000-01-01T00:00:00+00:00"
        reg.save_registry(data, self.reg_path)
        code, rec, _ = self.start("--target", "mohap")
        self.assertEqual(code, 0)
        self.assertTrue(rec["created_new"])
        self.assertEqual(rec["session_id"], REAL_A)
        with open(os.path.join(self.ws("mohap"), ".manager_session_id"),
                  encoding="utf-8") as fh:
            self.assertEqual(fh.read(), REAL_A)

    def test_legacy_synthetic_file_replaced(self):
        os.makedirs(self.ws("mohap"), exist_ok=True)
        with open(os.path.join(self.ws("mohap"), ".manager_session_id"),
                  "w", encoding="utf-8") as fh:
            fh.write("sess-55e6f9ba")
        code, rec, _ = self.start("--target", "mohap")
        self.assertEqual(code, 0)
        # synthetic legacy content never verifies: real ID takes over
        self.assertEqual(rec["session_id"], REAL_A)
        self.assertNotIn("sess-", rec["session_id"].replace("ses_", ""))

    def test_listener_failure_still_registers(self):
        with mock.patch.object(tl, "ensure_listener",
                               side_effect=RuntimeError("boom")):
            code, rec, _ = self.start("--target", "mohap")
        self.assertEqual(code, 0)
        self.assertTrue(rec["ok"])
        self.assertIn("error", rec["listener"])

    def test_registration_failure_exits_nonzero(self):
        with mock.patch.object(reg, "register",
                               return_value=(False, "disk gone")):
            code, rec, _ = self.start("--target", "mohap")
        self.assertEqual(code, 1)
        self.assertFalse(rec["ok"])

    def test_websec_assess_workspace_rejected(self):
        evil = os.path.join(self.targets, "websec-assess", "workspace")
        os.makedirs(evil, exist_ok=True)
        _ws, error = ms.resolve_workspace("websec-assess")
        self.assertIsNotNone(error)
        self.assertIn("websec-assess", error)

    def test_symlink_escape_rejected(self):
        outside = os.path.join(self.tmp.name, "outside", "workspace")
        os.makedirs(outside, exist_ok=True)
        link = os.path.join(self.targets, "linked")
        try:
            os.symlink(os.path.join(self.tmp.name, "outside"), link)
        except OSError:
            self.skipTest("symlinks unavailable")
        _ws, error = ms.resolve_workspace("linked")
        self.assertIsNotNone(error)

    def test_targets_isolated(self):
        _, a, _ = self.start("--target", "mohap", "--session-id", REAL_A)
        _, b, _ = self.start("--target", "other-target",
                             "--session-id", REAL_B)
        self.assertNotEqual(a["session_id"], b["session_id"])
        self.assertNotEqual(a["workspace"], b["workspace"])
        sessions = reg.list_sessions(path=self.reg_path)
        self.assertEqual(len(sessions), 2)

    def test_same_opencode_session_second_target_collides(self):
        code, _, _ = self.start("--target", "mohap")
        self.assertEqual(code, 0)
        # one OpenCode session drives one target: reusing its ID elsewhere
        # is refused instead of silently hijacking the first registration
        code, rec, _ = self.start("--target", "other-target")
        self.assertEqual(code, 3)
        self.assertIn("already active", rec["error"])


if __name__ == "__main__":
    unittest.main()
