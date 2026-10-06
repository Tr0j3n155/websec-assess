"""Deterministic unit tests for the global Telegram control plane.

Covers the 23 required cases: parsing, /help, /sessions, /use, selection,
auto-selection, multi-session rejection, envelopes, target isolation, path
traversal, unauthorized chats, duplicate updates/commands, stale sessions,
atomic queue writes, malformed/oversized input, Manager consumption,
completed/failed lifecycles, single-instance lock, A/B isolation, and
Telegram failure handling. No network, no real credentials, no real
listener processes (Popen mocked).
"""

import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import session_registry as reg
import telegram_commands as tcmd
import telegram_listener as tl

CHAT = "test-chat-1"
CHAT2 = "test-chat-2"
TOKEN = "test-token"
UID = 0


def nxt():
    global UID
    UID += 1
    return UID


def update(text, chat_id=CHAT, uid=None):
    return {"update_id": uid or nxt(),
            "message": {"chat": {"id": chat_id}, "text": text}}


class ControlPlaneTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.targets = os.path.join(self.tmp.name, "Targets")
        self.reg_path = os.path.join(self.tmp.name, "sessions.json")
        self.sel_path = os.path.join(self.tmp.name, "selection.json")
        self.lst_path = os.path.join(self.tmp.name, "listener.json")
        self.lock_path = os.path.join(self.tmp.name, "listener.lock")
        self.log_path = os.path.join(self.tmp.name, "listener.log")
        self.replies = []

        p1 = mock.patch.object(tcmd, "targets_root", lambda: self.targets)
        p2 = mock.patch.object(reg, "registry_path", lambda: self.reg_path)
        p3 = mock.patch.object(reg, "selection_path", lambda: self.sel_path)
        p4 = mock.patch.object(tl, "LISTENER_STATE_FILE", self.lst_path)
        p5 = mock.patch.object(tl, "LOCK_FILE", self.lock_path)
        self.addCleanup(p1.stop)
        self.addCleanup(p2.stop)
        self.addCleanup(p3.stop)
        self.addCleanup(p4.stop)
        self.addCleanup(p5.stop)
        p1.start()
        p2.start()
        p3.start()
        p4.start()
        p5.start()

    def tearDown(self):
        self.tmp.cleanup()

    # -- helpers ---------------------------------------------------------
    def send(self, chat_id, text):
        self.replies.append((chat_id, text))
        return True

    def state(self):
        return tl.load_listener_state(self.lst_path)

    def make_target(self, name):
        ws = os.path.join(self.targets, name, "workspace")
        os.makedirs(os.path.join(ws, "tasks"), exist_ok=True)
        os.makedirs(os.path.join(ws, "findings"), exist_ok=True)
        return ws

    def register(self, sid, target):
        ws = self.make_target(target)
        ok, rec = reg.register(sid, target, ws, path=self.reg_path)
        self.assertTrue(ok, rec)
        return ws

    def handle(self, text, chat_id=CHAT, uid=None, **kw):
        kw.setdefault("token", TOKEN)
        kw.setdefault("chat", CHAT if chat_id == CHAT else chat_id)
        # handle_update authenticates against the passed configured chat
        kw["chat"] = CHAT if chat_id in (CHAT,) else kw.get("chat", chat_id)
        return tl.handle_update(update(text, chat_id, uid), self.state(),
                                send_fn=self.send, state_path=self.lst_path,
                                **kw)

    def inbox(self, ws):
        d = os.path.join(ws, "commands", "inbox")
        if not os.path.isdir(d):
            return []
        return sorted(f for f in os.listdir(d) if f.endswith(".json"))

    # -- 1. command parsing ------------------------------------------------
    def test_01_command_parsing(self):
        (cmd, arg), err = tcmd.parse_command("/task Test GraphQL auth")
        self.assertIsNone(err)
        self.assertEqual((cmd, arg), ("task", "Test GraphQL auth"))
        (cmd, arg), err = tcmd.parse_command("/status@mybot")
        self.assertIsNone(err)
        self.assertEqual(cmd, "status")
        payload, err = tcmd.validate_arg("stop", "TASK-021")
        self.assertIsNone(err)
        self.assertEqual(payload, {"task_id": "TASK-021"})
        payload, err = tcmd.validate_arg("retest", "finding-003")
        self.assertIsNone(err)
        self.assertEqual(payload, {"finding_id": "FINDING-003"})

    # -- 2. /help -----------------------------------------------------------
    def test_02_help(self):
        self.handle("/help", chat=CHAT)
        self.assertEqual(len(self.replies), 1)
        body = self.replies[0][1]
        for needle in ("/sessions", "/use", "/status", "/tasks", "/task",
                       "/hunt", "/stop", "/retest", "/report"):
            self.assertIn(needle, body)

    # -- 3. /sessions --------------------------------------------------------
    def test_03_sessions(self):
        self.register("sess-aaaa1111", "MOHAP")
        self.register("sess-bbbb2222", "TARGETB")
        self.handle("/sessions", chat=CHAT)
        body = self.replies[-1][1]
        self.assertIn("sess-aaaa1111", body)
        self.assertIn("MOHAP", body)
        self.assertIn("sess-bbbb2222", body)
        self.assertIn("TARGETB", body)
        self.assertNotIn(TOKEN, body)

    # -- 4. /use --------------------------------------------------------------
    def test_04_use(self):
        self.register("sess-aaaa1111", "MOHAP")
        self.handle("/use sess-aaaa1111", chat=CHAT)
        body = self.replies[-1][1]
        self.assertIn("Selected session", body)
        self.assertIn("sess-aaaa1111", body)
        self.assertIn("MOHAP", body)
        sel = reg.load_selection(self.sel_path)
        self.assertEqual(sel[CHAT], "sess-aaaa1111")
        # unknown session rejected
        self.handle("/use sess-zzzz9999", chat=CHAT)
        self.assertIn("Unknown session", self.replies[-1][1])

    # -- 5. per-chat selection -------------------------------------------------
    def test_05_session_selection_per_chat(self):
        self.register("sess-aaaa1111", "MOHAP")
        self.register("sess-bbbb2222", "TARGETB")
        self.handle("/use sess-aaaa1111", chat_id=CHAT, chat=CHAT)
        self.handle("/use sess-bbbb2222", chat_id=CHAT2, chat=CHAT2)
        sel = reg.load_selection(self.sel_path)
        self.assertEqual(sel[CHAT], "sess-aaaa1111")
        self.assertEqual(sel[CHAT2], "sess-bbbb2222")

    # -- 6. single-session auto-selection ---------------------------------------
    # /status is queued for the Manager session (listener never executes).
    def test_06_single_session_auto_selection(self):
        ws = self.register("sess-aaaa1111", "MOHAP")
        self.handle("/status", chat=CHAT)
        files = self.inbox(ws)
        self.assertEqual(len(files), 1)
        with open(os.path.join(ws, "commands", "inbox", files[0]),
                  encoding="utf-8") as fh:
            env = json.load(fh)
        self.assertEqual(env["command_type"], "STATUS")
        self.assertEqual(env["session_id"], "sess-aaaa1111")
        self.assertIn("Manager will report status", self.replies[-1][1])

    # -- 7. multi-session rejection without selection ----------------------------
    def test_07_multi_session_rejection_without_selection(self):
        ws_a = self.register("sess-aaaa1111", "MOHAP")
        self.register("sess-bbbb2222", "TARGETB")
        self.handle("/status", chat=CHAT)
        body = self.replies[-1][1]
        self.assertIn("/use", body)
        self.assertEqual(self.inbox(ws_a), [])

    # -- 8. command envelope creation --------------------------------------------
    def test_08_command_envelope_creation(self):
        ws = self.register("sess-aaaa1111", "MOHAP")
        self.handle("/task Test GraphQL authorization", chat=CHAT)
        files = self.inbox(ws)
        self.assertEqual(len(files), 1)
        with open(os.path.join(ws, "commands", "inbox", files[0]),
                  encoding="utf-8") as fh:
            env = json.load(fh)
        self.assertEqual(env["command_type"], "CREATE_TASK")
        self.assertEqual(env["session_id"], "sess-aaaa1111")
        self.assertEqual(env["target"], "MOHAP")
        self.assertEqual(env["source"], "telegram")
        self.assertEqual(env["chat_id"], CHAT)
        self.assertEqual(env["payload"]["description"],
                         "Test GraphQL authorization")
        for field in ("command_id", "created_at"):
            self.assertTrue(env[field])
        ok, errors = tcmd.validate_envelope(env)
        self.assertTrue(ok, errors)
        self.assertNotIn("BOT_TOKEN", json.dumps(env))
        self.assertIn("Queued CREATE_TASK", self.replies[-1][1])

    # -- 9. target isolation -------------------------------------------------------
    def test_09_target_isolation(self):
        ws_a = self.register("sess-aaaa1111", "MOHAP")
        ws_b = self.register("sess-bbbb2222", "TARGETB")
        # Tampered registry workspace must not resolve.
        data = reg.load_registry(self.reg_path)
        data["sess-aaaa1111"]["workspace"] = ws_b
        reg.save_registry(data, self.reg_path)
        session = reg.get_session("sess-aaaa1111", path=self.reg_path)
        _ws, error = tcmd.resolve_workspace(session)
        self.assertIsNotNone(error)
        # Restore; enqueue proves data lands only in the owning workspace.
        data["sess-aaaa1111"]["workspace"] = ws_a
        reg.save_registry(data, self.reg_path)
        session = reg.get_session("sess-aaaa1111", path=self.reg_path)
        ok, env = tcmd.enqueue(session, "CREATE_TASK", {"description": "x"},
                               CHAT)
        self.assertTrue(ok, env)
        self.assertEqual(len(self.inbox(ws_a)), 1)
        self.assertEqual(self.inbox(ws_b), [])

    # -- 10. path traversal rejection ----------------------------------------------
    def test_10_path_traversal_rejection(self):
        self.register("sess-aaaa1111", "MOHAP")
        for bad in ("/hunt ../../etc", "/use ../evil", "/stop TASK-1/../../x",
                    "/task ok", "/hunt ~/secret"):
            before = len(self.replies)
            if bad == "/task ok":
                continue
            self.handle(bad, chat=CHAT)
            self.assertIn("Error", self.replies[-1][1])
            self.assertGreater(len(self.replies), before)
        evil = {"session_id": "sess-aaaa1111", "target": "MOHAP",
                "workspace": os.path.join(self.targets, "..", "evil",
                                          "workspace")}
        _ws, error = tcmd.resolve_workspace(evil)
        self.assertIsNotNone(error)

    # -- 11. unauthorized chat rejection ----------------------------------------------
    def test_11_unauthorized_chat_rejection(self):
        ws = self.register("sess-aaaa1111", "MOHAP")
        tl.handle_update(update("/status", "intruder-chat"), self.state(),
                         token=TOKEN, chat=CHAT, send_fn=self.send,
                         state_path=self.lst_path)
        self.assertEqual(self.replies, [])
        self.assertEqual(self.inbox(ws), [])

    # -- 12. duplicate update rejection -------------------------------------------------
    def test_12_duplicate_update_rejection(self):
        self.register("sess-aaaa1111", "MOHAP")
        uid = nxt()
        self.handle("/sessions", chat=CHAT, uid=uid)
        self.assertEqual(len(self.replies), 1)
        tl.handle_update(update("/sessions", CHAT, uid), self.state(),
                         token=TOKEN, chat=CHAT, send_fn=self.send,
                         state_path=self.lst_path)
        self.assertEqual(len(self.replies), 1)

    # -- 13. duplicate command rejection ---------------------------------------------------
    def test_13_duplicate_command_rejection(self):
        ws = self.register("sess-aaaa1111", "MOHAP")
        self.handle("/task Test GraphQL authorization", chat=CHAT)
        self.handle("/task Test GraphQL authorization", chat=CHAT)
        self.assertEqual(len(self.inbox(ws)), 1)
        self.assertIn("Duplicate command ignored", self.replies[-1][1])

    # -- 14. stale session detection ----------------------------------------------------------
    def test_14_stale_session_detection(self):
        self.register("sess-aaaa1111", "MOHAP")
        data = reg.load_registry(self.reg_path)
        data["sess-aaaa1111"]["last_seen"] = "2000-01-01T00:00:00+00:00"
        reg.save_registry(data, self.reg_path)
        record = reg.get_session("sess-aaaa1111", path=self.reg_path)
        self.assertEqual(record["status"], "stale")
        self.handle("/status", chat=CHAT)
        body = self.replies[-1][1]
        self.assertIn("no active", body.lower())

    # -- 15. atomic queue creation ---------------------------------------------------------------
    def test_15_atomic_queue_creation(self):
        ws = self.register("sess-aaaa1111", "MOHAP")
        self.handle("/task Atomic write check", chat=CHAT)
        inbox = os.path.join(ws, "commands", "inbox")
        leftovers = [f for f in os.listdir(inbox) if f.endswith(".tmp")]
        self.assertEqual(leftovers, [])
        self.assertEqual(len(self.inbox(ws)), 1)

    # -- 16. malformed command rejection --------------------------------------------------------------
    def test_16_malformed_command_rejection(self):
        self.register("sess-aaaa1111", "MOHAP")
        for bad in ("hello no slash", "/frobnicate x", "/task", "/task   ",
                    "/stop not-a-task", "/retest 123", "/status extra"):
            self.handle(bad, chat=CHAT)
            self.assertIn("Error", self.replies[-1][1], bad)

    # -- 17. oversized command rejection ------------------------------------------------------------------
    def test_17_oversized_command_rejection(self):
        self.register("sess-aaaa1111", "MOHAP")
        self.handle("/status " + "x" * 3000, chat=CHAT)
        self.assertIn("too long", self.replies[-1][1])
        self.handle("/task " + "y" * 1500, chat=CHAT)
        self.assertIn("too long", self.replies[-1][1])

    # -- 18. Manager command consumption ---------------------------------------------------------------------
    def test_18_manager_command_consumption(self):
        ws = self.register("sess-aaaa1111", "MOHAP")
        self.handle("/task Consume me", chat=CHAT)
        pending = tcmd.poll_inbox(ws)
        self.assertEqual(len(pending), 1)
        cmd_id = pending[0]["command_id"]
        ok, env = tcmd.claim(ws, cmd_id, session_id="sess-aaaa1111")
        self.assertTrue(ok, env)
        self.assertEqual(tcmd.poll_inbox(ws), [])
        self.assertTrue(os.path.exists(
            os.path.join(ws, "commands", "processing", cmd_id + ".json")))
        # wrong-session claim rejected
        self.handle("/task Second", chat=CHAT)
        cmd2 = tcmd.poll_inbox(ws)[0]["command_id"]
        ok, err = tcmd.claim(ws, cmd2, session_id="sess-xxxx0000")
        self.assertFalse(ok)

    # -- 19. completed lifecycle ----------------------------------------------------------------------------------
    def test_19_completed_command_lifecycle(self):
        ws = self.register("sess-aaaa1111", "MOHAP")
        self.handle("/report", chat=CHAT)
        cmd_id = tcmd.poll_inbox(ws)[0]["command_id"]
        tcmd.claim(ws, cmd_id, session_id="sess-aaaa1111")
        ok, out = tcmd.complete(ws, cmd_id, {"report": "final-report.md"})
        self.assertTrue(ok, out)
        self.assertTrue(os.path.exists(
            os.path.join(ws, "commands", "completed", cmd_id + ".json")))
        with open(os.path.join(ws, "commands", "completed",
                               cmd_id + ".result.json"), encoding="utf-8") as fh:
            result = json.load(fh)
        self.assertEqual(result["verdict"], "completed")

    # -- 20. failed lifecycle ------------------------------------------------------------------------------------------
    def test_20_failed_command_lifecycle(self):
        ws = self.register("sess-aaaa1111", "MOHAP")
        self.handle("/report", chat=CHAT)
        cmd_id = tcmd.poll_inbox(ws)[0]["command_id"]
        tcmd.claim(ws, cmd_id, session_id="sess-aaaa1111")
        ok, out = tcmd.fail(ws, cmd_id, {"error": "no confirmed findings"})
        self.assertTrue(ok, out)
        self.assertTrue(os.path.exists(
            os.path.join(ws, "commands", "failed", cmd_id + ".json")))
        with open(os.path.join(ws, "commands", "failed",
                               cmd_id + ".result.json"), encoding="utf-8") as fh:
            result = json.load(fh)
        self.assertEqual(result["verdict"], "failed")

    # -- 21. single-instance protection --------------------------------------------------------------------------------------
    def test_21_listener_single_instance_protection(self):
        tl.write_lock(os.getpid(), self.lock_path)
        status = tl.listener_status(self.lock_path)
        self.assertTrue(status["running"])
        with mock.patch.object(tl.subprocess, "Popen") as popen:
            result = tl.ensure_listener(path=self.lock_path,
                                        log_path=self.log_path)
        popen.assert_not_called()
        self.assertTrue(result["running"])
        self.assertFalse(result["started"])
        # stale lock -> exactly one spawn
        tl.write_lock(2 ** 30, self.lock_path)
        self.assertFalse(tl.listener_status(self.lock_path)["running"])

        class FakeProc:
            pid = 424242

        with mock.patch.object(tl.subprocess, "Popen",
                               return_value=FakeProc()) as popen:
            result = tl.ensure_listener(path=self.lock_path,
                                        log_path=self.log_path)
        self.assertEqual(popen.call_count, 1)
        self.assertTrue(result["started"])
        self.assertEqual(result["pid"], 424242)

    # -- 22. Manager A/B isolation -----------------------------------------------------------------------------------------------
    def test_22_manager_ab_isolation(self):
        ws_a = self.register("sess-aaaa1111", "MOHAP")
        ws_b = self.register("sess-bbbb2222", "TARGETB")
        self.handle("/use sess-aaaa1111", chat=CHAT)
        self.handle("/task Task for A", chat=CHAT)
        self.assertEqual(len(self.inbox(ws_a)), 1)
        self.assertEqual(self.inbox(ws_b), [])
        self.handle("/use sess-bbbb2222", chat=CHAT)
        self.handle("/task Task for B", chat=CHAT)
        self.assertEqual(len(self.inbox(ws_a)), 1)
        self.assertEqual(len(self.inbox(ws_b)), 1)
        with open(os.path.join(ws_b, "commands", "inbox",
                               self.inbox(ws_b)[0]), encoding="utf-8") as fh:
            env = json.load(fh)
        self.assertEqual(env["target"], "TARGETB")
        self.assertEqual(env["session_id"], "sess-bbbb2222")

    # -- 23. Telegram failure handling -----------------------------------------------------------------------------------------------
    def test_23_telegram_failure_handling(self):
        def boom(offset):
            raise TimeoutError("network down")

        runs = tl.run_forever(once=False, max_iterations=3, get_fn=boom,
                              token=TOKEN, chat=CHAT,
                              state_path=self.lst_path,
                              sleep_fn=lambda s: None)
        self.assertEqual(runs, 3)

        def failing_send(chat_id, text):
            raise ConnectionError("send down")

        self.register("sess-aaaa1111", "MOHAP")
        # a failing control-channel send must not propagate
        tl.handle_update(update("/sessions", CHAT), self.state(),
                         token=TOKEN, chat=CHAT, send_fn=failing_send,
                         state_path=self.lst_path)

    def test_no_shell_execution_with_user_input(self):
        listener_path = os.path.join(os.path.dirname(
            os.path.dirname(os.path.abspath(__file__))),
            "telegram_listener.py")
        with open(listener_path, encoding="utf-8") as handle:
            src = handle.read()
        for banned in ("os.system", "shell=True", "eval(", "exec("):
            self.assertNotIn(banned, src)


if __name__ == "__main__":
    unittest.main()
