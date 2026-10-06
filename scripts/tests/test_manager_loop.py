"""Tests for the executable Manager main loop (serve mode).

No network (send stubbed), no real listener (ensure stubbed), no real HOME
(targets_root + registry paths patched). Task/finding queues are fakes
implementing the same transition rules as the existing queue libraries.
"""

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import session_registry as reg
import telegram_commands as tcmd
import telegram_listener as tl
import manager_start as ms


TASK_FLOW = {
    "queued": ["running", "cancelled", "blocked"],
    "running": ["completed", "failed", "blocked"],
    "blocked": ["running", "cancelled"],
    "completed": [],
    "failed": [],
    "cancelled": [],
}

FINDING_FLOW = {
    "discovered": ["suspected", "rejected"],
    "suspected": ["validation_pending", "rejected"],
    "validation_pending": ["confirmed", "rejected", "inconclusive"],
    "confirmed": ["reported", "rejected"],
    "inconclusive": ["rejected", "validation_pending"],
    "rejected": [],
    "reported": [],
}

VALID_AGENTS = ("recon", "web", "api", "authz", "business-logic",
                "client-side", "validator-review", "reporter")


class FakeTasks:
    def __init__(self):
        self.tasks = {}
        self.n = 0

    def list_tasks(self):
        return list(self.tasks.values())

    def get_task(self, tid):
        return self.tasks.get(tid)

    def create_task(self, objective, agent, priority=1, dependencies=None,
                    input_files=None):
        if agent not in VALID_AGENTS:
            raise SystemExit(2)
        self.n += 1
        tid = "TASK-%03d" % self.n
        task = {"task_id": tid, "agent": agent, "objective": objective,
                "priority": priority, "dependencies": dependencies or [],
                "status": "queued"}
        self.tasks[tid] = task
        return task

    def transition_task(self, tid, target):
        task = self.tasks.get(tid)
        if task is None:
            raise SystemExit("not found")
        if target not in TASK_FLOW.get(task["status"], []):
            raise SystemExit("illegal transition")
        task["status"] = target
        return task


class FakeFindings:
    def __init__(self):
        self.findings = {}

    def list_findings(self):
        return list(self.findings.values())

    def get_finding(self, fid):
        return self.findings.get(fid)

    def put(self, fid, status):
        self.findings[fid] = {"finding_id": fid, "status": status}

    def transition_finding(self, fid, target):
        finding = self.findings.get(fid)
        if finding is None:
            raise SystemExit("not found")
        if target not in FINDING_FLOW.get(finding["status"], []):
            raise SystemExit("illegal transition")
        finding["status"] = target
        return finding


class ManagerLoopTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.targets = os.path.join(self.tmp.name, "Targets")
        self.reg_path = os.path.join(self.tmp.name, "sessions.json")
        os.makedirs(self.targets, exist_ok=True)
        self.sent = []
        self.fake = {"tasks": FakeTasks(), "findings": FakeFindings()}

        def fake_ensure():
            return {"running": True, "pid": 999999, "started": False}

        p1 = mock.patch.object(tcmd, "targets_root", lambda: self.targets)
        p2 = mock.patch.object(reg, "registry_path", lambda: self.reg_path)
        p3 = mock.patch.object(reg, "selection_path",
                               lambda: os.path.join(self.tmp.name, "sel.json"))
        p4 = mock.patch.object(tl, "LISTENER_STATE_FILE",
                               os.path.join(self.tmp.name, "lst.json"))
        p5 = mock.patch.object(tl, "ensure_listener", fake_ensure)
        p6 = mock.patch.object(ms, "get_tasklib", lambda root: self.fake)
        for p in (p1, p2, p3, p4, p5, p6):
            self.addCleanup(p.stop)
            p.start()

    def tearDown(self):
        self.tmp.cleanup()

    # -- helpers ---------------------------------------------------------
    def send(self, chat_id, text):
        self.sent.append((chat_id, text))
        return True

    def ws(self, target="mohap"):
        path = os.path.join(self.targets, target, "workspace")
        os.makedirs(path, exist_ok=True)
        return path

    def register(self, sid="sess-aaaa1111", target="mohap"):
        ws = self.ws(target)
        ok, rec = reg.register(sid, target, ws, path=self.reg_path)
        self.assertTrue(ok, rec)
        return ws

    def queue(self, ws, ctype, payload, sid="sess-aaaa1111",
              target="mohap", chat="chat-1"):
        session = reg.get_session(sid, path=self.reg_path)
        ok, env = tcmd.enqueue(session, ctype, payload, chat)
        self.assertTrue(ok, env)
        if target != "mohap" or sid != "sess-aaaa1111":
            # forge cross-session/cross-target envelope for rejection tests
            env = dict(env, session_id=sid, target=target)
            path = os.path.join(ws, "commands", "inbox",
                                env["command_id"] + ".json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(env, fh)
        return env

    def state(self, ws, sub):
        d = os.path.join(ws, "commands", sub)
        if not os.path.isdir(d):
            return []
        return sorted(f for f in os.listdir(d)
                      if f.endswith(".json") and not f.endswith(".result.json"))

    def handle(self, sid, target, ws, env):
        return ms.handle_queued_command(sid, target, ws, env,
                                        tasklib=self.fake, send_fn=self.send)

    # -- startup / ONLINE --------------------------------------------------
    def test_online_notification_generated(self):
        seen = []

        def fake_send(chat_id, text):
            seen.append(text)
            return True

        import time as _time
        now_ms = int(_time.time() * 1000)
        stub = [{"id": "ses_eeee1111ffffCCCC2222", "title": "t",
                 "updated_ms": now_ms, "directory": os.getcwd()}]
        with mock.patch.object(ms.ocsess, "list_sessions",
                               lambda opencode_bin=None, limit=50,
                               timeout=30: (stub, "")):
            with mock.patch.object(ms, "send_manager_reply", fake_send):
                out = io.StringIO()
                with redirect_stdout(out):
                    code = ms.run(["--target", "mohap"])
        self.assertEqual(code, 0)
        rec = json.loads(out.getvalue().strip().splitlines()[-1])
        self.assertTrue(rec["ok"])
        self.assertTrue(rec["online_notified"])
        self.assertEqual(len(seen), 1)
        self.assertIn("MANAGER ONLINE", seen[0])
        self.assertIn("mohap", seen[0])
        self.assertIn(rec["session_id"], seen[0])
        self.assertNotIn("BOT_TOKEN", seen[0])

    def test_listener_ensured_at_startup(self):
        calls = []
        import time as _time
        stub = [{"id": "ses_ffff2222ggggDDDD3333", "title": "t",
                 "updated_ms": int(_time.time() * 1000),
                 "directory": os.getcwd()}]
        with mock.patch.object(ms.ocsess, "list_sessions",
                               lambda opencode_bin=None, limit=50,
                               timeout=30: (stub, "")):
            with mock.patch.object(
                    ms.tglisten, "ensure_listener",
                    side_effect=lambda: calls.append(1) or {"running": True}):
                with mock.patch.object(ms, "send_manager_reply",
                                       lambda c, t: True):
                    out = io.StringIO()
                    with redirect_stdout(out):
                        code = ms.run(["--target", "mohap"])
        self.assertEqual(code, 0)
        self.assertEqual(len(calls), 1)

    # -- STATUS / TASKS through the Manager ----------------------------------
    def test_status_executes_through_manager(self):
        ws = self.register()
        env = self.queue(ws, "STATUS", {})
        self.assertTrue(self.handle("sess-aaaa1111", "mohap", ws, env))
        self.assertEqual(self.state(ws, "inbox"), [])
        self.assertEqual(len(self.state(ws, "completed")), 1)
        body = self.sent[-1][1]
        self.assertIn("Target: mohap", body)
        self.assertIn("Manager:", body)

    def test_tasks_executes_through_manager(self):
        ws = self.register()
        os.makedirs(os.path.join(ws, "tasks"), exist_ok=True)
        with open(os.path.join(ws, "tasks", "TASK-001.json"), "w",
                  encoding="utf-8") as fh:
            json.dump({"task_id": "TASK-001", "agent": "recon",
                       "objective": "probe x", "status": "completed"}, fh)
        env = self.queue(ws, "TASKS", {})
        self.assertTrue(self.handle("sess-aaaa1111", "mohap", ws, env))
        body = self.sent[-1][1]
        self.assertIn("TASKS", body)
        self.assertIn("TASK-001", body)

    # -- ownership rejection ---------------------------------------------------
    def test_wrong_session_command_rejected(self):
        ws = self.register()
        self.register("sess-bbbb2222", "mohap")
        env = self.queue(ws, "STATUS", {}, sid="sess-bbbb2222")
        self.assertFalse(self.handle("sess-aaaa1111", "mohap", ws, env))
        # left untouched for its owning session
        self.assertEqual(len(self.state(ws, "inbox")), 1)
        self.assertEqual(self.state(ws, "completed"), [])
        self.assertEqual(self.sent, [])

    def test_wrong_target_command_rejected(self):
        ws = self.register()
        env = self.queue(ws, "STATUS", {}, target="OTHER")
        self.assertFalse(self.handle("sess-aaaa1111", "mohap", ws, env))
        self.assertEqual(len(self.state(ws, "failed")), 1)
        self.assertIn("mismatch", self.sent[-1][1].lower())

    # -- /task -------------------------------------------------------------------
    def test_task_creates_existing_task(self):
        ws = self.register()
        env = self.queue(ws, "CREATE_TASK",
                         {"description": "Test GraphQL authorization"})
        self.assertTrue(self.handle("sess-aaaa1111", "mohap", ws, env))
        task = self.fake["tasks"].get_task("TASK-001")
        self.assertIsNotNone(task)
        self.assertEqual(task["agent"], "api")
        self.assertEqual(task["status"], "queued")
        self.assertIn("TASK CREATED", self.sent[-1][1])
        self.assertIn("TASK-001", self.sent[-1][1])

    def test_agent_routing(self):
        self.assertEqual(ms.route_agent("Test GraphQL authorization"), "api")
        self.assertEqual(ms.route_agent("password reset flaws"), "authz")
        self.assertEqual(ms.route_agent("reflected XSS probe"), "web")
        self.assertEqual(ms.route_agent("DOM sink review"), "client-side")
        self.assertEqual(ms.route_agent("coupon double spend"), "business-logic")
        self.assertEqual(ms.route_agent("something entirely new"), "recon")

    # -- /hunt ----------------------------------------------------------------------
    def test_hunt_starts_recon_flow(self):
        ws = self.register()
        env = self.queue(ws, "START_HUNT", {"description": "mohap"})
        self.assertTrue(self.handle("sess-aaaa1111", "mohap", ws, env))
        task = self.fake["tasks"].get_task("TASK-001")
        self.assertEqual(task["agent"], "recon")
        self.assertIn("HUNT STARTED", self.sent[-1][1])

    def test_hunt_reuses_running_recon(self):
        ws = self.register()
        self.fake["tasks"].create_task("recon running", "recon")
        env = self.queue(ws, "START_HUNT", {"description": ""})
        self.handle("sess-aaaa1111", "mohap", ws, env)
        self.assertEqual(len(self.fake["tasks"].list_tasks()), 1)
        self.assertIn("TASK-001", self.sent[-1][1])

    # -- /stop -------------------------------------------------------------------------
    def test_stop_uses_task_transitions(self):
        ws = self.register()
        self.fake["tasks"].create_task("probe", "recon")
        env = self.queue(ws, "STOP_TASK", {"task_id": "TASK-001"})
        self.assertTrue(self.handle("sess-aaaa1111", "mohap", ws, env))
        self.assertEqual(self.fake["tasks"].get_task("TASK-001")["status"],
                         "cancelled")
        self.assertIn("STOPPED", self.sent[-1][1])

    def test_stop_running_refused_structured(self):
        ws = self.register()
        self.fake["tasks"].create_task("probe", "recon")
        self.fake["tasks"].transition_task("TASK-001", "running")
        env = self.queue(ws, "STOP_TASK", {"task_id": "TASK-001"})
        self.assertTrue(self.handle("sess-aaaa1111", "mohap", ws, env))
        self.assertEqual(self.fake["tasks"].get_task("TASK-001")["status"],
                         "running")
        self.assertIn("STOP REFUSED", self.sent[-1][1])

    # -- /retest ----------------------------------------------------------------------------
    def test_retest_uses_validation_flow(self):
        ws = self.register()
        self.fake["findings"].put("FINDING-003", "suspected")
        env = self.queue(ws, "RETEST_FINDING", {"finding_id": "FINDING-003"})
        self.assertTrue(self.handle("sess-aaaa1111", "mohap", ws, env))
        self.assertEqual(
            self.fake["findings"].get_finding("FINDING-003")["status"],
            "validation_pending")
        body = self.sent[-1][1]
        self.assertIn("RETEST QUEUED", body)
        self.assertIn("FINDING-003", body)

    def test_retest_never_confirms(self):
        ws = self.register()
        self.fake["findings"].put("FINDING-003", "confirmed")
        env = self.queue(ws, "RETEST_FINDING", {"finding_id": "FINDING-003"})
        self.handle("sess-aaaa1111", "mohap", ws, env)
        self.assertEqual(
            self.fake["findings"].get_finding("FINDING-003")["status"],
            "confirmed")
        self.assertIn("REFUSED", self.sent[-1][1])

    # -- /report ---------------------------------------------------------------------------------
    def test_report_without_confirmed_skipped(self):
        ws = self.register()
        self.fake["findings"].put("FINDING-003", "suspected")
        env = self.queue(ws, "GENERATE_REPORT", {})
        self.assertTrue(self.handle("sess-aaaa1111", "mohap", ws, env))
        self.assertIn("nothing to report", self.sent[-1][1].lower())
        self.assertEqual(self.fake["tasks"].list_tasks(), [])

    def test_report_with_confirmed_queues_reporter(self):
        ws = self.register()
        self.fake["findings"].put("FINDING-003", "confirmed")
        env = self.queue(ws, "GENERATE_REPORT", {})
        self.assertTrue(self.handle("sess-aaaa1111", "mohap", ws, env))
        task = self.fake["tasks"].get_task("TASK-001")
        self.assertEqual(task["agent"], "reporter")
        self.assertIn("REPORT QUEUED", self.sent[-1][1])

    # -- loop, sessions, isolation ---------------------------------------------------------------
    def test_serve_once_lifecycle(self):
        ws = self.register()
        self.queue(ws, "TASKS", {})
        n = ms.serve_loop("sess-aaaa1111", "mohap", ws, interval=0,
                          once=True, tasklib=self.fake, send_fn=self.send,
                          sleep_fn=lambda s: None)
        self.assertEqual(n, 1)
        self.assertEqual(len(self.state(ws, "completed")), 1)
        # shutdown marks OFFLINE (history kept, not deleted)
        rec = reg.get_session("sess-aaaa1111", path=self.reg_path)
        self.assertEqual(rec["status"], "offline")
        self.assertIn("OFFLINE", self.sent[-1][1])

    def test_multiple_sessions_coexist(self):
        ws_a = self.register("sess-aaaa1111", "mohap")
        ws_b = self.register("sess-bbbb2222", "target2")
        fake_b = {"tasks": FakeTasks(), "findings": FakeFindings()}
        self.queue(ws_a, "TASKS", {})
        ms.serve_loop("sess-aaaa1111", "mohap", ws_a, interval=0, once=True,
                      tasklib=self.fake, send_fn=self.send,
                      sleep_fn=lambda s: None)
        self.assertEqual(len(self.state(ws_a, "completed")), 1)
        self.assertEqual(self.state(ws_b, "inbox"), [])
        self.assertEqual(self.state(ws_b, "completed"), [])
        rec_b = reg.get_session("sess-bbbb2222", path=self.reg_path)
        self.assertEqual(rec_b["status"], "online")

    def test_tokens_never_enter_queues(self):
        # Portable adaptation: production asserts with the real configured
        # token; the export ships no secret, so exercise the same invariant
        # with a synthetic token (reload picks up the env override).
        os.environ["TELEGRAM_BOT_TOKEN"] = "synthetic-test-token-abc123"
        import importlib
        import telegram_notify
        importlib.reload(telegram_notify)
        from telegram_notify import BOT_TOKEN

        assert BOT_TOKEN == "synthetic-test-token-abc123"

        ws = self.register()
        env = self.queue(ws, "CREATE_TASK", {"description": "probe x"})
        path = os.path.join(ws, "commands", "inbox",
                            env["command_id"] + ".json")
        with open(path, encoding="utf-8") as fh:
            raw = fh.read()
        self.assertNotIn("BOT_TOKEN", raw)
        self.assertNotIn(BOT_TOKEN, raw)

    def test_no_shell_or_employee_execution_in_loop(self):
        with open(os.path.join(os.path.dirname(
                os.path.dirname(os.path.abspath(__file__))),
                "manager_start.py"), encoding="utf-8") as fh:
            src = fh.read()
        for banned in ("os.system", "shell=True", "eval(", "exec("):
            self.assertNotIn(banned, src)
        for mod in ("subprocess", "os.system"):
            self.assertNotIn("import " + mod, src)


if __name__ == "__main__":
    unittest.main()
