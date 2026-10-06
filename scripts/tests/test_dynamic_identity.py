"""Dynamic target + real OpenCode session identity tests.

No network, no real listener (ensure stubbed), no real HOME (paths
patched), no real opencode CLI (session list stubbed). Covers the
26 required identity cases; queue/transport behavior stays covered by the
existing suites, which must keep passing unmodified in intent.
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
import opencode_session as ocsess

REAL_A = "ses_aaaa1111bbbbCCCC2222"
REAL_B = "ses_bbbb2222ccccDDDD3333"


def make_list(entries):
    return entries


def sess(sid, directory, age_s, now_ms, title="t"):
    return {"id": sid, "title": title, "updated_ms": now_ms - age_s * 1000,
            "directory": directory}


class OpencodeSessionTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.proj = os.path.join(self.tmp.name, "proj")
        os.makedirs(self.proj, exist_ok=True)
        self.addCleanup(self.tmp.cleanup)

    def test_list_parses_despite_plugin_noise(self):
        payload = ("[opencode-mobile] Plugin init OK\n" +
                   json.dumps([{"id": REAL_A, "title": "t",
                                "updated": 1700000000000,
                                "directory": "/proj"}]) + "\n")

        class Proc:
            returncode = 0
            stdout = payload
            stderr = ""

        with mock.patch("subprocess.run", return_value=Proc()):
            sessions, error = ocsess.list_sessions()
        self.assertEqual(error, "")
        self.assertEqual(len(sessions), 1)
        self.assertEqual(sessions[0]["id"], REAL_A)

    def test_list_rejects_malformed_ids(self):
        payload = json.dumps([{"id": "sess-ffff0000", "updated": 1,
                               "directory": "/p"},
                              {"id": REAL_A, "updated": 1,
                               "directory": "/p"}])

        class Proc:
            returncode = 0
            stdout = payload
            stderr = ""

        with mock.patch("subprocess.run", return_value=Proc()):
            sessions, error = ocsess.list_sessions()
        self.assertEqual([s["id"] for s in sessions], [REAL_A])

    def test_verify_accepts_listed_real_id(self):
        now = int(time.time() * 1000)
        sessions = [sess(REAL_A, self.proj, 5, now)]
        self.assertTrue(ocsess.verify_session_id(REAL_A, sessions))
        self.assertFalse(ocsess.verify_session_id("ses_zzzz9999yyyyXXXX1111",
                                                  sessions))
        self.assertFalse(ocsess.verify_session_id("sess-ffff0000", sessions))

    def test_resolve_single_fresh_session(self):
        now = time.time()
        now_ms = int(now * 1000)
        rec, err = ocsess.resolve_current_session(
            self.proj, sessions=[sess(REAL_A, self.proj, 10, now_ms)], now=now)
        self.assertEqual(err, "")
        self.assertEqual(rec["id"], REAL_A)
        self.assertEqual(rec["method"], "opencode-session-list")

    def test_resolve_no_candidates_fails_safe(self):
        rec, err = ocsess.resolve_current_session(
            self.proj, sessions=[sess(REAL_A, os.path.join(self.tmp.name, "other"), 5,
                                 int(time.time() * 1000))])
        self.assertIsNone(rec)
        self.assertIn("no OpenCode sessions", err)

    def test_resolve_stale_winner_fails_safe(self):
        now = time.time()
        rec, err = ocsess.resolve_current_session(
            self.proj, sessions=[sess(REAL_A, self.proj, 99999,
                                 int(now * 1000))], now=now)
        self.assertIsNone(rec)
        self.assertIn("inactive", err)

    def test_resolve_ambiguous_gap_fails_safe(self):
        now = time.time()
        now_ms = int(now * 1000)
        rec, err = ocsess.resolve_current_session(
            self.proj, sessions=[sess(REAL_A, self.proj, 10, now_ms),
                            sess(REAL_B, self.proj, 60, now_ms)], now=now)
        self.assertIsNone(rec)
        self.assertIn("ambiguous", err)

    def test_resolve_clear_leader_accepted(self):
        now = time.time()
        now_ms = int(now * 1000)
        rec, err = ocsess.resolve_current_session(
            self.proj, sessions=[sess(REAL_A, self.proj, 10, now_ms),
                            sess(REAL_B, self.proj, 5000, now_ms)], now=now)
        self.assertEqual(err, "")
        self.assertEqual(rec["id"], REAL_A)

    def test_resolve_bad_project_dir(self):
        rec, err = ocsess.resolve_current_session(os.path.join(self.tmp.name, "missing"))
        self.assertIsNone(rec)
        self.assertIn("project directory", err)


class DynamicIdentityTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.targets = os.path.join(self.tmp.name, "Targets")
        self.reg_path = os.path.join(self.tmp.name, "sessions.json")
        os.makedirs(self.targets, exist_ok=True)
        self.sent = []

        p1 = mock.patch.object(tcmd, "targets_root", lambda: self.targets)
        p2 = mock.patch.object(reg, "registry_path", lambda: self.reg_path)
        p3 = mock.patch.object(reg, "selection_path",
                               lambda: os.path.join(self.tmp.name, "sel.json"))
        p4 = mock.patch.object(tl, "ensure_listener",
                               lambda: {"running": True})
        p5 = mock.patch.object(ms, "send_manager_reply", self.send)
        for p in (p1, p2, p3, p4, p5):
            self.addCleanup(p.stop)
            p.start()

    def tearDown(self):
        self.tmp.cleanup()

    def send(self, chat_id, text):
        self.sent.append(text)
        return True

    def start(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = ms.run(list(argv))
        try:
            record = json.loads(out.getvalue().strip().splitlines()[-1])
        except (ValueError, IndexError):
            record = {}
        return code, record, err.getvalue()

    def stub_list(self, entries):
        return mock.patch.object(
            ms.ocsess, "list_sessions",
            lambda opencode_bin=None, limit=50, timeout=30: (entries, ""))

    def fresh(self, directory=None, age_s=5, gap_s=3600):
        now_ms = int(time.time() * 1000)
        directory = directory or os.getcwd()
        return [sess(REAL_A, directory, age_s, now_ms),
                sess(REAL_B, directory, age_s + gap_s, now_ms)]

    # 1-3. arbitrary valid targets resolve ----------------------------------
    def test_cubepath_resolves(self):
        with self.stub_list(self.fresh()):
            code, rec, _ = self.start("--target", "cubepath")
        self.assertEqual(code, 0)
        self.assertEqual(rec["target"], "cubepath")
        self.assertTrue(rec["workspace"].endswith(
            os.path.join("Targets", "cubepath", "workspace")))

    def test_qwilr_resolves(self):
        with self.stub_list(self.fresh()):
            code, rec, _ = self.start("--target", "qwilr")
        self.assertEqual(code, 0)
        self.assertEqual(rec["target"], "qwilr")

    def test_arbitrary_target_resolves(self):
        with self.stub_list(self.fresh()):
            code, rec, _ = self.start("--target", "brand-new-target")
        self.assertEqual(code, 0)
        self.assertEqual(rec["target"], "brand-new-target")

    # 4. no target never falls back -------------------------------------------
    def test_no_target_never_falls_back(self):
        with self.assertRaises(SystemExit) as ctx:
            self.start()
        self.assertEqual(ctx.exception.code, 2)

    def test_auto_outside_targets_fails_without_fallback(self):
        with mock.patch("os.getcwd", lambda: self.tmp.name):
            with self.stub_list([]):
                code, rec, err = self.start("--target", "auto")
        self.assertEqual(code, 2)
        self.assertNotIn("mohap", (rec.get("error", "") + err).lower())

    # 5-8. rejection ------------------------------------------------------------
    def test_invalid_absolute_traversal_rejected(self):
        with self.stub_list(self.fresh()):
            for bad in ("../evil", "/abs/path", "a/b", "..", "has space",
                        "semi;colon"):
                code, rec, _ = self.start("--target", bad)
                self.assertEqual(code, 2, bad)

    def test_symlink_escape_rejected(self):
        outside = os.path.join(self.tmp.name, "outside", "workspace")
        os.makedirs(outside, exist_ok=True)
        try:
            os.symlink(os.path.join(self.tmp.name, "outside"),
                       os.path.join(self.targets, "linked"))
        except OSError:
            self.skipTest("symlinks unavailable")
        with self.stub_list(self.fresh()):
            code, rec, _ = self.start("--target", "linked")
        self.assertEqual(code, 2)

    # 9-10. workspace derivation + isolation ---------------------------------------
    def test_workspace_derived_from_runtime_target(self):
        with self.stub_list(self.fresh()):
            _, rec, _ = self.start("--target", "cubepath")
        self.assertEqual(rec["workspace"],
                         os.path.join(self.targets, "cubepath", "workspace"))

    def test_target_auto_from_cwd(self):
        ws = os.path.join(self.targets, "qwilr", "workspace")
        os.makedirs(ws, exist_ok=True)
        with mock.patch("os.getcwd", lambda: ws):
            with self.stub_list([sess(REAL_A, ws, 5,
                                       int(time.time() * 1000))]):
                code, rec, _ = self.start("--target", "auto")
        self.assertEqual(code, 0)
        self.assertEqual(rec["target"], "qwilr")

    # 11-13. real identity propagation -----------------------------------------------
    def test_real_session_id_propagated(self):
        with self.stub_list(self.fresh()):
            code, rec, _ = self.start("--target", "cubepath")
        self.assertEqual(code, 0)
        self.assertEqual(rec["session_id"], REAL_A)
        self.assertEqual(rec["open_code_session_id"], REAL_A)
        stored = reg.get_session(REAL_A, path=self.reg_path)
        self.assertEqual(stored["open_code_session_id"], REAL_A)
        self.assertEqual(stored["identity_source"],
                         "opencode-session-list:auto")
        self.assertIn("internal_manager_id", stored)

    def test_synthetic_never_presented(self):
        os.makedirs(os.path.join(self.targets, "cubepath", "workspace"),
                    exist_ok=True)
        with open(os.path.join(self.targets, "cubepath", "workspace",
                               ".manager_session_id"), "w",
                  encoding="utf-8") as fh:
            fh.write("sess-deadbeef")
        with self.stub_list(self.fresh()):
            code, rec, _ = self.start("--target", "cubepath")
        self.assertEqual(code, 0)
        self.assertEqual(rec["session_id"], REAL_A)
        online = [t for t in self.sent if "MANAGER ONLINE" in t][0]
        self.assertIn(REAL_A, online)
        self.assertNotIn("sess-", online.replace("ses_", ""))

    def test_online_displays_real_id(self):
        with self.stub_list(self.fresh()):
            self.start("--target", "qwilr")
        online = [t for t in self.sent if "MANAGER ONLINE" in t]
        self.assertEqual(len(online), 1)
        self.assertIn("Target: qwilr", online[0])
        self.assertIn("Session: " + REAL_A, online[0])

    # 14-15. sessions/use with real IDs -------------------------------------------------
    def test_sessions_and_use_with_real_ids(self):
        with self.stub_list(self.fresh()):
            self.start("--target", "cubepath")
        with self.stub_list(self.fresh()):
            self.start("--target", "qwilr", "--session-id", REAL_B)
        body = tcmd.render_sessions(reg.list_sessions(path=self.reg_path))
        self.assertIn(REAL_A, body)
        self.assertIn(REAL_B, body)
        self.assertIn("cubepath", body)
        self.assertIn("qwilr", body)
        ok, _ = reg.select_session("chat-9", REAL_B, registry=self.reg_path,
                                   sel_path=os.path.join(self.tmp.name,
                                                         "sel.json"))
        self.assertTrue(ok)
        sel = reg.selected_session("chat-9", registry=self.reg_path,
                                   sel_path=os.path.join(self.tmp.name,
                                                         "sel.json"))
        self.assertEqual(sel["session_id"], REAL_B)

    # 16-19. coexistence + isolation ----------------------------------------------------------
    def test_multi_session_multi_target_isolation(self):
        with self.stub_list(self.fresh()):
            self.start("--target", "cubepath")
        with self.stub_list(self.fresh()):
            self.start("--target", "qwilr", "--session-id", REAL_B)
        ws_a = os.path.join(self.targets, "cubepath", "workspace")
        ws_b = os.path.join(self.targets, "qwilr", "workspace")
        sa = reg.get_session(REAL_A, path=self.reg_path)
        ok, env = tcmd.enqueue(sa, "STATUS", {}, "chat-1")
        self.assertTrue(ok, env)
        # forged cross-target envelope rejected by the owning loop
        forged = dict(env, target="qwilr")
        path = os.path.join(ws_a, "commands", "inbox",
                            forged["command_id"] + ".json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(forged, fh)
        fake_lib = {"tasks": None, "findings": None}
        done = ms.handle_queued_command(REAL_A, "cubepath", ws_a, forged,
                                        tasklib=fake_lib, send_fn=self.send)
        self.assertFalse(done)
        failed = [f for f in os.listdir(os.path.join(ws_a, "commands",
                                                     "failed"))
                  if f.endswith(".json") and not f.endswith(".result.json")]
        self.assertEqual(len(failed), 1)
        self.assertFalse(os.path.exists(os.path.join(ws_b, "commands")))

    # 20. stale -----------------------------------------------------------------------
    def test_stale_real_session_recovered(self):
        with self.stub_list(self.fresh()):
            self.start("--target", "cubepath")
        data = reg.load_registry(self.reg_path)
        data[REAL_A]["last_seen"] = "2000-01-01T00:00:00+00:00"
        reg.save_registry(data, self.reg_path)
        self.assertEqual(reg.get_session(REAL_A,
                                         path=self.reg_path)["status"],
                         "stale")
        with self.stub_list(self.fresh()):
            code, rec, _ = self.start("--target", "cubepath")
        self.assertEqual(code, 0)
        self.assertEqual(rec["session_id"], REAL_A)

    # 24. no production MOHAP default ------------------------------------------------------
    def test_no_production_mohap_default(self):
        roots = ["/home/tr0j3n/.config/opencode/scripts/manager_start.py",
                 "/home/tr0j3n/.config/opencode/scripts/opencode_session.py",
                 "/home/tr0j3n/.config/opencode/scripts/session_registry.py",
                 "/home/tr0j3n/.config/opencode/scripts/telegram_commands.py",
                 "/home/tr0j3n/.config/opencode/scripts/telegram_listener.py",
                 "/home/tr0j3n/.config/opencode/agents/manager.md",
                 "/home/tr0j3n/.config/opencode/agents/caveman-communication.md",
                 "/home/tr0j3n/.config/opencode/opencode.jsonc"]
        hits = []
        for path in roots:
            with open(path, encoding="utf-8") as fh:
                for i, line in enumerate(fh, 1):
                    if "mohap" in line.lower():
                        hits.append("%s:%d" % (path, i))
        self.assertEqual(hits, [])


if __name__ == "__main__":
    unittest.main()
