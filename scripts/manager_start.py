"""Deterministic Manager startup bootstrap (stdlib only).

Single bootstrap command for every Manager session::

    python3 ~/.config/opencode/scripts/manager_start.py --target <TARGET>
    python3 ~/.config/opencode/scripts/manager_start.py --target auto

Steps performed:
  1. Resolve the target: explicit --target, or --target auto derived from
     the current ~/Targets/<TARGET>[/workspace] directory. No defaults,
     no fallbacks — unresolvable targets fail safely.
  2. Resolve the canonical target workspace (~/Targets/<TARGET>/workspace/),
     verified with realpath to stay under ~/Targets/.
  3. Resolve the authoritative REAL OpenCode session ID: explicit
     --session-id (verified against `opencode session list`), else the
     persistent workspace file (accepted only if it still verifies as
     real), else guarded auto-resolution scoped to the project directory.
     Legacy synthetic sess-<hex> file content never verifies and is
     replaced. Nothing here invents an identity.
  4. Refuse to overwrite a live session ("Manager session already active");
     safely reuse the same session ID when the previous one is stale/offline.
  5. Ensure the ONE global Telegram listener (imported, never duplicated).
  6. REGISTER the session via the existing session_registry implementation,
     recording open_code_session_id / identity_source explicitly.
  7. Perform an initial heartbeat via the existing registry API.
  8. Send a MANAGER ONLINE notification via the existing telegram_notify
     transport (non-critical: send failure never fails startup).
8. Send a MANAGER ONLINE notification via the existing telegram_notify
   transport (non-critical: send failure never fails startup).

`serve` mode (`manager_start.py serve --target <TARGET>`) runs the same
bootstrap and then enters the executable main loop in the SAME session:
heartbeat, poll the target command queue, claim only own commands
(session/target/workspace verified), execute via the existing task and
finding queue libraries, complete/fail, and reply to Telegram through the
existing transport. SIGTERM/SIGINT shuts down cleanly (session OFFLINE).

Exits 0 only when registration succeeded. Prints a JSON record to stdout
in all cases; human-readable errors go to stderr. Never raises tracebacks
for expected failures (usage/validation/collision).
"""

import argparse
import json
import os
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import session_registry as registry  # noqa: E402
import telegram_commands as tgcmd  # noqa: E402
import telegram_listener as tglisten  # noqa: E402
import telegram_notify as tnotify  # noqa: E402 (transport reuse only)
import opencode_session as ocsess  # noqa: E402 (real session resolver)

SESSION_ID_FILENAME = ".manager_session_id"
WEBSEC_SCRIPTS = os.environ.get(
    "WEBSEC_ASSESS_SCRIPTS", os.path.dirname(os.path.realpath(__file__)))

STOP_SERVE = False


def eprint(message):
    sys.stderr.write("manager_start: %s\n" % message)
    sys.stderr.flush()


def fail(message, code=1):
    eprint(message)
    sys.stdout.write(json.dumps({"ok": False, "error": message},
                                sort_keys=True) + "\n")
    sys.stdout.flush()
    return code


def send_manager_reply(chat_id, text):
    """Outbound control reply via the existing telegram_notify transport.

    Same Bot API path, same credentials source, same redaction/truncation
    as every other notification. Never raises; returns True on send.
    """
    try:
        safe = tnotify.truncate(tnotify.redact(text))
        token, chat, error = tnotify.load_config()
        if error:
            eprint("reply skipped (%s)" % error)
            return False
        ok, _response, err = tnotify.post_to_telegram(
            token, str(chat_id or chat), safe, 10)
        if not ok:
            eprint("reply failed (%s)" % err)
        return ok
    except Exception as exc:
        eprint("reply error (%s)" % type(exc).__name__)
        return False


def online_text(target, session_id):
    return "\n".join([
        "MANAGER ONLINE",
        "",
        "Target: %s" % tnotify.redact(target),
        "Session: %s" % tnotify.redact(session_id),
        "Status: ONLINE",
    ])


def offline_text(target, session_id):
    return "\n".join([
        "MANAGER OFFLINE",
        "",
        "Target: %s" % tnotify.redact(target),
        "Session: %s" % tnotify.redact(session_id),
        "Status: OFFLINE",
    ])


def validate_target(target):
    if not isinstance(target, str) or not tgcmd.TARGET_ID_RE.match(target):
        return False
    if target in (".", ".."):
        return False
    return True


def resolve_workspace(target):
    """Canonical workspace for a target id; (path, error)."""
    expected = tgcmd.canonical_workspace(target)
    if not expected:
        return None, "invalid target identifier"
    try:
        real_expected = os.path.realpath(expected)
        real_root = os.path.realpath(tgcmd.targets_root())
    except OSError:
        return None, "cannot resolve target workspace"
    if os.path.commonpath([real_expected, real_root]) != real_root:
        return None, "workspace escapes Targets root"
    if os.path.basename(real_expected) != "workspace":
        return None, "unexpected workspace path"
    if "websec-assess" in real_expected.split(os.sep):
        return None, "workspace must not use websec-assess"
    return real_expected, None


def session_id_path(workspace):
    return os.path.join(workspace, SESSION_ID_FILENAME)


def read_persistent_session_id(workspace):
    path = session_id_path(workspace)
    try:
        with open(path, "r", encoding="utf-8") as handle:
            candidate = handle.read().strip()
    except OSError:
        return None
    return candidate if registry.valid_session_id(candidate) else None


def write_persistent_session_id(workspace, session_id):
    path = session_id_path(workspace)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as handle:
        handle.write(session_id)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, path)


def resolve_session_id(workspace, sessions, project_dir, override=None):
    """Resolve the authoritative REAL OpenCode session ID.

    Returns (session_id, identity_source, is_new, error). The persistent
    file is consulted first but its content is accepted ONLY if it verifies
    as a real OpenCode session in a fresh listing — legacy synthetic
    ``sess-<hex>`` values never verify and are replaced, never presented.
    Auto-resolution uses guarded project-directory scoping and fails safe
    instead of guessing. Nothing here invents an identity.
    """
    if override:
        if not ocsess.SESSION_ID_RE.match(override):
            return None, "", False, ("invalid --session-id (not a real "
                                      "OpenCode session ID)")
        if not ocsess.verify_session_id(override, sessions):
            return None, "", False, ("--session-id not found among current "
                                      "OpenCode sessions")
        return override, "opencode-session-list:explicit", False, ""
    stored = read_persistent_session_id(workspace)
    if stored and ocsess.verify_session_id(stored, sessions):
        return stored, "opencode-session-list:persistent", False, ""
    record, error = ocsess.resolve_current_session(
        project_dir, sessions=sessions)
    if error:
        return None, "", False, error
    return record["id"], "opencode-session-list:auto", True, ""


def derive_target_from_cwd(cwd=None):
    """Derive the target when --target auto is given; (target, error)."""
    try:
        real = os.path.realpath(cwd or os.getcwd())
        root = os.path.realpath(tgcmd.targets_root())
    except OSError:
        return None, "cannot resolve working directory"
    if os.path.commonpath([real, root]) != root:
        return None, ("--target auto only works inside ~/Targets/<TARGET> "
                      "[ /workspace ]")
    parts = os.path.relpath(real, root).split(os.sep)
    candidate = None
    if len(parts) == 1:
        candidate = parts[0]
    elif len(parts) == 2 and parts[1] == "workspace":
        candidate = parts[0]
    if candidate and validate_target(candidate):
        return candidate, ""
    return None, "cannot derive target from working directory"


def check_collision(session_id):
    """Return error string if a live Manager owns this session, else ''."""
    record = registry.get_session(session_id)
    if record is None:
        return ""
    if record.get("status") != "online":
        return ""
    # Online per heartbeat: a Manager is actively driving this session unless
    # its recorded pid is provably dead (bootstrap pids are short-lived, so
    # heartbeat freshness is the authoritative liveness signal here).
    pid = record.get("pid")
    try:
        last = record.get("last_seen", "")
        import datetime

        seen = datetime.datetime.fromisoformat(str(last))
        if seen.tzinfo is None:
            seen = seen.replace(tzinfo=datetime.timezone.utc)
        age = (datetime.datetime.now(datetime.timezone.utc) - seen).total_seconds()
    except (ValueError, TypeError):
        age = None
    if age is not None and age < 0:
        age = 0
    if pid is not None and not registry.is_pid_alive(pid) and (age is None or age > 900):
        return ""
    return ("Manager session already active (session_id=%s target=%s "
            "last_seen=%s). If no Manager is running, wait for the heartbeat "
            "timeout or re-run with --force to take over." % (
                session_id, record.get("target", "-"),
                record.get("last_seen", "-")))


def _add_common_options(parser):
    parser.add_argument("--target", required=True,
                        help="Target identifier, or 'auto' to derive from "
                             "the current ~/Targets/<TARGET> directory")
    parser.add_argument("--session-id", default="",
                        help="Real OpenCode session ID (verified against "
                             "'opencode session list'; default: resolve "
                             "automatically)")
    parser.add_argument("--project-dir", default="",
                        help="OpenCode project directory for session "
                             "resolution (default: working directory)")
    parser.add_argument("--opencode-bin", default="",
                        help="opencode CLI path (default: auto-discover)")
    parser.add_argument("--force", action="store_true",
                        help="Take over the persistent session id")
    parser.add_argument("--current-task", default="")
    parser.add_argument("--current-phase", default="")
    parser.add_argument("--manager-version", default="")
    return parser


def _parse_args(argv):
    argv = list(argv if argv is not None else sys.argv[1:])
    if not argv or argv[0] not in ("start", "serve"):
        argv = ["start"] + argv
    parser = argparse.ArgumentParser(
        description="Deterministic Manager startup bootstrap.")
    sub = parser.add_subparsers(dest="command", required=True)
    _add_common_options(sub.add_parser("start", help="bootstrap and exit"))
    serve_p = _add_common_options(
        sub.add_parser("serve", help="bootstrap then run the main loop"))
    serve_p.add_argument("--interval", type=float, default=10.0)
    serve_p.add_argument("--once", action="store_true")
    serve_p.add_argument("--max-iterations", type=int, default=None)
    return parser.parse_args(argv)


def bootstrap(args):
    """Execute startup; return (exit_code, record). Prints nothing.

    Identities are resolved, never invented: the target comes from --target
    (or --target auto derived from the current ~/Targets/<TARGET>
    directory) and the session identity is a verified real OpenCode session
    ID. Any failure is explicit; there are no fallback identities.
    """
    raw_target = (args.target or "").strip()
    if raw_target == "auto":
        target, error = derive_target_from_cwd()
        if error:
            eprint(error)
            return 2, {"ok": False, "error": error}
    else:
        target = raw_target
    if not validate_target(target):
        eprint("invalid --target (identifier only, no paths)")
        return 2, {"ok": False,
                   "error": "invalid --target (identifier only, no paths)"}

    workspace, error = resolve_workspace(target)
    if error:
        eprint(error)
        return 2, {"ok": False, "error": error}
    try:
        os.makedirs(workspace, exist_ok=True)
    except OSError:
        eprint("cannot create workspace %s" % workspace)
        return 1, {"ok": False,
                   "error": "cannot create workspace %s" % workspace}

    project_dir = args.project_dir or os.getcwd()
    # Startup validation: delegation policy must be loaded before any task
    # execution (contract: agents/model-delegation.md). Fail closed.
    try:
        import model_delegation as _md

        _dcheck = _md.validate_policy()
    except Exception as exc:
        eprint("delegation policy unavailable (%s)" % type(exc).__name__)
        return 1, {"ok": False, "error": "delegation policy unavailable"}
    if not _dcheck.get("loaded"):
        eprint("delegation policy failed validation: %s" % "; ".join(_dcheck.get("errors", [])))
        return 1, {"ok": False, "error": "delegation policy failed validation",
                   "delegation": _dcheck}
    sessions, list_error = ocsess.list_sessions(
        opencode_bin=args.opencode_bin or None)
    if list_error:
        eprint("cannot list OpenCode sessions: %s" % list_error)
        return 1, {"ok": False,
                   "error": "cannot list OpenCode sessions: %s" % list_error}
    session_id, identity_source, is_new, error = resolve_session_id(
        workspace, sessions, project_dir, args.session_id or None)
    if error:
        eprint(error)
        return 2, {"ok": False, "error": error}

    if not args.force:
        collision = check_collision(session_id)
        if collision:
            eprint(collision)
            return 3, {"ok": False, "error": collision}
    try:
        write_persistent_session_id(workspace, session_id)
    except OSError:
        eprint("cannot persist session id")
        return 1, {"ok": False, "error": "cannot persist session id"}

    try:
        listener = tglisten.ensure_listener()
    except Exception as exc:  # listener ensure is non-critical
        listener = {"running": False,
                    "error": "ensure-failed:%s" % type(exc).__name__}

    ok, record = registry.register(
        session_id, target, workspace,
        current_task=args.current_task, current_phase=args.current_phase,
        pid=os.getpid(), manager_version=args.manager_version,
        metadata={"bootstrap": "manager_start.py"},
        open_code_session_id=session_id,
        internal_manager_id=registry.new_session_id(),
        identity_source=identity_source)
    if not ok:
        eprint("registration failed: %s" % record)
        return 1, {"ok": False, "error": "registration failed: %s" % record}

    hb_ok, hb_record = registry.heartbeat(session_id)
    if not hb_ok:
        eprint("initial heartbeat failed: %s" % hb_record)
        return 1, {"ok": False,
                   "error": "initial heartbeat failed: %s" % hb_record}

    online_notified = send_manager_reply(
        None, online_text(target, session_id))
    return 0, {
        "ok": True,
        "session_id": session_id,
        "open_code_session_id": session_id,
        "identity_source": identity_source,
        "session": hb_record,
        "target": target,
        "workspace": workspace,
        "persistent_session_id": True,
        "created_new": is_new,
        "listener": listener,
        "online_notified": online_notified,
        "started_at": registry.utcnow(),
        "delegation": {"policy": _dcheck.get("policy"),
                       "version": _dcheck.get("version"),
                       "loaded": True, "routes": _dcheck.get("routes"),
                       "config": _dcheck.get("config")},
    }


def run(argv=None):
    """Legacy entry: bootstrap and exit (prints the startup record)."""
    args = _parse_args(argv if argv is not None else sys.argv[1:])
    if args.command == "serve":
        return cmd_serve(args)
    code, record = bootstrap(args)
    sys.stdout.write(json.dumps(record, sort_keys=True) + "\n")
    sys.stdout.flush()
    return code


# --- executable main loop -------------------------------------------------

_TASKLIB_CACHE = {}


def get_tasklib(assess_root):
    """Import the existing task/finding queue libs bound to a target root.

    The websec-assess scripts are framework SOURCE tooling; they operate
    purely on the given target workspace (ASSESS_ROOT). No config is read
    from websec-assess and no state is written there.
    """
    if assess_root in _TASKLIB_CACHE:
        return _TASKLIB_CACHE[assess_root]
    os.environ["ASSESS_ROOT"] = assess_root
    if WEBSEC_SCRIPTS not in sys.path:
        sys.path.insert(0, WEBSEC_SCRIPTS)
    import task_queue
    import findings as findingslib
    lib = {"tasks": task_queue, "findings": findingslib}
    _TASKLIB_CACHE[assess_root] = lib
    return lib


AGENT_KEYWORDS = (
    ("api", ("graphql", "api", "rest", "endpoint", "idor", "bola",
             "tenant", "mass assignment", "introspection")),
    ("authz", ("auth", "login", "oauth", "sso", "saml", "session",
               "password", "mfa", "jwt", "cookie", "csrf", "privilege",
               "role", "permission")),
    ("web", ("xss", "sqli", "inject", "payload", "ssrf", "ssti", "xxe",
             "traversal", "upload", "redirect", "rce", "command")),
    ("client-side", ("dom", "cors", "postmessage", "storage", "browser",
                     "frontend", "clickjack")),
    ("business-logic", ("billing", "payment", "order", "coupon",
                        "workflow", "race", "entitlement", "subscription",
                        "refund")),
)


def route_agent(description):
    """Mechanical triage for Telegram-created tasks (LLM refines later)."""
    text = str(description or "").lower()
    for agent, keywords in AGENT_KEYWORDS:
        if any(word in text for word in keywords):
            return agent
    return "recon"


def _tasklib_call(label, func, *args, **kwargs):
    """Call task_queue/findings API; fail() exits -> convert to error."""
    try:
        return True, func(*args, **kwargs)
    except SystemExit as exc:
        return False, "%s failed (exit %s)" % (label, exc.code)
    except Exception as exc:
        return False, "%s error (%s)" % (label, type(exc).__name__)


def execute_envelope(workspace, session, envelope, tasklib=None, send_fn=None):
    """Execute one claimed command inside this Manager session.

    Returns (verdict, result_dict, reply_text). Never raises.
    """
    send = send_fn or send_manager_reply
    ctype = envelope.get("command_type", "")
    payload = envelope.get("payload") or {}
    chat_id = envelope.get("chat_id", "")
    target = session.get("target", "")
    try:
        if tasklib is None:
            tasklib = get_tasklib(os.path.dirname(workspace))
        tasks, findingslib = tasklib["tasks"], tasklib["findings"]

        if ctype == "STATUS":
            fresh = registry.get_session(session["session_id"]) or session
            return ("completed", {"command_type": ctype},
                    tgcmd.render_status(fresh, workspace))

        if ctype == "TASKS":
            return ("completed", {"command_type": ctype},
                    tgcmd.render_tasks(workspace))

        if ctype == "CREATE_TASK":
            desc = str(payload.get("description", ""))
            agent = route_agent(desc)
            ok, task = _tasklib_call(
                "create-task", tasks.create_task,
                "[telegram] " + desc, agent, priority=2)
            if not ok:
                return ("failed", {"error": task},
                        "TASK FAILED\n\n%s" % task)
            return ("completed", {"task_id": task["task_id"]},
                    "TASK CREATED\n\nTask ID: %s\nAgent: %s\nStatus: queued"
                    % (task["task_id"], agent))

        if ctype == "START_HUNT":
            existing = [t for t in tasks.list_tasks()
                        if t.get("agent") == "recon"
                        and t.get("status") in ("queued", "running")]
            if existing:
                recon_id = existing[0]["task_id"]
            else:
                ok, task = _tasklib_call(
                    "create-task", tasks.create_task,
                    "[telegram] Initial reconnaissance for %s" % target,
                    "recon", priority=3)
                if not ok:
                    return ("failed", {"error": task},
                            "HUNT FAILED\n\n%s" % task)
                recon_id = task["task_id"]
            return ("completed", {"recon_task_id": recon_id},
                    "HUNT STARTED\n\nTarget: %s\nRecon task: %s\nStatus: queued"
                    % (target, recon_id))

        if ctype == "STOP_TASK":
            tid = str(payload.get("task_id", ""))
            task = tasks.get_task(tid)
            if task is None:
                return ("completed", {"task_id": tid, "note": "unknown task"},
                        "STOP IGNORED\n\nUnknown task %s on %s."
                        % (tid, target))
            if task.get("status") in ("queued", "blocked"):
                ok, _ = _tasklib_call(
                    "stop-task", tasks.transition_task, tid, "cancelled")
                if not ok:
                    return ("failed", {"task_id": tid},
                            "STOP FAILED\n\n%s" % tid)
                return ("completed", {"task_id": tid, "status": "cancelled"},
                        "STOPPED\n\nTask %s cancelled." % tid)
            return ("completed",
                    {"task_id": tid, "status": task.get("status")},
                    "STOP REFUSED\n\nTask %s is %s; cancellation is only "
                    "supported from queued/blocked." % (tid, task.get("status")))

        if ctype == "RETEST_FINDING":
            fid = str(payload.get("finding_id", ""))
            finding = findingslib.get_finding(fid)
            if finding is None:
                return ("completed", {"finding_id": fid, "note": "unknown"},
                        "RETEST IGNORED\n\nUnknown finding %s on %s."
                        % (fid, target))
            if str(finding.get("status", "")).upper() == "CONFIRMED":
                return ("completed", {"finding_id": fid, "status": "confirmed"},
                        "RETEST REFUSED\n\n%s is already CONFIRMED; Telegram "
                        "never re-opens confirmed findings." % fid)
            ok, _ = _tasklib_call(
                "retest", findingslib.transition_finding,
                fid, "validation_pending")
            if not ok:
                note = ("already validation_pending; validator will pick it up."
                        if finding.get("status") == "validation_pending"
                        else "cannot move finding from %s" % finding.get("status"))
                return ("completed", {"finding_id": fid, "note": note},
                        "RETEST NOTED\n\n%s: %s" % (fid, note))
            _ok, vtask = _tasklib_call(
                "create-task", tasks.create_task,
                "[telegram] Revalidate %s" % fid, "validator-review",
                priority=3)
            vid = vtask["task_id"] if _ok else "-"
            return ("completed", {"finding_id": fid,
                                  "validator_task_id": vid},
                    "RETEST QUEUED\n\nFinding: %s\nStatus: validation_pending\n"
                    "Validator task: %s" % (fid, vid))

        if ctype == "GENERATE_REPORT":
            confirmed = [f for f in findingslib.list_findings()
                         if f.get("status") == "confirmed"]
            if not confirmed:
                return ("completed", {"confirmed": 0},
                        "REPORT SKIPPED\n\nNo CONFIRMED findings on %s; "
                        "nothing to report." % target)
            ok, task = _tasklib_call(
                "create-task", tasks.create_task,
                "[telegram] Report %d confirmed finding(s)" % len(confirmed),
                "reporter", priority=3)
            if not ok:
                return ("failed", {"error": task},
                        "REPORT FAILED\n\n%s" % task)
            return ("completed", {"reporter_task_id": task["task_id"],
                                  "confirmed": len(confirmed)},
                    "REPORT QUEUED\n\nReporter task: %s\nConfirmed: %d"
                    % (task["task_id"], len(confirmed)))

        return ("failed", {"error": "unknown command_type"},
                "ERROR\n\nUnknown command type %s." % ctype)
    except Exception as exc:
        return ("failed", {"error": type(exc).__name__},
                "ERROR\n\nCommand %s failed (%s)."
                % (envelope.get("command_id", "?"), type(exc).__name__))


def handle_queued_command(session_id, target, workspace, envelope,
                          tasklib=None, send_fn=None):
    """Claim, verify ownership, execute, finish, and reply. Never raises."""
    send = send_fn or send_manager_reply
    cmd_id = str(envelope.get("command_id", ""))
    chat_id = str(envelope.get("chat_id", ""))
    try:
        ok, claimed = tgcmd.claim(workspace, cmd_id, session_id=session_id)
        if not ok:
            # Session mismatch or malformed: leave for the owning session.
            return False
        if claimed.get("target") != target:
            tgcmd.fail(workspace, cmd_id, {"error": "target mismatch"})
            send(chat_id, "ERROR\n\nCommand target mismatch; rejected.")
            return False
        session = registry.get_session(session_id)
        if session is None or session.get("status") != "online":
            tgcmd.fail(workspace, cmd_id, {"error": "session not valid"})
            send(chat_id, "ERROR\n\nManager session is no longer valid.")
            return False
        real_ws, error = tgcmd.resolve_workspace(session)
        if error or real_ws != os.path.realpath(workspace):
            tgcmd.fail(workspace, cmd_id, {"error": "workspace mismatch"})
            send(chat_id, "ERROR\n\nCommand workspace mismatch; rejected.")
            return False
        verdict, result, reply = execute_envelope(
            workspace, session, claimed, tasklib=tasklib, send_fn=send)
        result = dict(result or {})
        result["command_type"] = claimed.get("command_type")
        if verdict == "completed":
            tgcmd.complete(workspace, cmd_id, result)
        else:
            tgcmd.fail(workspace, cmd_id, result)
        if reply:
            send(chat_id, reply)
        return verdict == "completed"
    except Exception as exc:
        try:
            tgcmd.fail(workspace, cmd_id,
                       {"error": "handler %s" % type(exc).__name__})
        except Exception:
            pass
        return False


def _serve_stop(signum, frame):
    global STOP_SERVE
    STOP_SERVE = True


def serve_loop(session_id, target, workspace, interval=10.0, once=False,
               max_iterations=None, tasklib=None, send_fn=None,
               sleep_fn=None):
    """Manager main loop: heartbeat, poll, claim, execute, reply."""
    import signal as _signal
    import time as _time

    global STOP_SERVE
    STOP_SERVE = False
    _signal.signal(_signal.SIGTERM, _serve_stop)
    _signal.signal(_signal.SIGINT, _serve_stop)
    sleep = sleep_fn or _time.sleep
    try:
        tasklib = tasklib or get_tasklib(os.path.dirname(workspace))
    except Exception as exc:
        eprint("task queue unavailable (%s)" % type(exc).__name__)
        tasklib = None
    iterations = 0
    while not STOP_SERVE:
        iterations += 1
        try:
            registry.heartbeat(session_id)
        except Exception as exc:
            eprint("heartbeat failed (%s)" % type(exc).__name__)
        try:
            pending = tgcmd.poll_inbox(workspace)
        except Exception as exc:
            eprint("poll failed (%s)" % type(exc).__name__)
            pending = []
        for envelope in pending:
            try:
                handle_queued_command(session_id, target, workspace,
                                      envelope, tasklib=tasklib,
                                      send_fn=send_fn)
            except Exception as exc:
                eprint("command handler failed (%s)" % type(exc).__name__)
        if once or (max_iterations is not None
                    and iterations >= max_iterations):
            break
        if not once and interval > 0:
            waited, step = 0.0, min(1.0, interval)
            while waited < interval and not STOP_SERVE:
                sleep(step)
                waited += step
    try:
        registry.update(session_id, status="offline")
    except Exception as exc:
        eprint("offline marking failed (%s)" % type(exc).__name__)
    send = send_fn or send_manager_reply
    try:
        send(None, offline_text(target, session_id))
    except Exception:
        pass
    return iterations


def cmd_serve(args):
    code, record = bootstrap(args)
    sys.stdout.write(json.dumps(record, sort_keys=True) + "\n")
    sys.stdout.flush()
    if code != 0:
        return code
    serve_loop(record["session_id"], record["target"], record["workspace"],
               interval=args.interval, once=args.once,
               max_iterations=args.max_iterations)
    return 0


def run(argv=None):
    """Legacy entry: bootstrap and exit (prints the startup record)."""
    args = _parse_args(argv if argv is not None else sys.argv[1:])
    if args.command == "serve":
        return cmd_serve(args)
    code, record = bootstrap(args)
    sys.stdout.write(json.dumps(record, sort_keys=True) + "\n")
    sys.stdout.flush()
    return code


def main(argv=None):
    try:
        args = _parse_args(argv if argv is not None else sys.argv[1:])
        if args.command == "serve":
            return cmd_serve(args)
        code, record = bootstrap(args)
        sys.stdout.write(json.dumps(record, sort_keys=True) + "\n")
        sys.stdout.flush()
        return code
    except SystemExit:
        raise
    except Exception as exc:  # never leak tracebacks for expected failures
        return fail("internal error: %s" % type(exc).__name__, code=1)


if __name__ == "__main__":
    sys.exit(main())
