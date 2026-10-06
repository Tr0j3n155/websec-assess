"""Telegram command plane: parsing, envelopes, queue, Manager consumption.

Shared by the global listener (enqueue side) and the Manager (consume
side). Stdlib only. No Telegram sending here — the listener replies through
the existing ``telegram_notify`` transport and the Manager replies through
``caveman_comm`` → ``telegram_notify``.

Queue layout inside the target workspace (resolved ONLY from the session
registry, never from user input):
  workspace/commands/inbox/       new envelopes (atomic write + rename)
  workspace/commands/processing/  claimed by the Manager
  workspace/commands/completed/   done, with result.json
  workspace/commands/failed/      rejected/failed, with result.json

The listener NEVER executes anything; it only writes validated envelopes.
The Manager remains the only orchestrator and consumes via poll/claim/
complete/fail below (or the equivalent file moves).
"""

import argparse
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone

try:
    from session_registry import (
        resolve_session,
        list_sessions,
        get_session,
        selected_session,
    )
except ImportError:  # pragma: no cover - CLI fallback adds script dir
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from session_registry import (
        resolve_session,
        list_sessions,
        get_session,
        selected_session,
    )

try:
    from telegram_notify import redact as _notify_redact
except ImportError:  # pragma: no cover
    def _notify_redact(text):
        return "" if text is None else str(text)


def redact(text):
    return _notify_redact(text)


# --- limits ---------------------------------------------------------------

MAX_COMMAND_CHARS = 2000
MAX_DESCRIPTION_CHARS = 1000
MAX_ARG_CHARS = 500

TASK_ID_RE = re.compile(r"^TASK-\d{1,6}$")
FINDING_ID_RE = re.compile(r"^FINDING-\d{1,6}$")
TARGET_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
SESSION_ID_RE = re.compile(r"^[A-Za-z0-9_-]{4,64}$")

COMMAND_TYPES = (
    "STATUS",
    "TASKS",
    "CREATE_TASK",
    "START_HUNT",
    "STOP_TASK",
    "RETEST_FINDING",
    "GENERATE_REPORT",
)

# Telegram text -> (command_type, needs_selected_session, queued?)
COMMAND_MAP = {
    "status": ("STATUS", True, False),
    "tasks": ("TASKS", True, False),
    "task": ("CREATE_TASK", True, True),
    "hunt": ("START_HUNT", True, True),
    "stop": ("STOP_TASK", True, True),
    "retest": ("RETEST_FINDING", True, True),
    "report": ("GENERATE_REPORT", True, True),
    "sessions": (None, False, False),
    "use": (None, False, False),
    "help": (None, False, False),
}

HELP_TEXT = """Commands:
/sessions - list Manager sessions
/use <session_id> - select session
/status - session + target status
/tasks - task queue state
/task <description> - create task
/hunt <target or description> - start hunt
/stop <task_id> - request task stop
/retest <finding_id> - retest finding
/report - generate report
/help - this help"""


def utcnow():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def new_command_id():
    import secrets

    return "cmd-" + secrets.token_hex(6)


def has_unsafe_control_chars(text):
    return any(ord(ch) < 32 and ch not in ("\n", "\t") or ord(ch) == 127
               for ch in text)


def parse_command(text):
    """Parse Telegram text into (command, arg). Returns (None, error)."""
    if text is None:
        return None, "empty command"
    text = str(text).strip()
    if not text:
        return None, "empty command"
    if len(text) > MAX_COMMAND_CHARS:
        return None, "command too long (max %d chars)" % MAX_COMMAND_CHARS
    if has_unsafe_control_chars(text):
        return None, "command contains unsafe control characters"
    if not text.startswith("/"):
        return None, "commands start with / (try /help)"
    first, _, rest = text[1:].partition(" ")
    # Strip optional @botname suffix: /status@mybot
    command = first.split("@", 1)[0].strip().lower()
    arg = " ".join(rest.split())  # collapse whitespace/newlines
    if command not in COMMAND_MAP:
        return None, "unknown command /%s (try /help)" % command
    if len(arg) > MAX_ARG_CHARS and command in ("use", "stop", "retest"):
        return None, "argument too long"
    return (command, arg), None


def validate_arg(command, arg):
    """Validate per-command arguments. Returns (payload-dict, error)."""
    if command in ("sessions", "help"):
        return {}, None
    if command == "use":
        if not arg or not SESSION_ID_RE.match(arg):
            return None, "usage: /use <session_id>"
        return {"session_id": arg}, None
    if command in ("status", "tasks", "report"):
        if arg:
            return None, "/%s takes no arguments" % command
        return {}, None
    if command == "task":
        if not arg:
            return None, "usage: /task <description>"
        if len(arg) > MAX_DESCRIPTION_CHARS:
            return None, "description too long (max %d chars)" % MAX_DESCRIPTION_CHARS
        return {"description": arg}, None
    if command == "hunt":
        if arg and len(arg) > MAX_DESCRIPTION_CHARS:
            return None, "description too long (max %d chars)" % MAX_DESCRIPTION_CHARS
        if arg and ("/" in arg or ".." in arg or arg.startswith("~")):
            # Target hints must be identifiers, never filesystem paths.
            if not TARGET_ID_RE.match(arg):
                return None, "invalid hunt target hint (identifier only, no paths)"
        return {"description": arg}, None
    if command == "stop":
        if not arg or not TASK_ID_RE.match(arg.upper()):
            return None, "usage: /stop <task_id> (e.g. /stop TASK-021)"
        return {"task_id": arg.upper()}, None
    if command == "retest":
        if not arg or not FINDING_ID_RE.match(arg.upper()):
            return None, "usage: /retest <finding_id> (e.g. /retest FINDING-003)"
        return {"finding_id": arg.upper()}, None
    return None, "unknown command"


# --- target isolation -----------------------------------------------------

def targets_root():
    return os.path.expanduser(os.path.join("~", "Targets"))


def canonical_workspace(target):
    """Canonical workspace path for a target identifier (no user paths)."""
    if not TARGET_ID_RE.match(target or ""):
        return None
    return os.path.join(targets_root(), target, "workspace")


def resolve_workspace(session):
    """Resolve + verify the workspace from a registry session record.

    Returns (workspace-path, error). The path must equal the canonical
    ~/Targets/<target>/workspace layout and must not escape via symlinks.
    User-supplied paths are never trusted.
    """
    if not session:
        return None, "unknown session"
    target = session.get("target", "")
    workspace = session.get("workspace", "")
    expected = canonical_workspace(target)
    if not expected:
        return None, "invalid session target"
    try:
        real_ws = os.path.realpath(workspace)
        real_expected = os.path.realpath(expected)
    except OSError:
        return None, "cannot resolve workspace"
    if real_ws != real_expected:
        return None, "workspace mismatch for target %s" % target
    root = os.path.realpath(targets_root())
    if os.path.commonpath([real_ws, root]) != root:
        return None, "workspace escapes Targets root"
    if os.path.basename(real_ws) != "workspace":
        return None, "unexpected workspace path"
    return real_ws, None


def commands_dirs(workspace):
    base = os.path.join(workspace, "commands")
    return {
        "base": base,
        "inbox": os.path.join(base, "inbox"),
        "processing": os.path.join(base, "processing"),
        "completed": os.path.join(base, "completed"),
        "failed": os.path.join(base, "failed"),
    }


def ensure_command_dirs(workspace):
    for path in commands_dirs(workspace).values():
        os.makedirs(path, exist_ok=True)


# --- envelopes ------------------------------------------------------------

def build_envelope(command_type, session, payload, chat_id, source="telegram",
                   command_id=None, created_at=None):
    if command_type not in COMMAND_TYPES:
        raise ValueError("unknown command_type %r" % command_type)
    return {
        "command_id": command_id or new_command_id(),
        "command_type": command_type,
        "session_id": session["session_id"],
        "target": session["target"],
        "created_at": created_at or utcnow(),
        "source": source,
        "chat_id": str(chat_id),
        "payload": dict(payload or {}),
    }


def validate_envelope(envelope):
    errors = []
    if not isinstance(envelope, dict):
        return False, ["envelope must be an object"]
    for field in ("command_id", "command_type", "session_id", "target",
                  "created_at", "source", "chat_id", "payload"):
        if field not in envelope or envelope[field] in (None, ""):
            errors.append("missing field: %s" % field)
    if envelope.get("command_type") not in COMMAND_TYPES:
        errors.append("unknown command_type: %r" % envelope.get("command_type"))
    if "BOT_TOKEN" in json.dumps(envelope):
        errors.append("envelope must never carry credentials")
    ctype = envelope.get("command_type")
    payload = envelope.get("payload") or {}
    if ctype == "CREATE_TASK" and not payload.get("description"):
        errors.append("CREATE_TASK needs payload.description")
    if ctype == "STOP_TASK" and not TASK_ID_RE.match(str(payload.get("task_id", ""))):
        errors.append("STOP_TASK needs payload.task_id like TASK-021")
    if ctype == "RETEST_FINDING" and not FINDING_ID_RE.match(
            str(payload.get("finding_id", ""))):
        errors.append("RETEST_FINDING needs payload.finding_id like FINDING-003")
    return (len(errors) == 0), errors


def command_dedup_key(envelope):
    digest = hashlib.sha256()
    for part in (envelope.get("command_type", ""), envelope.get("session_id", ""),
                 json.dumps(envelope.get("payload", {}), sort_keys=True)):
        digest.update(str(part).encode("utf-8"))
        digest.update(b"\x00")
    return digest.hexdigest()[:16]


def enqueue(session, command_type, payload, chat_id):
    """Atomically write a validated envelope into the session's inbox."""
    workspace, error = resolve_workspace(session)
    if error:
        return False, error
    envelope = build_envelope(command_type, session, payload, chat_id)
    ok, errors = validate_envelope(envelope)
    if not ok:
        return False, ";".join(errors)
    ensure_command_dirs(workspace)
    inbox = commands_dirs(workspace)["inbox"]
    name = "%s.json" % envelope["command_id"]
    if "/" in name or ".." in name:
        return False, "unsafe command_id"
    tmp = os.path.join(inbox, name + ".tmp")
    final = os.path.join(inbox, name)
    try:
        with open(tmp, "w", encoding="utf-8") as handle:
            json.dump(envelope, handle, indent=2, sort_keys=True)
        os.replace(tmp, final)
    except OSError as exc:
        return False, "queue-write-failed:%s" % type(exc).__name__
    return True, envelope


# --- Manager consumption --------------------------------------------------

def _read_json(path):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return None


def poll_inbox(workspace):
    """List inbox envelopes (Manager side). Returns list of envelopes."""
    inbox = commands_dirs(workspace)["inbox"]
    if not os.path.isdir(inbox):
        return []
    out = []
    for name in sorted(os.listdir(inbox)):
        if not name.endswith(".json") or name.endswith(".tmp"):
            continue
        env = _read_json(os.path.join(inbox, name))
        if isinstance(env, dict):
            out.append(env)
    return out


def claim(workspace, command_id, session_id=None):
    """Atomically move inbox -> processing after session/target checks."""
    if not re.match(r"^cmd-[0-9a-f]{12}$", command_id or ""):
        return False, "invalid command_id"
    dirs = commands_dirs(workspace)
    src = os.path.join(dirs["inbox"], command_id + ".json")
    dst = os.path.join(dirs["processing"], command_id + ".json")
    env = _read_json(src)
    if env is None:
        return False, "command not found"
    ok, errors = validate_envelope(env)
    if not ok:
        return False, ";".join(errors[:2])
    if session_id and env.get("session_id") != session_id:
        return False, "session mismatch"
    try:
        os.makedirs(dirs["processing"], exist_ok=True)
        os.replace(src, dst)
    except OSError as exc:
        return False, "claim-failed:%s" % type(exc).__name__
    return True, env


def _finish(workspace, command_id, result, verdict):
    dirs = commands_dirs(workspace)
    src = os.path.join(dirs["processing"], command_id + ".json")
    env = _read_json(src)
    if env is None:
        return False, "command not in processing"
    dest_dir = dirs["completed"] if verdict == "completed" else dirs["failed"]
    try:
        os.makedirs(dest_dir, exist_ok=True)
        os.replace(src, os.path.join(dest_dir, command_id + ".json"))
        with open(os.path.join(dest_dir, command_id + ".result.json"),
                  "w", encoding="utf-8") as handle:
            json.dump({"command_id": command_id,
                       "command_type": env.get("command_type"),
                       "verdict": verdict,
                       "result": result or {},
                       "finished_at": utcnow()}, handle,
                      indent=2, sort_keys=True)
    except OSError as exc:
        return False, "finish-failed:%s" % type(exc).__name__
    return True, {"command_id": command_id, "verdict": verdict}


def complete(workspace, command_id, result=None):
    return _finish(workspace, command_id, result, "completed")


def fail(workspace, command_id, result=None):
    return _finish(workspace, command_id, result, "failed")


# --- read-only workspace rendering (listener /status, /tasks) -------------

def _list_files(directory, pattern):
    import glob

    if not os.path.isdir(directory):
        return []
    return sorted(glob.glob(os.path.join(directory, pattern)))


def read_task_summary(workspace, limit=50):
    tasks = []
    for path in _list_files(os.path.join(workspace, "tasks"), "TASK-*.json"):
        data = _read_json(path)
        if isinstance(data, dict):
            tasks.append(data)
    return tasks[:limit]


def relative_age(last_seen):
    try:
        last = datetime.fromisoformat(str(last_seen))
        if last.tzinfo is None:
            last = last.replace(tzinfo=timezone.utc)
        secs = max(0, int((datetime.now(timezone.utc) - last).total_seconds()))
    except (ValueError, TypeError):
        return "unknown"
    if secs < 60:
        return "%ds ago" % secs
    if secs < 3600:
        return "%dm ago" % (secs // 60)
    return "%dh ago" % (secs // 3600)


def render_sessions(sessions):
    if not sessions:
        return "MANAGER SESSIONS\n\nNone active."
    lines = ["MANAGER SESSIONS", ""]
    for i, session in enumerate(sessions, 1):
        lines.append("%d. %s" % (i, redact(session.get("session_id", "-"))))
        lines.append("   Target: %s" % redact(session.get("target", "-")))
        lines.append("   Status: %s" % redact(session.get("status", "-")))
        lines.append("   Current task: %s"
                     % redact(session.get("current_task", "-") or "-"))
        lines.append("   Last seen: %s" % relative_age(session.get("last_seen")))
        lines.append("")
    return "\n".join(lines).strip()


def render_status(session, workspace):
    tasks = read_task_summary(workspace)
    running = [t for t in tasks if t.get("status") == "running"]
    queued = [t for t in tasks if t.get("status") == "queued"]
    agents = sorted({str(t.get("agent", "?")) for t in running}) or ["-"]
    assessment = _read_json(os.path.join(workspace, "assessment.json")) or {}
    lines = [
        "STATUS",
        "",
        "Target: %s" % redact(session.get("target", "-")),
        "Manager: %s" % redact(session.get("status", "-")),
        "Current task: %s" % redact(session.get("current_task", "-") or "-"),
        "Phase: %s" % redact(session.get("current_phase", "-") or "-"),
        "Active agents: %s" % redact(", ".join(agents)),
        "Running: %d  Queued: %d  Total: %d" % (len(running), len(queued), len(tasks)),
        "Assessment: %s" % redact(assessment.get("status", "-") or "-"),
        "Last heartbeat: %s" % relative_age(session.get("last_seen")),
    ]
    return "\n".join(lines)


def render_tasks(workspace):
    tasks = read_task_summary(workspace)
    groups = {"running": [], "queued": [], "completed": [], "other": []}
    for task in tasks:
        status = task.get("status")
        label = "%s %s" % (task.get("task_id", "?"), task.get("objective", "")[:80])
        if status == "running":
            groups["running"].append(label)
        elif status == "queued":
            groups["queued"].append(label)
        elif status == "completed":
            groups["completed"].append(task.get("task_id", "?"))
        else:
            groups["other"].append("%s (%s)" % (task.get("task_id", "?"), status))
    lines = ["TASKS", "", "Running:"]
    lines += ["- " + redact(x) for x in groups["running"]] or ["-"]
    lines += ["", "Pending:"]
    lines += ["- " + redact(x) for x in groups["queued"]] or ["-"]
    lines += ["", "Completed:"]
    lines.append(redact(", ".join(groups["completed"]) or "-"))
    if groups["other"]:
        lines += ["", "Other:"]
        lines += ["- " + redact(x) for x in groups["other"]]
    return "\n".join(lines)


def _parse_args(argv):
    parser = argparse.ArgumentParser(description="Telegram command queue helper.")
    sub = parser.add_subparsers(dest="command", required=True)
    poll = sub.add_parser("poll")
    poll.add_argument("--workspace", required=True)
    claimp = sub.add_parser("claim")
    claimp.add_argument("--workspace", required=True)
    claimp.add_argument("--command-id", required=True)
    claimp.add_argument("--session-id", default="")
    donep = sub.add_parser("complete")
    donep.add_argument("--workspace", required=True)
    donep.add_argument("--command-id", required=True)
    donep.add_argument("--result", default="{}")
    failp = sub.add_parser("fail")
    failp.add_argument("--workspace", required=True)
    failp.add_argument("--command-id", required=True)
    failp.add_argument("--result", default="{}")
    statusp = sub.add_parser("render-status")
    statusp.add_argument("--workspace", required=True)
    statusp.add_argument("--session-id", default="")
    tasksp = sub.add_parser("render-tasks")
    tasksp.add_argument("--workspace", required=True)
    parsep = sub.add_parser("parse")
    parsep.add_argument("text")
    return parser.parse_args(argv)


def main(argv=None):
    args = _parse_args(argv or sys.argv[1:])
    if args.command == "poll":
        sys.stdout.write(json.dumps(
            {"commands": poll_inbox(args.workspace)}, sort_keys=True) + "\n")
        return 0
    if args.command == "claim":
        ok, env = claim(args.workspace, args.command_id,
                        args.session_id or None)
        sys.stdout.write(json.dumps({"ok": ok, "command": env},
                                    sort_keys=True) + "\n")
        return 0 if ok else 1
    if args.command == "complete":
        try:
            result = json.loads(args.result)
        except ValueError:
            result = {"note": args.result}
        ok, out = complete(args.workspace, args.command_id, result)
        sys.stdout.write(json.dumps({"ok": ok, "result": out},
                                    sort_keys=True) + "\n")
        return 0 if ok else 1
    if args.command == "fail":
        try:
            result = json.loads(args.result)
        except ValueError:
            result = {"note": args.result}
        ok, out = fail(args.workspace, args.command_id, result)
        sys.stdout.write(json.dumps({"ok": ok, "result": out},
                                    sort_keys=True) + "\n")
        return 0 if ok else 1
    if args.command == "render-status":
        session = get_session(args.session_id) if args.session_id else {}
        sys.stdout.write(render_status(session or {}, args.workspace) + "\n")
        return 0
    if args.command == "render-tasks":
        sys.stdout.write(render_tasks(args.workspace) + "\n")
        return 0
    if args.command == "parse":
        parsed, error = parse_command(args.text)
        if error:
            sys.stdout.write(json.dumps({"ok": False, "error": error}) + "\n")
            return 1
        command, arg = parsed
        payload, error = validate_arg(command, arg)
        sys.stdout.write(json.dumps(
            {"ok": error is None, "command": command, "arg": arg,
             "payload": payload, "error": error}, sort_keys=True) + "\n")
        return 0 if error is None else 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
