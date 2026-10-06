"""Global Manager session registry (stdlib only).

Tracks active Manager sessions (one per target workspace) so the single
global Telegram listener can route inbound control-plane commands to the
correct Manager without ever mixing target state.

State files (all under ``~/.config/opencode/state/``):
  manager_sessions.json        {session_id: session-record}
  telegram_chat_selection.json {chat_id: session_id}  (per-chat /use selection)

A session record contains at minimum: session_id, target, workspace,
status, started_at, last_seen, current_task. Optional: current_phase, pid,
manager_version, metadata.

Stale policy: a session whose heartbeat (last_seen) exceeds STALE_AFTER
seconds is reported as ``stale`` (never silently deleted); commands are not
routed to stale sessions.
"""

import argparse
import json
import os
import re
import sys
import time

STALE_AFTER_SECONDS = 300

SESSION_ID_RE = re.compile(r"^[A-Za-z0-9_-]{4,64}$")

VALID_STATUSES = ("online", "stale", "offline")


def state_dir():
    home = os.path.expanduser("~")
    return os.path.join(home, ".config", "opencode", "state")


def registry_path():
    return os.path.join(state_dir(), "manager_sessions.json")


def selection_path():
    return os.path.join(state_dir(), "telegram_chat_selection.json")


def valid_session_id(session_id):
    """Session IDs must be filename- and command-safe (no /, .., spaces)."""
    if not isinstance(session_id, str):
        return False
    if not SESSION_ID_RE.match(session_id):
        return False
    if session_id in (".", ".."):
        return False
    if "/" in session_id or "\\" in session_id or " " in session_id:
        return False
    return True


def new_session_id():
    """Generate a filename/command-safe unique session id."""
    import secrets

    return "sess-" + secrets.token_hex(4)


def utcnow():
    import datetime

    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def _load(path, default):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        if isinstance(data, dict):
            return data
    except (OSError, ValueError):
        pass
    return default


def _save(path, data):
    directory = os.path.dirname(path)
    if directory:
        os.makedirs(directory, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2, sort_keys=True)
    os.replace(tmp, path)
    return True


def load_registry(path=None):
    return _load(path or registry_path(), {})


def save_registry(data, path=None):
    try:
        return _save(path or registry_path(), data)
    except OSError:
        return False


def is_pid_alive(pid):
    """Liveness check without relying on process names."""
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return False
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def register(session_id, target, workspace, current_task="", current_phase="",
             pid=None, manager_version="", metadata=None, path=None,
             open_code_session_id=None, internal_manager_id=None,
             identity_source=None):
    """REGISTER a Manager session. Returns (ok, record-or-error).

    session_id is the authoritative Telegram-visible identity. When it is a
    verified real OpenCode session ID, pass it also as open_code_session_id
    (plus identity_source) so the distinction is explicit; internal_manager_id
    optionally carries a non-authoritative framework id. All three are stored
    only when provided, preserving the record shape for older callers.
    """
    if not valid_session_id(session_id):
        return False, "invalid session_id"
    if not target or not isinstance(target, str):
        return False, "invalid target"
    if not workspace or not isinstance(workspace, str):
        return False, "invalid workspace"
    data = load_registry(path)
    now = utcnow()
    record = {
        "session_id": session_id,
        "target": target,
        "workspace": workspace,
        "status": "online",
        "started_at": now,
        "last_seen": now,
        "current_task": current_task,
        "current_phase": current_phase,
        "pid": pid if pid is not None else os.getpid(),
        "manager_version": manager_version,
        "metadata": metadata or {},
    }
    if open_code_session_id is not None:
        record["open_code_session_id"] = open_code_session_id
    if internal_manager_id is not None:
        record["internal_manager_id"] = internal_manager_id
    if identity_source is not None:
        record["identity_source"] = identity_source
    data[session_id] = record
    if not save_registry(data, path):
        return False, "state-save-failed"
    return True, record


def heartbeat(session_id, current_task=None, current_phase=None, path=None):
    """HEARTBEAT: refresh last_seen (and optionally current task/phase)."""
    data = load_registry(path)
    record = data.get(session_id)
    if record is None:
        return False, "unknown session"
    record["last_seen"] = utcnow()
    record["status"] = "online"
    if current_task is not None:
        record["current_task"] = current_task
    if current_phase is not None:
        record["current_phase"] = current_phase
    try:
        record["pid"] = int(record.get("pid") or os.getpid())
    except (TypeError, ValueError):
        record["pid"] = os.getpid()
    data[session_id] = record
    if not save_registry(data, path):
        return False, "state-save-failed"
    return True, record


def update(session_id, path=None, **fields):
    """UPDATE mutable session fields (never session_id)."""
    data = load_registry(path)
    record = data.get(session_id)
    if record is None:
        return False, "unknown session"
    fields.pop("session_id", None)
    allowed = ("target", "workspace", "status", "current_task",
               "current_phase", "pid", "manager_version", "metadata")
    for key, value in fields.items():
        if key in allowed:
            record[key] = value
    if record.get("status") not in VALID_STATUSES:
        record["status"] = "online"
    data[session_id] = record
    if not save_registry(data, path):
        return False, "state-save-failed"
    return True, record


def unregister(session_id, path=None):
    """UNREGISTER a Manager session on clean exit."""
    data = load_registry(path)
    if session_id not in data:
        return False, "unknown session"
    del data[session_id]
    if not save_registry(data, path):
        return False, "state-save-failed"
    return True, {"session_id": session_id, "unregistered": True}


def is_stale(record, stale_after=STALE_AFTER_SECONDS, now=None):
    """True when the heartbeat is older than the timeout."""
    try:
        import datetime

        last = datetime.datetime.fromisoformat(str(record.get("last_seen", "")))
        if last.tzinfo is None:
            last = last.replace(tzinfo=datetime.timezone.utc)
        ref = now or datetime.datetime.now(datetime.timezone.utc)
        return (ref - last).total_seconds() > stale_after
    except (ValueError, TypeError):
        return True


def effective_status(record, stale_after=STALE_AFTER_SECONDS):
    """Stored status, upgraded to stale when the heartbeat expired."""
    if record.get("status") == "offline":
        return "offline"
    if is_stale(record, stale_after):
        return "stale"
    return record.get("status", "online")


def get_session(session_id, path=None, stale_after=STALE_AFTER_SECONDS):
    """GET one session with its effective status."""
    data = load_registry(path)
    record = data.get(session_id)
    if record is None:
        return None
    record = dict(record)
    record["status"] = effective_status(record, stale_after)
    return record


def list_sessions(path=None, stale_after=STALE_AFTER_SECONDS):
    """LIST all sessions with effective statuses, sorted by session_id."""
    data = load_registry(path)
    out = []
    for session_id in sorted(data):
        record = dict(data[session_id])
        record["status"] = effective_status(record, stale_after)
        out.append(record)
    return out


def prune_offline(path=None, stale_after=STALE_AFTER_SECONDS):
    """Mark (never delete) sessions whose heartbeat expired as offline.

    Stale sessions stay visible to /sessions; only sessions explicitly
    UNREGISTERed disappear. This flips long-stale records to offline.
    Returns the list of session_ids flipped.
    """
    data = load_registry(path)
    flipped = []
    for session_id, record in data.items():
        if record.get("status") != "offline" and is_stale(
                record, stale_after * 4):
            record["status"] = "offline"
            flipped.append(session_id)
    if flipped:
        save_registry(data, path)
    return flipped


# --- per-chat selection (/use) -------------------------------------------


def load_selection(path=None):
    return _load(path or selection_path(), {})


def save_selection(data, path=None):
    try:
        return _save(path or selection_path(), data)
    except OSError:
        return False


def select_session(chat_id, session_id, registry=None, sel_path=None):
    """Persist the session selected by one Telegram chat."""
    if not valid_session_id(session_id):
        return False, "invalid session_id"
    data = load_registry(registry)
    if session_id not in data:
        return False, "unknown session"
    selection = load_selection(sel_path)
    selection[str(chat_id)] = session_id
    if not save_selection(selection, sel_path):
        return False, "state-save-failed"
    return True, {"chat_id": str(chat_id), "session_id": session_id}


def selected_session(chat_id, registry=None, sel_path=None,
                     stale_after=STALE_AFTER_SECONDS):
    """Return the selected session record, or None when none selected."""
    selection = load_selection(sel_path)
    session_id = selection.get(str(chat_id))
    if not session_id:
        return None
    return get_session(session_id, registry, stale_after)


def resolve_session(chat_id, registry=None, sel_path=None,
                    stale_after=STALE_AFTER_SECONDS):
    """Resolve which session a chat's target-specific command applies to.

    Single-session case auto-selects. Multi-session without selection is
    rejected with instructions. Returns (record-or-None, error-or-None).
    """
    sessions = [s for s in list_sessions(registry, stale_after)
                if s.get("status") == "online"]
    if not sessions:
        return None, "no active Manager sessions"
    if len(sessions) == 1:
        return sessions[0], None
    selected = selected_session(chat_id, registry, sel_path, stale_after)
    if selected is None:
        return None, "multiple sessions: run /sessions then /use <session_id>"
    if selected.get("status") != "online":
        return None, "selected session is %s" % selected.get("status")
    return selected, None


def _parse_args(argv):
    parser = argparse.ArgumentParser(description="Global Manager session registry.")
    sub = parser.add_subparsers(dest="command", required=True)
    reg = sub.add_parser("register")
    reg.add_argument("--session-id", default="")
    reg.add_argument("--target", required=True)
    reg.add_argument("--workspace", required=True)
    reg.add_argument("--current-task", default="")
    reg.add_argument("--current-phase", default="")
    reg.add_argument("--pid", type=int, default=os.getpid())
    reg.add_argument("--manager-version", default="")
    hb = sub.add_parser("heartbeat")
    hb.add_argument("--session-id", required=True)
    hb.add_argument("--current-task", default=None)
    hb.add_argument("--current-phase", default=None)
    unreg = sub.add_parser("unregister")
    unreg.add_argument("--session-id", required=True)
    upd = sub.add_parser("update")
    upd.add_argument("--session-id", required=True)
    upd.add_argument("--status", default=None)
    upd.add_argument("--current-task", default=None)
    upd.add_argument("--current-phase", default=None)
    sub.add_parser("list")
    getp = sub.add_parser("get")
    getp.add_argument("--session-id", required=True)
    sel = sub.add_parser("select")
    sel.add_argument("--chat-id", required=True)
    sel.add_argument("--session-id", required=True)
    selp = sub.add_parser("selected")
    selp.add_argument("--chat-id", required=True)
    sub.add_parser("prune")
    parser.add_argument("--registry", default="")
    return parser.parse_args(argv)


def main(argv=None):
    args = _parse_args(argv or sys.argv[1:])
    reg = args.registry or None
    if args.command == "register":
        session_id = args.session_id or new_session_id()
        ok, record = register(session_id, args.target, args.workspace,
                              args.current_task, args.current_phase,
                              args.pid, args.manager_version, path=reg)
        sys.stdout.write(json.dumps({"ok": ok, "session": record},
                                    sort_keys=True) + "\n")
        return 0 if ok else 1
    if args.command == "heartbeat":
        ok, record = heartbeat(args.session_id, args.current_task,
                               args.current_phase, path=reg)
        sys.stdout.write(json.dumps({"ok": ok, "session": record},
                                    sort_keys=True) + "\n")
        return 0 if ok else 1
    if args.command == "unregister":
        ok, record = unregister(args.session_id, path=reg)
        sys.stdout.write(json.dumps({"ok": ok, "result": record},
                                    sort_keys=True) + "\n")
        return 0 if ok else 1
    if args.command == "update":
        fields = {}
        if args.status is not None:
            fields["status"] = args.status
        if args.current_task is not None:
            fields["current_task"] = args.current_task
        if args.current_phase is not None:
            fields["current_phase"] = args.current_phase
        ok, record = update(args.session_id, path=reg, **fields)
        sys.stdout.write(json.dumps({"ok": ok, "session": record},
                                    sort_keys=True) + "\n")
        return 0 if ok else 1
    if args.command == "list":
        sys.stdout.write(json.dumps({"sessions": list_sessions(reg)},
                                    sort_keys=True) + "\n")
        return 0
    if args.command == "get":
        record = get_session(args.session_id, path=reg)
        sys.stdout.write(json.dumps({"session": record}, sort_keys=True) + "\n")
        return 0 if record else 1
    if args.command == "select":
        ok, record = select_session(args.chat_id, args.session_id,
                                    registry=reg)
        sys.stdout.write(json.dumps({"ok": ok, "result": record},
                                    sort_keys=True) + "\n")
        return 0 if ok else 1
    if args.command == "selected":
        record = selected_session(args.chat_id, registry=reg)
        sys.stdout.write(json.dumps({"session": record}, sort_keys=True) + "\n")
        return 0
    if args.command == "prune":
        flipped = prune_offline(path=reg)
        sys.stdout.write(json.dumps({"flipped": flipped}, sort_keys=True) + "\n")
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
