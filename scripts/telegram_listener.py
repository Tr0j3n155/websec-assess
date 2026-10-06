"""Global Telegram listener — INBOUND control plane only (stdlib only).

Exactly one global listener routes Telegram commands to multiple Manager
sessions. There is intentionally NOT one listener per target or per
session; a global lock guarantees a single poller.

Flow:
  Telegram -> listener -> session registry -> target command queue -> Manager

The listener NEVER executes tasks, NEVER talks to employees, NEVER runs
shell commands, and NEVER sends finding/task notifications. Replies to
control-plane commands (/sessions, /use, /help, /status, /tasks, queue
confirmations, errors) reuse the existing ``telegram_notify`` transport
functions (same credentials source, same redaction) — this is the inbound
transport's control channel, not a second notification system. All
finding/task/hunt user notifications still flow Manager -> Caveman ->
``telegram_notify.py`` -> Telegram.

Credentials: BOT_TOKEN / CHAT_ID are imported from ``telegram_notify``
(in-script constants). They are never taken from argv, never written to
queue files, logs, or state, and never echoed.
"""

import argparse
import json
import os
import signal
import subprocess
import sys
import time
import urllib.request

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

from session_registry import (  # noqa: E402
    list_sessions,
    get_session,
    resolve_session,
    select_session,
    selected_session,
    valid_session_id,
)
from telegram_commands import (  # noqa: E402
    HELP_TEXT,
    parse_command,
    validate_arg,
    enqueue,
    resolve_workspace,
    command_dedup_key,
    render_sessions,
    read_task_summary,
    MAX_COMMAND_CHARS,
)
from telegram_notify import (  # noqa: E402
    BOT_TOKEN,
    CHAT_ID,
    load_config,
    post_to_telegram,
    redact,
    truncate,
)

LISTENER_STATE_FILE = os.path.join(
    os.path.expanduser("~"), ".config", "opencode", "state",
    "telegram_listener.json")
LOCK_FILE = os.path.join(
    os.path.expanduser("~"), ".config", "opencode", "state",
    "telegram-listener.lock")
LOG_FILE = os.path.join(
    os.path.expanduser("~"), ".config", "opencode", "state",
    "telegram-listener.log")

MAX_PROCESSED_IDS = 500
DEFAULT_POLL_TIMEOUT = 25
DEFAULT_NETWORK_TIMEOUT = 35
ERROR_BACKOFF_BASE = 5
ERROR_BACKOFF_MAX = 60

STOP = False


def _on_signal(signum, frame):
    global STOP
    STOP = True


# --- listener state (update/command dedup) --------------------------------

def load_listener_state(path=None):
    path = path or LISTENER_STATE_FILE
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        if isinstance(data, dict):
            data.setdefault("last_update_id", 0)
            data.setdefault("processed_update_ids", [])
            data.setdefault("processed_command_ids", [])
            return data
    except (OSError, ValueError):
        pass
    return {"last_update_id": 0, "processed_update_ids": [],
            "processed_command_ids": []}


def save_listener_state(state, path=None):
    path = path or LISTENER_STATE_FILE
    try:
        directory = os.path.dirname(path)
        if directory:
            os.makedirs(directory, exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as handle:
            json.dump(state, handle, indent=2, sort_keys=True)
        os.replace(tmp, path)
        return True
    except OSError:
        return False


def already_processed(state, update_id):
    return update_id in state.get("processed_update_ids", [])


def mark_processed(state, update_id, path=None):
    seen = state.setdefault("processed_update_ids", [])
    if update_id not in seen:
        seen.append(update_id)
    del seen[:-MAX_PROCESSED_IDS]
    try:
        last = int(state.get("last_update_id", 0))
    except (TypeError, ValueError):
        last = 0
    try:
        state["last_update_id"] = max(last, int(update_id))
    except (TypeError, ValueError):
        pass
    save_listener_state(state, path)


def command_seen(state, dedup_key):
    return dedup_key in state.get("processed_command_ids", [])


def mark_command(state, dedup_key, path=None):
    seen = state.setdefault("processed_command_ids", [])
    if dedup_key not in seen:
        seen.append(dedup_key)
    del seen[:-MAX_PROCESSED_IDS]
    save_listener_state(state, path)


# --- lock / single instance ------------------------------------------------

def read_lock(path=None):
    path = path or LOCK_FILE
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        if isinstance(data, dict) and data.get("pid"):
            return data
    except (OSError, ValueError):
        pass
    return None


def write_lock(pid, path=None):
    from session_registry import utcnow

    path = path or LOCK_FILE
    try:
        directory = os.path.dirname(path)
        if directory:
            os.makedirs(directory, exist_ok=True)
        with open(path + ".tmp", "w", encoding="utf-8") as handle:
            json.dump({"pid": int(pid), "started_at": utcnow(),
                       "role": "global-telegram-listener"}, handle)
        os.replace(path + ".tmp", path)
        return True
    except (OSError, ValueError):
        return False


def pid_alive(pid):
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return False
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def listener_status(path=None):
    """Return {'running': bool, 'pid': ...}. Stale locks count as stopped."""
    lock = read_lock(path)
    if not lock:
        return {"running": False, "pid": None}
    if pid_alive(lock.get("pid")):
        return {"running": True, "pid": int(lock["pid"])}
    return {"running": False, "pid": None, "stale_lock": True}


def ensure_listener(path=None, log_path=None):
    """Ensure exactly one global listener. Returns status dict."""
    status = listener_status(path)
    if status["running"]:
        return {"running": True, "pid": status["pid"], "started": False}
    log_path = log_path or LOG_FILE
    try:
        log_handle = open(log_path, "a", encoding="utf-8")
    except OSError:
        return {"running": False, "pid": None, "error": "log-open-failed"}
    try:
        proc = subprocess.Popen(
            [sys.executable, os.path.join(SCRIPT_DIR, "telegram_listener.py"),
             "run"],
            stdin=subprocess.DEVNULL, stdout=log_handle, stderr=log_handle,
            start_new_session=True, close_fds=True)
    except OSError as exc:
        try:
            log_handle.close()
        except OSError:
            pass
        return {"running": False, "pid": None,
                "error": "spawn-failed:%s" % type(exc).__name__}
    try:
        log_handle.close()  # child keeps its own copy; parent must not leak
    except OSError:
        pass
    write_lock(proc.pid, path)
    return {"running": True, "pid": proc.pid, "started": True}


def stop_listener(path=None):
    lock = read_lock(path)
    if not lock or not pid_alive(lock.get("pid")):
        try:
            if os.path.exists(path or LOCK_FILE):
                os.remove(path or LOCK_FILE)
        except OSError:
            pass
        return {"stopped": True, "was_running": False}
    try:
        os.kill(int(lock["pid"]), signal.SIGTERM)
        return {"stopped": True, "was_running": True, "pid": int(lock["pid"])}
    except OSError as exc:
        return {"stopped": False, "error": "signal-failed:%s"
                % type(exc).__name__}


# --- Telegram API ----------------------------------------------------------

def api_request(method, payload, token, timeout):
    url = "https://api.telegram.org/bot" + token + "/" + method
    body = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        url, data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        raw = response.read().decode("utf-8", "replace")
    return json.loads(raw) if raw else {}


def get_updates(token, offset, poll_timeout, network_timeout):
    try:
        data = api_request("getUpdates",
                           {"offset": offset, "timeout": poll_timeout,
                            "allowed_updates": ["message"]},
                           token, network_timeout)
    except Exception as exc:
        return None, "api-error:" + type(exc).__name__
    if not isinstance(data, dict) or data.get("ok") is not True:
        return None, "api-error:not-ok"
    result = data.get("result")
    if not isinstance(result, list):
        return None, "api-error:bad-response"
    return result, ""


def send_reply(chat_id, text, token=None, chat=None, timeout=10):
    """Control-plane reply reusing the existing telegram transport.

    Uses ``telegram_notify.post_to_telegram`` (same API path, same redaction
    rules). Never raises; failures are logged token-free and swallowed.
    """
    token = token or BOT_TOKEN
    chat = chat or CHAT_ID
    if not token or not chat:
        sys.stderr.write("telegram_listener: missing credentials; reply skipped\n")
        return False
    safe = truncate(redact(text))
    try:
        ok, _response, error = post_to_telegram(token, str(chat_id), safe,
                                                timeout)
    except Exception as exc:
        sys.stderr.write("telegram_listener: reply error %s\n"
                         % type(exc).__name__)
        return False
    if not ok:
        sys.stderr.write("telegram_listener: reply failed %s\n" % error)
    return ok


def log(message):
    sys.stderr.write("telegram_listener: %s\n" % message)
    sys.stderr.flush()


# --- update handling -------------------------------------------------------

def extract_message(update):
    if not isinstance(update, dict):
        return None, None, None
    try:
        update_id = int(update.get("update_id", 0))
    except (TypeError, ValueError):
        return None, None, None
    message = update.get("message") or {}
    chat = message.get("chat") or {}
    return update_id, str(chat.get("id", "")), message.get("text", "")


def handle_update(update, state, token=None, chat=None, send_fn=None,
                  state_path=None):
    """Handle one Telegram update. Returns reply text (or None if none)."""
    token = token or BOT_TOKEN
    chat = chat or CHAT_ID
    raw_send = send_fn or (lambda cid, text: send_reply(cid, text, token, chat))

    def send(cid, text):
        # A failing control-channel send must never break command handling.
        try:
            return raw_send(cid, text)
        except Exception as exc:
            log("reply error %s; continuing" % type(exc).__name__)
            return False
    update_id, chat_id, text = extract_message(update)
    if not update_id:
        return None
    if already_processed(state, update_id):
        return None
    # Authenticate BEFORE any processing; unauthorized chats are ignored.
    if not chat_id or chat_id != str(chat):
        log("ignoring update from unauthorized chat")
        mark_processed(state, update_id, state_path)
        return None
    parsed, error = parse_command(text)
    if error:
        mark_processed(state, update_id, state_path)
        return send(chat_id, "Error: %s\n\n%s" % (error, HELP_TEXT))
    command, arg = parsed
    payload, error = validate_arg(command, arg)
    if error:
        mark_processed(state, update_id, state_path)
        return send(chat_id, "Error: %s" % error)

    if command == "help":
        mark_processed(state, update_id, state_path)
        return send(chat_id, HELP_TEXT)

    if command == "sessions":
        sessions = [s for s in list_sessions()]
        mark_processed(state, update_id, state_path)
        return send(chat_id, render_sessions(sessions))

    if command == "use":
        record = get_session(payload["session_id"])
        if record is None:
            mark_processed(state, update_id, state_path)
            return send(chat_id, "Unknown session. Run /sessions first.")
        from session_registry import select_session as _select

        ok, _ = _select(chat_id, payload["session_id"])
        mark_processed(state, update_id, state_path)
        if not ok:
            return send(chat_id, "Could not select session.")
        note = "" if record.get("status") == "online" else \
            "\nNote: session is %s." % record.get("status")
        return send(chat_id, "Selected session:\n%s\nTarget: %s%s"
                    % (payload["session_id"], redact(record.get("target", "-")),
                       note))

    # Target-specific commands need a selected (or single) online session.
    # /sessions, /use, /help are answered above. Everything else — including
    # /status and /tasks — is queued so the owning Manager session executes
    # it. The listener never executes Manager actions itself.
    session, error = resolve_session(chat_id)
    if error:
        mark_processed(state, update_id, state_path)
        if "multiple sessions" in error:
            return send(chat_id, "Multiple sessions active.\nRun /sessions then /use <session_id>.")
        return send(chat_id, "Error: %s" % error)

    # Queued commands: pre-check existence for stop/retest, then enqueue.
    # NOTE: /status and /tasks are queued like everything else so the owning
    # Manager session executes them; the listener never answers them directly.
    workspace, error = resolve_workspace(session)
    if error:
        mark_processed(state, update_id, state_path)
        return send(chat_id, "Error: %s" % error)
    ctype = {"task": "CREATE_TASK", "hunt": "START_HUNT", "stop": "STOP_TASK",
             "retest": "RETEST_FINDING", "report": "GENERATE_REPORT",
             "status": "STATUS", "tasks": "TASKS"}[command]
    if command == "stop":
        known = {str(t.get("task_id", "")).upper()
                 for t in read_task_summary(workspace)}
        if payload["task_id"] not in known:
            mark_processed(state, update_id, state_path)
            return send(chat_id, "Unknown task %s on target %s."
                        % (payload["task_id"], redact(session.get("target", ""))))
    if command == "retest":
        import glob as _glob

        findings_dir = os.path.join(workspace, "findings")
        known = {os.path.splitext(os.path.basename(p))[0].upper()
                 for p in _glob.glob(os.path.join(findings_dir, "FINDING-*.json"))}
        if payload["finding_id"] not in known:
            mark_processed(state, update_id, state_path)
            return send(chat_id, "Unknown finding %s on target %s."
                        % (payload["finding_id"], redact(session.get("target", ""))))
    # Command-level dedup: same type+session+payload recently queued.
    probe = {"command_type": ctype, "session_id": session["session_id"],
             "payload": payload}
    key = command_dedup_key(probe)
    if command_seen(state, key):
        mark_processed(state, update_id, state_path)
        return send(chat_id, "Duplicate command ignored.")
    ok, envelope = enqueue(session, ctype, payload, chat_id)
    if not ok:
        mark_processed(state, update_id, state_path)
        return send(chat_id, "Error: could not queue command (%s)." % envelope)
    mark_command(state, key, state_path)
    mark_processed(state, update_id, state_path)
    advice = {"CREATE_TASK": "Manager will create a normal task.",
              "START_HUNT": "Manager will start hunt orchestration.",
              "STOP_TASK": "Manager will request cancellation.",
              "RETEST_FINDING": "Manager will run validation (never auto-CONFIRMED).",
              "GENERATE_REPORT": "Manager will run the reporter.",
              "STATUS": "Manager will report status.",
              "TASKS": "Manager will report tasks."}[ctype]
    return send(chat_id, "Queued %s as %s for target %s.\n%s"
                % (ctype, envelope["command_id"],
                   redact(session.get("target", "")), advice))


def run_forever(poll_timeout=DEFAULT_POLL_TIMEOUT,
                network_timeout=DEFAULT_NETWORK_TIMEOUT,
                once=False, max_iterations=None, get_fn=None, send_fn=None,
                token=None, chat=None, state_path=None, sleep_fn=None):
    """Poll loop. Returns iterations run. get_fn/send_fn injectable (tests)."""
    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)
    token = token or BOT_TOKEN
    chat = chat or CHAT_ID
    if not token or not chat:
        log("missing credentials; listener idle (workflow continues)")
        return 0
    state = load_listener_state(state_path)
    sleep = sleep_fn or time.sleep
    backoff = ERROR_BACKOFF_BASE
    iterations = 0
    global STOP
    while not STOP:
        iterations += 1
        offset = int(state.get("last_update_id", 0)) + 1
        try:
            if get_fn is not None:
                updates, error = get_fn(offset)
            else:
                updates, error = get_updates(token, offset, poll_timeout,
                                             network_timeout)
        except Exception as exc:  # fail safe, never crash the loop
            log("poll error %s" % type(exc).__name__)
            updates, error = None, "poll-error"
        if updates is None:
            log("telegram/network failure (%s); backing off" % error)
            sleep(min(backoff, ERROR_BACKOFF_MAX))
            backoff = min(backoff * 2, ERROR_BACKOFF_MAX)
        else:
            backoff = ERROR_BACKOFF_BASE
            for update in updates:
                try:
                    handle_update(update, state, token, chat, send_fn,
                                  state_path)
                except Exception as exc:
                    log("handler error %s; continuing" % type(exc).__name__)
            save_listener_state(state, state_path)
        if once or (max_iterations is not None and iterations >= max_iterations):
            break
        if get_fn is not None and once:
            break
    return iterations


def _parse_args(argv):
    parser = argparse.ArgumentParser(description="Global Telegram listener.")
    sub = parser.add_subparsers(dest="command", required=True)
    runp = sub.add_parser("run")
    runp.add_argument("--once", action="store_true")
    runp.add_argument("--max-iterations", type=int, default=None)
    runp.add_argument("--poll-timeout", type=int, default=DEFAULT_POLL_TIMEOUT)
    sub.add_parser("ensure")
    sub.add_parser("status")
    sub.add_parser("stop")
    return parser.parse_args(argv)


def main(argv=None):
    args = _parse_args(argv or sys.argv[1:])
    if args.command == "run":
        run_forever(poll_timeout=args.poll_timeout,
                    once=args.once, max_iterations=args.max_iterations)
        return 0
    if args.command == "ensure":
        result = ensure_listener()
        sys.stdout.write(json.dumps(result, sort_keys=True) + "\n")
        return 0
    if args.command == "status":
        sys.stdout.write(json.dumps(listener_status(), sort_keys=True) + "\n")
        return 0
    if args.command == "stop":
        sys.stdout.write(json.dumps(stop_listener(), sort_keys=True) + "\n")
        return 0
    return 2


if __name__ == "__main__":
    main()
