"""Real OpenCode session resolution (stdlib only).

Authoritative source: the supported ``opencode session list --format json``
command, which reports real session IDs (``ses_<...>``) with their project
directory and update timestamps.

What OpenCode does NOT provide (verified on this installation):
  - no environment variable carrying the current session ID
    (OPENCODE/AGENT are boolean flags, OPENCODE_PID is a process id);
  - no non-interactive "current session" CLI concept
    (``opencode export`` without an ID opens an interactive picker);
  - no local API server exposing the calling session to agent tools.

Therefore "current session" is resolved — never guessed — with explicit
guards: candidates are scoped to the Manager's project directory
(realpath-compared), the winner must be freshly active, and a close
runner-up makes resolution AMBIGUOUS instead of silently picking one.
Every failure is explicit; there is no fallback identity and no
synthetic ID is ever presented as an OpenCode session ID.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time

SESSION_ID_RE = re.compile(r"^ses_[A-Za-z0-9]{8,64}$")

LIST_LIMIT = 50
LIST_TIMEOUT_SECONDS = 30
# Winner must have been active within this window (the user just spoke to
# the Manager, so its session ticked moments ago).
FRESH_WINDOW_SECONDS = 1800
# Runner-up must lag by more than this, otherwise attribution is unsafe.
MIN_LEADER_GAP_SECONDS = 120

FALLBACK_BIN = os.path.join(os.path.expanduser("~"), ".opencode", "bin", "opencode")


def _extract_json_list(out):
    """Extract the first JSON array from noisy CLI output.

    Plugin log lines (e.g. "[opencode-mobile] ...") also contain brackets,
    so every '[' candidate is tried with raw_decode until one yields a
    list. Returns the list or None.
    """
    decoder = json.JSONDecoder()
    idx = out.find("[")
    while idx >= 0:
        try:
            value, _ = decoder.raw_decode(out, idx)
        except ValueError:
            value = None
        if isinstance(value, list):
            return value
        idx = out.find("[", idx + 1)
    return None


def find_opencode_bin(explicit=None):
    """Locate the opencode CLI without inventing anything."""
    if explicit:
        if os.path.isfile(explicit) and os.access(explicit, os.X_OK):
            return explicit, ""
        return None, "opencode binary not executable: %s" % explicit
    found = shutil.which("opencode")
    if found:
        return found, ""
    if os.path.isfile(FALLBACK_BIN) and os.access(FALLBACK_BIN, os.X_OK):
        return FALLBACK_BIN, ""
    return None, "opencode CLI not found on PATH"


def list_sessions(opencode_bin=None, limit=LIST_LIMIT,
                  timeout=LIST_TIMEOUT_SECONDS):
    """Run the supported session list; return (sessions, error).

    sessions: list of {id, title, updated_ms, created_ms, directory}.
    Plugin log lines pollute stdout, so JSON is extracted from the first
    '[' to the last ']'. Never raises.
    """
    binary, error = find_opencode_bin(opencode_bin)
    if error:
        return None, error
    try:
        proc = subprocess.run(
            [binary, "session", "list", "--format", "json",
             "--max-count", str(int(limit))],
            capture_output=True, text=True, timeout=timeout)
    except Exception as exc:
        return None, "session-list failed (%s)" % type(exc).__name__
    if proc.returncode != 0:
        return None, "session-list exit %s" % proc.returncode
    out = proc.stdout or ""
    data = _extract_json_list(out)
    if data is None:
        return None, "session-list produced no JSON"
    if not isinstance(data, list):
        return None, "session-list shape unexpected"
    sessions = []
    for entry in data:
        if not isinstance(entry, dict):
            continue
        sid = str(entry.get("id", ""))
        if not SESSION_ID_RE.match(sid):
            continue
        try:
            updated_ms = int(entry.get("updated", 0))
        except (TypeError, ValueError):
            updated_ms = 0
        sessions.append({
            "id": sid,
            "title": str(entry.get("title", "")),
            "updated_ms": updated_ms,
            "directory": str(entry.get("directory", "")),
        })
    return sessions, ""


def verify_session_id(session_id, sessions):
    """True only if the id is real AND present in a fresh listing."""
    if not isinstance(session_id, str):
        return False
    if not SESSION_ID_RE.match(session_id):
        return False
    return any(s["id"] == session_id for s in sessions or [])


def _same_dir(left, right):
    try:
        return os.path.realpath(left) == os.path.realpath(right)
    except OSError:
        return False


def resolve_current_session(project_dir, sessions=None, now=None,
                            opencode_bin=None,
                            fresh_window=FRESH_WINDOW_SECONDS,
                            min_gap=MIN_LEADER_GAP_SECONDS):
    """Resolve the calling OpenCode session; (record, error).

    record: {id, title, updated_ms, directory, method}. On any doubt an
    error is returned instead of a guess: no candidates, stale winner, or
    a runner-up too close to call. Pass sessions=[...] in tests to avoid
    subprocess; production passes None to query the real CLI.
    """
    if not project_dir or not os.path.isdir(project_dir):
        return None, "project directory unavailable"
    if sessions is None:
        sessions, error = list_sessions(opencode_bin=opencode_bin)
        if error:
            return None, error
    scoped = [s for s in sessions
              if s.get("directory") and _same_dir(s["directory"], project_dir)]
    if not scoped:
        return None, ("no OpenCode sessions for project directory %s; "
                      "pass --session-id with a real ID from "
                      "'opencode session list --format json'" % project_dir)
    scoped.sort(key=lambda s: s.get("updated_ms", 0), reverse=True)
    top = scoped[0]
    ref = now if now is not None else time.time()
    age = ref - (top.get("updated_ms", 0) / 1000.0)
    if age < 0:
        age = 0
    if age > fresh_window:
        return None, ("most recent session %s inactive for %ds; refusing to "
                      "attribute it" % (top["id"], int(age)))
    if len(scoped) > 1:
        gap = (top.get("updated_ms", 0) - scoped[1].get("updated_ms", 0)) / 1000.0
        if gap <= min_gap:
            return None, ("ambiguous OpenCode sessions in %s (%s vs %s, "
                          "%ds apart); pass --session-id explicitly"
                          % (project_dir, top["id"], scoped[1]["id"],
                             int(gap)))
    return {"id": top["id"], "title": top.get("title", ""),
            "updated_ms": top.get("updated_ms", 0),
            "directory": top.get("directory", ""),
            "method": "opencode-session-list"}, ""


def _parse_args(argv):
    parser = argparse.ArgumentParser(
        description="Resolve the calling OpenCode session.")
    parser.add_argument("--project-dir", default="")
    parser.add_argument("--verify", default="")
    parser.add_argument("--opencode-bin", default="")
    parser.add_argument("--limit", type=int, default=LIST_LIMIT)
    return parser.parse_args(argv)


def main(argv=None):
    args = _parse_args(argv or sys.argv[1:])
    if args.verify:
        sessions, error = list_sessions(opencode_bin=args.opencode_bin or None,
                                        limit=args.limit)
        if error:
            sys.stdout.write(json.dumps({"ok": False, "error": error}) + "\n")
            return 1
        ok = verify_session_id(args.verify, sessions)
        sys.stdout.write(json.dumps(
            {"ok": ok, "session_id": args.verify if ok else None},
            sort_keys=True) + "\n")
        return 0 if ok else 1
    project_dir = args.project_dir or os.getcwd()
    record, error = resolve_current_session(
        project_dir, opencode_bin=args.opencode_bin or None)
    if error:
        sys.stdout.write(json.dumps({"ok": False, "error": error},
                                    sort_keys=True) + "\n")
        return 1
    sys.stdout.write(json.dumps({"ok": True, "session": record},
                                sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
