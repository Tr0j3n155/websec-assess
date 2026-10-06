"""Caveman communication layer helper (global, stdlib only).

Implements the structured-envelope side of
``agents/caveman-communication.md``: build, validate, redact, dedup-key,
route, and format Caveman envelopes on top of the transports that already
exist (task tool + result files for agent traffic, ``telegram_notify.py``
as the ONLY Telegram sender for user traffic).

This module never sends Telegram itself. User delivery shells out to the
existing ``telegram_notify.py`` so deduplication, validator gating,
redaction, truncation, and non-critical failure behavior stay in one place.

Employees must never invoke Telegram delivery through this module; only the
Manager calls ``send_user_update`` / ``send_critical_alert``.
"""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone

MESSAGE_TYPES = (
    "EMPLOYEE_REPORT",
    "MANAGER_TASK",
    "USER_UPDATE",
    "FINDING_NOTICE",
    "VALIDATION_UPDATE",
    "CRITICAL_ALERT",
)

EMPLOYEE_STATUSES = ("completed", "failed", "blocked")

FINDING_LIFECYCLE = (
    "discovered",
    "suspected",
    "validation_pending",
    "confirmed",
    "rejected",
    "inconclusive",
    "reported",
)

# Statuses that may trigger a Telegram vulnerability notification. Anything
# else (suspected / validation_pending / rejected / inconclusive) is gated.
NOTIFIABLE_FINDING_STATUSES = ("CONFIRMED",)

IDENTITY_FIELDS = (
    "sender",
    "recipient",
    "target",
    "task_id",
    "message_type",
    "timestamp",
    "status",
)

REQUIRED_EMPLOYEE_FIELDS = (
    "message_type",
    "sender",
    "recipient",
    "task_id",
    "agent",
    "target",
    "status",
    "what_was_done",
    "what_was_not_found",
    "tests_completed",
    "findings",
    "evidence_paths",
    "next_action",
    "summary",
    "timestamp",
    # what_was_found is required but allowed to be an explicit "none" string;
    # presence (not truthiness) is enforced so "nothing found" reports pass.
)

REQUIRED_MANAGER_TASK_FIELDS = (
    "message_type",
    "sender",
    "recipient",
    "task_id",
    "target",
    "objective",
    "scope",
    "required_tests",
    "relevant_findings",
    "dependencies",
    "expected_completion",
    "timestamp",
)

REQUIRED_USER_FIELDS = (
    "message_type",
    "sender",
    "recipient",
    "task_id",
    "target",
    "status",
    "summary",
    "findings",
    "evidence",
    "next_action",
    "timestamp",
)

SECRET_PATTERNS = (
    re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9\-._~+/=]+"),
    re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"),
    re.compile(
        r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|"
        r"refresh[_-]?token|session[_-]?token|auth[_-]?token|"
        r"client[_-]?secret|private[_-]?key|authorization|cookie|set-cookie|"
        r"x-api-key)\b\s*[:=]\s*\S+"
    ),
    re.compile(r"(?i)\b(sessionid|session_id|jsessionid|phpsessid)\s*=\s*[^;\s]+"),
)


def utcnow():
    """Current UTC timestamp in ISO-8601 form."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _redact_value(match):
    text = match.group(0)
    head = re.split(r"\s*[:=]\s*", text, maxsplit=1)
    if len(head) == 2 and head[0]:
        return head[0] + "=[REDACTED]"
    keyed = re.match(r"(?i)^([a-z_\-]+)\s+(.+)$", text)
    if keyed:
        return keyed.group(1) + " [REDACTED]"
    return "[REDACTED]"


def redact(text):
    """Redact secret-shaped material (safety net; callers must withhold)."""
    if text is None:
        return ""
    cleaned = str(text)
    for pattern in SECRET_PATTERNS:
        cleaned = pattern.sub(_redact_value, cleaned)
    return cleaned


def redact_envelope(envelope):
    """Return a copy of the envelope with string fields redacted."""
    redacted = {}
    for key, value in dict(envelope).items():
        if isinstance(value, str):
            redacted[key] = redact(value)
        elif isinstance(value, list):
            redacted[key] = [redact(v) if isinstance(v, str) else v for v in value]
        else:
            redacted[key] = value
    return redacted


def build_employee_report(task_id, agent, target, status, what_was_done,
                          what_was_found, what_was_not_found, tests_completed,
                          findings, evidence_paths, next_action, summary,
                          timestamp=None):
    """Build an Employee -> Manager report envelope."""
    return {
        "message_type": "EMPLOYEE_REPORT",
        "sender": agent,
        "recipient": "manager",
        "task_id": task_id,
        "agent": agent,
        "target": target,
        "status": status,
        "what_was_done": what_was_done,
        "what_was_found": what_was_found,
        "what_was_not_found": what_was_not_found,
        "tests_completed": list(tests_completed),
        "findings": list(findings),
        "evidence_paths": list(evidence_paths),
        "next_action": next_action,
        "summary": summary,
        "timestamp": timestamp or utcnow(),
    }


def build_manager_task(task_id, recipient, target, objective, scope,
                       required_tests, relevant_findings, dependencies,
                       expected_completion=None, timestamp=None):
    """Build a Manager -> Employee task envelope."""
    return {
        "message_type": "MANAGER_TASK",
        "sender": "manager",
        "recipient": recipient,
        "task_id": task_id,
        "target": target,
        "objective": objective,
        "scope": list(scope),
        "required_tests": list(required_tests),
        "relevant_findings": list(relevant_findings),
        "dependencies": list(dependencies),
        "expected_completion": (
            expected_completion
            or "result file + findings + evidence, status completed|failed|blocked"
        ),
        "timestamp": timestamp or utcnow(),
    }


def build_user_update(task_id, target, summary, findings, evidence,
                      next_action, status="COMPLETED", timestamp=None):
    """Build a Manager -> User envelope (delivered via Telegram transport)."""
    return {
        "message_type": "USER_UPDATE",
        "sender": "manager",
        "recipient": "user",
        "task_id": task_id,
        "target": target,
        "status": status,
        "summary": summary,
        "findings": list(findings),
        "evidence": list(evidence),
        "next_action": next_action,
        "timestamp": timestamp or utcnow(),
    }


def build_finding_notice(task_id, agent, target, finding_id,
                         finding_status="suspected", title="", summary="",
                         evidence_paths=(), timestamp=None):
    """Build an employee finding notice (never confirmed from an employee)."""
    return {
        "message_type": "FINDING_NOTICE",
        "sender": agent,
        "recipient": "manager",
        "task_id": task_id,
        "agent": agent,
        "target": target,
        "finding_id": finding_id,
        "status": finding_status,
        "title": title,
        "summary": summary,
        "evidence_paths": list(evidence_paths),
        "timestamp": timestamp or utcnow(),
    }


def build_validation_update(task_id, target, finding_id, decision, notes="",
                            timestamp=None):
    """Build a validator decision envelope."""
    return {
        "message_type": "VALIDATION_UPDATE",
        "sender": "validator-review",
        "recipient": "manager",
        "task_id": task_id,
        "target": target,
        "finding_id": finding_id,
        "status": decision,
        "notes": notes,
        "timestamp": timestamp or utcnow(),
    }


def validate_envelope(envelope):
    """Validate identity metadata + per-type required fields.

    Returns (ok: bool, errors: list[str]). Never raises on bad input.
    """
    errors = []
    if not isinstance(envelope, dict):
        return False, ["envelope must be an object"]
    for field in IDENTITY_FIELDS:
        if field not in envelope or envelope[field] in (None, ""):
            # status lives under different names for some types; the
            # per-type checks below give the precise error instead.
            if field == "status" and envelope.get("message_type") in (
                    "MANAGER_TASK",):
                continue
            errors.append("missing identity field: %s" % field)
    mtype = envelope.get("message_type")
    if mtype not in MESSAGE_TYPES:
        errors.append("unknown message_type: %r" % (mtype,))
        return False, errors
    if mtype == "EMPLOYEE_REPORT":
        for field in REQUIRED_EMPLOYEE_FIELDS:
            if field not in envelope:
                errors.append("missing field: %s" % field)
        if envelope.get("status") not in EMPLOYEE_STATUSES:
            errors.append(
                "invalid status %r (allowed: completed|failed|blocked)"
                % (envelope.get("status"),)
            )
        if envelope.get("recipient") != "manager":
            errors.append("employee reports must address the manager")
    elif mtype == "MANAGER_TASK":
        for field in REQUIRED_MANAGER_TASK_FIELDS:
            if field not in envelope:
                errors.append("missing field: %s" % field)
        if envelope.get("sender") != "manager":
            errors.append("manager tasks must be sent by the manager")
    elif mtype == "USER_UPDATE":
        for field in REQUIRED_USER_FIELDS:
            if field not in envelope:
                errors.append("missing field: %s" % field)
        if envelope.get("sender") != "manager" or envelope.get("recipient") != "user":
            errors.append("user updates flow manager -> user only")
    elif mtype == "FINDING_NOTICE":
        lowered = str(envelope.get("status", "")).lower()
        if lowered not in ("discovered", "suspected", "validation_pending"):
            errors.append(
                "finding notices must be discovered/suspected/validation_pending, "
                "got %r" % (envelope.get("status"),)
            )
    elif mtype == "VALIDATION_UPDATE":
        if str(envelope.get("status", "")).upper() not in (
                "CONFIRMED", "REJECTED", "INCONCLUSIVE"):
            errors.append(
                "validation decisions must be CONFIRMED|REJECTED|INCONCLUSIVE, "
                "got %r" % (envelope.get("status"),)
            )
    elif mtype == "CRITICAL_ALERT":
        if str(envelope.get("status", "")).upper() != "CONFIRMED":
            errors.append("critical alerts require CONFIRMED status")
    return (len(errors) == 0), errors


def dedup_key(envelope):
    """Stable identity for duplicate suppression."""
    mtype = str(envelope.get("message_type", ""))
    task = str(envelope.get("task_id", ""))
    finding = str(envelope.get("finding_id", ""))
    status = str(envelope.get("status", ""))
    target = str(envelope.get("target", ""))
    digest = hashlib.sha256()
    for part in (mtype, task, finding, status, target):
        digest.update(part.encode("utf-8"))
        digest.update(b"\x00")
    return "%s:%s:%s" % (mtype or "MSG", task or finding or "notask",
                         digest.hexdigest()[:16])


def load_seen(path):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        if isinstance(data, dict):
            return data
    except (OSError, ValueError):
        pass
    return {}


def save_seen(path, data):
    try:
        directory = os.path.dirname(path)
        if directory:
            os.makedirs(directory, exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2, sort_keys=True)
        os.replace(tmp, path)
        return True
    except OSError:
        return False


def is_duplicate(envelope, state_file):
    """True when this envelope identity was already recorded."""
    if not state_file:
        return False
    return dedup_key(envelope) in load_seen(state_file)


def mark_seen(envelope, state_file):
    """Record this envelope identity; returns False when unwritable."""
    if not state_file:
        return True
    seen = load_seen(state_file)
    seen[dedup_key(envelope)] = {
        "task_id": envelope.get("task_id", ""),
        "type": envelope.get("message_type", ""),
        "timestamp": envelope.get("timestamp", ""),
    }
    return save_seen(state_file, seen)


def should_notify_user(envelope, is_user_task):
    """Decide whether an envelope may produce a user-facing notification.

    Only the original user-requested task completion notifies. Internal
    employee subtasks, finding notices, and non-confirmed validation updates
    are always suppressed.
    """
    if envelope.get("message_type") == "USER_UPDATE" and is_user_task:
        return True
    return False


def finding_may_notify_user(finding_status):
    """Validation-lifecycle gate: only CONFIRMED may notify the user."""
    return str(finding_status or "").upper() in NOTIFIABLE_FINDING_STATUSES


def check_target_isolation(envelope, workspace_root="workspace"):
    """Ensure evidence paths stay inside the per-target workspace.

    Returns (ok: bool, errors: list[str]). Target state must never point at
    the shared tooling tree or escape via ``..`` / absolute paths.
    """
    errors = []
    paths = []
    for key in ("evidence_paths", "evidence"):
        value = envelope.get(key)
        if isinstance(value, list):
            paths.extend([p for p in value if isinstance(p, str)])
    for path in paths:
        if os.path.isabs(path):
            errors.append("absolute evidence path not allowed: %s" % path)
            continue
        if ".." in path.split(os.sep):
            errors.append("evidence path escapes workspace: %s" % path)
            continue
        tooling_roots = [r for r in os.environ.get("WEBSEC_TOOLING_ROOTS", "").split(os.pathsep) if r]
        if any(path == _r or path.startswith(_r.rstrip(os.sep) + os.sep) for _r in tooling_roots):
            errors.append("evidence path must not use shared tooling tree: %s" % path)
            continue
        if not (path == workspace_root or path.startswith(workspace_root + "/")):
            errors.append("evidence path must stay under %s/: %s" % (workspace_root, path))
    if "target" not in envelope or not envelope.get("target"):
        errors.append("missing target: cannot prove target isolation")
    return (len(errors) == 0), errors


def format_task_completed(envelope):
    """Render the canonical TASK COMPLETED user message (Caveman-terse)."""
    red = redact_envelope(envelope)
    findings = red.get("findings") or []
    if findings:
        findings_block = "\n".join("FINDING: %s requires validation." % f for f in findings)
    else:
        findings_block = "None."
    evidence = red.get("evidence") or []
    evidence_block = "\n".join(evidence) if evidence else "-"
    lines = [
        "TASK COMPLETED",
        "",
        "Target: %s" % redact(red.get("target", "-")),
        "Task: %s" % redact(red.get("task_id", "-")),
        "Status: %s" % redact(red.get("status", "COMPLETED")),
        "",
        "Summary:",
        redact(red.get("summary", "-")),
        "",
        "Findings:",
        findings_block,
        "",
        "Next:",
        redact(red.get("next_action", "-")),
        "",
        "Evidence:",
        evidence_block,
    ]
    return "\n".join(lines)


def format_employee_caveman(envelope):
    """Render the terse Caveman body of an employee report."""
    red = redact_envelope(envelope)
    lines = [
        "%s %s %s." % (red.get("task_id", "-"), red.get("agent", "-"),
                       red.get("status", "-")),
        "Done: %s" % redact(red.get("what_was_done", "-")),
        "Found: %s" % redact(red.get("what_was_found", "-")),
        "Not found: %s" % redact(red.get("what_was_not_found", "-")),
        "Next: %s" % redact(red.get("next_action", "-")),
    ]
    return "\n".join(lines)


def telegram_script():
    home = os.path.expanduser("~")
    return os.path.join(home, ".config", "opencode", "scripts", "telegram_notify.py")


def deliver_via_telegram(notify_type, runner=None, **kwargs):
    """Deliver through the existing telegram_notify.py transport.

    ``runner`` is an injectable callable used by tests
    ``runner(cmd: list[str]) -> (returncode, stdout, stderr)``.
    Returns the parsed JSON record dict (with ``sent``/``reason``).
    """
    cmd = [sys.executable, telegram_script(), "--type", notify_type]
    mapping = {
        "status": "--status", "title": "--title", "severity": "--severity",
        "target": "--target", "impact": "--impact", "evidence": "--evidence",
        "detail": "--detail", "finding_id": "--finding-id", "report": "--report",
        "targets": "--targets", "agents": "--agents", "confirmed": "--confirmed",
        "rejected": "--rejected", "inconclusive": "--inconclusive",
        "high_critical": "--high-critical", "reports": "--reports",
        "state_file": "--state-file", "dedup_key": "--dedup-key",
        "timeout": "--timeout",
    }
    for key, flag in mapping.items():
        value = kwargs.get(key)
        if value is None or value == "":
            continue
        cmd.extend([flag, str(value)])
    for flag in ("dry_run", "no_dedup", "force"):
        if kwargs.get(flag):
            cmd.append("--" + flag.replace("_", "-"))
    if runner is not None:
        try:
            code, stdout, _stderr = runner(cmd)
        except Exception as exc:  # mocked-transport failure is non-critical
            sys.stderr.write("caveman_comm: telegram transport error %s; continuing\n"
                             % type(exc).__name__)
            return {"sent": False, "type": notify_type,
                    "reason": "transport-error:%s" % type(exc).__name__}
    else:
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            code, stdout = proc.returncode, proc.stdout
        except Exception as exc:  # transport failure is non-critical
            sys.stderr.write("caveman_comm: telegram transport error %s; continuing\n"
                             % type(exc).__name__)
            return {"sent": False, "type": notify_type,
                    "reason": "transport-error:%s" % type(exc).__name__}
    try:
        record = json.loads((stdout or "").strip().splitlines()[-1])
        if isinstance(record, dict):
            return record
    except (ValueError, IndexError):
        pass
    return {"sent": False, "type": notify_type,
            "reason": "transport-bad-record:rc=%s" % code}


def send_user_update(envelope, is_user_task, runner=None, state_file="",
                     dry_run=False, report=""):
    """Send a Manager -> User TASK_COMPLETED notification via Telegram.

    Suppression rules: internal subtasks never notify; malformed envelopes
    never notify; transport failures are non-critical (``sent: False``).
    """
    ok, errors = validate_envelope(envelope)
    if not ok:
        return {"sent": False, "type": "TASK_COMPLETED",
                "reason": "malformed:" + ";".join(errors[:3])}
    if not should_notify_user(envelope, is_user_task):
        return {"sent": False, "type": "TASK_COMPLETED",
                "reason": "suppressed:internal-subtask"}
    text = format_task_completed(envelope)
    # The existing transport renders its own header; pass Caveman body as detail.
    return deliver_via_telegram(
        "TASK_COMPLETED", runner=runner,
        title="Task %s on %s" % (envelope.get("task_id", "-"),
                                 envelope.get("target", "-")),
        target=redact(envelope.get("target", "")),
        detail=text, report=report or "",
        state_file=state_file or None,
        dry_run=dry_run or None,
    )


def send_critical_alert(envelope, severity, title, impact, evidence_summary,
                        finding_id, report="", runner=None, state_file="",
                        dry_run=False):
    """Send a Critical/High CONFIRMED alert via the existing transport.

    Gated: only CONFIRMED + Critical/High proceeds; everything else is
    suppressed without a network request (the script double-enforces this).
    """
    if not finding_may_notify_user(envelope.get("status")):
        return {"sent": False, "type": "CRITICAL_HIGH_ALERT",
                "reason": "suppressed:status-not-confirmed"}
    if str(severity or "").lower() not in ("critical", "high"):
        return {"sent": False, "type": "CRITICAL_HIGH_ALERT",
                "reason": "suppressed:severity-not-critical-high"}
    return deliver_via_telegram(
        "CRITICAL_HIGH_ALERT", runner=runner,
        status="CONFIRMED", title=redact(title), severity=severity,
        target=redact(envelope.get("target", "")), impact=redact(impact),
        evidence=redact(evidence_summary), finding_id=finding_id,
        report=report or "", state_file=state_file or None,
        dry_run=dry_run or None,
    )


def _parse_args(argv):
    parser = argparse.ArgumentParser(description="Caveman communication helper.")
    sub = parser.add_subparsers(dest="command", required=True)
    validator = sub.add_parser("validate", help="validate a JSON envelope file")
    validator.add_argument("file")
    formatter = sub.add_parser("format-task-completed",
                               help="render TASK COMPLETED text from a JSON envelope")
    formatter.add_argument("file")
    sender = sub.add_parser("send-user-update", help="send TASK_COMPLETED via Telegram")
    sender.add_argument("file")
    sender.add_argument("--user-task", action="store_true")
    sender.add_argument("--state-file", default="")
    sender.add_argument("--report", default="")
    sender.add_argument("--dry-run", action="store_true")
    return parser.parse_args(argv)


def main(argv=None):
    args = _parse_args(argv or sys.argv[1:])
    with open(args.file, "r", encoding="utf-8") as handle:
        envelope = json.load(handle)
    if args.command == "validate":
        ok, errors = validate_envelope(envelope)
        sys.stdout.write(json.dumps({"ok": ok, "errors": errors}) + "\n")
        return 0 if ok else 1
    if args.command == "format-task-completed":
        sys.stdout.write(format_task_completed(envelope) + "\n")
        return 0
    if args.command == "send-user-update":
        record = send_user_update(envelope, is_user_task=args.user_task,
                                  state_file=args.state_file or "",
                                  dry_run=args.dry_run, report=args.report)
        sys.stdout.write(json.dumps(record, sort_keys=True) + "\n")
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
