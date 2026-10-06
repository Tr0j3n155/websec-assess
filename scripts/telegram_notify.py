import argparse
import hashlib
import json
import os
import re
import sys
import urllib.error
import urllib.request

BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "")
CHAT_ID = os.environ.get("TELEGRAM_CHAT_ID", "")

NOTIFICATION_TYPES = (
    "CONFIRMED_FINDING",
    "CRITICAL_HIGH_ALERT",
    "RETEST_FIXED",
    "RETEST_STILL_VULNERABLE",
    "RETEST_INCONCLUSIVE",
    "HUNT_COMPLETED",
    "TASK_COMPLETED",
)

FINDING_TYPES = ("CONFIRMED_FINDING", "CRITICAL_HIGH_ALERT")
RETEST_TYPES = ("RETEST_FIXED", "RETEST_STILL_VULNERABLE", "RETEST_INCONCLUSIVE")
CONFIRMING_STATUSES = ("CONFIRMED",)
TERMINAL_SUPPRESSED = ("REJECTED", "INCONCLUSIVE")

DEFAULT_TIMEOUT_SECONDS = 10
MAX_MESSAGE_CHARS = 4000
STATE_DIRNAME = "state"
STATE_FILENAME = "telegram_notifications.json"

SECRET_PATTERNS = (
    re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9\-._~+/=]+"),
    re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"),
    re.compile(r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|session[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|authorization|cookie|set-cookie|x-api-key)\b\s*[:=]\s*\S+"),
    re.compile(r"(?i)\b(sessionid|session_id|jsessionid|phpsessid)\s*=\s*[^;\s]+"),
)


def default_state_file():
    home = os.path.expanduser("~")
    return os.path.join(home, ".config", "opencode", STATE_DIRNAME, STATE_FILENAME)


def load_config():
    token = BOT_TOKEN.strip()
    chat_id = CHAT_ID.strip()
    if not token:
        return None, None, "missing-credential:BOT_TOKEN"
    if not chat_id:
        return None, None, "missing-credential:CHAT_ID"
    return token, chat_id, ""


def redact_value(match):
    text = match.group(0)
    head = re.split(r"\s*[:=]\s*", text, maxsplit=1)
    if len(head) == 2 and head[0]:
        return head[0] + "=[REDACTED]"
    keyed = re.match(r"(?i)^([a-z_\-]+)\s+(.+)$", text)
    if keyed:
        return keyed.group(1) + " [REDACTED]"
    return "[REDACTED]"


def redact(text):
    if text is None:
        return ""
    cleaned = str(text)
    for pattern in SECRET_PATTERNS:
        cleaned = pattern.sub(redact_value, cleaned)
    return cleaned


def truncate(text):
    if len(text) <= MAX_MESSAGE_CHARS:
        return text
    return text[:MAX_MESSAGE_CHARS] + " [truncated]"


def stable_hash(*parts):
    digest = hashlib.sha256()
    for part in parts:
        digest.update(str(part).encode("utf-8"))
        digest.update(b"\x00")
    return digest.hexdigest()[:16]


def dedup_key_for(args):
    if args.dedup_key:
        return str(args.dedup_key)
    finding = (args.finding_id or "").strip()
    if args.type in FINDING_TYPES:
        identity = finding or stable_hash(args.title or "", args.target or "")
        return args.type + ":" + identity + ":CONFIRMED"
    if args.type in RETEST_TYPES:
        identity = finding or stable_hash(args.title or "", args.target or "")
        return args.type + ":" + identity
    if args.type == "HUNT_COMPLETED":
        return "HUNT_COMPLETED:" + stable_hash(
            args.targets or "",
            args.confirmed or "",
            args.rejected or "",
            args.inconclusive or "",
            args.high_critical or "",
        )
    return args.type + ":" + stable_hash(args.title or "", args.target or "")


def load_state(path):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        if isinstance(data, dict):
            return data
        return {}
    except (OSError, ValueError):
        return {}


def save_state(path, data):
    try:
        directory = os.path.dirname(path)
        if directory:
            os.makedirs(directory, exist_ok=True)
        tmp_path = path + ".tmp"
        with open(tmp_path, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2, sort_keys=True)
        os.replace(tmp_path, path)
        return True
    except OSError:
        return False


def optional_line(label, value):
    if value and str(value).strip():
        return label + ": " + str(value).strip()
    return ""


def build_confirmed_message(args, header):
    lines = [
        header,
        "",
        "Title: " + redact(args.title or "-"),
        "Severity: " + redact(args.severity or "Unknown"),
        "Target: " + redact(args.target or "-"),
        "Status: CONFIRMED",
        "",
        "Impact:",
        redact(args.impact or "-"),
        "",
        "Evidence:",
        redact(args.evidence or "-"),
    ]
    finding_line = optional_line("Finding", redact(args.finding_id or ""))
    report_line = optional_line("Report", redact(args.report or ""))
    if finding_line:
        lines.append("")
        lines.append(finding_line)
    if report_line:
        lines.append(report_line)
    return truncate("\n".join(lines).strip())


def build_retest_message(args, header):
    lines = [
        header,
        "",
        "Title: " + redact(args.title or "-"),
        "Target: " + redact(args.target or "-"),
    ]
    finding_line = optional_line("Finding", redact(args.finding_id or ""))
    if finding_line:
        lines.append(finding_line)
    lines.append("")
    lines.append("Detail:")
    lines.append(redact(args.detail or "-"))
    return truncate("\n".join(lines).strip())


def build_task_message(args):
    lines = [
        "✅ TASK COMPLETED",
        "",
        "Task: " + redact(args.title or "-"),
        "Target: " + redact(args.target or "-"),
        "Status: COMPLETED",
        "",
        "Summary:",
        redact(args.detail or "-"),
    ]
    report_line = optional_line("Report", redact(args.report or ""))
    if report_line:
        lines.append("")
        lines.append(report_line)
    return truncate("\n".join(lines).strip())


def build_hunt_message(args):
    lines = [
        "🏁 HUNT COMPLETED",
        "",
        "Targets: " + redact(args.targets or "-"),
        "Agents: " + redact(args.agents or "-"),
        "Confirmed: " + redact(args.confirmed or "0"),
        "Rejected: " + redact(args.rejected or "0"),
        "Inconclusive: " + redact(args.inconclusive or "0"),
        "",
        "High/Critical:",
        redact(args.high_critical or "-"),
        "",
        "Reports:",
        redact(args.reports or "-"),
    ]
    return truncate("\n".join(lines).strip())


def build_message(args):
    if args.type == "CONFIRMED_FINDING":
        return build_confirmed_message(args, "🚨 CONFIRMED SECURITY FINDING")
    if args.type == "CRITICAL_HIGH_ALERT":
        return build_confirmed_message(args, "🚨 CRITICAL/HIGH SECURITY ALERT")
    if args.type == "RETEST_FIXED":
        return build_retest_message(args, "✅ RETEST FIXED")
    if args.type == "RETEST_STILL_VULNERABLE":
        return build_retest_message(args, "🚨 RETEST STILL VULNERABLE")
    if args.type == "RETEST_INCONCLUSIVE":
        return build_retest_message(args, "⚠️ RETEST INCONCLUSIVE")
    if args.type == "TASK_COMPLETED":
        return build_task_message(args)
    return build_hunt_message(args)


def gate_check(args):
    if args.type in FINDING_TYPES:
        status = (args.status or "CONFIRMED").strip().upper()
        if status in TERMINAL_SUPPRESSED:
            return False, "suppressed:status-" + status.lower()
        if status not in CONFIRMING_STATUSES:
            return False, "suppressed:status-not-confirmed"
    if args.type == "CRITICAL_HIGH_ALERT":
        severity = (args.severity or "").strip().lower()
        if severity not in ("critical", "high"):
            return False, "suppressed:severity-not-critical-high"
    return True, ""


def post_to_telegram(token, chat_id, text, timeout):
    url = "https://api.telegram.org/bot" + token + "/sendMessage"
    payload = {"chat_id": chat_id, "text": text, "disable_web_page_preview": True}
    body = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        url, data=body, headers={"Content-Type": "application/json"}
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read().decode("utf-8", "replace")
    except Exception as exc:
        return False, {}, "api-error:" + type(exc).__name__
    try:
        parsed = json.loads(raw) if raw else {}
    except ValueError:
        return False, {}, "api-error:bad-response"
    if isinstance(parsed, dict) and parsed.get("ok") is True:
        return True, parsed, ""
    return False, parsed, "api-error:not-ok"


def parse_args(argv):
    parser = argparse.ArgumentParser(
        description="Send a global OpenCode Telegram notification."
    )
    parser.add_argument("--type", required=True, choices=NOTIFICATION_TYPES)
    parser.add_argument("--status", default="CONFIRMED")
    parser.add_argument("--title", default="")
    parser.add_argument("--severity", default="")
    parser.add_argument("--target", default="")
    parser.add_argument("--impact", default="")
    parser.add_argument("--evidence", default="")
    parser.add_argument("--detail", default="")
    parser.add_argument("--finding-id", default="")
    parser.add_argument("--report", default="")
    parser.add_argument("--targets", default="")
    parser.add_argument("--agents", default="")
    parser.add_argument("--confirmed", default="")
    parser.add_argument("--rejected", default="")
    parser.add_argument("--inconclusive", default="")
    parser.add_argument("--high-critical", default="")
    parser.add_argument("--reports", default="")
    parser.add_argument("--state-file", default="")
    parser.add_argument("--dedup-key", default="")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT_SECONDS)
    parser.add_argument("--no-dedup", action="store_true")
    parser.add_argument("--force", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    return parser.parse_args(argv)


def emit(payload):
    sys.stdout.write(json.dumps(payload, sort_keys=True) + "\n")
    sys.stdout.flush()


def warn(message):
    sys.stderr.write("telegram_notify: " + message + "\n")
    sys.stderr.flush()


def run(argv=None):
    args = parse_args(argv)
    dedup_key = dedup_key_for(args)
    state_file = args.state_file or default_state_file()

    allowed, reason = gate_check(args)
    if not allowed:
        emit({"dedup_key": dedup_key, "sent": False, "type": args.type, "reason": reason})
        return 0

    if not args.no_dedup and not args.force:
        state = load_state(state_file)
        if dedup_key in state:
            emit({"dedup_key": dedup_key, "sent": False, "type": args.type, "reason": "duplicate"})
            return 0

    token, chat_id, config_error = load_config()
    if config_error:
        warn(config_error + "; notification skipped, workflow continues")
        emit({"dedup_key": dedup_key, "sent": False, "type": args.type, "reason": config_error})
        return 0

    text = build_message(args)
    if args.dry_run:
        emit({"dedup_key": dedup_key, "sent": False, "type": args.type, "reason": "dry-run"})
        return 0

    timeout = args.timeout if args.timeout and args.timeout > 0 else DEFAULT_TIMEOUT_SECONDS
    ok, response, error = post_to_telegram(token, chat_id, text, timeout)
    if not ok:
        warn(error + "; notification skipped, workflow continues")
        emit({"dedup_key": dedup_key, "sent": False, "type": args.type, "reason": error})
        return 0

    if not args.no_dedup:
        state = load_state(state_file)
        state[dedup_key] = {"finding_id": args.finding_id or "", "type": args.type}
        if not save_state(state_file, state):
            warn("state-save-failed; notification was sent, workflow continues")

    result = {"dedup_key": dedup_key, "sent": True, "type": args.type}
    try:
        message_id = response.get("result", {}).get("message_id")
    except AttributeError:
        message_id = None
    if message_id is not None:
        result["message_id"] = message_id
    emit(result)
    return 0


def main(argv=None):
    return run(argv)


if __name__ == "__main__":
    sys.exit(main())
