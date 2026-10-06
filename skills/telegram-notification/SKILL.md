---
name: telegram-notification
description: Global Telegram notification capability for OpenCode. Sends concise Telegram alerts for confirmed security findings, critical/high alerts, retest outcomes, and hunt completion via a shared stdlib-only script with env-only credentials, validator gating, and cross-project duplicate protection. Use whenever a global Manager, Validator, or Reporter workflow needs to notify about an explicitly established security state.
---

# TELEGRAM NOTIFICATION

Reusable global Telegram notification capability. Available to any OpenCode
project through the shared global script. Security-specific notifications only
fire when the relevant Manager / Validator / Reporter workflow actually
establishes the corresponding state.

## Purpose

Send short, human-readable Telegram alerts about security workflow outcomes
without leaking secrets, without spamming duplicates, and without breaking the
workflow when Telegram is unreachable or unconfigured.

## Implementation

Single shared script, standard library only, no new dependencies:

```text
~/.config/opencode/scripts/telegram_notify.py
```

Resolve it by absolute path. Never depend on the current working directory and
never depend on any single project directory.

## Credentials

The bot token and chat ID live as constants at the top of the shared script:

```text
BOT_TOKEN = "..."
CHAT_ID = "..."
```

They are defined directly in `~/.config/opencode/scripts/telegram_notify.py`
and loaded from nowhere else: no environment variables, no `.env` files, no
config files, no command-line arguments, no external secrets. Agents invoke the
script with notification content only and never handle the credentials.

Rules:

- Never print `BOT_TOKEN` in logs, responses, reports, findings,
  prompts, state files, or configuration files.
- The credentials never appear in process arguments or shell history.
- When either constant is empty, the script skips sending, prints a concise
  warning plus a machine-readable `sent:false` record, and exits successfully
  so the security workflow continues untouched.

## Supported notification types

| Type | When to use | Sent by |
|---|---|---|
| `CONFIRMED_FINDING` | A finding reached validator `CONFIRMED` | Validator / Reporter |
| `CRITICAL_HIGH_ALERT` | A `CONFIRMED` finding has Critical or High severity | Validator / Reporter |
| `RETEST_FIXED` | A retest explicitly established `FIXED` | Validator retest path |
| `RETEST_STILL_VULNERABLE` | A retest explicitly established still exploitable | Validator retest path |
| `RETEST_INCONCLUSIVE` | A retest explicitly established inconclusive | Validator retest path |
| `HUNT_COMPLETED` | The hunt actually completed under the existing workflow | Manager |
| `TASK_COMPLETED` | A user-requested task completed | Manager |

Interface examples:

```bash
python3 ~/.config/opencode/scripts/telegram_notify.py --type CONFIRMED_FINDING \
  --status CONFIRMED --title "IDOR in /api/orders allows user to read others orders" \
  --severity High --target "https://target.example.com" \
  --impact "Any authenticated user can read other users order PII." \
  --evidence "Attacker session returned victim order 456 with PII." \
  --finding-id FINDING-001 --report "workspace/report/FINDING-001.report.md"
```

```bash
python3 ~/.config/opencode/scripts/telegram_notify.py --type RETEST_FIXED \
  --title "IDOR in /api/orders" --target "https://target.example.com" \
  --finding-id FINDING-001 --detail "Retest returns 403 for cross-user access."
```

```bash
python3 ~/.config/opencode/scripts/telegram_notify.py --type HUNT_COMPLETED \
  --targets "https://target.example.com" --agents "recon,web,api,authz" \
  --confirmed 2 --rejected 5 --inconclusive 1 \
  --high-critical "FINDING-001 (High)" --reports "workspace/final-report.md"
```

```bash
python3 ~/.config/opencode/scripts/telegram_notify.py --type TASK_COMPLETED \
  --title "Assess https://target.example.com" --target "https://target.example.com" \
  --detail "Hunt finished: 2 confirmed findings reported." \
  --report "workspace/final-report.md"
```

Useful flags: `--dry-run` builds and validates without sending, `--force`
resends despite duplicate protection, `--no-dedup` skips state tracking,
`--state-file <path>` overrides the global state location (tests use this),
`--timeout <seconds>` bounds the Telegram request (default 10).

## Evidence requirements

A vulnerability notification carries only: status, title, severity, target,
short impact, concise evidence summary, finding ID when available, and
report/evidence path when available. Keep messages concise. Never send the full
report over Telegram. The finding itself must already hold reproducible
evidence (baseline vs modified behavior, verified identity, verified
authorization state, verified affected-resource ownership) before any
notification is considered.

## Validator gating

The Validator is the security gate. Vulnerability notifications are allowed
only when the Validator explicitly establishes `CONFIRMED`.

Do not notify for `REJECTED`, `INCONCLUSIVE`, unverified hypotheses,
scanner-only results, version-only CVEs, or potential vulnerabilities without
reproducible evidence. The script enforces this: with `--type
CONFIRMED_FINDING` or `--type CRITICAL_HIGH_ALERT`, any `--status` other than
`CONFIRMED` suppresses sending with reason `suppressed:status-*` and performs
no network request. `CRITICAL_HIGH_ALERT` additionally requires
`--severity Critical` or `--severity High`.

## Reporter integration

When the Reporter processes a confirmed finding, it sends one concise
`CONFIRMED_FINDING` message per confirmed finding (plus `CRITICAL_HIGH_ALERT`
for Critical/High severity) using this structure:

```text
🚨 CONFIRMED SECURITY FINDING

Title: ...
Severity: ...
Target: ...
Status: CONFIRMED

Impact:
...

Evidence:
...

Finding: ...
Report: ...
```

The Reporter only reports findings whose validated decision is `CONFIRMED` and
never bypasses Validator confirmation.

## Manager integration

The Manager knows this skill exists but preserves its orchestration behavior.
It never marks vulnerabilities as confirmed. It may trigger `HUNT_COMPLETED`
only after the hunt actually completes under the existing workflow
(correlation re-run done, validation backlog empty, completion state recorded).
Failed or interrupted hunts get no completion notification.

When the Manager finishes a user-requested task, it sends one `TASK_COMPLETED`
message (`--title` names the task, `--target` the target, `--detail` a short
summary, `--report` the report path when one exists). Use `--dedup-key` when
two different tasks could share the same title and target, otherwise the second
one is suppressed as a duplicate. Task notifications are never sent for
individual subtasks or informational agent chatter.

Completion message structure:

```text
🏁 HUNT COMPLETED

Targets: ...
Agents: ...
Confirmed: ...
Rejected: ...
Inconclusive: ...

High/Critical:
...

Reports:
...
```

## Duplicate protection

Global state file shared across all projects:

```text
~/.config/opencode/state/telegram_notifications.json
```

The notification identity combines the stable finding identifier, the
notification type, and the relevant state (for example
`CONFIRMED_FINDING:FINDING-001:CONFIRMED`), so reprocessing the same confirmed
finding never resends the same alert. Hunt completion keys combine the result
counts, so an identical re-run is suppressed while a genuinely new hunt with
different outcomes notifies once. The state file stores only notification
identities, types, and finding IDs. It never stores secrets.

## Secret handling

Never include cookies, session tokens, Bearer tokens, Authorization headers,
API keys, passwords, credentials, secrets, or sensitive PII in notification
input. The script additionally redacts bearer values, JWT-shaped strings,
`key=value` secrets (password, secret, api key, tokens, cookie, authorization,
private key, client secret, session identifiers), and truncates messages to
4000 characters. Redaction is a safety net, not permission to pass secrets.

## Failure behavior

Telegram is a non-critical integration. On missing credentials, duplicate
detection, gate suppression, dry run, or Telegram API failure, the script
emits a machine-readable JSON record to stdout (`sent`, `type`, `reason`,
`dedup_key`), logs a concise token-free warning to stderr when something went
wrong, and exits successfully. It never retries indefinitely (single attempt
with a bounded timeout), never crashes the Manager, Validator, or Reporter,
and never loses findings or reports.
