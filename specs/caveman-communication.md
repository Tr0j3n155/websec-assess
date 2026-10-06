# Caveman Communication Layer — authoritative global spec

This file is the single authoritative definition of how the **Caveman skill**
is used as the mandatory communication layer for the authorized-assessment
agent organization. It lives with the global agents at
`~/.config/opencode/agents/caveman-communication.md`.
Every relevant global agent references it; project-local mirrors carry the
same rules with path-adjusted commands.

## 1. What Caveman is (and is not)

The existing Caveman skill (`~/.agents/skills/caveman/SKILL.md`)
defines a **style/compression layer only**: terse, high-signal phrasing at
intensity levels `lite | full (default) | ultra` (+ wenyan variants), with
auto-clarity fallback for security warnings / irreversible actions /
ambiguous sequences, and normal-form code blocks.

Caveman provides **no transport, no message schema, no agent-to-agent
protocol, and no Telegram integration**. This spec therefore does NOT invent
a parallel transport. It layers Caveman style + structured fields on top of
the transports that already exist:

| Direction | Existing transport (unchanged) | Caveman role |
|---|---|---|
| Employee → Manager | task-tool return + `workspace/results/TASK-<n>.result.json` (+ findings/evidence files) | mandatory report envelope + terse summary |
| Manager → Employee | task-tool prompt carrying `mk-task` / `start` context | mandatory task envelope in Caveman style |
| Manager → User | `~/.config/opencode/scripts/telegram_notify.py` (the ONLY Telegram sender) | Manager composes user message in Caveman style, then passes it as `--detail/--title` to the existing script |
| Telegram → Manager (control plane) | `telegram_listener.py → command queue → Manager` when present | listener commands become Manager actions; never direct employee execution |

No second Telegram sender exists. No second agent-messaging system exists.
`scripts/caveman_comm.py` (global scripts dir) is a formatting / validation /
routing helper only: it builds, validates, redacts, dedups, and routes
Caveman envelopes, and when Telegram delivery is required it shells out to
the existing `telegram_notify.py`. Employees never invoke either script for
Telegram; only the Manager does.

## 2. Mandatory flow

```text
Employee Agent → Caveman envelope → Manager → Caveman envelope → Telegram transport → User
```

- Employees never message the user directly, never call `telegram_notify.py`,
  never create an alternative channel, never bypass the Manager.
- The Manager never lets employees send Telegram messages directly.
- Internal employee subtasks report through Caveman to the Manager and MUST
  NOT produce user notifications. Only the original user-requested task
  completion produces the normal `TASK_COMPLETED` user notification.
- Telegram control-plane commands (when a listener exists) become Manager
  actions. Telegram never executes employee agents directly.

## 3. Global communication rules (binding on all agents)

1. Use Caveman for agent-to-agent communication.
2. Use Caveman for reporting task completion to the Manager.
3. Use Caveman for reporting failures and blocked tasks.
4. Use Caveman for important finding notifications (to the Manager, not the user).
5. Use Caveman for Manager-to-user communication.
6. Do not directly message the user outside Caveman.
7. Do not create an alternative communication channel.
8. Do not send Telegram directly from employee agents.
9. Do not bypass the Manager.
10. Preserve task and target identity in every communication.
11. Never present KB content as evidence; evidence always comes from the live target.
12. Target workspaces stay isolated (`~/Targets/<TARGET>/workspace/`); only
    communication behavior is global — never move task state, findings,
    evidence, or reports into a shared global workspace.

## 4. Structured envelopes (preferred over free-form text)

Every Caveman message carries structured fields plus a terse Caveman body.
Field names are fixed; use them verbatim.

### 4a. Employee → Manager report envelope (required)

```json
{
  "message_type": "EMPLOYEE_REPORT",
  "sender": "<agent>",
  "recipient": "manager",
  "task_id": "TASK-<n>",
  "agent": "<agent>",
  "target": "<target url or scope id>",
  "status": "completed|failed|blocked",
  "what_was_done": "...",
  "what_was_found": "...",
  "what_was_not_found": "...",
  "tests_completed": ["..."],
  "findings": ["FINDING-<n>"],
  "evidence_paths": ["workspace/evidence/<FINDING-id>/"],
  "next_action": "validate FINDING-<n> | replan | close | retry TASK-<n>",
  "summary": "Caveman-terse one-paragraph summary.",
  "timestamp": "<ISO-8601 UTC>"
}
```

- `status` allowlist: `completed`, `failed`, `blocked` only.
- The same content is written to `workspace/results/TASK-<n>.result.json`
  (`status`, `summary`, `findings`, `evidence_files`, `notes`, `errors`) and
  returned through the task tool. The result file is the durable transport;
  the Caveman envelope is its mandatory communication layer.
- `failed` / `blocked` MUST include the reason in `what_was_not_found` /
  `errors` plus `next_action` (`retry`, `replan with <missing>`, or
  `record coverage-limitation`).
- Findings listed here are `discovered → suspected`; the envelope never
  claims them as confirmed.

### 4b. Manager → Employee task envelope (required)

```json
{
  "message_type": "MANAGER_TASK",
  "sender": "manager",
  "recipient": "<agent>",
  "task_id": "TASK-<n>",
  "target": "<target>",
  "objective": "...",
  "scope": ["..."],
  "required_tests": ["..."],
  "relevant_findings": ["FINDING-<n>"],
  "dependencies": ["TASK-<n>"],
  "expected_completion": "result file + findings + evidence, status completed|failed|blocked",
  "timestamp": "<ISO-8601 UTC>"
}
```

Rendered in Caveman-terse style in the task-tool prompt, preserving all
fields above (task identity, target, objective, scope, required tests,
relevant findings, dependencies, expected completion state).

### 4c. Manager → User envelope (via Telegram transport)

```json
{
  "message_type": "USER_UPDATE",
  "sender": "manager",
  "recipient": "user",
  "task_id": "TASK-<n>",
  "target": "<target>",
  "status": "COMPLETED",
  "summary": "Caveman-terse summary.",
  "findings": ["FINDING-<n> (validation_pending)"],
  "evidence": ["workspace/evidence/<FINDING-id>/"],
  "next_action": "validator-review",
  "timestamp": "<ISO-8601 UTC>"
}
```

Rendered per the canonical TASK COMPLETED template (section 6), then
delivered ONLY through `telegram_notify.py --type TASK_COMPLETED`
(or `HUNT_COMPLETED` / `CONFIRMED_FINDING` / `CRITICAL_HIGH_ALERT` per the
telegram-notification skill's validator-gating rules).

### 4d. Finding / validation envelopes

- Employee finding notice: `message_type: FINDING_NOTICE`,
  `finding_id`, `status: suspected` (lifecycle `discovered → suspected →
  validation_pending`). Never `confirmed` from an employee.
- Validator decision: `message_type: VALIDATION_UPDATE`,
  `finding_id`, `status: CONFIRMED|REJECTED|INCONCLUSIVE` with baseline vs
  modified reproduction notes. Only `CONFIRMED` may flow to the reporter and
  only `CONFIRMED` may trigger vulnerability Telegram notifications.
- A suspected finding MUST NOT be communicated to the user as a confirmed
  vulnerability. Caveman communication never bypasses validation.

## 5. Identity metadata (every message)

`sender`, `recipient`, `target`, `task_id`, `message_type`, `timestamp`,
`status`. This prevents results from one target being confused with another.
`caveman_comm.py` rejects envelopes missing any of these (malformed).

## 6. Canonical user-facing TASK COMPLETED template

```text
TASK COMPLETED

Target: <TARGET>
Task: TASK-<n>
Status: COMPLETED

Summary:
<Caveman-terse summary.>

Completed:

* <check area 1>
* <check area 2>

Findings:
<FINDING-id> requires validation. (or "None.")

Next:
<validator-review | reporter | close>

Evidence:
workspace/evidence/<FINDING-id>/
```

Do not expose internal agent chatter. Keep it concise; never send the full
report over Telegram (report path reference only).

## 7. Findings lifecycle (unchanged, Caveman never bypasses it)

```text
discovered → suspected → validation_pending → confirmed/rejected/inconclusive → reported
```

Only validator-review decisions count (`validate <ID>
<CONFIRMED|REJECTED|INCONCLUSIVE>` writing
`workspace/validated/<FINDING-id>.validated.json`). Only CONFIRMED findings
reach the reporter. Only CONFIRMED findings may trigger `CONFIRMED_FINDING` /
`CRITICAL_HIGH_ALERT` Telegram notifications (script-enforced gate).

## 8. Important alerts (Critical/High)

For Critical/High CONFIRMED findings the Manager may emit an immediate user
notification THROUGH Caveman + the existing Telegram transport, subject to
all existing notification rules: validator gating, severity gate, dedup state
file, redaction, truncation, non-critical failure behavior. Never include
passwords, API keys, session tokens, cookies, Authorization headers, secrets,
unnecessary PII, or raw sensitive evidence — redact before composing, rely on
the script's redaction only as a safety net. Never print `BOT_TOKEN`.

## 9. Target isolation

Caveman communication is global; target state is isolated. `~/Targets/<TARGET-A>/workspace/`
and `~/Targets/<TARGET-B>/workspace/` remain independent. Envelopes carry
the `target` field so the Manager can route correctly, but task state,
findings, evidence, and reports are never copied into a shared global
workspace.

## 10. Telegram transport (existing implementation, reused)

- ONLY sender: `~/.config/opencode/scripts/telegram_notify.py`.
  `caveman_comm.py` delegates to it; no other file sends Telegram.
- Credentials live as in-script `BOT_TOKEN` / `CHAT_ID` constants; agents
  pass content only, never handle credentials, never print the token.
- Existing behavior preserved: validator gating, `HUNT_COMPLETED` only after
  real completion, single `TASK_COMPLETED` per user-requested task (never for
  internal subtasks), concise bodies, dedup state file, secret redaction,
  truncation at 4000 chars, single bounded-timeout attempt, exit-0-always.
- Telegram is non-critical: on missing credentials / duplicate / gate
  suppression / dry-run / API failure, log a concise token-free warning and
  continue; findings and reports are never lost.

## 11. Telegram listener / control plane (global, implemented)

```text
Telegram → telegram_listener.py → command queue → Manager → (tasks) → employees
```

The inbound control plane is implemented globally and stays strictly
separated from this outbound layer:

- Listener: `~/.config/opencode/scripts/telegram_listener.py` — the ONE
  global inbound transport (exactly one poller via
  `~/.config/opencode/state/telegram-listener.lock`). It authenticates the
  configured CHAT_ID, dedups `update_id`/`command_id`, resolves the target
  workspace ONLY from the global session registry
  (`~/.config/opencode/state/manager_sessions.json`), and writes validated
  command envelopes into
  `~/Targets/<TARGET>/workspace/commands/inbox/`. It never executes tasks,
  never contacts employees, never runs shell commands, and never sends
  finding/task notifications.
- Session registry: `~/.config/opencode/scripts/session_registry.py`
  (REGISTER/HEARTBEAT/UPDATE/UNREGISTER/LIST/GET, per-chat `/use`
  selection, stale detection). The registry is global; it is never stored
  inside a target workspace.
- Queue helper: `~/.config/opencode/scripts/telegram_commands.py`
  (envelope build/validate, atomic inbox→processing→completed/failed
  moves, `/status` + `/tasks` rendering). The Manager consumes the queue
  inside its normal orchestration loop and remains the sole orchestrator.
- Telegram never directly executes employee agents. Manager→user replies
  still flow Manager → Caveman → `telegram_notify.py` → User. Caveman
  remains the communication/compression layer, never a transport.

## 12. Caveman style notes for this layer

- Default intensity `full`: drop articles/filler/pleasantries/hedging;
  fragments OK; short synonyms; no tool-call narration; no decorative
  tables/emoji in user messages (Telegram headers use the existing
  `🚨/🏁/✅` prefixes from `telegram_notify.py` — those stay verbatim).
- Preserve verbatim: technical terms, code, API names, CLI commands,
  finding/task IDs, exact error strings, severity labels.
- Auto-clarity: drop Caveman compression for security warnings, irreversible
  action confirmations, and any sequence where fragments risk misread; resume
  after the clear part.
- Code/commits/PRs and report files stay in normal form; Caveman governs the
  communication envelopes and user-facing summaries, not the artifacts.

## 13. Helper + tests

- Helper: `~/.config/opencode/scripts/caveman_comm.py` — build, validate,
  redact, dedup-key, route (user-notification suppression for internal
  subtasks; validation-lifecycle gate; target-isolation check), format the
  TASK COMPLETED template, and deliver via `telegram_notify.py`.
- Tests: `~/.config/opencode/scripts/tests/test_caveman_comm.py` — covers
  employee→manager, manager→employee, manager→user, completed/failed/blocked,
  finding + validation_pending, critical alert, user-task vs subtask
  suppression, multi-target identity, duplicates, malformed, redaction,
  transport failure. Telegram/network mocked.
