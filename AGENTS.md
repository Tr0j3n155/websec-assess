# Web/API Security Assessment System

Multi-agent, single-orchestrator security testing platform for AUTHORIZED assessments only.

## Architecture

```
User
  -> manager (primary)  [the only orchestrator]
       -> recon, web, api, authz, business-logic, client-side, validator, reporter (subagents)
```

The manager reads the authorized scope and target, creates `workspace/assessment.json`,
dispatches recon, then decides which employees are relevant from `workspace/attack-surface.json`,
queues tasks with dependencies, delegates, correlates suspected findings, sends them to the
validator, and only sends CONFIRMED findings to the reporter.

## Agents

| name | mode | job |
|---|---|---|
| manager | primary | orchestration, global surface model, coverage gate, correlation, evidence gate |
| recon | subagent | passive + active surface discovery from traffic/sitemap/scans |
| target-intel | subagent | application understanding — architecture, JS intelligence, hidden endpoints, flow map, trust boundaries, handoffs; runs early and continuously |
| web | subagent | XSS, SQLi/NoSQLi, CMDi, SSTI, SSRF, XXE, traversal, upload, redirect, CSRF, misconfig |
| api | subagent | REST/GraphQL BOLA/IDOR, BFLA, mass assignment, tokens, tenant isolation, introspection |
| auth | subagent | authentication lifecycle — registration, login, verification, reset/change, MFA, sessions, tokens, JWT, OAuth/SSO, linking, logout, recovery, state transitions |
| authz | subagent | authorization boundaries ONLY — horizontal/vertical privesc, BOLA/BFLA/BOPA, role/permission enforcement, tenant isolation, invitations/membership, scope |
| business-logic | subagent | workflows, state transitions, duplicate actions, race indicators, entitlement bypass |
| client-side | subagent | DOM XSS, postMessage, CORS, storage, tokens, client-side authz |
| validator-review | subagent | independent reproduction, returns CONFIRMED/REJECTED/INCONCLUSIVE; named validator-review to avoid collision with the global validator agent |
| reporter | subagent | the final bug bounty report (exact VRT/CVSS/PoC/Impact/Fix format) from CONFIRMED findings only |

Orchestration order: recon (TASK-001) → target-intel model (TASK-002) → specialist hunts (web/api/auth/authz/business-logic/client-side, depend on target-intel) → validator-review → reporter. The Manager also runs target-intel re-analysis on every new discovery round (continuous loop: Discovery → Understanding → Mapping → Testing → New Discovery → Re-analysis → Additional Testing).

Employees cannot delegate. Only the manager uses the task tool. Employee agent files
declare `task: deny` under `permission`.

## Knowledge base

A scenario-driven, source-preserving security knowledge base lives in `knowledge/`
(library/, items/, scenarios/, repos/, index.json, sources.json) and is resolved from
the project root so commands work from any cwd. It supports importing security
repositories from URLs or local directories, classifying content by vulnerability,
category, technology and responsible agent, building reusable retrieval scenarios, and
curated per-agent retrieval.

- Import: `python3 scripts/assess.py kb-import <url-or-local-dir> [--name <slug>] [--category] [--force]`
  (git shallow clone for URLs with GitLab `blob` -> `raw` rewriting; skips build/cache/binary
  files; dedup by content hash; PDFs parsed when pypdf/PyPDF2 is installed, otherwise skipped).
- Item metadata schema: title, category, subcategory, content_type, vulnerability,
  technologies, agents, tags, source, source_path, references, summary, body_path + body file.
- Scenarios add: trigger, preconditions, observable_behavior, potential_vulnerability,
  testing_approach, expected_behavior, evidence_requirements, validation, impact,
  related_vulnerabilities, related_attack_chains.
- Retrieval: `kb-search <query>` `kb-scenarios [--trigger "<behavior>"] [--agent]`
  `kb-route --agent <name>` `kb-item <id>` `kb-list` `kb-stats`.
- Maintenance: `kb-refresh` `kb-seed` `kb-remove <slug>` (force re-import via `--force`).
- Builtin reference items are always seeded: Bugcrowd VRT taxonomy, CVSS scoring guidance,
  the required report structure, always-rejected bug classes, and the conditional chain table.
- Integrity: `assess.py check` runs a knowledge validation (index + item/scenario/source
  consistency) as part of the workspace checks.

The Manager and all employees retrieve KB guidance before delegating/testing; KB content
shapes approach only, and evidence about the live target must always come from Caido traffic.

## Playbooks

Every agent owns a structured playbook (`playbooks/<agent>/checks.json` +
`PLAYBOOK.md`, built by `python3 scripts/assess.py playbook-build`): a baseline of
is_core checks — id, name, category, trigger_conditions, objectives, tests, variations,
evidence, validation, impact_indicators, references — merged with KB content by
vuln_key / category / tag overlap (checklist_sources, kb_items, scenario_ids,
methodology_ids). Run `playbook-build` after any `kb-import` to refresh links.

- The playbook is the operational baseline; the KB stays supplemental depth.
- Employees load their own playbook FIRST (`playbook-show --agent <me>`), activate checks
  by matching the live surface to trigger_conditions, execute, and record coverage honestly:
  `playbook-record --agent <me> --id <CHECK-ID> --status completed|skipped|blocked [--note]`
  (skipped/blocked require a reason; never record completed without real Caido evidence).
- The manager loads employee playbooks before delegating, inspects adherence after results
  (`playbook-check --agent <employee>`), and uses `playbook-coverage` as the engagement
  completeness gate (every agent pending = 0, validation backlog empty, no blocked check
  without an un-block path).
- Coverage state lives in `playbooks/state/` (gitignored); built playbooks and the coverage
  report are committed artifacts. `playbook-validate` runs structural checks as part of
  `assess.py check`.

## State model

- Task status: created -> assigned -> in_progress -> ready_for_audit -> complete (accountability path; legacy tasks keep queued -> running -> completed). Non-terminal holds: blocked | needs_replan | needs_handoff | awaiting_dependency. Terminal: complete | completed | failed | cancelled. Failed/blocked/cancelled/needs_replan/needs_handoff/awaiting_dependency -> queued via retry (attempts++, state preserved for resume).
- Task accountability (binding): every new task carries a manifest (required phases/checks/scope/outputs/completion criteria); every assigned item gets a terminal disposition (tested_negative | confirmed | potential | needs_validation | blocked | not_applicable | duplicate | out_of_scope | handed_off); agents request `ready_for_audit`, only Manager `audit` marks `complete`. Partial work can never become complete through narrative claims.
- Finding status: discovered -> suspected -> validation_pending -> confirmed | rejected | inconclusive -> reported
- Item coverage states (Manager-owned, distinct from finding status): not_tested | tested_negative | tested_blocked | needs_validation | potential | confirmed | duplicate | out_of_scope. A stage is never marked complete merely because an agent produced output.
- Assessment status: initialized -> recon -> hunting -> validating -> reporting -> completed

## Workspace

- `workspace/assessment.json` - target, scope, constraints, status
- `workspace/attack-surface.json` - structured recon output (recon-owned, all agents append surface_updates)
- `workspace/target-intel.json` - application model: architecture, tech stack, routes, endpoints, params, objects, roles, permissions, auth mechanisms, flows, integrations, trust boundaries, handoffs (target-intel-owned, updated every round)
- `workspace/tasks/TASK-<n>.json` - task objects incl. accountability manifest, item inventory, phase/check records, parent link, handoff refs
- `workspace/handoffs/HANDOFF-<n>.json` - handoff records (source task/agent, destination agent/task, reason, items, expected action, status)
- `workspace/results/TASK-<n>.result.json` - employee outputs
- `workspace/findings/FINDING-<n>.json` - suspected findings
- `workspace/evidence/<FINDING-id>/` - request/response artifacts
- `workspace/validated/<FINDING-id>.validated.json` - validator decisions
- `workspace/report/report.json` and `workspace/final-report.md` - deliverables

## Orchestration CLI

Run from the project root: `python3 scripts/assess.py <command>`.

`init --target <url> [--scope <host...>] [--dry-run]` `snapshot` `mk-task <objective> --agent <name> [--dep <id>...] [--parent <id>] [--scope ...] [--checks ...] [--phases ...]`
`assign <task>` `start <task>` `result <task> --status <...>` (manifest tasks: `ready_for_audit` only; `completed`/`no_findings` refused) `audit <task>` `task-reopen <task>` `task-resume <task>`
`task-seed-items <task> --kind endpoint|js_file` `task-add-items <task> --kind <k> <refs...>` `task-item <task> <item> <status> [...]` `task-items <task>` `task-phase <task> <phase> <status>` `task-check <task> <check> <status>` `task-snapshot <task>`
`mk-handoff --source-task <t> --to-agent <a> --items ... --expected-action ...` `handoff-status <id> <status>`
`mk-finding <task> --agent <name> --title <t> [--severity]
[--endpoint] [--confidence]` `finding-status <id> <status>` `update-finding <id> --set k=v`
`correlate --field <endpoint|root_cause>` `validate <id> <CONFIRMED|REJECTED|INCONCLUSIVE> [--notes]`
`surface [--check|--select|--stats]` `snapshot` `check`
`kb-import <url|dir>` `kb-search <query> [--agent]` `kb-scenarios [--trigger] [--agent]` `kb-route --agent <name>`
`kb-item <id>` `kb-refresh` `kb-seed` `kb-stats` `kb-list` `kb-remove <slug>`
`playbook-build` `playbook-show --agent <name> [--json]` `playbook-check --agent <name>`
`playbook-record --agent <name> --id <CHECK-ID> --status <completed|skipped|blocked> [--note]`
`playbook-coverage` `playbook-stats` `playbook-validate`

## HTTP traffic MCPs (Burp primary, Caido legacy)

Burp MCP is the primary HTTP capability (`~/.config/opencode/opencode.jsonc`, entry `burp`);
Caido `caido_*` tools (`caido_is_in_scope`, `caido_list_requests`, `caido_get_request`, `caido_send_request`,
`caido_edit_request`, `caido_batch_send`, `caido_diff_responses`, `caido_get_sitemap`,
`caido_list_scopes`, `caido_export_curl`, `caido_race_window_send`, `caido_get_session_cookies`,
`caido_list_ws_streams`, `caido_list_ws_messages`) are accepted as a legacy fallback when that
server is connected. Agents select per task: `burp` for inspect/replay/diff/evidence,
`bug-bounty-knowledge` for methodology, `memory` for prior context (verify live before reuse),
`puppeteer`/`web-browser` for browser-only flows (SPA auth, MFA/OAuth, DOM, UI-triggered calls).
Task prompts name the required capability; results record `skill_used`/`mcp_used`.
If the HTTP MCPs are unavailable, agents record that in their result files and rely on
recorded files; they never fabricate request IDs or evidence.

## Safety

Authorized assessments only. Never test outside scope, attack third parties, run destructive
actions without explicit authorization, delete production data, exfiltrate unnecessary data,
persist access, or create persistence. Prefer minimal proof-of-impact. Raw credentials/cookies
never go into workspace files or reports; reference Caido request IDs and evidence files
(redacted) instead. Credentials, if needed, live only under `.private/` (gitignored).

## Getting started

1. `opencode` in this directory (default agent is `manager`).
2. `/assess <target-url> --scope <host...> --mode live|dry-run`
3. Monitor with `python3 scripts/assess.py snapshot`.
4. Final report lands in `workspace/final-report.md`.