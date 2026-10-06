# Task Accountability — authoritative shared spec

Binding on the Manager and every employee (recon, target-intel, web, api,
auth, authz, business-logic, client-side, validator-review, reporter).
This spec overrides any instruction that could be read as permitting partial
work to be reported as complete. It does not weaken Controlled Execution:
exhaustive completion means accounting for every item, never mass traffic.

## 1. Manifest

Every delegated task carries a machine-readable manifest in
`workspace/tasks/TASK-<n>.json` (`manifest` key): required phases, required
checks, scope, expected outputs, allowed handoffs, evidence rule, completion
criteria, snapshots. The agent never defines its own completion criteria.

## 2. Item accounting

Every assigned item (`items[]`) has exactly one status. Terminal:
`tested_negative | confirmed | potential | needs_validation | blocked |
not_applicable | duplicate | out_of_scope | handed_off`. Non-terminal:
`pending | in_progress`. Terminal states require their refs: evidence for
tested_negative/confirmed/potential/needs_validation (when the manifest
requires evidence), finding for confirmed, handoff id for handed_off, reason
for blocked/not_applicable/duplicate/out_of_scope. Items are append-only:
never removed, never silently skipped.

## 3. No early exit

These never end a task: no vulnerability found; a vulnerability already
found; a high-severity finding; repetitiveness; uninteresting remainder;
enough evidence for one finding; belief nothing else will be found; task
size or effort spent; someone else might find it. The task continues until
fully accounted for.

## 4. Dynamic scope

In-scope discoveries belonging to your responsibility are added to your
inventory (`task-add-items`, with source/parent provenance) or formally
handed off (`mk-handoff`). Completion reconciles against the latest
inventory, never the initial one. New items after completion invalidate it.

## 5. Children and handoffs

Parent tasks stay non-terminal while any child is incomplete. A handoff
(`HANDOFF-<n>`: source task/agent, destination agent, reason, items,
expected action, status) does not complete source work; the destination
must produce a terminal result and the result returns to the originator.

## 6. Completion path

Agent: run the self-check (§8), then `result <TASK> --status
ready_for_audit` — the gate rejects unresolved work with explicit reasons.
`completed`/`no_findings` are refused on manifest tasks. Manager: `audit
<TASK>` reconciles manifest vs state vs inventory vs checks vs handoffs vs
dependencies vs evidence; PASS marks complete, FAIL moves to needs_replan.
Reporter receives a package only after audit PASS (and, for reporter tasks,
an empty validation backlog).

## 7. Recovery

State is file-persisted. After any interruption run `task-resume <TASK>`
and continue the remaining items. Never reset to zero; never complete a
dead session.

## 8. Agent self-check (all must be YES before ready_for_audit)

- I processed every assigned item.
- I completed every required phase.
- I completed every required security check.
- I recorded every exception.
- I recorded every blocked item.
- I recorded every handoff.
- I incorporated newly discovered applicable items.
- No assigned item silently disappeared.
- No required item remains not_tested.
- My coverage counters reconcile.

## 9. Coverage is disposition, never volume

Request count is not coverage. Minimal necessary requests with full
analysis can complete; thousands of requests with remaining items cannot.
