# Reference Helper Inventory + Phase Mapping

## Helper inventory (every $YOUR_HELPERS_ROOT / $YOUR_HUNT_BIN reference)

| Referenced helper / artifact | Status | websec-assess equivalent |
|---|---|---|
| operation-candidates.py (validate/seed) | MERGED | scripts/operations.py (op-seed/op-list/orphans) |
| threat-model.py (derive/validate/amend) | IMPLEMENTED | scripts/threat_model.py |
| api-contract.py | IMPLEMENTED | scripts/api_contract.py (contract-import) |
| browser-recon.py (drive/filter) | MERGED | browser-walker agent + op-upsert w/ browser provenance |
| browser-lease.py (acquire/release/prefix) | IMPLEMENTED | scripts/browser_lease.py (lease-acquire/release/audit) |
| validate-resource-graph.py | MERGED | identity_graph stats/boundaries via sweep-validate |
| dump-auth.py / prewalk.py / walk.sh | MERGED | ident-auth states + browser-walker walk doctrine |
| captcha-fallback.py / sms-helper | DEFERRED | integrations captcha/sms-mfa NOT_CONFIGURED interfaces |
| flow-replay.py (list/export/replay --confirm) | IMPLEMENTED | sweep.link_captured + contract-gated replay rule |
| coverage_matrix.py (47 rows) | IMPLEMENTED | coverage_engine matrix + cov-audit gate |
| coverage-angles.md ledger | MERGED | coverage-ledger.json (same function) |
| provenance.sh (hunt_provenance/stamp_report) | IMPLEMENTED | provenance dict on every record (agent/phase/task/time) |
| audit-orphans.py + orphan-exclusions.jsonl | IMPLEMENTED | ops.orphans + cov-record EXCLUDED_WITH_REASON w/ reason |
| validate-reports.py | IMPLEMENTED | report_validate.validate_reports (report-check) |
| find-missing-reports.py | IMPLEMENTED | report_validate.find_missing_reports |
| mobile-handoff-results.py | IMPLEMENTED | oast_mobile.mobile_import/record |
| hunt-phase-event (start/finish) | ALREADY_EXISTS | task lifecycle created→…→complete |
| hunt-intervention (wait/continue) | MERGED | flow_issues HUMAN_INTERVENTION_REQUIRED |
| escalation-resource / process registry | DEFERRED | VPS/PoC runtime needs an approved provider; interface via integrations vps-poc-hosting |
| report-format.md | ALREADY_EXISTS | reporter agent format + KB report structure |
| coverage_matrix validate in closeout | IMPLEMENTED | closeout command (all gates) |
| stage-c-complete.json | MERGED | gate records + chain proposals (abuse-chains) |
| P09 triage-gate worker | IMPLEMENTED | gate-eval (13 checks) + gate-independent |
| P10 manifest/result.json | MERGED | findings.correlate + MERGED leads w/ preserved evidence |
| flow-issue.py | IMPLEMENTED | flow_issues.py (flow-record) |
| endpoints CLI (append/rebuild/stats/pending) | ALREADY_EXISTS | attack-surface.json + op-seed bridge |
| your-terminal/browser/console-capture | DEFERRED | Evidence convention exists (evidence dirs + request IDs); managed capture tooling needs an approved provider |
| OOB client (<YOUR_OOB_TOOL>-client) | DEFERRED | oast-register/callback + oob NOT_CONFIGURED (never faked) |
| mitmdump / proxy flow paths | ALREADY_EXISTS | burp primary + caido legacy MCPs |
| secret store ($YOUR_SECRET_STORE) | DEFERRED | .private/ (gitignored) + integrations secret-refusal guard |
| browser profile command | MERGED | lease-acquire/release semantics (no PIDs, no slot numbers) |

Legend: ALREADY_EXISTS = no change needed; IMPLEMENTED = new shared
component; MERGED = folded into an existing component; DEFERRED = clean
interface exists, live backend needs credentials/approval (recorded
NOT_CONFIGURED/BLOCKED, never faked).

## Phase mapping (P00–P10 → current architecture)

| Phase | Current owner(s) | Notes |
|---|---|---|
| P00 Recon | recon + target-intel + asset_inventory | Passive trio (subfinder/assetfinder/crt.name) → canonical inventory → scope gate |
| P01 Access/Account | auth + identity_graph + integrations | 12-state model; cross-account harness; credential plumbing deferred |
| P02 Sweep | manager + sweep + operations + coverage_engine + specialists | Validate→eligibility→contracts; Stage A/B/C; disruptive tail |
| P03 Closeout | accountability + manager + report_validate | closeout audits all gates; leases/evidence included |
| P04a Scope | assessment.json scope contract | Authoritative; re-checked by sweep-validate |
| P04b Browser Walk | browser-walker (new) + browser_lease | Serial engine, owner-scoped leases |
| P05a Scope | sweep-validate re-run | Same gate before Stage C |
| P05b Critical | universal-hunter + specialists + validator | Chaining on proven leads; adversarial disproof |
| P06 Triage | validator-review prompt doctrine | So-What, account-trap, CANDIDATE gate, hardening-miss rule |
| P07 Validate+Escalate | validator-review + leads | Prerequisite ledger; bounded standard; spin-offs |
| P08 Verify+Escalate | validator-review (second reproduction) | Independent re-validation |
| P08a Independent | triage_gate.record_independent | Stored separately, challenges all assumptions |
| P09 Gate | triage_gate.evaluate + reporter | 13 checks; only PASS reaches reporter |
| P10 Duplicates | findings.correlate + leads MERGED | Same root cause/boundary/impact/object; evidence preserved |

## Agents modified

recon, target-intel, web, api, auth, authz, business-logic, client-side
(specialist execution rule), validator-review (validation+escalation
doctrine), manager (P00–P10 integration section). Mirrors under
~/.config/opencode/agents/ re-synced (xss-mirror test green).

## New shared components (scripts/)

asset_inventory, operations, coverage_engine, identity_graph, leads,
triage_gate, flow_issues, integrations, sweep, threat_model, api_contract,
browser_lease, oast_mobile, report_validate (+ test_methodology.py, 45 tests).

## New agent (единственное justified addition)

browser-walker (.opencode/agent/browser-walker.md): serial browser
discovery engine with lease semantics. No existing agent owns serial
session coordination — recon is passive, target-intel analytic,
specialists stateless. Registered in common.AGENTS + validate_workspace.

## Preserved untouched

Accountability, ASKG, Universal Hunter (universal_abuse.py),
XSS specialist, playbooks, KB + KB integrations, findings lifecycle +
correlate, capabilities, task queue/handoffs, burp/caido MCP policy,
Caveman + Telegram layers, reporter format ownership.
