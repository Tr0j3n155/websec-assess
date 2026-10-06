# Runtime Wiring Audit — methodology → execution path

Verdict basis: actual caller chains in code + prompts, proven by
`scripts/test_wiring.py` (13 runtime-consumption tests) alongside unit
suites. "Module exists" and "tests pass" were never accepted as wiring
proof. Fixes applied under the minimal-fix policy (3 code defects, 1 prompt
gap, 0 architecture changes).

## A. Executive summary

- **WIRED (16):** asset inventory, operation registry, eligibility, coverage
  engine, orphan accounting, sweep contracts, identity graph, auth states,
  browser leases, captured-request linkage, API contracts, threat model
  (derive/amend + routing gate), lead ledger, OAST chain, mobile handoff,
  flow-issue log, integrations.
- **PARTIALLY_WIRED (5, all documented with mitigations):** specialist
  coverage emission (prompt-mandated, closeout/replan-enforced, not
  code-forced); validator primitive≠impact split (prompt + P09
  impact-proof check, no separate code fields); threat-model downstream
  consumption (routing gate + hunter context, no auto-prioritization);
  leads→findings promotion (manager step, no auto-create); P09→reporter
  (gate-eligible package + prompt; a manager could still hand-pick).
- **Fixed during audit:** (1) replan ignored all methodology state;
  (2) browser-walker unreachable by routing; (3) P09 bypassable by reporter
  with no package command; (4) two edit-induced syntax breaks (reverted).
- **No DEAD_CODE. No BROKEN remaining. No TEST_ONLY component that the
  architecture assumes active.**

## B. Runtime wiring matrix

| Capability | Implementation | Entry | Caller | Consumer | State/Event | Status | Evidence |
|---|---|---|---|---|---|---|---|
| Asset inventory | asset_inventory.py | asset-merge/asset-crt/asset-list | recon prompt; sweep-validate | scope gate, op seeding | scope_status | WIRED | test_wiring w-threat; replan.py validate_prerequisites |
| Scope gate | classify_scope + sweep.validate_prerequisites | sweep-validate | manager REPLAN | routing block | routable bool | WIRED | replan.py: blockers on NEEDS_SCOPE_REVIEW |
| Operation registry | operations.py | op-upsert/op-seed/op-list | target-intel, api_contract, mobile, browser-walker | eligibility, coverage, contracts | PENDING/TESTED/BLOCKED/EXCLUDED | WIRED | 8 importing modules |
| Eligibility | sweep.check_eligibility | sweep-eligibility | contracts, specialists | routing filter | eligible bool + reasons | WIRED | sweep.py CATEGORY_RULES; contracts store prior |
| Coverage engine | coverage_engine.py | cov-record/cov-audit/cov-matrix | specialists (prompt) | replan, closeout | TESTED/BLOCKED/EXCLUDED_WITH_REASON/PENDING | WIRED* | *emission prompt-side; consumption code-side |
| Orphan accounting | ops.orphans + ce.audit | cov-audit, closeout, replan | closeout gate, replan | task proposals | orphan lists | WIRED | methodology_followups; w-replan-sees-orphan |
| Specialist contracts | sweep.build_contract | sweep-contract | manager | specialist tasks | contract + prior_coverage | WIRED | w-contract-without-coverage |
| Identity graph | identity_graph.py | ident-node/edge/auth/boundary | auth, target-intel | authz proposals | tested flags | WIRED | replan identity_boundaries→authz |
| Auth states | ig AUTH_STATES | ident-auth | auth prompt | eligibility context | 12 states | WIRED | sweep.check_eligibility auth_state |
| Browser leases | browser_lease.py | lease-acquire/release/audit | browser-walker prompt | closeout | ACTIVE/RELEASED | WIRED | closeout_audit leases; lease-audit CLI |
| Captured requests | sweep.link_captured | (prompt-evoked) | target-intel/browser-walker | registry linkage | linked records | WIRED | sweep.json captured[] |
| API contracts | api_contract.py | contract-import | target-intel prompt | registry (scope-confined) | added/skipped_oos | WIRED | _in_scope_host gate |
| Threat model | threat_model.py | threat-derive/amend | target-intel prompt | replan gate | present bool | WIRED | missing model→target-intel proposal |
| Lead ledger | leads.py | lead-create/move/list | specialists (prompt) | replan, validator | 8+3 states | WIRED | w-replan-sees-lead; terminal-reason enforced |
| OAST chain | oast_mobile.py | oast-register/callback/status | specialists (prompt) | leads | pending_callbacks | WIRED | NOT_CONFIGURED default, never negative |
| Mobile handoff | oast_mobile.mobile_import | mobile-import | target-intel | same registry | imported/total | WIRED | test_methodology mobile-same-registry |
| Flow issues | flow_issues.py | flow-record | all agents (prompt) | manager triage | OPEN/WORKED-AROUND/RESOLVED/BLOCKED | WIRED | CLI + 8 prompt references |
| Integrations | integrations.py | integration-set/list | manager | all gated work | NOT_CONFIGURED/BLOCKED/AVAILABLE | WIRED | secret-refusal guard; oast reads oob |
| P09 gate | triage_gate.evaluate | gate-eval/gate-list | validator-review | gate-eligible, reporter | PASS/REJECTED/NEEDS-EVIDENCE | WIRED | w-gate-eligible-*; reporter_eligible() |
| Independent esc. | triage_gate.record_independent | gate-independent | second validator | P09 synthesis | separate JSON | WIRED | distinct file, finding untouched |
| Report validation | report_validate.py | report-check | closeout | closeout gate | valid bool | WIRED | closeout_audit reports |
| Closeout | report_validate.closeout_audit | closeout | manager CLOSE OUT | completion verdict | complete bool | WIRED | 7 gate families; non-zero exit on blockers |

## C. Manager execution graph (real code)

`manager.md` OBSERVE→…→REPLAN loop executes as:
`status` (assess.py cmd_status + _methodology_status) → `surface --select`
(surface.selected_agents, now incl. browser-walker) → `mk-task/start`
(task_queue + accountability.build_manifest) → agent prompt execution →
`result --status ready_for_audit` → `audit` (accountability.audit_task) →
`correlate --chains` (findings.correlate/entity groups/suggest_chains) →
`validate` (cmd_validate) → `gate-eval` (triage_gate.evaluate) →
`gate-eligible` (reporter package) → reporter task → `replan`
(compute_replan incl. methodology_followups) → `closeout`
(report_validate.closeout_audit). Every transition has a function, an
artifact, and an accountability event except the four documented partials.

## D. P00 runtime trace — WIRED

Manager scope → recon task → `asset-merge --source subfinder|assetfinder`
(binaries, fail→BLOCKED) / `asset-crt <apex>` (urllib, fail→BLOCKED) →
`normalize_host` (lowercase, scheme/port/strip `*.`) →
`normalize_crt_results` → `merge_assets` (dedup by asset, multi-source list,
`classify_scope` vs authorized_scope+exclusions) →
`asset-inventory.json` → `asset-scope` (manager validation) →
`sweep-validate` reads `needs_review()` → blockers → `routable=false`
blocks Stage B routing. Downstream: `in_scope_hosts()` gates
`api_contract` (`skipped_out_of_scope`) and op seeding. **Scope-gate test:**
a NEEDS_SCOPE_REVIEW asset makes `sweep-validate` exit non-zero and
appears in replan blockers; nothing auto-promotes it (op-upsert takes only
explicit agent input; op-seed reads recon's scope-filtered surface).

## E. P01 runtime trace — WIRED

auth task → `ident-auth --account --state <12 states>` + `ident-node/edge`
→ `identity-graph.json` → `ident-boundary` suggests cross-account/cross-role
replays → replan emits authz proposals with the exact test. Collapse check:
no boolean `logged_in` exists anywhere in the new path; eligibility reads
the full state string. Legacy `capability record` (identity/role labels)
is preserved alongside, not collapsed into.

## F. P02 runtime trace — WIRED (after fix)

`sweep-validate` → `sweep-eligibility <op> <cat>` (method/object/static/
auth/disruptive rules; aliases normalized via cov-vocab) →
`sweep-contract` (ops + accounts + states + categories + constraints +
prior_coverage snapshot) → specialist task (`--task` links contract) →
`cov-record` per op×category (evidence/reason enforced by state) →
`lead-create` on suspicion → replan consumes orphans/leads/contracts.
Stage discipline is contract `stage` A/B/C + disruptive-tail record;
Stage C proposals arise only from `capability_followups`/`suggest_chains`
(post-baseline artifacts). **Fix:** replan previously ignored all of this;
`methodology_followups()` now wires it into every manager round.

## G. Browser runtime trace — WIRED (after fix)

`surface --select` now returns browser-walker for JS/auth surfaces (was
unreachable) → `mk-task --agent browser-walker` → `lease-acquire
--owner <run>:<cycle>:<role>` (bare-profile owners rejected) →
navigation → `op-upsert` (browser-flow provenance) / `ident-node/edge` /
`lead-create` / `flow-record` (incl. HUMAN_INTERVENTION_REQUIRED) →
`lease-release` → `lease-audit` in closeout (active leases block).
Serial ownership: duplicate active lease for one owner fails; release is by
owner/prefix, never slot number. Stale handling: closeout lists actives;
no auto-kill (documented, avoids cross-target damage).

## H. Specialist runtime trace — PARTIALLY_WIRED (documented)

Owner/manifest/contract→obligations→`cov-record`/`lead-create`/
`flow-record`/handoffs all exist and are prompt-bound per agent; replan
and closeout consume the outputs. Residual gap: a specialist task can
reach `ready_for_audit` via accountability item disposition without any
`cov-record` (coverage emission is not a code precondition of audit).
Mitigations in place: contracts-without-coverage replan proposals,
orphan proposals per operation, and the closeout coverage gate. Forcing
audit-time coupling was rejected as it would break legacy tasks and
non-registry work (e.g., pure validator tasks).

## I. Operation Registry trace — WIRED

Discovery (recon/target-intel/browser-walker/contract/mobile) → `op-upsert`
(`operation_id` = sha256(method+endpoint), stable across discovery,
contracts, coverage, leads) → metadata → eligibility → coverage mirror
(`cov-record` mirrors into registry; `op-cover` direct) → findings
(endpoint string) → reports. Duplicate discovery converges: upsert merges
params/categories, refreshes last_seen, never duplicates IDs (tested:
op-id-stable, op-merge-params).

## J. Coverage trace — WIRED (consumption) / PARTIAL (emission)

op + identity + auth_state + category → `cov-record` (vocab-enforced,
TESTED needs evidence, BLOCKED/EXCLUDED need reason) → ledger event →
latest-state + matrix + audit → replan proposals + closeout blockers.
Manager/accountability consume all four states. Emission gap = §H.

## K. Identity/Resource Graph trace — WIRED

auth/target-intel `ident-node/edge` (9 types/7 edges; dangling-edge
rejected) → `ident-boundary` (untested can-access/owns/has-role with
suggested replay) → replan authz proposals → specialist task → coverage.
Graph is therefore task-generating, not a static structure.

## L. Threat Model trace — PARTIALLY_WIRED

derive (from live registry/graph) → amend (evidence-required) → validate →
replan presence-gate (missing model proposes target-intel derive) +
Universal Hunter context file. No auto-prioritization consumer exists;
prioritization stays manager-owned. Documented as intentional.

## M. Lead Ledger trace — WIRED

`lead-create` (provenance: agent/phase/operation/parent/tool) → strict
`TRANSITIONS` (skip-a-step rejected; terminal needs reason; MERGED needs
canonical target) → DIG/VALIDATED/REPORT_READY or DEAD/NA/MERGED →
replan open-lead proposals → validator/mk-finding (manager step).
Merged leads keep `merged_into` + history + evidence.

## N. Validator trace — PARTIALLY_WIRED

finding + evidence + capabilities → validator-review prompt (baseline vs
modified, identity/authz-state/resource verification, owned-account trap,
credential/SSRF floors) → `validate` (records decision + notes, moves
finding state) → gate. The primitive≠impact split is prompt doctrine +
P09 `impact-proof` check; code has no separate primitive/impact fields.
Accepted: adding code fields would duplicate finding evidence semantics.

## O. Independent Escalation trace — WIRED

`gate-independent` writes `workspace/gate/<ID>.independent.json`
(challenges: prerequisites, attacker/authz assumptions, impact,
reproducibility, evidence, alternatives, duplicates) without touching the
finding. P09 synthesis consumes it where present (prompt-prescribed);
stored separately by construction.

## P. P09 trace — WIRED

`gate-eval --checks <all 13>` (incomplete set rejected; fail values
restricted) → verdict logic (scope-fail→REJECTED; evidence-family
fail→NEEDS-EVIDENCE; else fail→REJECTED; clean→PASS) → `gate-list` →
`gate-eligible` (PASS-only package) → reporter. NEEDS-EVIDENCE findings
get validator-review replan proposals. All 13 checks reachable in one
command (tested).

## Q. Reporter/P10 trace — WIRED (after fix)

Reporter prompt now binds the input package to `gate-eligible` output and
forbids self-selection; validator-CONFIRMED without PASS is explicitly
unreportable. P10 preserved: `correlate --field endpoint|root_cause`
(survivor keeps evidence+relations, dupes marked) + entity groups + chain
candidates; MERGED leads preserve target/parent. Residual: a manager could
still hand-pick findings ignoring the package — orchestration-level,
visible in task history, documented.

## R. Accountability trace — WIRED

Manifest → items/phases/checks/children/handoffs → ready_for_audit →
audit → complete; legacy path preserved. Methodology events (coverage,
leads, gates, leases) are consumed by replan/closeout rather than the
task gate — intentional separation (task accountability ≠ campaign
coverage), bridged by contracts_without_coverage proposals.

## S. Closeout trace — WIRED

`closeout` → coverage audit + registry orphans + lead audit + lease audit
+ report validation + missing reports + gate states → `complete` bool +
blockers; exits non-zero on blockers. Inspects live state files, not
static prose. Real workspace run: threat-model proposal only (correct —
no ops/leads exist there yet).

## T. Knowledge Base trace — WIRED

playbook.py links KB items to checks (build-time); kb-route/search/
scenarios serve hypotheses per agent prompt; always-rejected list gates
validator; chain table informs correlate; report-structure KB gates
reporter QC. Historical content is calibration-only: validator reproduction
and P09 fresh-reproduction make current-target validation mandatory;
no code path promotes a KB item to evidence.

## U. MCP/tool wiring

Burp (primary) / Caido legacy / bug-bounty-knowledge / memory /
puppeteer/web-browser are runtime MCP bindings invoked per task prompt
with `skill_used`/`mcp_used` recorded in result files; recon is read-only
(send/edit/race tools forbidden in recon); captured traffic enters via
Caido sitemap/history → op seeding/linking with request-ID provenance.
Secrets: `.private/` only; `integration-set` refuses secret material;
workspace files carry names/hashes, never values.

## V. Dead code — NONE

Every new module has ≥1 code importer beyond tests (assess CLI counts as
the orchestration interface): operations 8, coverage 4, identity 4,
leads/sweep/threat/gate 3, leases 2, contracts/mobile/flow 1 + prompts.
Single-caller modules (flow_issues, api_contract, oast_mobile) are
CLI+prompt-wired library endpoints — intentional, documented.

## W. Bypass analysis

- Legacy tasks skip manifests: INTENTIONAL (backward compat; gates ignore them).
- `mk-finding` without operation link: INTENTIONAL (validator-grade findings may predate registry seeding; gate still applies).
- `op-upsert` without scope check: INTENTIONAL (inputs are already-scoped surface or explicit agent discoveries; sweep-validate + contract-import gates guard routing).
- Reporter hand-pick bypass: UNINTENDED but visible; mitigated by prompt + package command. No silent path.
- Specialist noi-coverage completion: UNINTENDED but surfaced; mitigated by §H. No silent path.
- No path skips validation→P09→reporter silently: `validate` moves states; `gate-eligible` filters; replan flags confirmed-without-gate.

## X. Bugs found (audit fixes)

1. replan ignored methodology state — root: compute_replan predated new modules. Fix: methodology_followups() + report sections (replan.py). Tests: 8 wiring (orphan/lead/gate/contract/threat). Residual: none.
2. browser-walker unroutable — root: absent from HUNT_AGENTS + selected_agents. Fix: both + JS/auth heuristic (replan.py, surface.py). Tests: w-surface-routes-walker. Residual: lease operations are prompt-evoked, not auto-scheduled.
3. P09 bypassable with no package command — root: no CLI between gate and reporter. Fix: gate-eligible + reporter prompt binding. Tests: w-gate-eligible-*. Residual: §Q hand-pick.
4. Two syntax breaks from whitespace-eating edits — reverted immediately; full suite re-ran green.

## Y. Final status

WIRED: asset inventory, scope gate, operation registry, eligibility,
coverage consumption, orphan accounting, sweep contracts, identity graph,
auth states, browser leases, captured-request linkage, API contracts,
threat model, lead ledger, OAST, mobile handoff, flow log, integrations,
P09 gate, independent escalation, report validation, closeout, KB, MCP
provenance. PARTIALLY_WIRED (documented): specialist emission, validator
primitive/impact code split, threat-model auto-consumption, lead→finding
auto-promotion, reporter hand-pick residual. DEAD_CODE: none. TEST_ONLY:
none assumed active. CONFIG_ONLY: external provider backends (by design).
BROKEN: none.
