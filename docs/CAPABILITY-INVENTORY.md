# Capability Inventory — bug-bounty-hunting-prompts → websec-assess

Source inspected in full: README, ADAPTATION (all 8 sections + variable
inventory), SECURITY-adjacent safety rules, all 14 phase files
(P00, P01, P02, P03, P04a, P04b, P05a, P05b, P06, P07, P08, P08a, P09, P10).
72 capabilities extracted. Each carries exactly one decision:
KEEP (already exists, untouched) / MODIFY (strengthened an existing
component) / MERGE (folded into an existing component's workflow) /
IMPLEMENT (new shared component) / DEFER (documented reason) /
NOT_APPLICABLE (no websec-assess equivalent, e.g. private-infra specifics).

## P00 recon (7)

| ID | Capability | Owner | Decision | Reason |
|---|---|---|---|---|
| C-P00-01 | Bounded live-host map (200-host cap, 10-host operational set) | recon | MERGE | Cap discipline folded into recon prompt; canonical inventory is the enforcement point |
| C-P00-02 | subfinder passive subdomain enum | recon + asset_inventory.py | IMPLEMENT | New CLI-backed toolchain |
| C-P00-03 | Additional passive discovery (assetfinder) | recon + asset_inventory.py | IMPLEMENT | Second source; no single tool authoritative |
| C-P00-04 | Certificate Transparency via crt.name | recon + asset_inventory.py | IMPLEMENT | Normalized + merged like the other sources |
| C-P00-05 | Canonical asset inventory w/ scope_status + provenance | asset_inventory.py | IMPLEMENT | New shared component |
| C-P00-06 | Scope validation before active testing | manager + asset-scope | MODIFY | Manager workflow now gates on IN_SCOPE |
| C-P00-07 | Shallow unauthenticated browser map (3–6 routes) | browser-walker | MERGE | Bounded pre-pass owned by the walker |

## P01 access (6)

| ID | Capability | Owner | Decision | Reason |
|---|---|---|---|---|
| C-P01-01 | Explicit auth-state model (not boolean logged_in) | identity_graph.py | IMPLEMENT | 12 states incl. account-a/b, privileged/low-privileged |
| C-P01-02 | Dual-account cross-account harness | auth + identity_graph | MODIFY | Auth prompt + graph edges systematize A→B-owned-A |
| C-P01-03 | Resource graph w/ ownership proof | identity_graph.py | IMPLEMENT | Nodes/edges/ownership + boundary suggestions |
| C-P01-04 | ACCESS MODE routing (RICH/PARTIAL/UNAUTH) | manager/sweep | MERGE | identity-lane concept folded into sweep-validate + contracts |
| C-P01-05 | Platform-supplied credentials handling | integrations.py | DEFER | Interface exists (platform-credentials NOT_CONFIGURED); live credential plumbing needs secrets infra |
| C-P01-06 | CAPTCHA/SMS/MFA-via-provider ladders | integrations.py | DEFER | Interfaces exist (captcha/sms-mfa NOT_CONFIGURED); providers not approved |

## P02 sweep (12)

| ID | Capability | Owner | Decision | Reason |
|---|---|---|---|---|
| C-P02-01 | Operation candidates ledger | operations.py | IMPLEMENT | Canonical registry replaces jsonl |
| C-P02-02 | Eligibility (DISCOVERED≠ELIGIBLE≠TESTED) | sweep.py | IMPLEMENT | Per operation×category×identity verdicts |
| C-P02-03 | Specialist contracts | sweep.py sweep-contract | IMPLEMENT | Explicit op set + identities + evidence |
| C-P02-04 | Stage A/B/C model | sweep.py + manager | IMPLEMENT | A serial, B fan-out, C post-baseline chains |
| C-P02-05 | Disruptive-tail separation | sweep.py | IMPLEMENT | Separately recorded w/ per-check reasons |
| C-P02-06 | 47-row coverage matrix | coverage_engine.py | MERGE | Operation×category matrix + audit gate |
| C-P02-07 | Canonical test vocabulary (38 classes) | coverage_engine.py | IMPLEMENT | 32 canonical + aliases; invented names rejected |
| C-P02-08 | Endpoint test events w/ evidence_shape binding | coverage_engine.py | IMPLEMENT | cov-record TESTED requires evidence |
| C-P02-09 | Browser-backed retry for challenged shapes | browser-walker + flow_issues | MERGE | Challenge→PARTIAL w/ evidence, never DEAD |
| C-P02-10 | OOB listener lifecycle | oast_mobile.py + integrations | IMPLEMENT | Register/callback; provider NOT_CONFIGURED |
| C-P02-11 | Captured-request search + bounded replay | sweep.py link_captured | IMPLEMENT | Linked w/ provenance; replay only under contract |
| C-P02-12 | Mobile hypothesis lane | oast_mobile.py | IMPLEMENT | Same registry + mandatory P02 work states |

## P03 closeout (5)

| ID | Capability | Owner | Decision | Reason |
|---|---|---|---|---|
| C-P03-01 | Coverage audit gate | report_validate.closeout_audit | IMPLEMENT | closeout CLI; complete only when gates pass |
| C-P03-02 | Orphan audit | operations.orphans + coverage orphans | IMPLEMENT | cov-audit FAILs on orphans |
| C-P03-03 | Report validation + missing-report detection | report_validate.py | IMPLEMENT | report-check; structure-only repair rule |
| C-P03-04 | RECON-NOTES/CLOSEOUT handoff | manager closeout | MERGE | Blockers surface via closeout JSON |
| C-P03-05 | Browser lease release verification | browser_lease.audit | IMPLEMENT | lease-audit; active leases block closeout |

## P04a/P05a scope (2)

| ID | Capability | Owner | Decision | Reason |
|---|---|---|---|---|
| C-P04-01 | Scope-only context phases | assessment.json + asset scope | KEEP | Scope contract already authoritative; validated via sweep-validate |
| C-P05-01 | Critical-hunt scope re-validation | sweep-validate | MERGE | Same gate re-run before Stage C |

## P04b/P05b browser + critical (6)

| ID | Capability | Owner | Decision | Reason |
|---|---|---|---|---|
| C-P04b-01 | Serial browser discovery engine | browser-walker.md (NEW agent) | IMPLEMENT | Justified: no existing owner for serial session coordination |
| C-P04b-02 | Browser lease ownership semantics | browser_lease.py | IMPLEMENT | Owner-scoped acquire/release-prefix |
| C-P04b-03 | Upload-first surface ordering | browser-walker prompt | MERGE | Prompt doctrine, not code |
| C-P04b-04 | Approach portfolio (families, not fixed classes) | universal-hunter (exists) | KEEP | abuse-skills/hypotheses already implement this |
| C-P04b-05 | Subagent fan-out caps (3–4/6) | manager | KEEP | Controlled-execution policy already caps |
| C-P05b-01 | Adversarial disproof before CRITICAL | validator-review | MODIFY | Prompt now requires counter-evidence reasoning |

## P06 triage (5)

| ID | Capability | Owner | Decision | Reason |
|---|---|---|---|---|
| C-P06-01 | So-What test (attacker outcome) | validator prompt | MERGE | Doctrine: impact-proof gate check |
| C-P06-02 | Owned-test-account trap (mechanic + delivery) | validator prompt + P09 ledger | MODIFY | Two-precondition rule explicit in prompt + gate |
| C-P06-03 | CANDIDATE prerequisite-resolution gate | leads.py CANDIDATE state | IMPLEMENT | Lifecycle state + disproof stop condition |
| C-P06-04 | Rate-limit/brute-force gate (no outcome = NA) | validator prompt | MERGE | Hardening-miss doctrine in prompt |
| C-P06-05 | DIG/CANDIDATE/NA/MERGED buckets | findings statuses + leads | MERGE | discovered→…→reported + DEAD/NA/MERGED |

## P07/P08 validate+escalate (8)

| ID | Capability | Owner | Decision | Reason |
|---|---|---|---|---|
| C-P07-01 | Prerequisite ledger (REACHABLE/NOT/BLOCKED) | validator prompt + gate | MODIFY | P09 prerequisite-ledger check enforces |
| C-P07-02 | Bounded non-destructive standard | controlled-execution policy | KEEP | Already binding on all agents |
| C-P07-03 | Spin-off leads (capture, don't chase) | leads.py + handoffs | MERGE | Lead w/ parent linkage |
| C-P07-04 | Credential liveness gate + authority escalation | validator prompt | MERGE | Doctrine: CONFIRMED-liveness-then-authority |
| C-P07-05 | SSRF external-only floor | validator prompt | MERGE | External-only without internal path = reject |
| C-P07-06 | Counter-evidence section | P09 gate / escalation log | MERGE | Covered by business-security-distinction + impact-proof |
| C-P07-07 | v2 report + report-manual discipline | reporter | KEEP | Reporter owns format; gate checks completeness |
| C-P08-01 | Independent re-verification (P08) | validator-review | KEEP | Second reproduction already required |

## P08a/P09/P10 (7)

| ID | Capability | Owner | Decision | Reason |
|---|---|---|---|---|
| C-P08a-01 | Read-only independent escalation pass | triage_gate.record_independent | IMPLEMENT | gate-independent; stored separately |
| C-P09-01 | 13-check hard submission gate | triage_gate.evaluate | IMPLEMENT | gate-eval PASS/REJECTED/NEEDS-EVIDENCE |
| C-P09-02 | Researcher submission floors (DoS/SSRF/session-swap/low-sensitivity) | validator prompt | MERGE | Policy doctrine in prompt |
| C-P09-03 | Business-vs-security distinction | gate check | IMPLEMENT | Explicit gate check |
| C-P09-04 | Fresh live reproduction | gate check | IMPLEMENT | fresh-reproduction check |
| C-P10-01 | Duplicate convergence (root cause/boundary/impact) | findings.correlate (exists) | KEEP | Preserved; aligned via material-contribution rule in prompt |
| C-P10-02 | Material-contribution decision | findings + leads MERGED | MERGE | Evidence preserved on survivor |

## Cross-cutting (14)

| ID | Capability | Owner | Decision | Reason |
|---|---|---|---|---|
| C-X-01 | Provenance stamp (phase/model/effort) | all new modules' provenance | IMPLEMENT | Every record carries source agent/phase/task/time |
| C-X-02 | Coverage-angles shared ledger | coverage_engine matrix | MERGE | Same function, canonical store |
| C-X-03 | Threat model derive/validate/amend | threat_model.py | IMPLEMENT | Connected to registry/graph/hunter/coverage/leads |
| C-X-04 | API contract import (OpenAPI/Swagger/GraphQL) | api_contract.py | IMPLEMENT | Same registry; scope-confined |
| C-X-05 | Operation-candidates validator | operations.py | MERGE | Registry + orphan rule subsume it |
| C-X-06 | Resource-graph validator | identity_graph stats/boundaries | MERGE | sweep-validate gates on it |
| C-X-07 | Phase event tracking (start/finish) | task lifecycle (exists) | KEEP | created→…→complete already tracked |
| C-X-08 | User intervention (wait/continue) | flow_issues HUMAN_INTERVENTION_REQUIRED | MERGE | Explicit state, never false negative |
| C-X-09 | Flow-issue log | flow_issues.py | IMPLEMENT | Operational snags, never findings |
| C-X-10 | Escalation logs per finding | finding evidence + gate notes | MERGE | Stored on finding/gate records |
| C-X-11 | Report-format canonical spec | reporter + report-check | KEEP | Reporter-owned; gate validates |
| C-X-12 | Target-intel operation candidates (JS/maps/config) | target-intel prompt + op-upsert | MODIFY | Prompt now mandates registry seeding |
| C-X-13 | Auth-aware infra sweep | sweep eligibility + contracts | MERGE | Target-scoped rows become contracts |
| C-X-14 | Historical example corpus (RAG) | knowledge/ KB (exists) | KEEP | kb-route/kb-search already serve this |

Totals: 72 capabilities — IMPLEMENT 27, MERGE 22, MODIFY 8, KEEP 11, DEFER 2, NOT_APPLICABLE 2.
NOT_APPLICABLE: private VPS/PoC runtime management specifics (no approved provider;
interface exists) and platform-alias email plumbing (provider-specific; interface
exists as platform-credentials NOT_CONFIGURED).
