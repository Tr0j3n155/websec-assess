# Architecture

Authorized web/API security assessment platform built on the OpenCode agent system,
orquestrated by a single primary agent that dispatches specialist subagents.

## Data flow

```
User        /assess <target> --scope <hosts> --mode <live|dry-run>
  |
  v
manager     writes assessment.json  (DISCOVER)
  |         creates TASK-001 recon (with accountability manifest)
  +-> recon writes attack-surface.json  (PLAN/DELEGATE/COLLECT)
  +-> target-intel builds target-intel.json (TASK-002, depends on recon;
  |         architecture, JS intelligence, hidden endpoints, flow map,
  |         trust boundaries, handoffs to specialists)
  |         manager reads surface + model, decides relevant employees via surface.py --select
  +-> web, api, auth, authz, business-logic, client-side   (QUEUE + DELEGATE, parallel-safe)
  |         employee results -> results/TASK-<n>.result.json + findings/FINDING-<n>.json + evidence/
  |         every discovery -> target-intel re-analysis -> new tasks (continuous loop)
  |         every task reconciled: manifest -> ready_for_audit (agent) -> audit PASS (manager) -> complete;
  |         handoffs/children tracked in workspace/handoffs/, inventories stay append-only
  v
manager     correlate --field endpoint (dedupe identical root causes)
  +-> validator  reproduces baseline vs modified -> validated/<id>.validated.json
  v
manager     only CONFIRMED findings forwarded
  +-> reporter  retrieves VRT/CVSS/report-structure guidance from the KB,
  |             writes one report per finding at report/<FINDING-id>.report.md
  v             then report/report.json + final-report.md
completed   assessment.json status = completed
```

## Knowledge base

A scenario-driven, source-preserving security KB (`knowledge/`) gives the agents reusable
guidance without fetching external checklists ad hoc.

- Layout: `knowledge/library/<source-slug>/` (normalized bodies), `items/KB-*.json`,
  `scenarios/KB-SC-*.json`, `repos/<slug>/` (cloned archives), `index.json`, `sources.json`.
- Resolved from the project root (ROOT) not the working directory, so `kb-*` CLI calls work
  from any cwd; the rest of the state model resolves from `Path.cwd()/workspace`.
- Import (`scripts/assess.py kb-import <url|local-dir>`): shallow-git-clones URLs (GitLab
  `/-/blob/` -> `/-/raw/` rewrite for single files), walks the tree skipping
  `.git`/build/cache/binary/temp, normalizes to Markdown, splits sections, classifies content
  (vulnerability map, technology map, category hints, per-agent routing), caps each body,
  writes items + normalized bodies, dedups by content hash, and `build_scenarios()` derives
  retrieval scenarios (trigger, preconditions, observable behavior, testing approach,
  evidence/validation requirements, impact, related attack chains from `CHAIN_LINKS`).
- Retrieval: `kb-search` scores items across title/category/vuln/tags/summary/excerpt;
  `kb-scenarios` scores trigger + body fields; `kb-route --agent` curates per employee
  (`ROUTE_AGENT_CATEGORIES`); `kb-item` prints the body file to read.
- Builtin seed (`scripts/knowledge_refs/`): Bugcrowd VRT taxonomy, CVSS guidance, required
  report structure, always-rejected bug classes, conditional chain table.
- Integrity: `assess.py check` runs `validate_knowledge()` (index/item/scenario/source
  consistency) alongside the existing workspace checks.

## Playbook layer

The KB is supplemental depth; the playbook is the operational baseline of what each agent
owns. `scripts/playbook_core.py` defines a static RAG-independent baseline (is_core
checks across the 11 agents: id, name, category, trigger_conditions, objectives, tests,
variations, evidence, validation, impact_indicators, references) with `vuln_key`s aligned
to the KB's VULN_MAP canonical names; `validate_core()` gives it a structural self-check.

`scripts/playbook.py` merges that baseline with the current KB content by
vuln_key (weight 4) / category (2) / tag overlap (1), links retrieved KB items, scenarios
and methodology, then persists `playbooks/<agent>/checks.json` + `PLAYBOOK.md`.
Run `python3 scripts/assess.py playbook-build` after any `kb-import`.

Coverage model: applicable = all is_core ids (default); `completed`/`skipped`/`blocked`
records carry an optional note (`skipped`/`blocked` REQUIRE one — enforced by
`validate_playbooks()`); pending is derived. Completeness gate = every agent pending = 0,
empty validation backlog, and no blocked check without an un-block path. State lives in
`playbooks/state/<agent>.json` (gitignored); the built playbooks and `coverage.md` report
are committed.

CLI: `playbook-build [--agent]`, `playbook-show --agent <name> [--json]`,
`playbook-check --agent <name>`, `playbook-record --agent <name> --id <id> --status
<completed|skipped|blocked> [--note]`, `playbook-coverage`, `playbook-stats`,
`playbook-validate`. Agent prompts instruct each employee to load their playbook FIRST,
activate checks by matching trigger_conditions, and record coverage honestly; the manager
loads employee playbooks before delegating and uses `playbook-coverage` as the
engagement completeness gate.

## Universal Hunter layer

Attacker-oriented reasoning sits above per-class checklists. Methodology:
`~/.config/opencode/agents/universal-hunter.md` (authoritative; every
specialist inherits it). Engine: `scripts/universal_abuse.py` (pure
reasoning, no network) with CLI `abuse-hypotheses`, `abuse-capability`,
`abuse-escalate`, `abuse-chains`, `abuse-skills`, `abuse-dedup`.

Flow: surface → semantic classification → relevant dimensions only →
named assumptions + forbidden capabilities → ranked hypotheses → one
minimal controlled probe each → confirmed finding → machine capability
(`abuse-capability`, recorded in `workspace/report/attack-graph.json`) →
evidence-gated escalation probes → causal chain proposals (unconfirmed
until validator) → root-cause fingerprint dedup (`abuse-dedup`:
NEW/VARIANT/ESCALATION/CHAIN/DUPLICATE).

Skill activation is Target-Intelligence-driven (`workspace/skill-registry.json`
via `abuse-skills --signals`); families without a matching signal stay
disabled. Replan consumes the attack graph (`capability_followups()`) for
escalation and chain-confirmation task proposals. Findings may carry
`capability`, `dedup_fingerprint`, `primitive`, `boundary`, `chain_links`
fields (schema-compatible additions). Playbook checks UNIVERSAL-01..22
(manager-owned) gate methodology adherence; validation never weakens —
validator confirms capability nodes and chain edges only on independent
reproduction, reporter prints per-edge confirmation state.

## Attack Surface Knowledge Graph (ASKG) layer

Persistent security model at `workspace/attack-surface-graph.json`
(nodes + typed relationships; schema:
`workspace/schemas/attack_surface_graph.schema.json`). Implementation:
`scripts/askg.py` (stdlib only, no traffic). Target Intelligence is the
primary writer (`graph-seed`, `graph-node`, `graph-edge`); every agent may
append observed facts with provenance (agent, task, timestamp, source,
evidence ref, confidence, status).

State model: hypothesized → inferred → observed → confirmed (merge keeps
highest trust; hypotheses never silently become facts; confirmed requires
an evidence ref). Liveness (active/stale/revalidated/invalidated) is
separate — history is never deleted. Every new edge starts coverage
`not_tested`; existence is never completion.

Flow: endpoint → semantic understanding → graph → related actors/roles/
tenants/objects/states/controls/boundaries → `abuse-hypotheses` (optionally
enriched via `enrich_entry`) → controlled test → capability node →
graph expansion → escalation → chain → validation. New nodes trigger
`graph-expand` (manifest deltas + follow-up drafts; Manager creates tasks),
stale nodes trigger revalidation work, and `replan` consumes untested
boundary edges (`graph_followups()`) as targeted task proposals. The ASKG
describes the target; `workspace/report/attack-graph.json` describes
attacker capabilities and causal paths — one representation each, linked
by capability nodes. CLI: `graph-status/seed/node/edge/query/impact/
boundary/expand/stale/reconcile/export`.

## Delegation model

- Only the `manager` agent may call the task tool. Employee files carry `task: deny`.
- Employees are `mode: subagent`, so they appear as valid `subagent_type` targets for the manager.
- The manager passes narrow context to each employee: target, scope, identity/role, relevant
  endpoints, Caido request IDs, and a specific objective. Employees write files under `workspace/`.
- Independent employee tasks can run in parallel (independent task tool calls in one manager turn).
- Before delegating, the manager runs `kb-route --agent <name>` and
  `kb-scenarios --trigger "<target behavior>"` and attaches only task-relevant KB material to
  the task prompt. Employees likewise run `kb-route`/`kb-search` before testing. KB content is
  guidance only; evidence always comes from Caido traffic.

## Agent-facing Burp/Caido surface

Read/replay tools employees may use (Burp MCP primary; Caido tools accepted as legacy fallback when that server is connected):

- `caido_get_instance`, `caido_list_projects` - instance/project context
- `caido_list_scopes`, `caido_is_in_scope` - scope boundary checks
- `caido_list_requests` (httpql + limit + after) - traffic discovery
- `caido_get_request` (ids[], include=[requestHeaders,requestBody,responseHeaders,responseBody])
- `caido_get_sitemap` (parentId) - host/path tree
- `caido_send_request` (raw, host, port, tls, sessionId, useCookieJar, marker)
- `caido_edit_request` (requestId + method/path/setHeaders/removeHeaders/body)
- `caido_batch_send`, `caido_diff_responses`, `caido_race_window_send`
- `caido_export_curl` (requestId)
- `caido_get_session_cookies` (values redacted by the server)
- `caido_get_replay_entry`, `caido_create_replay_session`, `caido_list_replay_sessions`
- `caido_list_ws_streams`, `caido_list_ws_messages`
- `caido_list_findings`, `caido_create_finding`, `caido_export_findings`
- `caido_convert_body` (json/form/xml/multipart)

MCP servers are configured globally in `~/.config/opencode/opencode.jsonc`
(`puppeteer`, `memory`, `burp`, `bug-bounty-knowledge`, `web-browser`) and inherited by this project.
Agents select per task: `burp` for HTTP inspect/replay/evidence, `bug-bounty-knowledge` for methodology,
`memory` for prior context (verify live), `puppeteer`/`web-browser` for browser-only flows.
This project's `opencode.json` only sets the default agent,
permissions, and safety-denials; it does not duplicate MCP server definitions.

## Workspace schemas

Versions of the JSON contracts for `assessment.json`, `attack-surface.json`, tasks, results,
findings, validated findings, and handoffs live in `workspace/schemas/*.schema.json`. Enforcement is
implemented in `scripts/validate_workspace.py` (stdlib only, mirrors the schema invariants),
including accountability structure (manifest fields, item/handoff refs) and stale-completion
protection (a complete task with unresolved items, handoffs, or children fails validation).

## Verification

`python3 scripts/assess.py check` validates workspace JSON, cross-references, agent integrity
(mode primary vs subagent, task: deny on employees, unique names), reporting rules
(no unvalidated findings in the report), knowledge base integrity (index, items,
scenarios, sources consistency), and playbook integrity (schemas, merge consistency,
coverage-state rules via `validate_playbooks()`).