# websec-assess — autonomous web/API security assessment framework

Single-orchestrator, multi-agent pentest system for **authorized** assessments.
A Manager delegates to specialist subagents through an audited task queue with
evidence gates, validation gates, and exhaustive-completion enforcement.

## Architecture

```
manager (sole orchestrator)
 ├── recon → target-intel → specialists (web, api, auth, authz, business-logic, client-side, browser-walker)
 ├── validator-review (CONFIRMED / REJECTED / INCONCLUSIVE only)
 ├── reporter (CONFIRMED findings only)
 └── control plane (manager_start, session_registry, telegram listener/notify)
```

Task lifecycle: `created → assigned → in_progress → ready_for_audit → complete`
(gated by `audit`; stale completion reopens). Findings: `discovered → suspected
→ validation_pending → confirmed|rejected|inconclusive → reported`.

## Model delegation (Flash-first, policy v2.0.0)

`scripts/model_delegation.py` + contract `agents/model-delegation.md` (+ tests
`scripts/tests/test_model_delegation.py`, 30 tests). Flash is the default
substantive tier across 28 task routes; Normal/Medium/Pro are escalation-only
(one rung, task-scoped, evidence-driven, user locks respected, fallback kept
separate from escalation, every decision audited, actual model verified).

## Key subsystems

- **Target-intel**: app/JS/API model, owns `target-intel.json`.
- **Universal Hunter** (`agents/universal-hunter.md` + `scripts/universal_abuse.py`):
  hypothesis generation, capability extraction, escalation, chains, dedup.
- **Attack Surface Graph** (`scripts/askg.py`): nodes/edges over endpoints,
  actors, objects, states, controls, trust boundaries.
- **Accountability** (`scripts/accountability.py`): manifests, item dispositions,
  handoffs, audits, replan integration.
- **Coverage** (`coverage_engine.py` + `coverage_contracts.py` + playbooks/):
  per-agent checklists with `playbook-coverage` gating.
- **Triage/validation gates** (`triage_gate.py`, `invariants.py`, `report_validate.py`).
- **XSS specialist** (`tools/xss-specialist/` + `scripts/xss_specialist.py`):
  vendored scanner, invoked with explicit scope + request budget.
- **Skills** (`skills/`): methodology/payload references loaded per task.
- **Knowledge** (`knowledge/`): seeded VRT/CVSS/report-structure references;
  run `kb-seed` after bootstrap to generate `knowledge/library/`.
- **Free Model Communication Bus**: manager↔employee envelopes via the task
  tool + result files; Telegram notify is transport-only and never decides.

## Bootstrap / OpenCode integration

```bash
./bootstrap/install.sh            # symlinks agents/skills/scripts into ~/.config/opencode
cp opencode.jsonc.example ~/.config/opencode/opencode.jsonc  # then fill secrets/paths
export TELEGRAM_BOT_TOKEN=... TELEGRAM_CHAT_ID=...            # optional, notifications only
```

No manual copying. No `/home/tr0j3n` paths: `WEBSEC_ASSESS_SCRIPTS`,
`WEBSEC_TOOLING_ROOTS`, `OPENCODE_HOME` env vars + `$HOME` expansion cover
every former absolute path (see docs/dependency-manifest.json).

## Tests

```bash
cd <repo> && for t in scripts/test_*.py; do python3 "$t"; done
cd <repo> && for t in scripts/tests/test_*.py; do python3 "$t"; done
bash scripts/check.sh
```

Tests are hermetic: they set `ASSESS_ROOT` to a temp dir. Playwright is only
needed for `test_xss_specialist.py` browser runs.

## Configuration

- `opencode.json` — portable project permissions (deny destructive bash).
- `opencode.jsonc.example` — global config template (MCP servers, manager
  permissions). Fill in burp jar path, knowledge-server path, gmail OAuth.
- `workspace/` — schemas only in git; runtime dirs are created on first run.

## Runtime vs source separation

Source: agents/, skills/, scripts/, docs/, knowledge/{items,index,sources},
playbooks/*/PLAYBOOK.md+checks.json, tools/, workspace/schemas/.
Runtime (never committed): workspace tasks/results/findings/evidence/reports,
playbooks/state+coverage, knowledge/library+repos, sessions, logs, caches.

## MCP setup

Required: none for core orchestration (file-based task queue).
Optional: `burp` (HTTP replay), `puppeteer` (browser flows),
`bug-bounty-knowledge` (methodology RAG), `memory`, `web-browser`, `gmail`
(OAuth credentials required — never commit them).
