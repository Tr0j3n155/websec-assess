# XSS Specialist Capability (SecFathy/xss-specialist)

Auxiliary XSS testing capability for the client-side (primary) and web
(reflected/stored) agents. It discovers and prioritizes XSS candidates; it is
NOT the final authority for vulnerability confirmation — validator-review is.

## Installation

- Location: `tools/xss-specialist/` (git clone of
  `https://github.com/SecFathy/xss-specialist/`).
- Pinned commit: `b000fc3e687b6fa6619eb3783828a4cc47256228` (tool v0.1.0).
  Verify with `python3 scripts/assess.py xss-capability` (`commit_pinned`).
- Runtime dependencies: Python stdlib + `playwright` + headless Chromium
  (already present; verified by `xss-capability`). No `pip install` needed.
- Explicitly NOT installed/used: the ML training stack (`mlx-lm`,
  transformers, peft), model downloads, `xss_specialist/inference.py`.
  The wrapper never imports them.
- Trust notes: live path performs no subprocess/network/telemetry beyond
  in-scope target requests via Playwright; cookies/headers are sent only
  when explicitly supplied per call; all persisted copies are redacted.

## Runtime command (via wrapper only)

Agents must never call repo modules directly. Stable interface:

- `python3 scripts/assess.py xss-capability` — registration record
  (installed, repo, pinned/runtime commit, wrapper version, playwright).
- `python3 scripts/assess.py xss-seed <TASK> [--limit N]` — static seeding
  of `xss-input` items from `target-intel.json` + `attack-surface.json`.
  Makes zero requests.
- `python3 scripts/assess.py xss-run --task T --item I --allowed-host H
  [--allowed-prefix /app] [--exclude /logout] [--max-requests 20]
  [--timeout-ms 4000] [--rate 5.0] [--auth-state anonymous|authenticated]
  [--cookies '{"..."}'] [--headers '{"..."}']`
  Exactly one candidate per call (hard cap 100 requests/call).
  `--allowed-host` must intersect the assessment `authorized_scope`.

## Input schema (candidate)

`{url, param, method, delivery(query|hash|form), context, source, sink}` —
parsed from the inventory item ref
(`METHOD url | param=P | delivery=D | ctx=C`).

## Output schema (normalized result)

`{task_id, item_id, item_status, finding_draft?, finding_id?,
evidence_files[], requests_made, browser_result, tool_status}`.
State map: tool CONFIRMED → `needs_validation` + draft `discovered`;
LIKELY → `potential`; INCONCLUSIVE → `needs_validation`;
NOT_VULNERABLE → `tested_negative`; tool_error/timeout/
browser_unavailable → `blocked` (never negative).

## Authentication support

`anonymous` default. `authenticated`/`role-*` only with explicitly passed
`--cookies`/`--headers` from an authorized session; values redacted in
evidence (`run_meta.json` stores names + `<redacted>`). No spraying,
brute-forcing, reuse outside scope, or auto-extraction.

## Browser requirements

Headless Chromium via Playwright (`xss-capability` reports version).
Per-navigation `timeout_ms` (cap 15000ms). If unavailable, items disposition
as `blocked`, never negative.

## Limitations

- Hard caps: 100 requests/call, 15000ms timeout, http(s) only.
- No crawler/batch entry exposed; DOM-hash and form deliveries supported;
  stored-XSS submit→view flows are agent-driven (one `xss-run` per step).
- Model predictions (`LIKELY`) are prioritization signals, not evidence.
- Known FP/FN bounds follow the tool's oracle semantics: execution observed
  ⇒ candidate; encoded reflection ⇒ negative for that context only.

## Request-control behavior

Scope refused pre-request (logs nothing to target); Enforcer budget +
rate limit wrap every call; request counts recorded per candidate and
surfaced to readiness (volume is a warning/breach signal, never coverage).

## Evidence behavior

Per item: `workspace/evidence/<TASK>/xss/<item>/` with `candidate.json`,
`marker_evidence.json`, `exec_evidence.json`, `tool_finding.json`,
`run_meta.json` — all secret-scrubbed, tied to task/item/finding ids.

## Validation behavior

Finding drafts enter as `discovered`/`needs_validation`; validator-review
reproduces independently and returns CONFIRMED/REJECTED/INCONCLUSIVE.
Rejection preserves evidence and the parent task continues.
