"""Framework capability wrapper for the SecFathy XSS Specialist.

Thin, stable interface over `tools/xss-specialist` (live assessment path
only: marker probe -> context classification -> bounded execution probes ->
browser-oracle verdict). The training/LLM stack (mlx-lm, model downloads,
`xss_specialist/inference.py`) is NEVER loaded by this wrapper.

Binding rules enforced here (not left to agent discipline):
- Scope: every URL checked against explicit allowed hosts/prefixes AND the
  assessment's authorized_scope before any request. Refusals raise
  ToolRefused; nothing out-of-scope is ever fetched.
- Budget: one candidate per call, hard-capped request count, rate limit,
  per-navigation timeout. No crawl/batch entry point is exposed.
- State mapping: the tool NEVER declares a framework finding. Tool
  CONFIRMED -> item `needs_validation` + finding draft status `discovered`
  (validator remains authoritative). LIKELY -> `potential`.
  INCONCLUSIVE -> `needs_validation`. NOT_VULNERABLE -> `tested_negative`.
  Tool errors/timeouts/browser-missing -> `blocked` (never negative).
- Auth only via explicitly passed cookies/headers; values redacted in all
  persisted evidence and metadata.
- Every run records execution metadata: repo, pinned vs runtime commit,
  wrapper version, exact candidate/config, request counts, timestamps.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlparse

from common import ASSESS, EVIDENCE_DIR, ROOT, fail, now_iso, read_json, write_json

TOOL_ROOT = ROOT / "tools" / "xss-specialist"
PINNED_COMMIT = "b000fc3e687b6fa6619eb3783828a4cc47256228"
TOOL_VERSION = "0.1.0"
WRAPPER_VERSION = "1.0.0"

HARD_MAX_REQUESTS = 100
DEFAULT_MAX_REQUESTS = 20
DEFAULT_TIMEOUT_MS = 4000
MAX_TIMEOUT_MS = 15000
DEFAULT_RATE_RPS = 5.0

# Tool finding state -> (framework item status, finding draft status or None).
STATE_MAP = {
    "CONFIRMED": ("needs_validation", "discovered"),
    "LIKELY": ("potential", "discovered"),
    "INCONCLUSIVE": ("needs_validation", "discovered"),
    "NOT_VULNERABLE": ("tested_negative", None),
}

_SECRET_PATTERNS = [
    re.compile(r"\b(?:sk|pk|ghp|xox[baprs]|xapp|ya29|glpat)[-_][A-Za-z0-9]{8,}\b"),
    re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
    re.compile(r"(?i)(bearer|basic|token)\s+[A-Za-z0-9\-._~+/=]{8,}"),
]


class ToolRefused(Exception):
    """Scope, budget, or input validation refused BEFORE any request."""


class ToolFailed(Exception):
    """Deterministic tool-side failure (browser missing, timeout, crash)."""


def _ensure_importable() -> None:
    # Appended (not prepended) so the framework wrapper module itself is
    # never shadowed by the third-party repo root, which also contains an
    # `xss_specialist` package (ML stack, never imported here).
    if str(TOOL_ROOT) not in sys.path:
        sys.path.append(str(TOOL_ROOT))


def runtime_commit() -> str:
    try:
        out = subprocess.check_output(
            ["git", "-C", str(TOOL_ROOT), "rev-parse", "HEAD"],
            stderr=subprocess.DEVNULL, timeout=15,
        )
        return out.decode().strip()
    except Exception:
        pass
    try:  # vendored export without .git: pinned-commit provenance file
        return (TOOL_ROOT / ".export-pinned-commit").read_text().strip() or "unknown"
    except Exception:
        return "unknown"


def playwright_status() -> dict:
    try:
        import playwright  # noqa: F401

        from playwright.sync_api import sync_playwright

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            version = browser.version
            browser.close()
        return {"installed": True, "chromium": version}
    except Exception as e:
        return {"installed": False, "error": str(e)[:200]}


def capability_status() -> dict:
    """Registration record: installation, pinning, runtime deps."""
    live_ok = False
    live_error = ""
    if TOOL_ROOT.exists():
        try:
            _ensure_importable()
            import live.pipeline  # noqa: F401
            import live.stored  # noqa: F401
            import verification.browser_oracle  # noqa: F401

            live_ok = True
        except Exception as e:
            live_error = str(e)[:200]
    commit = runtime_commit()
    return {
        "capability": "xss-specialist",
        "installed": TOOL_ROOT.exists() and live_ok,
        "repo": "https://github.com/SecFathy/xss-specialist/",
        "tool_version": TOOL_VERSION,
        "pinned_commit": PINNED_COMMIT,
        "runtime_commit": commit,
        "commit_pinned": commit == PINNED_COMMIT,
        "wrapper_version": WRAPPER_VERSION,
        "live_import_error": live_error,
        "playwright": playwright_status(),
        "model_stack_required": False,
        "notes": "live assessment path only (stdlib + playwright); mlx/model downloads never used",
    }


def resolve_scope(allowed_hosts: list[str], assessment_scope: list[str]) -> list[str]:
    """Intersect explicit allowed hosts with the assessment authorized_scope.
    Anything outside authorized scope is refused, never silently dropped."""
    auth = {h.lower() for h in assessment_scope}
    resolved = []
    for h in allowed_hosts:
        host = urlparse(h if "://" in h else f"https://{h}").hostname or h
        host = host.lower()
        if host not in auth and not any(host.endswith("." + a) for a in auth):
            raise ToolRefused(f"host {host!r} is not in authorized_scope {sorted(auth)}")
        resolved.append(host)
    if not resolved:
        raise ToolRefused("no allowed hosts: scope is empty")
    return resolved


def check_url(url: str, allowed_hosts: list[str], allowed_prefixes: list[str],
              excluded_paths: list[str]) -> None:
    p = urlparse(url)
    if p.scheme not in ("http", "https"):
        raise ToolRefused(f"refused scheme {p.scheme!r} for {url}")
    host = (p.hostname or "").lower()
    if host not in allowed_hosts and not any(host.endswith("." + h) for h in allowed_hosts):
        raise ToolRefused(f"host {host!r} not in allowed hosts")
    path = p.path or "/"
    if any(path.startswith(x) for x in excluded_paths):
        raise ToolRefused(f"path {path!r} is excluded")
    if allowed_prefixes and not any(path.startswith(x) for x in allowed_prefixes):
        raise ToolRefused(f"path {path!r} outside allowed prefixes")


def redact_value(v: str) -> str:
    if not isinstance(v, str) or len(v) <= 4:
        return "<redacted>"
    return v[:2] + "…" + "<redacted>"


def redact_auth(cookies: list[dict], headers: dict) -> tuple[list[dict], dict]:
    safe_cookies = [{**c, "value": "<redacted>"} if "value" in c else c for c in (cookies or [])]
    safe_headers = {k: "<redacted>" for k in (headers or {})}
    return safe_cookies, safe_headers


def scrub_text(text: str) -> str:
    for pat in _SECRET_PATTERNS:
        text = pat.sub("<redacted>", text)
    return text


def normalize(tool_finding: dict) -> dict:
    """Tool state -> framework disposition. Tool CONFIRMED becomes a
    *candidate* (needs_validation + discovered draft); the validator decides."""
    status = tool_finding.get("status", "INCONCLUSIVE")
    item_status, draft_status = STATE_MAP.get(status, ("needs_validation", "discovered"))
    confidence = float(tool_finding.get("confidence", 0.0) or 0.0)
    draft = None
    if draft_status is not None:
        draft = {
            "title": f"{tool_finding.get('xss_class', 'xss').upper()} XSS candidate: "
                     f"{tool_finding.get('method', 'GET')} {tool_finding.get('url', '')} "
                     f"param={tool_finding.get('parameter', '')} ctx={tool_finding.get('context', '')}",
            "status": draft_status,
            "needs_validation": True,
            "confidence": round(min(confidence, 0.9), 2),
            "severity": "medium",
            "cwe": "CWE-79",
            "summary": scrub_text(str(tool_finding.get("impact", ""))),
            "endpoint": tool_finding.get("url", ""),
            "method": tool_finding.get("method", "GET"),
            "evidence": [],
            "limitations": [
                f"tool state {status} is a candidate signal, not a framework confirmation; "
                "validator must reproduce independently",
            ],
        }
    return {"item_status": item_status, "finding_draft": draft}


def run_candidate(candidate: dict, scope: dict, budget: dict | None = None,
                  auth: dict | None = None, linkage: dict | None = None) -> dict:
    """Assess ONE candidate under enforced scope/budget. Writes evidence tied
    to task_id/item_id. Returns the normalized result (never raises for
    tool-side failures; those map to blocked)."""
    _ensure_importable()
    from live.pipeline import assess_candidate
    from live.scope import Enforcer, Scope

    linkage = linkage or {}
    task_id = linkage.get("task_id", "")
    item_id = linkage.get("item_id", "")
    budget = budget or {}
    max_requests = int(budget.get("max_requests", DEFAULT_MAX_REQUESTS))
    if max_requests > HARD_MAX_REQUESTS:
        raise ToolRefused(f"max_requests {max_requests} exceeds hard cap {HARD_MAX_REQUESTS}")
    timeout_ms = int(budget.get("timeout_ms", DEFAULT_TIMEOUT_MS))
    if timeout_ms > MAX_TIMEOUT_MS:
        raise ToolRefused(f"timeout_ms {timeout_ms} exceeds cap {MAX_TIMEOUT_MS}")
    rate = float(budget.get("rate_limit_rps", DEFAULT_RATE_RPS))

    url = candidate.get("url", "")
    check_url(url, scope.get("allowed_hosts", []),
              scope.get("allowed_prefixes", []), scope.get("excluded_paths", []))

    auth = auth or {}
    cookies = auth.get("cookies") or []
    headers = auth.get("headers") or {}
    auth_state = auth.get("auth_state", "anonymous")

    tool_scope = Scope(
        base_url=url,
        allowed_hosts=list(scope.get("allowed_hosts", [])),
        allowed_prefixes=scope.get("allowed_prefixes") or [urlparse(url).path or "/"],
        excluded_paths=scope.get("excluded_paths", []),
        max_requests=max_requests,
        rate_limit_rps=rate,
        extra_headers=headers,
        cookies=cookies,
    )
    enf = Enforcer(tool_scope)
    started = now_iso()
    try:
        out = assess_candidate(
            {
                "url": url,
                "param": candidate.get("param", "q"),
                "method": candidate.get("method", "GET"),
                "delivery": candidate.get("delivery", "query"),
                "context": candidate.get("context", "unknown"),
                "source_name": candidate.get("source", ""),
                "sink": candidate.get("sink", ""),
            },
            enf, fid=item_id or "XSS-000", timeout_ms=timeout_ms,
        )
    except Exception as e:
        return _blocked_result(candidate, linkage, enf, started,
                               f"tool_error: {str(e)[:200]}", budget)
    marker_ev = out.get("marker_ev", {})
    if marker_ev.get("error", "").startswith("playwright_unavailable"):
        return _blocked_result(candidate, linkage, enf, started,
                               f"browser_unavailable: {marker_ev['error'][:150]}", budget)

    finding = out.get("finding")
    tool_finding = {
        "status": finding.status, "xss_class": finding.xss_class, "url": finding.url,
        "method": finding.method, "parameter": finding.parameter, "source": finding.source,
        "sink": finding.sink, "context": finding.context,
        "existing_sanitizer": finding.existing_sanitizer,
        "sanitizer_verification": finding.sanitizer_verification,
        "browser_result": finding.browser_result, "reproduction": finding.reproduction,
        "confidence": finding.confidence, "impact": finding.impact,
        "remediation": finding.remediation,
    }
    norm = normalize(tool_finding)
    safe_cookies, safe_headers = redact_auth(cookies, headers)
    evidence_dir = _evidence_dir(task_id, item_id)
    payload = {
        "candidate": {**candidate, "auth_state": auth_state},
        "marker_evidence": _scrub_evidence(marker_ev),
        "execution_evidence": [_scrub_evidence(e) for e in out.get("exec_evs", [])],
        "tool_finding": tool_finding,
        "run_metadata": {
            "capability": "xss-specialist",
            "tool_version": TOOL_VERSION,
            "wrapper_version": WRAPPER_VERSION,
            "pinned_commit": PINNED_COMMIT,
            "runtime_commit": runtime_commit(),
            "budget": {"max_requests": max_requests, "timeout_ms": timeout_ms, "rate_limit_rps": rate},
            "requests_made": enf.requests_made,
            "blocked_log": enf.blocked_log,
            "auth": {"auth_state": auth_state, "cookies": safe_cookies, "headers": safe_headers},
            "started_at": started,
            "finished_at": now_iso(),
        },
    }
    files = _write_evidence(evidence_dir, payload)
    return {
        "task_id": task_id, "item_id": item_id,
        "item_status": norm["item_status"],
        "finding_draft": norm["finding_draft"],
        "evidence_files": files,
        "requests_made": enf.requests_made,
        "browser_result": tool_finding["browser_result"],
        "tool_status": tool_finding["status"],
    }


def _blocked_result(candidate, linkage, enf, started, reason, budget):
    evidence_dir = _evidence_dir(linkage.get("task_id", ""), linkage.get("item_id", ""))
    files = _write_evidence(evidence_dir, {
        "candidate": candidate,
        "blocked_reason": reason,
        "run_metadata": {
            "capability": "xss-specialist", "tool_version": TOOL_VERSION,
            "wrapper_version": WRAPPER_VERSION, "pinned_commit": PINNED_COMMIT,
            "runtime_commit": runtime_commit(), "budget": budget,
            "requests_made": enf.requests_made, "blocked_log": enf.blocked_log,
            "started_at": started, "finished_at": now_iso(),
        },
    })
    return {
        "task_id": linkage.get("task_id", ""), "item_id": linkage.get("item_id", ""),
        "item_status": "blocked", "blocked_reason": reason,
        "finding_draft": None, "evidence_files": files,
        "requests_made": enf.requests_made, "tool_status": "TOOL_FAILED",
    }


def _evidence_dir(task_id: str, item_id: str) -> Path:
    d = EVIDENCE_DIR / (task_id or "UNASSIGNED") / "xss" / (item_id or "no-item")
    d.mkdir(parents=True, exist_ok=True)
    return d


def _scrub_evidence(ev: dict) -> dict:
    out = {}
    for k, v in ev.items():
        if k in ("cookies", "extra_headers", "headers") and isinstance(v, (dict, list)):
            out[k] = "<redacted>" if v else v
        elif isinstance(v, str):
            out[k] = scrub_text(v[:4000])
        elif isinstance(v, list):
            out[k] = [scrub_text(str(x)[:1000]) if isinstance(x, str) else x for x in v[:25]]
        else:
            out[k] = v
    return out


def _write_evidence(d: Path, payload: dict) -> list[str]:
    files = {}
    files["candidate.json"] = {"candidate": payload.get("candidate", {})}
    if "marker_evidence" in payload:
        files["marker_evidence.json"] = payload["marker_evidence"]
    if "execution_evidence" in payload:
        files["exec_evidence.json"] = payload["execution_evidence"]
    if "tool_finding" in payload:
        files["tool_finding.json"] = payload["tool_finding"]
    if "blocked_reason" in payload:
        files["blocked.json"] = {"blocked_reason": payload["blocked_reason"]}
    files["run_meta.json"] = payload.get("run_metadata", {})
    written = []
    for name, content in files.items():
        p = d / name
        p.write_text(json.dumps(content, indent=2, sort_keys=True, default=str)[:200000])
        try:
            written.append(str(p.relative_to(ASSESS)))
        except ValueError:
            written.append(str(p))
    return written


def seed_from_inventory(task_id: str, limit: int = 200) -> dict:
    """Build xss-input candidates from target-intel + attack-surface inventory
    and append them to the task inventory with provenance (§7/§17). No requests
    are made here; seeding is static."""
    from accountability import add_items

    surface_p = ASSESS / "workspace" / "attack-surface.json"
    intel_p = ASSESS / "workspace" / "target-intel.json"
    surface = read_json(surface_p) if surface_p.exists() else {}
    intel = read_json(intel_p) if intel_p.exists() else {}

    endpoints: dict[str, dict] = {}
    for src_name, doc in (("attack-surface", surface), ("target-intel", intel)):
        for e in doc.get("endpoints", []) or []:
            url = e.get("url", "")
            if not url or not url.startswith(("http://", "https://")):
                continue
            key = (e.get("method", "GET"), url)
            entry = endpoints.setdefault(key, {"method": e.get("method", "GET"), "url": url,
                                               "params": [], "sources": []})
            for p in e.get("params", []) or []:
                name = p.get("name") if isinstance(p, dict) else p
                if name and name not in entry["params"]:
                    entry["params"].append(name)
            if src_name not in entry["sources"]:
                entry["sources"].append(src_name)

    entries = []
    for (method, url), e in sorted(endpoints.items()):
        if len(entries) >= limit:
            break
        params = e["params"] or ["q"]
        for param in params:
            if len(entries) >= limit:
                break
            entries.append({
                "kind": "xss-input",
                "ref": f"{method} {url} | param={param} | delivery=query | ctx=unknown",
                "source": "+".join(e["sources"]),
            })
        if len(entries) >= limit:
            break
        # DOM/hash delivery candidate per page (no extra params needed).
        entries.append({
            "kind": "xss-input",
            "ref": f"{method} {url} | param=# | delivery=hash | ctx=dom_html",
            "source": "+".join(e["sources"]),
        })
    if not entries:
        fail("no seedable endpoints in attack-surface.json / target-intel.json")
    return add_items(task_id, entries, discovered_by="xss-seed",
                     source="target-intel+attack-surface")


def parse_candidate_ref(ref: str) -> dict:
    """Inverse of the seed ref format -> candidate dict for run_candidate."""
    parts = [p.strip() for p in ref.split("|")]
    method, url = "GET", ""
    if parts and " " in parts[0]:
        method, url = parts[0].split(" ", 1)
    cand = {"method": method, "url": url, "param": "q", "delivery": "query",
            "context": "unknown", "source": "", "sink": ""}
    for p in parts[1:]:
        if "=" not in p:
            continue
        k, v = p.split("=", 1)
        k, v = k.strip(), v.strip()
        if k in ("param", "delivery", "ctx", "context", "source", "sink"):
            cand["context" if k == "ctx" else k] = v
    return cand
