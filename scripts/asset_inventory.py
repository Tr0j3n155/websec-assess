"""Canonical asset inventory (P00 recon upgrade).

One canonical inventory merging subfinder + assetfinder + crt.sh (crt.name)
passive sources. No single tool is authoritative: every asset carries source,
discovery_method, timestamps, scope_status, confidence, related_root and
provenance. An asset discovered by passive recon NEVER becomes an active
testing target without scope validation (scope_status must be IN_SCOPE).

Persistence: workspace/asset-inventory.json
  {"assets": [{"asset","asset_type","source","discovery_method",
               "first_seen","last_seen","scope_status","confidence",
               "related_root","provenance":{...}}]}
scope_status: IN_SCOPE | OUT_OF_SCOPE | NEEDS_SCOPE_REVIEW
"""

from __future__ import annotations

import json
import re
import subprocess
import urllib.parse
import urllib.request

from common import WS, fail, now_iso, read_json, write_json

INVENTORY_FILE = WS / "asset-inventory.json"

SCOPE_STATUSES = ["IN_SCOPE", "OUT_OF_SCOPE", "NEEDS_SCOPE_REVIEW"]
PASSIVE_SOURCES = ["subfinder", "assetfinder", "crt.sh"]

CRT_URL_TEMPLATE = "https://crt.name/v1/search?apex={apex}"


def _inventory() -> dict:
    if INVENTORY_FILE.exists():
        return read_json(INVENTORY_FILE)
    return {"assets": [], "updated_at": now_iso()}


def _save(inv: dict) -> dict:
    inv["updated_at"] = now_iso()
    write_json(INVENTORY_FILE, inv)
    return inv


def normalize_host(value: str) -> str:
    """Lowercase hostname, strip scheme/port/path."""
    v = value.strip().lower()
    v = re.sub(r"^[a-z][a-z0-9+.-]*://", "", v)
    v = v.split("/")[0].split(":")[0].strip(".")
    v = re.sub(r"^\*\.", "", v)
    return v


def normalize_crt_results(raw: list | dict, apex: str) -> list[str]:
    """Normalize crt.name JSON (list of {name_value}) into hostnames."""
    hosts: list[str] = []
    rows = raw if isinstance(raw, list) else raw.get("results", raw)
    if isinstance(rows, dict):
        rows = [rows]
    for row in rows or []:
        if isinstance(row, str):
            blob = row
        elif isinstance(row, dict):
            blob = str(row.get("name_value", row.get("common_name", "")))
        else:
            continue
        for line in blob.splitlines():
            h = normalize_host(line.replace("*.", ""))
            if h and (h == apex.lower() or h.endswith("." + apex.lower())):
                hosts.append(h)
    return sorted(set(hosts))


def fetch_crt(apex: str, timeout: int = 30) -> list[str]:
    """Query crt.name Certificate Transparency for *.apex. Read-only."""
    url = CRT_URL_TEMPLATE.format(apex=urllib.parse.quote("*." + apex, safe=""))
    req = urllib.request.Request(url, headers={"User-Agent": "websec-assess/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = json.loads(resp.read().decode("utf-8", "replace"))
    except Exception as exc:  # network unavailable -> caller records BLOCKED
        fail(f"crt.name query failed for apex '{apex}': {exc}")
    return normalize_crt_results(raw, apex)


def run_subfinder(apex: str, timeout: int = 120) -> list[str]:
    try:
        out = subprocess.run(
            ["subfinder", "-d", apex, "-silent"],
            capture_output=True, text=True, timeout=timeout,
        )
    except FileNotFoundError:
        fail("subfinder binary not found; install subfinder or record BLOCKED")
    except subprocess.TimeoutExpired:
        fail("subfinder timed out")
    if out.returncode != 0 and not out.stdout.strip():
        fail(f"subfinder failed: {out.stderr.strip()[:300]}")
    return sorted({normalize_host(h) for h in out.stdout.splitlines() if h.strip()})


def run_assetfinder(apex: str, timeout: int = 120) -> list[str]:
    try:
        out = subprocess.run(
            ["assetfinder", "--subs-only", apex],
            capture_output=True, text=True, timeout=timeout,
        )
    except FileNotFoundError:
        fail("assetfinder binary not found; install assetfinder or record BLOCKED")
    except subprocess.TimeoutExpired:
        fail("assetfinder timed out")
    if out.returncode != 0 and not out.stdout.strip():
        fail(f"assetfinder failed: {out.stderr.strip()[:300]}")
    return sorted({normalize_host(h) for h in out.stdout.splitlines() if h.strip()})


def classify_scope(host: str, scope: list[str], exclusions: list[str] | None = None) -> str:
    """IN_SCOPE / OUT_OF_SCOPE / NEEDS_SCOPE_REVIEW from program scope text."""
    exclusions = exclusions or []
    h = host.lower()
    for excl in exclusions:
        e = excl.strip().lower()
        if not e:
            continue
        if e.startswith("*."):
            if h == e[2:] or h.endswith("." + e[2:]):
                return "OUT_OF_SCOPE"
        elif h == e:
            return "OUT_OF_SCOPE"
    for entry in scope:
        e = entry.strip().lower()
        if not e:
            continue
        if e.startswith("*."):
            apex = e[2:]
            if h == apex or h.endswith("." + apex):
                return "IN_SCOPE"
        elif h == e:
            return "IN_SCOPE"
    return "NEEDS_SCOPE_REVIEW"


def merge_assets(
    hosts: list[str],
    source: str,
    discovery_method: str,
    related_root: str,
    scope: list[str],
    exclusions: list[str] | None = None,
    confidence: float = 0.7,
    agent: str = "recon",
    task_id: str = "",
) -> dict:
    """Merge one passive source into the canonical inventory (dedup by asset)."""
    if source not in PASSIVE_SOURCES and source not in ("manual", "browser", "js", "api-contract"):
        fail(f"unknown source '{source}'")
    inv = _inventory()
    by_asset = {a["asset"]: a for a in inv.get("assets", [])}
    now = now_iso()
    added, refreshed = 0, 0
    for raw_host in hosts:
        host = normalize_host(raw_host)
        if not host:
            continue
        if host in by_asset:
            rec = by_asset[host]
            if source not in rec.get("sources", [rec.get("source")]):
                rec.setdefault("sources", []).append(source)
            rec["last_seen"] = now
            refreshed += 1
        else:
            by_asset[host] = {
                "asset": host,
                "asset_type": "subdomain",
                "source": source,
                "sources": [source],
                "discovery_method": discovery_method,
                "first_seen": now,
                "last_seen": now,
                "scope_status": classify_scope(host, scope, exclusions),
                "confidence": confidence,
                "related_root": related_root,
                "provenance": {
                    "source_agent": agent,
                    "source_phase": "P00-recon",
                    "source_tool": source,
                    "task_id": task_id,
                    "timestamp": now,
                },
            }
            added += 1
    inv["assets"] = sorted(by_asset.values(), key=lambda a: a["asset"])
    _save(inv)
    return {"added": added, "refreshed": refreshed, "total": len(inv["assets"])}


def set_scope(asset: str, status: str, reviewer: str = "manager", reason: str = "") -> dict:
    if status not in SCOPE_STATUSES:
        fail(f"invalid scope_status '{status}', expected one of {SCOPE_STATUSES}")
    inv = _inventory()
    for rec in inv.get("assets", []):
        if rec["asset"] == normalize_host(asset):
            rec["scope_status"] = status
            rec["provenance"]["scope_reviewer"] = reviewer
            rec["provenance"]["scope_reason"] = reason
            rec["provenance"]["scope_reviewed_at"] = now_iso()
            _save(inv)
            return rec
    fail(f"asset '{asset}' not in inventory")


def in_scope_hosts() -> list[str]:
    return [a["asset"] for a in _inventory().get("assets", []) if a.get("scope_status") == "IN_SCOPE"]


def needs_review() -> list[dict]:
    return [a for a in _inventory().get("assets", []) if a.get("scope_status") == "NEEDS_SCOPE_REVIEW"]


def stats() -> dict:
    assets = _inventory().get("assets", [])
    by_status: dict[str, int] = {}
    by_source: dict[str, int] = {}
    for a in assets:
        by_status[a.get("scope_status", "?")] = by_status.get(a.get("scope_status", "?"), 0) + 1
        for s in a.get("sources", [a.get("source", "?")]):
            by_source[s] = by_source.get(s, 0) + 1
    return {"total": len(assets), "by_scope_status": by_status, "by_source": by_source}
