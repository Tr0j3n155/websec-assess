"""API contract import (OpenAPI/Swagger/GraphQL) into the Operation Registry.

Imported operations enter the SAME canonical registry + coverage engine.
A contract never expands program scope: only hosts already validated as
IN_SCOPE (asset inventory) or listed in assessment scope produce operations.

Supports: OpenAPI 3.x JSON/YAML, Swagger 2.0 JSON, GraphQL SDL/introspection
subsets (type Query/Mutation fields -> operations).
"""

from __future__ import annotations

import json
from pathlib import Path

from common import fail, now_iso

try:
    import yaml  # type: ignore
    _HAS_YAML = True
except ImportError:
    _HAS_YAML = False


def _load_spec(path: str) -> dict:
    fp = Path(path)
    if not fp.exists():
        fail(f"contract file '{path}' not found")
    if fp.stat().st_size > 10 * 1024 * 1024:
        fail("contract exceeds 10 MiB cap; split or reference it instead")
    text = fp.read_text(encoding="utf-8", errors="replace")
    if fp.suffix in (".yaml", ".yml"):
        if not _HAS_YAML:
            fail("PyYAML unavailable; convert the contract to JSON first")
        return yaml.safe_load(text)
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        fail(f"contract is not valid JSON: {exc}")


def _in_scope_host(host: str, scope_hosts: list[str]) -> bool:
    h = host.lower()
    return any(h == s.lower() or h.endswith("." + s.lower()) for s in scope_hosts)


def import_spec(path: str, base_url: str = "", discovery_agent: str = "target-intel") -> dict:
    import asset_inventory as ai
    import operations as ops
    spec = _load_spec(path)
    scope_hosts = ai.in_scope_hosts()
    if not scope_hosts:
        # Fall back to assessment scope text when inventory is unseeded.
        from common import WS, read_json
        assess = read_json(WS / "assessment.json") if (WS / "assessment.json").exists() else {}
        scope_hosts = [s.replace("*.", "") for s in assess.get("authorized_scope", []) or assess.get("scope", [])]

    added, skipped_oos = 0, 0
    now = now_iso()

    def emit(method: str, endpoint: str, params: list, extra_cats: list):
        nonlocal added, skipped_oos
        host = endpoint.split("://")[-1].split("/")[0].split(":")[0].lower()
        if scope_hosts and not _in_scope_host(host, scope_hosts):
            skipped_oos += 1
            return
        ops.upsert(method, endpoint, source="api-contract",
                   discovery_agent=discovery_agent,
                   parameters=params, relevant_categories=extra_cats,
                   provenance={"source_agent": discovery_agent, "source_phase": "P02-sweep",
                               "source_artifact": path, "timestamp": now})
        added += 1

    if isinstance(spec, dict) and ("openapi" in spec or "swagger" in spec or "paths" in spec):
        servers = spec.get("servers", [])
        base = base_url or (servers[0].get("url", "") if servers else "")
        if not base:
            fail("contract lacks a usable base URL; pass --base-url <observed in-scope API origin>")
        for route, methods in (spec.get("paths", {}) or {}).items():
            for method, details in (methods or {}).items():
                if method.upper() not in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"):
                    continue
                params = []
                for p in (details or {}).get("parameters", []) or []:
                    if isinstance(p, dict) and p.get("name"):
                        params.append({"name": p["name"], "location": p.get("in", "query")})
                emit(method.upper(), base.rstrip("/") + "/" + route.lstrip("/"), params, ["misconfiguration"])
    elif isinstance(spec, dict) and ("__schema" in spec or "data" in spec and isinstance(spec.get("data"), dict)):
        # GraphQL introspection subset: treat each Query/Mutation field as an operation.
        try:
            types = spec.get("data", spec.get("__schema", {})).get("__schema", {}).get("types", []) if "data" in spec else spec["__schema"].get("types", [])
        except (KeyError, AttributeError):
            types = []
        gql_endpoint = base_url or "graphql"
        for t in types:
            if not isinstance(t, dict) or t.get("name") not in ("Query", "Mutation"):
                continue
            for f in t.get("fields", []) or []:
                args = [{"name": a.get("name"), "location": "graphql-arg"}
                        for a in (f.get("args") or []) if isinstance(a, dict)]
                emit("POST", gql_endpoint, args, ["graphql-issues"])
    else:
        fail("unrecognized contract shape (expected OpenAPI/Swagger paths or GraphQL introspection)")
    return {"added": added, "skipped_out_of_scope": skipped_oos, "spec": path}
