from __future__ import annotations

import json
import re
from pathlib import Path

from common import (
    CAPABILITIES_DIR,
    fail,
    read_json,
    write_json,
)

CAPABILITY_LABELS = ["before", "after", "baseline", "post_exploit"]

SECURITY_FIELDS = ["permissions", "resources", "actions", "scopes", "tokens"]


def capability_path(capability_id: str) -> Path:
    return CAPABILITIES_DIR / f"{capability_id}.json"


def next_capability_id() -> str:
    if not CAPABILITIES_DIR.exists():
        return "CAP-001"
    highest = 0
    for fp in CAPABILITIES_DIR.glob("CAP-*.json"):
        match = re.search(r"(\d+)", fp.name)
        if match:
            highest = max(highest, int(match.group(1)))
    return f"CAP-{highest + 1:03d}"


def list_capabilities() -> list[dict]:
    if not CAPABILITIES_DIR.exists():
        return []
    caps = []
    for fp in sorted(CAPABILITIES_DIR.glob("CAP-*.json")):
        caps.append(read_json(fp))
    return caps


def get_capability(capability_id: str) -> dict | None:
    path = capability_path(capability_id)
    return read_json(path) if path.exists() else None


def _parse_list(value: str, field: str) -> list:
    try:
        data = json.loads(value)
    except json.JSONDecodeError as exc:
        fail(f"{field} must be a JSON array, got: {value!r} ({exc})")
    if not isinstance(data, list):
        fail(f"{field} must be a JSON array, got: {value!r}")
    return [str(x) for x in data]


def create_capability(
    identity: str,
    role: str = "",
    labels: list[str] | None = None,
    permissions: list | None = None,
    resources: list | None = None,
    actions: list | None = None,
    tokens: list | None = None,
    scopes: list | None = None,
    source_task_id: str = "",
    source_finding_id: str = "",
) -> dict:
    capability_id = next_capability_id()
    capability = {
        "capability_id": capability_id,
        "identity": identity,
        "role": role,
        "labels": labels or [],
        "permissions": permissions or [],
        "resources": resources or [],
        "actions": actions or [],
        "tokens": tokens or [],
        "scopes": scopes or [],
        "source_task_id": source_task_id,
        "source_finding_id": source_finding_id,
        "recorded_at": "",
    }
    return upsert_capability(capability)


def upsert_capability(capability: dict) -> dict:
    capability_id = capability.get("capability_id")
    if not capability_id:
        fail("capability record requires capability_id")
    for field in SECURITY_FIELDS:
        if field not in capability:
            capability[field] = []
    capability["labels"] = capability.get("labels", []) or []
    capability["recorded_at"] = capability.get("recorded_at") or ""
    write_json(capability_path(capability_id), capability)
    return capability


def diff_capabilities(before_id: str, after_id: str) -> dict:
    before = get_capability(before_id)
    after = get_capability(after_id)
    if before is None:
        fail(f"capability {before_id} not found")
    if after is None:
        fail(f"capability {after_id} not found")
    delta = {}
    for field in SECURITY_FIELDS:
        bset = set(before.get(field, []) or [])
        aset = set(after.get(field, []) or [])
        delta[field] = {
            "added": sorted(aset - bset),
            "removed": sorted(bset - aset),
            "unchanged": sorted(aset & bset),
        }
    capability_increased = any(
        delta[field]["added"] for field in ("permissions", "resources", "actions", "scopes")
    )
    return {
        "before_id": before_id,
        "after_id": after_id,
        "identity": before.get("identity"),
        "role_before": before.get("role"),
        "role_after": after.get("role"),
        "role_changed": before.get("role") != after.get("role"),
        "delta": delta,
        "capability_increased": capability_increased,
    }