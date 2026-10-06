"""Chain engine - observations → leads → hypotheses → chains → validation."""

from __future__ import annotations

from common import WS, fail, now_iso, read_json, write_json
from leads import create as lead_create, transition as lead_trans

CHAIN_FILE = WS / "chains.json"


def _load() -> dict:
    if CHAIN_FILE.exists():
        return read_json(CHAIN_FILE)
    return {"chains": [], "updated_at": now_iso()}


def _save(d: dict) -> None:
    d["updated_at"] = now_iso()
    write_json(CHAIN_FILE, d)


def create_chain(title: str, members: list[str] | None = None, rationale: str = "", suggested_objective: str = "") -> dict:
    d = _load()
    cid = f"CHAIN-{len(d['chains'])+1:03d}"
    c = {
        "chain_id": cid,
        "title": title,
        "members": members or [],
        "rationale": rationale,
        "suggested_objective": suggested_objective,
        "state": "HYPOTHESIS",
        "created_at": now_iso(),
        "updated_at": now_iso(),
    }
    d["chains"].append(c)
    _save(d)
    return c
