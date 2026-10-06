"""Global Identity Manager - identity, accounts, sessions.

Global capability (identity definitions) with engagement-scoped state.
Default test identities as specified.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Optional

from common import WS, fail, now_iso, read_json, write_json

IDENTITIES_FILE = WS / "identities.json"
SESSIONS_FILE = WS / "sessions.json"


@dataclass
class Identity:
    identity_id: str
    role: str
    email: str
    password_ref: str = ""  # never store raw secret; reference only
    mailbox_id: str = ""
    provider: str = ""


DEFAULT_IDENTITIES = {
    "ATTACKER": Identity(
        identity_id="ATTACKER",
        role="attacker",
        email="attacker@example.com",
        password_ref="ATTACKER_PASSWORD_REF",
        mailbox_id="gmail-attacker",
        provider="gmail",
    ),
    "VICTIM": Identity(
        identity_id="VICTIM",
        role="victim",
        email="victim@example.com",
        password_ref="VICTIM_PASSWORD_REF",
        mailbox_id="gmail-victim",
        provider="gmail",
    ),
    "OBSERVER": Identity(
        identity_id="OBSERVER",
        role="observer",
        email="observer@example.com",
        password_ref="",
        mailbox_id="gmail-observer",
        provider="gmail",
    ),
}


def _load() -> dict:
    if IDENTITIES_FILE.exists():
        return read_json(IDENTITIES_FILE)
    data = {"identities": {k: asdict(v) for k, v in DEFAULT_IDENTITIES.items()}, "updated_at": now_iso()}
    write_json(IDENTITIES_FILE, data)
    return data


def _save(data: dict) -> None:
    data["updated_at"] = now_iso()
    write_json(IDENTITIES_FILE, data)


def list_identities() -> dict:
    return _load()


def get_identity(identity_id: str) -> dict | None:
    data = _load()
    return data["identities"].get(identity_id.upper())


def ensure_defaults() -> dict:
    return _load()
