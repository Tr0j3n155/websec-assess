"""Authentication State Machine - evidence-backed transitions."""

from __future__ import annotations

from common import WS, fail, now_iso, read_json, write_json

AUTH_STATE_FILE = WS / "auth-state.json"

STATES = [
    "DISCOVERED",
    "REGISTRATION_AVAILABLE",
    "REGISTRATION_STARTED",
    "REGISTERED",
    "EMAIL_VERIFICATION_PENDING",
    "EMAIL_VERIFIED",
    "LOGIN_AVAILABLE",
    "AUTHENTICATING",
    "AUTHENTICATED",
    "SESSION_ESTABLISHED",
    "SESSION_REFRESHED",
    "PASSWORD_RESET_REQUESTED",
    "PASSWORD_RESET_EMAIL_RECEIVED",
    "PASSWORD_RESET_COMPLETED",
    "MFA_REQUIRED",
    "CAPTCHA_REQUIRED",
    "AUTH_BLOCKED",
    "SESSION_EXPIRED",
    "LOGGED_OUT",
    "IDENTITY_CONFIRMED",
]

TRANSITIONS = {
    "DISCOVERED": ["REGISTRATION_AVAILABLE", "LOGIN_AVAILABLE", "AUTH_BLOCKED"],
    "REGISTRATION_AVAILABLE": ["REGISTRATION_STARTED", "AUTH_BLOCKED"],
    "REGISTRATION_STARTED": ["REGISTERED", "AUTH_BLOCKED"],
    "REGISTERED": ["EMAIL_VERIFICATION_PENDING", "AUTHENTICATED", "AUTH_BLOCKED"],
    "EMAIL_VERIFICATION_PENDING": ["EMAIL_VERIFIED", "AUTH_BLOCKED", "SESSION_EXPIRED"],
    "EMAIL_VERIFIED": ["LOGIN_AVAILABLE", "AUTHENTICATED", "AUTH_BLOCKED"],
    "LOGIN_AVAILABLE": ["AUTHENTICATING", "AUTH_BLOCKED"],
    "AUTHENTICATING": ["AUTHENTICATED", "MFA_REQUIRED", "CAPTCHA_REQUIRED", "AUTH_BLOCKED"],
    "AUTHENTICATED": ["SESSION_ESTABLISHED", "AUTH_BLOCKED", "LOGGED_OUT"],
    "SESSION_ESTABLISHED": ["IDENTITY_CONFIRMED", "SESSION_REFRESHED", "SESSION_EXPIRED", "LOGGED_OUT"],
    "SESSION_REFRESHED": ["IDENTITY_CONFIRMED", "SESSION_EXPIRED", "LOGGED_OUT"],
    "PASSWORD_RESET_REQUESTED": ["PASSWORD_RESET_EMAIL_RECEIVED", "AUTH_BLOCKED"],
    "PASSWORD_RESET_EMAIL_RECEIVED": ["PASSWORD_RESET_COMPLETED", "AUTH_BLOCKED"],
    "PASSWORD_RESET_COMPLETED": ["LOGIN_AVAILABLE", "AUTHENTICATED"],
    "MFA_REQUIRED": ["AUTHENTICATED", "AUTH_BLOCKED"],
    "CAPTCHA_REQUIRED": ["AUTHENTICATING", "AUTH_BLOCKED"],
    "AUTH_BLOCKED": ["REGISTRATION_AVAILABLE", "LOGIN_AVAILABLE"],
    "SESSION_EXPIRED": ["AUTHENTICATING", "LOGIN_AVAILABLE"],
    "LOGGED_OUT": ["LOGIN_AVAILABLE", "AUTHENTICATING"],
    "IDENTITY_CONFIRMED": ["LOGGED_OUT", "SESSION_EXPIRED"],
}


def _load() -> dict:
    if AUTH_STATE_FILE.exists():
        return read_json(AUTH_STATE_FILE)
    return {"states": {}, "history": [], "updated_at": now_iso()}


def _save(data: dict) -> None:
    data["updated_at"] = now_iso()
    write_json(AUTH_STATE_FILE, data)


def transition(identity_id: str, to_state: str, evidence: dict | None = None, **meta) -> dict:
    if to_state not in STATES:
        fail(f"unknown auth state {to_state}")
    data = _load()
    states = data.setdefault("states", {})
    cur = states.get(identity_id, "DISCOVERED")
    allowed = TRANSITIONS.get(cur, [])
    if to_state not in allowed:
        fail(f"cannot transition {identity_id} {cur}->{to_state}")
    states[identity_id] = to_state
    ev = evidence or {}
    entry = {
        "identity_id": identity_id,
        "from": cur,
        "to": to_state,
        "evidence": ev,
        "meta": meta,
        "timestamp": now_iso(),
    }
    data.setdefault("history", []).append(entry)
    _save(data)
    return entry


def get_state(identity_id: str) -> str:
    data = _load()
    return data.get("states", {}).get(identity_id, "DISCOVERED")
