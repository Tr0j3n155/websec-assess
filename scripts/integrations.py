"""External integration interfaces (ADAPTATION.md separation).

Methodology vs environment configuration: secrets are NEVER hardcoded and
never committed. Each integration exposes a clean interface whose status is
explicit: AVAILABLE | NOT_CONFIGURED | BLOCKED.

Integrations: gmail/test-mail, sms/mfa, captcha, oob (callback), proxy,
vps/poc-hosting, social-identities, platform-credentials.

Persistence: workspace/integrations.json (status only, never secrets).
Secrets live only under .private/ (gitignored) or a secret manager.
"""

from __future__ import annotations

from common import WS, fail, now_iso, read_json, write_json

INTEGRATIONS_FILE = WS / "integrations.json"

INTEGRATIONS = ["gmail", "sms-mfa", "captcha", "oob", "proxy",
                "vps-poc-hosting", "social-identities", "platform-credentials"]
STATUSES = ["AVAILABLE", "NOT_CONFIGURED", "BLOCKED"]


def _store() -> dict:
    if INTEGRATIONS_FILE.exists():
        return read_json(INTEGRATIONS_FILE)
    return {"integrations": {name: {"status": "NOT_CONFIGURED", "detail": "no configuration provided",
                                    "updated_at": now_iso()} for name in INTEGRATIONS},
            "updated_at": now_iso()}


def _save(store: dict) -> dict:
    store["updated_at"] = now_iso()
    write_json(INTEGRATIONS_FILE, store)
    return store


def set_status(name: str, status: str, detail: str = "") -> dict:
    if name not in INTEGRATIONS:
        fail(f"unknown integration '{name}', expected one of {INTEGRATIONS}")
    if status not in STATUSES:
        fail(f"unknown status '{status}', expected one of {STATUSES}")
    if any(s in detail.lower() for s in ("password", "api_key=", "apikey=", "secret=", "token=")):
        fail("refusing to store secret material in workspace state; use .private/ or a secret manager")
    store = _store()
    store["integrations"][name] = {"status": status, "detail": detail, "updated_at": now_iso()}
    _save(store)
    return store["integrations"][name]


def get(name: str) -> dict:
    if name not in INTEGRATIONS:
        fail(f"unknown integration '{name}'")
    return _store()["integrations"][name]


def status_all() -> dict:
    return _store()["integrations"]


def require(name: str) -> dict:
    """Gate helper: returns record if AVAILABLE, else fails with BLOCKED semantics
    so callers record BLOCKED coverage instead of faking success."""
    rec = get(name)
    if rec["status"] != "AVAILABLE":
        fail(f"integration '{name}' is {rec['status']}: {rec.get('detail', '')}; "
             f"record BLOCKED, do not fake success")
    return rec
