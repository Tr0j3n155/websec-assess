from __future__ import annotations

from common import WS, fail, read_json

REQUIRED_KEYS = [
    "assessment_id",
    "target",
    "scope",
    "hosts",
    "endpoints",
    "api",
    "auth",
    "authorization",
    "features",
    "js_assets",
    "attack_surfaces",
    "source",
]


def load_surface() -> dict | None:
    path = WS / "attack-surface.json"
    if not path.exists():
        return None
    return read_json(path)


def validate_surface(surface: dict) -> list[str]:
    errors = []
    for key in REQUIRED_KEYS:
        if key not in surface:
            errors.append(f"attack-surface.json missing key '{key}'")
    if surface.get("endpoints") is not None and not isinstance(surface["endpoints"], list):
        errors.append("attack-surface.json 'endpoints' must be a list")
    if surface.get("hosts") is not None and not isinstance(surface["hosts"], list):
        errors.append("attack-surface.json 'hosts' must be a list")
    return errors


def selected_agents(surface: dict) -> list[str]:
    selected = ["recon", "target-intel"]
    api = surface.get("api", {}) or {}
    auth = surface.get("auth", {}) or {}
    authorization = surface.get("authorization", {}) or {}
    features = surface.get("features", {}) or {}
    js = surface.get("js_assets", []) or []
    routes = api.get("routes", []) or []
    graphql = api.get("graphql", []) or []
    websockets = api.get("websockets", []) or []
    roles = authorization.get("roles", []) or []
    oauth = [s for s in (auth.get("sso", []) or []) if "oauth" in str(s).lower() or "oidc" in str(s).lower()]
    sensitive_flows = [
        features.get("password_reset"),
        features.get("email_change"),
        features.get("recovery"),
        features.get("invitations"),
        features.get("membership"),
        features.get("billing"),
        features.get("subscriptions"),
        features.get("orders"),
        features.get("approvals"),
    ]
    if routes or graphql or websockets:
        selected.append("api")
    # Authentication lifecycle: login/registration/recovery/MFA/session/token/SSO signals route to the auth agent.
    auth_signals = [
        auth.get("login"), auth.get("sso"), auth.get("scheme"),
        features.get("registration"), features.get("login"),
        features.get("password_reset"), features.get("email_change"),
        features.get("email_verification"), features.get("recovery"),
        features.get("mfa"), features.get("session"),
        features.get("oauth"), features.get("sso"),
        features.get("account_linking"), features.get("magic_link"),
    ]
    if any(auth_signals) or oauth:
        selected.append("auth")
    if len(roles) > 1 or oauth or any(sensitive_flows):
        selected.append("authz")
    if any(
        f
        for f in [
            features.get("registration"),
            features.get("login"),
            features.get("recovery"),
            features.get("email_verification"),
            features.get("invitations"),
            features.get("membership"),
            features.get("role_changes"),
            features.get("billing"),
            features.get("subscriptions"),
            features.get("orders"),
            features.get("approvals"),
            features.get("resource_lifecycle"),
        ]
    ):
        selected.append("business-logic")
    if js:
        selected.append("client-side")
    # Serial browser discovery owns authenticated navigation, hidden
    # functionality, role-specific UI and UI-triggered API capture. Route it
    # whenever there is an interactive surface (JS app or auth flows) so the
    # walker feeds the Operation Registry before specialists fan out.
    if js or any(auth_signals):
        selected.append("browser-walker")
    web_signals = any(
        e.get("auth") in ("permitted_anon", None) or e.get("params")
        for e in (surface.get("endpoints", []) or [])
    )
    if web_signals or features.get("file_upload"):
        selected.append("web")
    if not selected[-1:]:
        return selected
    # recon stays selected only when it is the sole signal; target-intel always stays (it builds the model).
    if len(selected) > 1:
        return [s for s in selected if s != "recon"]
    return selected


def summarize(surface: dict) -> str:
    lines = []
    lines.append(f"target: {surface.get('target')}")
    hosts = surface.get("hosts", []) or []
    endpoints = surface.get("endpoints", []) or []
    api = surface.get("api", {}) or {}
    lines.append(f"hosts: {len(hosts)}  endpoints: {len(endpoints)}")
    lines.append(f"routes: {len(api.get('routes', []) or [])}  graphql: {len(api.get('graphql', []) or [])}  ws: {len(api.get('websockets', []) or [])}")
    lines.append(f"recon caido_available: {surface.get('source', {}).get('caido_available')}  records: {surface.get('source', {}).get('traffic_records')}")
    return "\n".join(lines)


def surface_stats(surface: dict) -> dict:
    api = surface.get("api", {}) or {}
    auth = surface.get("auth", {}) or {}
    authorization = surface.get("authorization", {}) or {}
    features = surface.get("features", {}) or {}
    return {
        "hosts": len(surface.get("hosts", []) or []),
        "endpoints": len(surface.get("endpoints", []) or []),
        "routes": len(api.get("routes", []) or []),
        "graphql": api.get("graphql", []) or [],
        "websockets": api.get("websockets", []) or [],
        "roles": authorization.get("roles", []) or [],
        "sso": auth.get("sso", []) or [],
        "features": {k: v for k, v in features.items() if v},
        "js_assets": len(surface.get("js_assets", []) or []),
        "attack_surfaces": len(surface.get("attack_surfaces", []) or []),
    }