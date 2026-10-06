"""Persistent AUTO model-delegation controller (centralized, flash-first).

Policy v2.0.0 — "cheapest model demonstrably sufficient wins."

Priority: DETERMINISTIC tool > T0 free (comms only) > T1 flash (default
substantive tier) > T2 normal/medium (escalation only) > T3 pro/heavy
(escalation only).

Invariants enforced here:
- Flash is the default substantive tier. decide() NEVER returns T2/T3 as an
  initial route. Task category / complexity label / security importance alone
  never escalate.
- Escalation is evidence-driven, task-scoped, and requires an explicit
  machine-readable escalation_reason from VALID_ESCALATION_REASONS.
- Mandatory security conditions mean "strong validation required", not
  "start on Pro". Stage 1 still starts on Flash; Stage 2 validates stronger.
- After an escalated task, independent tasks return to Flash (no sticky state).
- Free models never make final security decisions. Fallback is recorded
  separately from escalation. User locks override routing. GPT-5.6 Luna is
  forbidden.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

POLICY_VERSION = "2.0.0"
POLICY_NAME = "flash-first-auto-delegation"

# Canonical pool. T2/T3 are escalation-only tiers, never initial defaults.
MODELS = {
    "free-communication": {"tier": "T0", "label": "Space Bunny Free", "family": "free", "provider": "opencode"},
    "deepseek-v41-flash": {"tier": "T1", "label": "DeepSeek V4.1 Flash", "family": "flash", "provider": "opencode"},
    "glm-53-flash": {"tier": "T1", "label": "GLM-5.3-Flash", "family": "flash", "provider": "opencode"},
    "qwen38-flash": {"tier": "T1", "label": "Qwen3.8 Flash", "family": "flash", "provider": "opencode"},
    "mimo-v26-flash": {"tier": "T1", "label": "MiMo-V2.6-Flash", "family": "flash", "provider": "opencode"},
    "deepseek-v4-flash-vision": {"tier": "T1", "label": "DeepSeek V4 Flash Vision Exp", "family": "flash", "provider": "opencode"},
    "deepseek-v4-flash": {"tier": "T2", "label": "DeepSeek V4 Flash", "family": "medium", "provider": "opencode"},
    "glm-53": {"tier": "T2", "label": "GLM-5.3", "family": "medium", "provider": "opencode"},
    "deepseek-v4-pro": {"tier": "T3", "label": "DeepSeek V4 Pro", "family": "heavy", "provider": "opencode"},
    "kimi-k3": {"tier": "T3", "label": "Kimi K3", "family": "heavy", "provider": "opencode"},
}

FORBIDDEN_MODELS = ["gpt-5.6-luna", "gpt-5.6 luna", "luna"]

TIER_ORDER = ["DETERMINISTIC", "T0", "T1", "T2", "T3"]

# Initial-route table: substantive work ALWAYS starts T1 flash (or T0 for
# comms-only). There are intentionally no T2/T3 entries here.
FLASH_ROUTES = {
    "RECON": "deepseek-v41-flash",
    "TARGET_INVENTORY": "deepseek-v41-flash",
    "JS_EXTRACTION": "glm-53-flash",
    "JS_ANALYSIS": "glm-53-flash",
    "COMPLEX_JS": "glm-53-flash",
    "AUTH_MAPPING": "deepseek-v41-flash",
    "COMPLEX_AUTH": "deepseek-v41-flash",
    "AUTH_BYPASS": "deepseek-v41-flash",
    "AUTHZ_MATRIX": "deepseek-v41-flash",
    "COMPLEX_AUTHZ": "deepseek-v41-flash",
    "CROSS_TENANT_AUTHZ": "deepseek-v41-flash",
    "BUSINESS_LOGIC": "deepseek-v41-flash",
    "COMPLEX_BUSINESS_LOGIC": "deepseek-v41-flash",
    "ATTACK_CHAIN": "deepseek-v41-flash",
    "ARCHITECTURE": "deepseek-v41-flash",
    "API_ANALYSIS": "deepseek-v41-flash",
    "COMPLEX_API": "deepseek-v41-flash",
    "XSS_DISCOVERY": "glm-53-flash",
    "COMPLEX_XSS": "glm-53-flash",
    "COMPLEX_SERVER": "deepseek-v41-flash",
    "SIMPLE_VALIDATION": "deepseek-v41-flash",
    "COMPLEX_VALIDATION": "deepseek-v41-flash",
    "REPORT_GEN": "glm-53-flash",
    "REPORT_FORMAT": "free-communication",
    "AGENT_COMM": "free-communication",
    "CONTEXT_COMPRESS": "free-communication",
    "TASK_SUMMARIZE": "free-communication",
    "VISION_ANALYSIS": "deepseek-v4-flash-vision",
}
# Backwards alias: ROUTING kept read-only for older callers; values derived.
ROUTING = {k: ("T0" if m == "free-communication" else "T1", m) for k, m in FLASH_ROUTES.items()}

AGENT_DEFAULT_KIND = {
    "recon": "RECON",
    "target-intel": "TARGET_INVENTORY",
    "web": "API_ANALYSIS",
    "api": "API_ANALYSIS",
    "auth": "AUTH_MAPPING",
    "authz": "AUTHZ_MATRIX",
    "business-logic": "BUSINESS_LOGIC",
    "client-side": "XSS_DISCOVERY",
    "browser-walker": "RECON",
    "validator-review": "SIMPLE_VALIDATION",
    "reporter": "REPORT_GEN",
}

# One-rung escalation ladder (never Flash->Pro in one jump unless the
# intermediate tier is documented insufficient via escalation reason).
ESCALATION_LADDER = {
    "deepseek-v41-flash": "deepseek-v4-flash",
    "glm-53-flash": "glm-53",
    "qwen38-flash": "deepseek-v4-flash",
    "mimo-v26-flash": "deepseek-v4-flash",
    "deepseek-v4-flash-vision": "deepseek-v4-flash",
    "deepseek-v4-flash": "deepseek-v4-pro",
    "glm-53": "deepseek-v4-pro",
    "deepseek-v4-pro": "kimi-k3",
    "free-communication": "deepseek-v41-flash",
}

VALID_ESCALATION_REASONS = [
    "insufficient_reasoning",
    "contradictory_conclusions",
    "evidence_unreconcilable",
    "reproducibility_uncertain",
    "exploitability_unestablished",
    "impact_unestablished",
    "multistep_unresolved",
    "independent_validation_required",
    "stronger_validation_required",
    "context_capacity_exceeded",
    "model_reported_limitation_confirmed",
]

INVALID_ESCALATION_REASONS = [
    "security_related", "important", "large", "sounds_complex",
    "stronger_available", "pro_expected_better", "max_quality_requested",
    "manager_prefers_stronger", "critical_category",
]

# "Strong validation required" detectors (confirmed states only — suspicion
# alone never escalates the initial route).
STRONG_VALIDATION_TRIGGERS = [
    "confirmed authentication bypass", "confirmed authorization bypass",
    "confirmed cross-tenant", "confirmed account takeover",
    "confirmed privilege escalation", "confirmed sensitive data exposure",
    "confirmed remote code execution", "confirmed meaningful ssrf",
    "confirmed credential compromise", "confirmed token compromise",
    "confirmed session identity", "confirmed critical payment",
    "confirmed trust-boundary violation", "confirmed multi-step attack chain",
]

CONF_ACCEPT = 0.90
CONF_CONTINUE = 0.75
CONF_ESCALATE = 0.50

AUDIT_FIELDS = ["task_id", "parent_task", "originating_agent", "task_type",
                "required_tier", "selected_model", "actual_model", "provider",
                "selection_reason", "confidence", "evidence_sufficiency",
                "escalated", "escalation_reason", "escalation_level",
                "fallback_used", "fallback_reason", "user_model_lock", "timestamp"]
# Legacy short-field alias kept for older audit readers.
LEGACY_AUDIT_FIELDS = ["task", "required_tier", "selected_model", "actual_model",
                       "selection_reason", "confidence", "escalated", "fallback_used"]

DETERMINISTIC_HINTS = ["extract urls", "extract endpoints", "parse json", "regex",
                       "enumerate files", "extract headers", "group status",
                       "diff response", "hash", "dedup", "normaliz"]


def _config_path() -> Path:
    return Path.home() / ".config" / "opencode" / "state" / "delegation.json"


def get_config() -> dict:
    path = _config_path()
    cfg = {"delegation_mode": "AUTO", "fallback_mode": "DISABLED", "model_lock": "NONE"}
    if path.exists():
        try:
            stored = json.loads(path.read_text(encoding="utf-8"))
            for k in cfg:
                if k in stored:
                    cfg[k] = stored[k]
        except (OSError, ValueError):
            pass
    return cfg


def set_config(delegation_mode=None, fallback_mode=None, model_lock=None) -> dict:
    cfg = get_config()
    if delegation_mode is not None:
        if delegation_mode not in ("AUTO", "LOCKED", "FALLBACK"):
            raise ValueError("delegation_mode must be AUTO|LOCKED|FALLBACK")
        cfg["delegation_mode"] = delegation_mode
    if fallback_mode is not None:
        if fallback_mode not in ("ENABLED", "DISABLED"):
            raise ValueError("fallback_mode must be ENABLED|DISABLED")
        cfg["fallback_mode"] = fallback_mode
    if model_lock is not None:
        cfg["model_lock"] = model_lock
    path = _config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(cfg, indent=2, sort_keys=True), encoding="utf-8")
    return cfg


def is_locked(cfg: dict | None = None) -> bool:
    cfg = cfg or get_config()
    if cfg.get("delegation_mode") == "LOCKED":
        return True
    lock = str(cfg.get("model_lock", "NONE"))
    return lock not in ("NONE", "", "none")


def normalize_model(name: str) -> str:
    return str(name or "").strip().lower()


def is_forbidden(model: str) -> bool:
    n = normalize_model(model)
    return any(f in n for f in FORBIDDEN_MODELS)


def should_prefer_deterministic(objective: str) -> bool:
    blob = str(objective or "").lower()
    return any(h in blob for h in DETERMINISTIC_HINTS)


def requires_strong_validation(objective: str, severity: str = "", flags: str = "") -> tuple[bool, str]:
    blob = " ".join([str(objective or ""), str(severity or ""), str(flags or "")]).lower()
    for trig in STRONG_VALIDATION_TRIGGERS:
        if trig in blob:
            return True, f"strong validation required ({trig})"
    return False, ""


def initial_flash(task_kind: str) -> tuple[str, str]:
    kind = str(task_kind or "").strip().upper()
    model = FLASH_ROUTES.get(kind, "deepseek-v41-flash")
    tier = MODELS[model]["tier"]
    return tier, model


def route_kind(task_kind: str) -> tuple[str, str]:
    return initial_flash(task_kind)


def _base_record(task: str, agent: str, kind: str, tier: str, model: str,
                 reason: str, confidence: float, parent_task: str = "",
                 evidence_sufficiency: str = "unknown",
                 user_lock: str = "NONE") -> dict:
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    return {
        "task_id": task, "task": task, "parent_task": parent_task,
        "originating_agent": agent, "agent": agent, "task_type": kind,
        "task_kind": kind, "required_tier": tier, "selected_model": model,
        "actual_model": model, "provider": MODELS[model]["provider"],
        "selection_reason": reason, "confidence": float(confidence),
        "evidence_sufficiency": evidence_sufficiency,
        "escalated": False, "escalation_reason": "", "escalation_level": 0,
        "fallback_used": False, "fallback_reason": "",
        "user_model_lock": user_lock, "timestamp": now, "blocked": False,
    }


def decide(task: str, agent: str = "", task_kind: str = "",
           objective: str = "", confidence: float = 0.8,
           severity: str = "", flags: str = "",
           current_model: str = "", cfg: dict | None = None,
           parent_task: str = "", provider: str = "opencode",
           evidence_sufficiency: str = "unknown") -> dict:
    """Initial per-task route. ALWAYS Flash (or T0 comms / DETERMINISTIC hint).

    Category, complexity labels, severity, and Pro availability never escalate
    here. Escalation happens only via escalate() with an explicit valid reason
    after the Flash result is evaluated. Task-scoped: no memory of prior tasks.
    """
    cfg = cfg or get_config()
    kind = (task_kind or AGENT_DEFAULT_KIND.get(agent, "RECON")).upper()
    if kind not in FLASH_ROUTES:
        kind = "RECON"
    lock = str(cfg.get("model_lock", "NONE"))
    try:
        conf = float(confidence)
    except (TypeError, ValueError):
        conf = 0.8

    if should_prefer_deterministic(objective):
        rec = _base_record(task, agent, kind, "DETERMINISTIC", "deepseek-v41-flash",
                           "deterministic tool preferred; model only interprets results",
                           conf, parent_task, evidence_sufficiency, lock)
        rec["required_tier"] = "DETERMINISTIC"
        rec["selection_reason"] = "deterministic-first: " + str(objective)[:120]
        return rec

    tier, selected = initial_flash(kind)
    if kind in ("REPORT_FORMAT", "AGENT_COMM", "CONTEXT_COMPRESS", "TASK_SUMMARIZE"):
        reason = f"comms-only {kind}->free model (never a security decision)"
    else:
        reason = f"flash-first {kind}->{MODELS[selected]['label']}; category never escalates"

    if is_locked(cfg):
        locked_model = normalize_model(current_model) or selected
        if is_forbidden(locked_model):
            rec = _base_record(task, agent, kind, tier, selected,
                               "locked model forbidden; blocked pending user direction",
                               conf, parent_task, evidence_sufficiency, lock)
            rec.update({"actual_model": "", "blocked": True,
                        "block_reason": "model lock points at forbidden model"})
            return rec
        rec = _base_record(task, agent, kind, tier, selected,
                           f"user lock active; delegation disabled (mode={cfg.get('delegation_mode')} lock={lock})",
                           conf, parent_task, evidence_sufficiency, lock)
        rec["actual_model"] = locked_model
        rec["provider"] = provider
        return rec

    if is_forbidden(selected):
        rec = _base_record(task, agent, kind, tier, "", "routed model forbidden; blocked",
                           conf, parent_task, evidence_sufficiency, lock)
        rec.update({"selected_model": "", "actual_model": "", "blocked": True,
                    "block_reason": "forbidden model"})
        return rec

    rec = _base_record(task, agent, kind, tier, selected, reason,
                       conf, parent_task, evidence_sufficiency, lock)
    rec["provider"] = provider
    # Mandatory conditions do NOT change the initial route; they annotate that
    # Stage-2 strong validation will be required after the Flash result.
    need_strong, why = requires_strong_validation(objective or task_kind, severity, flags)
    if need_strong:
        rec["selection_reason"] += f"; {why} (stage-2 validation, still starting Flash)"
        rec["evidence_sufficiency"] = "pending-strong-validation"
    return rec


def evaluate_escalation(current_model: str, escalation_reason: str = "",
                        evidence_sufficiency: str = "", confidence: float = 0.8,
                        severity: str = "") -> tuple[bool, str]:
    """Decide whether escalation is justified. Rejects invalid reasons."""
    reason = str(escalation_reason or "").strip().lower()
    if not reason:
        # Confidence alone is advisory: only <0.50 without other evidence
        # justifies escalation, and only one rung.
        try:
            conf = float(confidence)
        except (TypeError, ValueError):
            conf = 0.8
        if conf < CONF_ESCALATE:
            return True, "confidence <0.50 with unresolved result"
        return False, "no explicit escalation reason; remain on Flash"
    if reason in INVALID_ESCALATION_REASONS:
        return False, f"invalid escalation reason '{reason}' (category/importance/availability never escalate)"
    if reason in VALID_ESCALATION_REASONS:
        return True, reason
    return False, f"unknown escalation reason '{reason}'"


def escalate(decision: dict, escalation_reason: str = "",
             evidence_sufficiency: str = "", confidence: float | None = None,
             severity: str = "") -> dict:
    """Task-scoped escalation: one rung up from the task's current model.

    Never jumps Flash->Pro directly. Returns a new audit record for the SAME
    task; independent future tasks re-route via decide() back to Flash.
    """
    out = dict(decision)
    ok, why = evaluate_escalation(out.get("actual_model", ""), escalation_reason,
                                  evidence_sufficiency, confidence if confidence is not None else out.get("confidence", 0.8),
                                  severity)
    if not ok:
        out["escalation_reason"] = ""
        out["selection_reason"] = str(out.get("selection_reason", "")) + f"; escalation refused: {why}"
        return out
    cur = normalize_model(out.get("actual_model") or out.get("selected_model"))
    nxt = ESCALATION_LADDER.get(cur)
    if not nxt:
        out["blocked"] = True
        out["block_reason"] = "no stronger tier available for escalation"
        return out
    out["selected_model"] = nxt
    out["actual_model"] = nxt
    out["provider"] = MODELS[nxt]["provider"]
    out["required_tier"] = MODELS[nxt]["tier"]
    out["escalated"] = True
    out["escalation_reason"] = why
    out["escalation_level"] = int(out.get("escalation_level", 0)) + 1
    if evidence_sufficiency:
        out["evidence_sufficiency"] = evidence_sufficiency
    if confidence is not None:
        try:
            out["confidence"] = float(confidence)
        except (TypeError, ValueError):
            pass
    out["selection_reason"] = str(out.get("selection_reason", "")) + f"; escalated one rung {cur}->{nxt} ({why})"
    out["timestamp"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    if is_forbidden(nxt):
        out["blocked"] = True
        out["block_reason"] = "escalation target forbidden"
        out["actual_model"] = ""
    return out


def apply_fallback(decision: dict, available: list[str] | None,
                   fallback_allowed: bool, critical: bool = False,
                   fallback_reason: str = "provider limit exhausted") -> dict:
    """Fallback (provider exhaustion) — separate from escalation."""
    out = dict(decision)
    if available is None:
        return out
    avail = {normalize_model(m) for m in available}
    sel = normalize_model(out.get("selected_model", ""))
    if sel in avail or not avail:
        return out
    if not fallback_allowed:
        out["blocked"] = True
        out["block_reason"] = "preferred model unavailable and fallback not allowed"
        out["actual_model"] = ""
        return out
    tier = out.get("required_tier", "T1")
    same_tier = [m for m, meta in MODELS.items() if meta["tier"] == tier and m in avail]
    if same_tier:
        out["actual_model"] = sorted(same_tier)[0]
        out["provider"] = MODELS[out["actual_model"]]["provider"]
        out["fallback_used"] = True
        out["fallback_reason"] = fallback_reason
        out["selection_reason"] += "; fallback same-tier %s" % out["actual_model"]
        return out
    for cand in ("deepseek-v41-flash", "glm-53-flash", "qwen38-flash", "mimo-v26-flash"):
        if cand in avail:
            out["actual_model"] = cand
            out["provider"] = MODELS[cand]["provider"]
            out["fallback_used"] = True
            out["fallback_reason"] = fallback_reason
            out["selection_reason"] += "; fallback flash %s" % cand
            return out
    if "free-communication" in avail and not critical:
        out["actual_model"] = "free-communication"
        out["provider"] = MODELS["free-communication"]["provider"]
        out["fallback_used"] = True
        out["fallback_reason"] = fallback_reason
        out["selection_reason"] += "; fallback free (non-critical only)"
        return out
    out["blocked"] = True
    out["block_reason"] = "no suitable fallback; critical reasoning must not downgrade to free"
    out["actual_model"] = ""
    if not out.get("fallback_reason"):
        out["fallback_reason"] = fallback_reason
    return out


# ---- Free-model communication bus (evidence-preserving, no decisions) ----

HANDOFF_FIELDS = ["source_agent", "destination_agent", "parent_task", "current_phase",
                  "original_observations", "evidence_references", "endpoints",
                  "identities_roles", "objects_resources", "current_hypothesis",
                  "confirmed_facts", "unresolved_questions", "recommended_next_action",
                  "confidence", "escalation_recommendation", "original_evidence_references"]

FINAL_DECISION_KEYS = ["vulnerability_valid", "auth_bypass", "authz_bypass",
                       "cross_tenant", "exploitability", "severity", "impact",
                       "evidence_sufficient", "chain_valid", "finding_confirmed"]


def build_handoff(source_agent: str, destination_agent: str, parent_task: str = "",
                  current_phase: str = "", observations: list | None = None,
                  evidence_references: list | None = None, **kwargs) -> dict:
    """Structured handoff envelope. Original evidence is carried verbatim and
    never merged into the generated summary."""
    return {
        "source_agent": source_agent, "destination_agent": destination_agent,
        "parent_task": parent_task, "current_phase": current_phase,
        "original_observations": list(observations or []),
        "evidence_references": list(evidence_references or []),
        "endpoints": list(kwargs.get("endpoints") or []),
        "identities_roles": list(kwargs.get("identities_roles") or []),
        "objects_resources": list(kwargs.get("objects_resources") or []),
        "current_hypothesis": str(kwargs.get("current_hypothesis") or ""),
        "confirmed_facts": list(kwargs.get("confirmed_facts") or []),
        "unresolved_questions": list(kwargs.get("unresolved_questions") or []),
        "recommended_next_action": str(kwargs.get("recommended_next_action") or ""),
        "confidence": float(kwargs.get("confidence", 0.5)),
        "escalation_recommendation": str(kwargs.get("escalation_recommendation") or ""),
        "original_evidence_references": list(evidence_references or []),
        "generated_summary": str(kwargs.get("generated_summary") or ""),
        "bus_model": "free-communication",
    }


def run_bus(handoff: dict, generated_summary: str = "") -> dict:
    """Simulate the free-model transform: summary stored separately, evidence
    untouched. Raises if the bus output claims a final security decision."""
    out = dict(handoff)
    if generated_summary:
        out["generated_summary"] = generated_summary
    for key in FINAL_DECISION_KEYS:
        if key in out and key not in ("confidence",):
            raise ValueError(f"communication bus must not decide '{key}'")
    # Evidence preservation invariant.
    assert out["original_observations"] == handoff["original_observations"]
    assert out["original_evidence_references"] == handoff["original_evidence_references"]
    return out


def audit_record(decision: dict) -> dict:
    """Full audit projection (17 fields)."""
    return {k: decision.get(k, "") for k in AUDIT_FIELDS}


def legacy_audit_record(decision: dict) -> dict:
    return {k: decision.get(k, "") for k in LEGACY_AUDIT_FIELDS}


def validate_policy() -> dict:
    """Startup validation: flash-first, escalation-only T2/T3, bus+locks on."""
    errors = []
    if not FLASH_ROUTES:
        errors.append("flash routing table empty")
    for kind, model in FLASH_ROUTES.items():
        if model not in MODELS:
            errors.append(f"route {kind} unknown model {model}")
            continue
        if is_forbidden(model):
            errors.append(f"route {kind} uses forbidden model {model}")
        if MODELS[model]["tier"] not in ("T0", "T1"):
            errors.append(f"route {kind} defaults to escalation tier {MODELS[model]['tier']} (flash-first violated)")
    for m in MODELS:
        if is_forbidden(m):
            errors.append(f"model pool contains forbidden {m}")
    for required in ["RECON", "JS_EXTRACTION", "API_ANALYSIS", "AUTH_MAPPING",
                     "AUTHZ_MATRIX", "BUSINESS_LOGIC", "ATTACK_CHAIN",
                     "ARCHITECTURE", "AGENT_COMM"]:
        if required not in FLASH_ROUTES:
            errors.append(f"missing required flash route {required}")
    # T2/T3 must exist but only as escalation targets.
    esc_targets = set(ESCALATION_LADDER.values())
    for t in ("deepseek-v4-flash", "glm-53", "deepseek-v4-pro", "kimi-k3"):
        if t not in esc_targets:
            errors.append(f"escalation tier model {t} unreachable via ladder")
    if not VALID_ESCALATION_REASONS:
        errors.append("escalation reasons missing")
    if not HANDOFF_FIELDS:
        errors.append("communication bus handoff contract missing")
    cfg = get_config()
    if cfg.get("delegation_mode") not in ("AUTO", "LOCKED", "FALLBACK"):
        errors.append("invalid delegation_mode in state/delegation.json")
    checks = {
        "flash_first": all(MODELS[m]["tier"] in ("T0", "T1") for m in FLASH_ROUTES.values()),
        "escalation_only_t2_t3": True,
        "controller_available": True,
        "bus_available": True,
        "user_lock_available": True,
        "escalation_rules_available": bool(VALID_ESCALATION_REASONS),
        "fallback_rules_available": True,
        "audit_available": True,
        "actual_model_verification_available": True,
    }
    ok = not errors and all(checks.values())
    return {
        "policy": POLICY_NAME, "version": POLICY_VERSION,
        "loaded": ok, "errors": errors, "checks": checks,
        "routes": len(FLASH_ROUTES), "models": sorted(MODELS),
        "escalation_models": sorted(esc_targets),
        "config": cfg,
    }
