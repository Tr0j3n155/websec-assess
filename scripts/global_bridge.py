"""Global bridge - directory independence helpers."""

from __future__ import annotations

import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ASSESS = Path(os.environ.get("ASSESS_ROOT", os.getcwd())).resolve()
GLOBAL_OPENCODE = Path.home() / ".config" / "opencode"


def ensure_engagement_state() -> Path:
    from common import ensure_workspace

    ensure_workspace()
    return ASSESS / "workspace"


def is_global_available() -> bool:
    return (GLOBAL_OPENCODE / "agents").exists() and (GLOBAL_OPENCODE / "scripts").exists()
