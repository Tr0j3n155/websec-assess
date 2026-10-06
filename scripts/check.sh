#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
echo "== workspace structural check =="
python3 scripts/assess.py check
echo "== agent file integrity =="
python3 - <<'EOF'
import sys
sys.path.insert(0, "scripts")
from validate_workspace import inspect_agents
errors = inspect_agents()
if errors:
    print("\n".join(errors))
    sys.exit(1)
print("agents: PASS")
EOF
echo "== python imports =="
python3 -c "import sys; sys.path.insert(0,'scripts'); import assess, task_queue, findings, surface, validate_workspace, common, knowledge, playbook, playbook_core, xss_specialist, universal_abuse, askg; print('imports: PASS')"