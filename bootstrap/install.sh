#!/usr/bin/env bash
# Bootstrap: link this repository into OpenCode locations. Idempotent.
# Usage: ./bootstrap/install.sh [--repo DIR] [--open-code-home DIR] [--no-agents|--no-skills|--no-scripts]
set -euo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
OPENCODE_HOME="${OPENCODE_HOME:-$HOME/.config/opencode}"
DO_AGENTS=1; DO_SKILLS=1; DO_SCRIPTS=1
for a in "$@"; do
  case "$a" in
    --repo=*) REPO="${a#--repo=}" ;;
    --open-code-home=*) OPENCODE_HOME="${a#--open-code-home=}" ;;
    --no-agents) DO_AGENTS=0 ;;
    --no-skills) DO_SKILLS=0 ;;
    --no-scripts) DO_SCRIPTS=0 ;;
  esac
done
link() { # link <src> <dst>
  mkdir -p "$(dirname "$2")"
  ln -sfn "$1" "$2"
  echo "linked $2 -> $1"
}
if [ "$DO_AGENTS" -eq 1 ]; then
  for f in "$REPO"/agents/*.md; do link "$f" "$OPENCODE_HOME/agents/$(basename "$f")"; done
  # architecture specs referenced by agent prose (not scanned as subagents)
  for f in "$REPO"/specs/*.md; do link "$f" "$OPENCODE_HOME/agents/$(basename "$f")"; done
fi
mkdir -p "$REPO/workspace"/{tasks,results,findings,evidence,validated,capabilities,report,handoffs}
if [ "$DO_SKILLS" -eq 1 ]; then
  for d in "$REPO"/skills/*/; do link "$d" "$OPENCODE_HOME/skills/$(basename "$d")"; done
  # caveman is referenced by agents at ~/.agents/skills/caveman; satisfy both locations
  mkdir -p "$HOME/.agents/skills"
  link "$REPO/skills/caveman" "$HOME/.agents/skills/caveman"
fi
if [ "$DO_SCRIPTS" -eq 1 ]; then
  for f in "$REPO"/scripts/*.py; do link "$f" "$OPENCODE_HOME/scripts/$(basename "$f")"; done
  mkdir -p "$OPENCODE_HOME/state"
fi
python3 "$REPO/scripts/assess.py" kb-seed > /dev/null 2>&1 || echo "warning: kb-seed failed (run manually: python3 scripts/assess.py kb-seed)"
mkdir -p "$REPO/workspace"/{tasks,results,findings,evidence,validated,capabilities,report,handoffs}
cat <<EOF

Installed from $REPO into $OPENCODE_HOME.
Remaining manual steps:
  1. MCP servers: copy opencode.jsonc.example -> ~/.config/opencode/opencode.jsonc
     and fill in burp jar path, bug-bounty-knowledge path, gmail OAuth credentials.
  2. Telegram (optional): export TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID.
  3. Tooling root guard (optional): export WEBSEC_TOOLING_ROOTS=<repo-paths> to
     re-enable the shared-tooling-tree evidence guard.
  4. Verify: cd $REPO && WEBSEC_ASSESS_SCRIPTS=$REPO/scripts bash scripts/check.sh
     then run: for t in scripts/test_*.py; do python3 "\$t"; done
EOF
