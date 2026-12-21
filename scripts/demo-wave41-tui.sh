#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
PY="${MYCELINE_PYTHON:-python3}"
WORKSPACE="${MYCELINE_WORKSPACE:-.cache/myceline-wave41-demo}"

if [ "${1:-}" = "--headless" ]; then
  export PYTHONPATH="$PWD/src${PYTHONPATH:+:$PYTHONPATH}"
  exec "$PY" -m myceline.terminal --workspace "$WORKSPACE"
fi

if ! "$PY" -c 'import textual' >/dev/null 2>&1; then
  echo "Textual is not installed for $PY." >&2
  echo "Install the declared TUI dependencies with: $PY -m pip install -e '.[tui]'" >&2
  echo "Or run the headless CLI with: MYCELINE_PYTHON=$PY ./scripts/demo-wave41-tui.sh --headless" >&2
  exit 1
fi

export PYTHONPATH="$PWD/src${PYTHONPATH:+:$PYTHONPATH}"
echo "MYCELINE Wave 4.1 TUI demo — CONTROLLED SESSION: deterministic native clarification, NOT live model inference."
echo "Workspace: $PWD/$WORKSPACE"
echo "Try: /new demo 'Wave 4.1 demo', then objective/acceptance, /accept, /request fs.read /workspace/a.txt, Ctrl+P permissions, Ctrl+Q quit."
exec "$PY" -m myceline.tui --workspace "$WORKSPACE" --controlled
