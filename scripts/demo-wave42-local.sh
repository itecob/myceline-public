#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
PY="${MYCELINE_PYTHON:-python3}"
WORKSPACE="${MYCELINE_WORKSPACE:-.cache/myceline-wave42-demo}"

if [ ! -f "${MYCELINE_MODEL_MANIFEST:-}" ]; then
  echo "MYCELINE_MODEL_MANIFEST must point to a private local model manifest." >&2
  echo "See docs/wave42-local-provider.md for the required fields." >&2
  exit 2
fi

export MYCELINE_MODEL_MANIFEST
export PYTHONPATH="$PWD/src${PYTHONPATH:+:$PYTHONPATH}"

if [ "${1:-}" = "--headless" ]; then
  exec "$PY" -m myceline.terminal --workspace "$WORKSPACE"
fi

if ! "$PY" -c 'import textual' >/dev/null 2>&1; then
  echo "Textual is not installed for $PY." >&2
  echo "Install the declared TUI dependencies with: $PY -m pip install -e '.[tui]'" >&2
  echo "Or run the headless CLI with: MYCELINE_PYTHON=$PY ./scripts/demo-wave42-local.sh --headless" >&2
  exit 1
fi

echo "MYCELINE Wave 4.2 local model demo — real local inference only; no cloud inference."
echo "Workspace: $PWD/$WORKSPACE"
echo "Try: /provider, then /propose Read /workspace/hello.txt and return a structured proposal."
exec "$PY" -m myceline.tui --workspace "$WORKSPACE"
