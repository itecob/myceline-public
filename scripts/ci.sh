#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

echo "== preflight =="
./preflight.sh --strict

echo "== JSON validation =="
python3 - <<'PYINNER'
from pathlib import Path
import json
for p in Path('policy').rglob('*.json'):
    json.loads(p.read_text())
    print(f'ok {p}')
PYINNER

echo "== Python compile =="
python3 -m compileall -q scripts src

echo "== public safety check =="
python3 scripts/public_safety_check.py --all

echo "== tests =="
if find tests -type f -name 'test_*.py' -print -quit | grep -q .; then
  PYTHON_BIN="${MYCELINE_PYTHON:-python3}"
  if ! "${PYTHON_BIN}" -c 'import pytest, jsonschema; from jsonschema import FormatChecker; assert "date-time" in FormatChecker().checkers' >/dev/null 2>&1; then
    VENV="${TMPDIR:-/tmp}/myceline-public-ci-venv"
    if [ ! -x "${VENV}/bin/python" ]; then
      "${PYTHON_BIN}" -m venv "${VENV}"
      "${VENV}/bin/pip" install --quiet pytest 'jsonschema[format]>=4'
    fi
    PYTHON_BIN="${VENV}/bin/python"
  fi
  "${PYTHON_BIN}" -m pytest -q
fi

echo "CI PASS"
