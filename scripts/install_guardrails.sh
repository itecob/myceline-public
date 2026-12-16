#!/usr/bin/env bash
# Install local hooks and verify required scanning tools.
set -euo pipefail
cd "$(dirname "$0")/.."
chmod +x .githooks/pre-commit .githooks/pre-push
git config core.hooksPath .githooks
echo "Installed Git hooks from .githooks"
if ! command -v gitleaks >/dev/null 2>&1; then
  echo "gitleaks is required for the mandatory pre-push scan." >&2
  echo "Install the pinned binary before pushing; see .github/workflows/ci.yml for the release and checksum." >&2
  exit 1
fi
echo "gitleaks: $(gitleaks version)"
