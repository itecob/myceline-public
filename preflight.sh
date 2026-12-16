#!/usr/bin/env bash
# Myceline public repository preflight — fail closed before building or pushing.
set -uo pipefail
REPO="$(cd "$(dirname "$0")" && pwd)"
cd "$REPO"
FAIL=0
WARN=0
ok()   { printf '  ✓ %s\n' "$*"; }
bad()  { printf '  ✗ %s\n' "$*"; FAIL=$((FAIL+1)); }
warn() { printf '  ! %s\n' "$*"; WARN=$((WARN+1)); }

echo "Myceline public preflight — $REPO"

for f in README.md CONTEXT.md BUILD-STATE.md AGENT-RULES.md docs/build-plan.md policy/floor.json scripts/public_safety_check.py scripts/install_guardrails.sh .githooks/pre-commit .githooks/pre-push; do
  if [ -f "$f" ]; then ok "$f present"; else bad "$f missing"; fi
done

if [ -e .git ]; then
  if [ -n "$(git status --porcelain 2>/dev/null)" ]; then
    warn "uncommitted changes — commit before pushing"
  else
    ok "git working tree clean"
  fi
  hooks="$(git config --get core.hooksPath 2>/dev/null || true)"
  if [ "$hooks" = ".githooks" ] || [ "${GITHUB_ACTIONS:-}" = "true" ]; then
    ok "guardrail hooks available"
  else
    bad "guardrail hooks not installed — run ./scripts/install_guardrails.sh"
  fi
else
  bad "not a git repository"
fi

if git ls-files | grep -Eq '(^|/)\.private-evidence/|(^|/)\.env($|\.)|(^|/)id_(rsa|ed25519)$|\.(pem|key|p12|pfx)$'; then
  bad "private or credential-shaped filename is tracked"
else
  ok "no private/credential filenames tracked"
fi

echo ""
if [ "$FAIL" -gt 0 ]; then
  echo "FAIL — $FAIL error(s), $WARN warning(s)."
  exit 1
elif [ "$WARN" -gt 0 ] && [ "${1:-}" = "--strict" ]; then
  echo "FAIL (strict) — $WARN warning(s)."
  exit 1
else
  echo "PASS — public repository state coherent."
fi
