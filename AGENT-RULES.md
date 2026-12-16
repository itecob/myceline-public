# Agent Operating Rules

These rules apply to every agent working in the sanitized public repository. The canonical full-audit repository is private.

## Before you start

1. Run `./preflight.sh --strict`. If it fails, fix the repository state before proceeding.
2. Read `CONTEXT.md` and `BUILD-STATE.md`.
3. Read the validation contract for the component you are about to change.

## Public repository guardrails — mandatory before any push

Run these in exact order before any push:

1. `./preflight.sh --strict`
2. `./scripts/ci.sh`
3. `python3 scripts/public_safety_check.py --all`
4. Full-history secret scan: `gitleaks detect --source . --log-opts="--all" --redact --no-banner`
5. `git status --short` must be clean; inspect `git diff --cached` and `git log -1 --stat`
6. Only then `git push`.

The repository installs `.githooks/pre-commit` and `.githooks/pre-push`, and GitHub Actions repeats the safety check and gitleaks scan server-side. Never bypass hooks with `--no-verify`. If a required tool is missing, stop and install it; do not skip the check.

The `main` branch is protected: changes must arrive through a pull request and the required `validate` CI check must pass. Do not force-push or delete `main`.

Never commit raw session IDs, local absolute paths, personal email addresses, machine specifications/fingerprints, `.private-evidence/`, raw Nexus usage exports, API keys, tokens, private keys, or unfixed exploit details to the public repository. Public attribution uses opaque run references and separately records external GPT reviews; never label a GPT review as Nexus Auto activity.

## While you work

4. **No code without a contract.** Every component gets a validation contract in `docs/validation-contracts/` before implementation exists.
5. **Commit per logical unit.** Keep changes small and reviewable.
6. **Test before you report done.** Run the checks; do not report success on a failing build.
7. **Stay in scope.** Do not refactor unrelated code or weaken acceptance criteria.

## Hard limits

8. **Never modify `policy/floor.json`** without an approved contract change.
9. **Never weaken the public guardrails** or allowlist a file merely to make a scan pass.
10. **No destructive commands without explicit human approval.**
11. **No self-review.** The implementer may not be the final reviewer. Under the temporary CEO policy, independent GPT reviews are recorded separately from Nexus Auto implementation.
12. **Do not delegate a review.** A reviewer must perform the review itself; it may use shell commands and tests only.
13. **Never push from the private archive to the public remote.** Publish only through this sanitized repository.

## When something goes wrong

14. **Fail loudly.** If a check fails, say so.
15. **If you do not know, stop.** Ask the human. A wrong assumption costs more than a question.
