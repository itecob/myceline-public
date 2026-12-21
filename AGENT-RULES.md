# Agent Operating Rules

These rules apply to every agent working in the sanitized public repository, including cold-start agents. The canonical full-audit repository is private (`itecob/myceline`). The sanitized public mirror is `itecob/myceline-public`. **Never push from the private archive to the public remote.**

## Before you start

1. Run `./preflight.sh --strict`. If it fails, fix the repository state before proceeding.
2. Read `CONTEXT.md` and `BUILD-STATE.md`.
3. Read the validation contract for the component you are about to change.

## Completed-turn publication gate — mandatory for every completed turn

A turn is **completed** only when the work has been independently reviewed **PASS**, approved or accepted by the CEO, is in its final state, and the agent is returning to the CEO with the work ready to move on. Unreviewed, unapproved, or non-final work is **not** pushed to either GitHub remote.

When a turn is completed, publishing is part of being done. Both of the following are required before the agent reports the turn complete.

### 1. Private archive push

1. Commit the reviewed implementation and administrative closure records locally.
2. Run `./preflight.sh --strict` and `./scripts/ci.sh`.
3. Push `master` to the private archive `origin` (`itecob/myceline`).
4. Verify the working tree is clean and local `master` is not ahead of `origin/master`.

### 2. Sanitized public publication

1. Export only public-safe files to `itecob/myceline-public`; never push private history or the private remote to the public remote.
2. Sanitize every public-facing document before commit. Never publish raw session IDs, local absolute paths, personal email addresses, machine specifications or fingerprints, `.private-evidence/`, raw Nexus usage exports, raw screenshots, private review records or worktrees, the private build journal, the findings register, API keys, tokens, private keys, or unfixed exploit details. Public attribution uses opaque run references. New red-team and independent reviews default to a fresh projectless ChatGPT/Codex app thread with Kimi K3.1 Pro Ultra-fast (`kimi-k3p1-pro-ultrafast`) selected and High Effort selected; GPT is used only when the CEO explicitly requests it.
3. From the sanitized public repository, run these checks in this exact order:
   - `./preflight.sh --strict`
   - `./scripts/ci.sh`
   - `python3 scripts/public_safety_check.py --all`
   - Full-history secret scan: `gitleaks detect --source . --log-opts="--all" --redact --no-banner`
   - Confirm `git status --short` is clean; inspect `git diff --cached` and `git log -1 --stat`.
4. Publish through a branch and protected pull request; wait for the public `validate` CI check to pass; merge to `main`; verify local `main` matches `origin/main`.
5. Record the private push, public PR/merge, and any publication limitation in the private build journal and `BUILD-STATE.md`.

The public repository installs `.githooks/pre-commit` and `.githooks/pre-push`, and GitHub Actions repeats the safety check and gitleaks scan server-side. Never bypass hooks with `--no-verify`. If a required tool is missing or a scan fails, stop and report the failure; do not skip the check or publish unsanitized content.

Returning to the CEO with "done" while either the private push or the sanitized public publication is missing is incomplete and must be reported explicitly.

## While you work

4. **No code without a contract.** Every component gets a validation contract in `docs/validation-contracts/` before implementation exists.
5. **Commit per logical unit.** Keep changes small and reviewable.
6. **Test before you report done.** Run the checks; do not report success on a failing build.
7. **Stay in scope.** Do not refactor unrelated code or weaken acceptance criteria.

## Hard limits

8. **Never modify `policy/floor.json`** without an approved contract change.
9. **Never weaken the public guardrails** or allowlist a file merely to make a scan pass.
10. **No destructive commands without explicit human approval.**
11. **No self-review.** The implementer may not be the final reviewer. Under CEO policy updated 2026-12-20, new red-team and independent reviews default to a fresh projectless ChatGPT/Codex app thread with Kimi K3.1 Pro Ultra-fast (`kimi-k3p1-pro-ultrafast`) selected and High Effort selected; GPT reviewers are used only when the CEO explicitly requests GPT for that review.
12. **Do not delegate a review.** A reviewer must perform the review itself; it may use shell commands and tests only.
13. **Never push from the private archive to the public remote.** Publish only through this sanitized repository.

## When something goes wrong

14. **Fail loudly.** If a check fails, say so.
15. **If you do not know, stop.** Ask the human. A wrong assumption costs more than a question.
