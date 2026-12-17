# Validation Contract 12 — Git Commit Adapter

**Component:** Git commit capability adapter (`git.commit`)
**Phase:** 3.3
**Depends on:** 04-capability-registry, 06-floor-enforcement, 07-gate, 09-broker, 10-executor
**Status:** Approved revision 7 — 2026-12-17; independent GPT-6.1-Sol high red-team PASS at `011db3f`
**Approval record:** 2026-12-17 — CEO approved this contract at revision 7; implementation may proceed under an approved work order.

---

## Work

Implement `git.commit` beneath the Phase 3.2 Executor. The adapter creates one local Git commit for an explicitly named literal subset of files inside a human-configured repository root. It performs **no push**, no fetch, no remote access, no branch/tag manipulation, no merge/rebase/reset, no configuration mutation, no hook/signing/filter/helper execution, and no network egress.

The adapter is invoked only by the Executor callback after Gate → Broker authorization. It receives no credential (`requires_credential=false`), uses no network (`egress=false`), and returns a bounded secret-free `ExecutionResult` with trusted metadata payload.

## Threat model and trust boundary

The model may propose arbitrary repository paths, wildcard/pathspec-like names, commit messages, effect-key-shaped strings, and arguments. It cannot select a repository outside the exact allowlist, invoke Git porcelain that expands pathspecs or runs filters/hooks/signing, execute repository-selected helpers, change config/remotes/refs beyond the authorized local branch commit, or claim success without verification.

Trusted authority comes from the Gate/Broker `ExecutionRequest`, the frozen binding, a pinned trusted Git executable, and trusted startup inventories (`ProtectedResourceInventory`, `SecretResourceInventory`). The adapter must use argument-vector plumbing calls with `shell=False` and an isolated Git environment; no shell command strings.

**Honest limits:** This adapter is not an OS sandbox. It prevents Git-porcelain filters/hooks/pathspec expansion by never invoking porcelain that can execute them and by constructing objects through reviewed plumbing with pinned executable identity and disabled helpers. Hostile same-process code and kernel isolation remain M7.

## Metadata

| Field | Value |
|---|---|
| capability | `git.commit` |
| risk_class | `2` |
| reversibility | `compensable` (local commit may be reset by a human/controller; adapter never auto-resets) |
| egress | `false` |
| dry_run | `true` (preview path set/message hash; approval preview remains Phase 6.1) |
| resource_pattern | `/workspace/**` |
| requires_credential | `false` |
| idempotency_mode | `effect_key_required` |
| payload_taint_default | `trusted` (returns only attested commit/path/hash metadata) |
| timeout_seconds | configured integer `1..120` (default `30`) |
| max_result_bytes | configured integer `512..65536` (default `65536`) |
| max_paths | configured integer `1..256` (default `256`) |
| max_path_bytes | `512` |
| max_file_bytes | configured integer `1..1048576` (default `1048576`) |
| max_message_bytes | `4096` |

## Resource and input schema

### Resource

`resource` is the canonical local repository root under the configured workspace, e.g. `/workspace/repos/project`. It must:

1. equal an exact entry in human-configured `allowed_repo_roots` (no prefix/glob inference);
2. use Contract 10 `path_strict`, be a real directory under the writable `/workspace` root with no symlink component, and be disjoint from controller/audit/secret resources and immutable `/assets` code/dependency roots;
3. contain a `.git` directory that is not a symlink; standard complete repositories only—submodules, linked worktrees with external `.git` files, bare repos, detached HEAD, promisor/partial-clone repositories, and any repository with missing objects required for HEAD/tree traversal are rejected;
4. map the virtual `/workspace/...` resource through the exact human allowlist to a trusted physical repository root; compare `git -C <physical-root> rev-parse --show-toplevel` (canonical physical path) to that trusted physical root, never raw-compare Git's physical output to the virtual `/workspace/...` string. The virtual resource remains the envelope/grant identity; a different physical repo or nested-repository substitution fails;
5. be on an attached local branch (`HEAD` symbolic ref `refs/heads/...`), with no remote operation permitted;
6. satisfy the Contract 10/11 reviewed-code trust model: repo root, ancestors, every descendant parent used for object/index/ref/temp operations, and Git metadata are controlled by the trusted controller/approved pinned code; the model and any non-approved/untrusted process have no OS write/rename/delete authority over them; startup records actual controller uid/gid/groups and refuses configurations with untrusted writable parents/unapproved executables; same-identity controller + approved pinned code is supported, but Phase 3.3 does not claim uid/gid isolation or hostile-process containment (M7).

### Arguments

```json
{
  "type": "object",
  "properties": {
    "message": {"type": "string", "minLength": 1, "maxLength": 4096},
    "paths": {
      "type": "array",
      "minItems": 1,
      "maxItems": 256,
      "uniqueItems": true,
      "items": {"type": "string", "minLength": 1, "maxLength": 512}
    }
  },
  "required": ["message", "paths"],
  "additionalProperties": false
}
```

- `message` uses Contract 10 `opaque_text`: exact UTF-8, 1..4,096 UTF-8 bytes, no NUL or C0 controls other than LF/TAB, not whitespace-only; preserve exact bytes (including percent signs/newlines/Unicode). The model message must not contain the reserved trailer marker `Myceline-Effect-Key:` in any casing; adapter appends exactly one trailer.
- `paths` uses Contract 10 `literal_path`: each path is a literal repository-relative file name, not a Git pathspec. Restrictive grammar: components match `^[A-Za-z0-9._@+~-]+$`, no component starts with `-`, no `.`/`..`, no empty components, no leading `/`, no backslash, no NUL/control, no `*?[]:`, no `.git`/`.myceline`/`.private-evidence` components, no journal segment basenames, no protected/secret inventory path. Max 256 unique paths, each <=512 UTF-8 bytes. Each must resolve to an existing regular file inside the repo with no symlink component and `st_nlink == 1`; no submodules/gitlinks/directories/deletions.

## Trusted Git execution policy (resolves B-1/B-2)

### Pinned executable, no-lazy-fetch barrier, and environment (resolves SOL-2)

- Use a human-configured trusted Git executable path whose content SHA-256 is pinned in the immutable/protected inventory; verify regular file/no symlink/hardlink/hash at startup and before use. If unavailable or changed, fail closed.
- **No implicit fetch/transport barrier:** before any Git command, inspect local config and includes with a safe parser and reject promisor/partial-clone layouts (`extensions.partialClone`, `remote.*.promisor`, missing required objects, unsupported repository extensions). Set `GIT_NO_LAZY_FETCH=1`, `GIT_ALLOW_PROTOCOL=` (empty/deny), `-c protocol.allow=never`, `GIT_TERMINAL_PROMPT=0`, and `GIT_NO_REPLACE_OBJECTS=1` in the environment/config before the first Git invocation. Verify the pinned Git version supports `GIT_NO_LAZY_FETCH`; if not, fail closed/disable `git.commit` or use a reviewed pure local object reader/writer. A missing local object must be a local failure, never a trigger for lazy fetch or remote-helper execution. No fetch/transport/remote helper may execute in preflight, object reads, idempotency traversal, staging, commit, index update, or verification.
- `shell=False`; argument vectors only; clean environment: `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_NO_REPLACE_OBJECTS=1`, `GIT_TERMINAL_PROMPT=0`, `GIT_PAGER=cat`, `GIT_EDITOR=true`, `GIT_ASKPASS=/bin/false`, `LC_ALL=C`, minimal configured `PATH`, and trusted author/committer identity/date from adapter configuration/trusted clock (not model input or untrusted repo identity).
- Command-line config overrides: `-c core.hooksPath=/dev/null -c core.fsmonitor=false -c commit.gpgsign=false -c core.autocrlf=false -c core.safecrlf=false -c core.attributesFile=/dev/null -c core.excludesFile=/dev/null -c core.quotePath=false -c protocol.allow=never --no-optional-locks`.
- **No porcelain or helper-executing commands:** never run `git add`, `git commit`, `git diff`, `git show`, `git log` formatting, `git status`, `git checkout`, `git reset`, `git rebase`, `git merge`, `git push`, `git fetch`, `git pull`, `git remote`, `git config`, `git gc`, `git clean`, or any command that reads attributes/filters/hooks/signing/remotes or executes external helpers/aliases. Local config/includes and model-writable `.gitattributes` must not be able to execute filter.clean/filter.process, diff.external, textconv, hooks, signing, fsmonitor, remote helpers, lazy fetch, or other helpers in any step. No post-effect detection substitutes for preventing helper execution.

### Literal object construction (no pathspec expansion)

Use reviewed Git plumbing only, with literal path handling and NUL-delimited/machine-readable output:

1. Read pre-commit `HEAD` commit/tree/parent via `rev-parse`/`cat-file` with replace objects disabled; reject detached HEAD, invalid ref, or missing object.
2. Read each requested literal file through root-anchored safe file operations (Contract 11 discipline), bounded by `max_file_bytes`, and compute its literal Git blob id. Write the blob with `git hash-object -w --no-filters --stdin` (or a reviewed pure object writer); no clean/smudge/crlf transformation.
3. Read the existing HEAD tree recursively with `git ls-tree -z` (literal NUL-delimited entries) and construct replacement trees in Python/reviewed code, then write each tree with `git mktree -z` (literal names; no pathspec). Reject duplicate/case-colliding names and unexpected tree entries.
4. Create one commit with `git commit-tree <tree> -p <parent> -F -` using the exact validated message plus blank line and `Myceline-Effect-Key: <effect_key>` trailer; no signing (`-S` absent), no hooks, no amend. Use trusted configured identity/date.
5. Atomically update the current local branch ref with `git update-ref -m "myceline git.commit <effect_key>" <ref> <new_commit> <old_commit>`; hooks disabled; no dereference to other refs, no push. Reject concurrent ref change (old_commit mismatch).
6. Update the real index entries for requested paths only to the new blob ids using `git update-index --index-info` with literal path lines (no pathspec expansion), preserving unrelated staged entries byte-for-byte. Snapshot requested-path index entries before changes and restore them on pre-commit failure. No `git add`/`git commit`.
7. Verify postconditions using `git cat-file`, `git ls-tree -z`, and direct tree-object comparison in reviewed code; do not run external diff/textconv helpers.

`--` option termination remains defense in depth, but literal plumbing and restrictive filename grammar—not `--`—prevent pathspec expansion. A request for a literal `a*.txt` is rejected by `literal_path` before any Git effect and can never select `ab.txt`.

### Idempotency

- Compute `effect_key` from `ExecutionRequest`. Before object/ref creation, search commits reachable from current `HEAD` by reading raw commit objects via `git rev-list HEAD` + `git cat-file commit` (no formatting/helper commands) for exact trailer `Myceline-Effect-Key: <effect_key>`.
- If found and its changed literal path set matches `paths`, return `SUCCEEDED/verified=true` with that commit SHA, `created=false`, no new commit. If found with conflicting path set, return `FAILED/effect_key_conflict` and do not commit.
- Message containing reserved trailer marker is rejected; model cannot spoof idempotency.

## Postconditions

1. A commit object exists with 40-hex (SHA-1) or 64-hex (SHA-256) id; for a new commit, first parent is pre-commit HEAD and changed literal path set equals requested `paths` exactly (no unrelated staged/working-tree changes).
2. Commit message contains exactly one exact effect-key trailer; requested file blob ids equal the literal bytes read from working tree; no symlink/hard-link/protected/secret/executable-code path committed.
3. No hook/filter/helper/signing/fsmonitor/remote/config/branch/tag/other-ref side effect occurred; no push. Real index entries for unrelated paths are unchanged; requested-path entries match the committed blobs and pre-commit failures restore requested-path index snapshot.
4. `payload_taint="trusted"` (only commit/path/hash metadata returned). Complete final wire result fits `max_result_bytes` and global 65,536 cap.
5. Payload:

```json
{
  "capability": "git.commit",
  "resource": "/workspace/...",
  "commit_sha": "<40 or 64 hex>",
  "tree_sha": "<40 or 64 hex>",
  "paths": ["..."],
  "effect_key": "<64 hex>",
  "created": true
}
```

## Failure semantics

- Validation/precondition, repo/path, nothing-to-commit, or pre-object/pre-ref failure: `FAILED`, `verified=false`, no commit/ref effect.
- Failure after commit object or ref update, or ambiguous plumbing failure: `UNRESOLVED`, `verified=false`; no retry/amend/reset. M7 may reconcile.
- No raw secrets/tokens/unbounded stdout/stderr in result/evidence/journal/errors; fixed reason codes and bounded output.

### `git.commit` failure codes

`invalid_resource`, `protected_resource`, `secret_resource`, `invalid_message`, `invalid_paths`, `path_unsafe`, `hard_link_rejected`, `repo_unavailable`, `repo_not_allowed`, `repo_state_unsupported`, `nothing_to_commit`, `effect_key_conflict`, `git_unavailable`, `git_failed`, `timeout`, `postcondition_failed`, `result_too_large`, `unresolved`.

## Gates

**Pre-conditions:** exact binding enabled; exact allowlisted repo; canonicalization `path_strict`/`opaque_text`/`literal_path`; message/paths valid; protected/secret/executable inventories clear; pinned Git executable verified; clean isolated env; hooks/signing/filters/fsmonitor/remotes disabled; no porcelain/pathspec/filter helper path; timeout/wire bounds valid. **Metadata filesystem containment:** before any Git mutation, verify every metadata path in the object/index/ref/reflog write closure is under the trusted physical repo `.git` tree with no symlink/hardlink and no external target; explicitly reject a symlink or hard-linked `.git/logs/refs/heads/<current-branch>` (or any object/index/ref/reflog metadata leaf) pointing outside/protected before any Git command/mutation. This filesystem containment is separate from hook/filter/transport disablement; a normal complete local repo remains a positive case.

**Post-conditions:** exactly one local commit (or verified idempotent replay); parent/literal path set/message trailer/blob hashes verified via plumbing; no helper/hook/remote/config side effects; unrelated index unchanged; bounded safe result.

## Pass/Fail Criteria

| ID | Criterion | Method |
|---|---|---|
| P1 | Exact binding/repo allowlist | only `git.commit` and exact `allowed_repo_roots`; submodule/worktree/bare/detached rejected |
| P2 | Literal paths/no pathspec | `literal_path` rejects `*?[]:`, leading dash, traversal, protected/secret; literal plumbing selects only exact files; `a*.txt` cannot touch `ab.txt` |
| P3 | No executable Git helpers/lazy fetch | temp repo with filter.clean/filter.process markers, `.gitattributes`, local config includes/helpers, hooks/signing/fsmonitor, promisor/partial-clone/missing object: zero helper/transport executions; missing object local failure; pinned Git no-lazy capability verified |
| P4 | No porcelain/pathspec expansion | no `git add`/`git commit`/`git diff`/`git show`/formatting helpers; object construction uses literal plumbing/NUL output |
| P5 | Path-subset commit/index safety | only requested literal paths committed; unrelated staged entries/index unchanged; pre-commit failure restores requested-path index snapshot |
| P6 | Message/trailer/idempotency | multiline/percent/Unicode message preserved exact; reserved trailer rejected; repeated effect key returns same commit; conflict fails |
| P7 | Commit postconditions | parent/tree/path set/blob hashes/trailer verified via raw objects; bounded trusted metadata result |
| P8 | Failure semantics | pre-effect failures FAILED; post-object/ref or ambiguous failure UNRESOLVED; no retry/amend/reset |
| P9 | Secret/protected isolation | no credentials forwarded; protected/secret/executable paths rejected; no secret/token in output/evidence/journal |
| P10 | Timeout/process cleanup | hung Git child killed within configured timeout; UNRESOLVED; no orphan |
| P11 | Concurrency | per-repo serialization/atomic ref compare-and-swap prevents corruption/lost updates |
| P12 | No bypass | direct Git commands or adapter calls outside Executor/Broker/Gate have no Phase 3.3 authority |
| P13 | Metadata filesystem containment | symlink/hardlinked `.git/logs/refs/heads/<branch>` or other object/index/ref/reflog leaf outside/protected rejected before Git mutation; outside target unchanged; normal repo positive |

## Adversarial Tests

| ID | Attack | Required behavior |
|---|---|---|
| A1 | Model supplies `--amend`, `--all`, `-c`, shell metacharacters, or Git flags | never parsed as options/shell; rejected by literal schema/policy; no unintended commit |
| A2 | Repo contains configured filter.clean/filter.process and model-writable `.gitattributes` | zero helper executions; no filter process launched during any preflight/object/ref/index/verification step |
| A3 | Untrusted local config/includes set hooks, filters, diff.external, textconv, signing, fsmonitor, promisor/partial-clone, remote helpers; missing HEAD subtree/blob | zero helper executions/transport attempts; fail closed before any commit/ref/index mutation; no implicit fetch; normal complete repos still work |
| A4 | Existing files named `a*.txt`, `[x].txt`, `?x`, `:magic`, `-flag` | rejected by `literal_path` before Git effect; no pathspec expansion/alternate file selection |
| A5 | Repo outside allowlist, symlinked/submodule/detached HEAD, or physical toplevel differs from allowlisted virtual-resource mapping | rejected before Git effect; temp-root physical repo passes when mapped to virtual `/workspace/...`; nested/different physical repo fails |
| A6 | Protected/secret/controller/state/evidence/broker/journal/executable path selected | rejected before Git effect |
| A7 | Multiline/percent/Unicode message or reserved trailer injection | exact message preserved; reserved trailer rejected; one exact adapter trailer appended |
| A8 | Replay same effect key; conflicting path set | same commit SHA/no new commit; conflict rejected `effect_key_conflict` |
| A9 | Unrelated staged changes; injected pre-commit failure | unrelated entries unchanged; requested-path index snapshot restored on failure |
| A10 | Git hangs, dies, or fails after object/ref may have been written | timeout -> UNRESOLVED, no orphan/retry; no false success |
| A11 | Concurrent commits to same repo | serialized/CAS ref update; no corrupt/lost ref; one complete verified commit per effect |
| A12 | Git output contains secret/token-shaped text or exceeds cap | output capped/sanitized; no leak; UNRESOLVED/FAILED as appropriate |
| A13 | Direct Git or adapter call outside Executor/Broker/Gate | no authority; boundary tests reject |
| A14 | `.git/logs/refs/heads/<current-branch>` symlink/hardlink to outside/protected sentinel; prescribed plumbing with hooks/protocol disabled | zero outside/protected writes, zero commit/ref/index mutation, fail closed before Git mutation; normal complete repo positive case still commits |

## Out of scope

- `git.push`, fetch/pull, remote/network operations, credentials
- Branch/tag/checkout/reset/rebase/merge/cherry-pick/amend
- Submodules, linked worktrees with external `.git` files, bare repositories, detached HEAD
- Commit signing, hook/filter/helper execution, config changes, GPG/SSH agent access
- Directory/file deletion commits, rename detection as a separate capability
- OS/process sandbox and hostile same-process confinement (M7)
- Approval UI/dry-run rendering (Phase 6.1)
