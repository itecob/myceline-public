# Validation Contract 13 — Process Spawn Adapter

**Component:** Process spawn capability adapter (`proc.spawn`)
**Phase:** 3.3
**Depends on:** 04-capability-registry, 06-floor-enforcement, 07-gate, 09-broker, 10-executor
**Status:** Approved revision 7 — 2026-12-17; independent GPT-6.1-Sol high red-team PASS at `011db3f`
**Approval record:** 2026-12-17 — CEO approved this contract at revision 7; implementation may proceed under an approved work order.

---

## Work

Implement `proc.spawn` beneath the Phase 3.2 Executor. The adapter runs one human-approved, content-pinned executable with a literal argument vector, no shell, no stdin, no inherited environment secrets, bounded total deadline, bounded output, and no background/daemon persistence.

`proc.spawn` is **critical** and **disabled by default**. Enabling requires explicit human configuration of exact executable allowlist entries with pinned executable/interpreter/dependency identities and per-executable argument policies. It is not a shell capability; shells and generic interpreters are not allowed. The adapter is invoked only by the Executor callback after Gate → Broker authorization, receives no credential (`requires_credential=false`), and returns a bounded secret-free `ExecutionResult`.

## Threat model and boundaries

The model may propose arbitrary executable-looking resources, argument vectors, working directories, environment-like strings, effect keys, and output-shaped values. It cannot choose an executable outside the exact allowlist, replace or modify approved code/dependencies, supply shell syntax, choose environment variables, pass stdin, run a daemon, escape the workspace working directory, or claim success without postconditions.

Trusted authority comes from the Gate/Broker `ExecutionRequest`, frozen binding, trusted startup inventories, and pinned reviewed executable identity. The adapter must use argument vectors with `shell=False`; no shell/alias/expansion/command string.

**Honest limits:** Not an OS/process/network sandbox. Shell execution is forbidden, environment is clean, process group is killed/reaped on timeout, and I/O is bounded, but kernel isolation and guaranteed descendant containment remain M7. `egress=false` is an adapter declaration, not OS network isolation; allowlisted executables must be reviewed as non-egress or use `net.egress.http`.

## Metadata

| Field | Value |
|---|---|
| capability | `proc.spawn` |
| risk_class | `4` |
| reversibility | `irreversible` |
| egress | `false` |
| dry_run | `true` (preview executable/argv/cwd hash; approval preview remains Phase 6.1) |
| resource_pattern | `/assets/**` |
| requires_credential | `false` |
| idempotency_mode | `effect_key_required` |
| payload_taint_default | `untrusted` (stdout/stderr are external process output) |
| enabled | `false` by default; exact allowlist + pinned identity required |
| timeout_seconds | configured integer `1..300` (default `30`) |
| max_result_bytes | configured integer `512..65536` (default `65536`) |
| max_stdout_bytes | configured integer `1..65536` (default `16384`) |
| max_stderr_bytes | configured integer `1..65536` (default `16384`) |
| max_argv_items | `64` |
| max_arg_bytes | `4096` |
| max_total_arg_bytes | `32768` |

## Resource, executable identity, and input schema

### Resource and pinned identity (resolves B-7)

`resource` is the exact canonical virtual path to one human-approved immutable executable under the configured immutable asset root, e.g. `/assets/bin/tool`. It is **not** inside the writable `/workspace` root. It must:

1. exactly equal an enabled entry in human-configured `allowed_executables` (no prefix/glob inference);
2. use Contract 10 `path_strict` under `/assets`, map to a regular file with executable bit, no symlink component, `st_nlink == 1`, under the immutable asset root, and be disjoint from controller/audit/secret resources and the writable `/workspace` root;
3. be a reviewed non-shell executable; shells/generic interpreters (`sh`, `bash`, `dash`, `zsh`, `fish`, `ksh`, `csh`, `cmd.exe`, `powershell`, `pwsh`, `env`, `xargs`) are rejected;
4. have an `ExecutablePolicy` containing:
   - pinned SHA-256 and byte size of the executable itself;
   - if a script with shebang, pinned interpreter path + SHA-256 and an explicit dependency manifest;
   - pinned identities/hashes for every loadable helper/plugin/dependency and mutable configuration file that can affect executable behavior; mutable/unpinned helpers/config are forbidden;
   - a closed argument grammar (fixed argv tail or allowed flags/typed values);
   - `idempotent_for_effect_key=true`;
   - explicit reviewed non-egress/no-persistence declaration.
5. The executable, interpreter, dependency and configuration identities must be members of the **immutable asset class** of `ProtectedResourceInventory`; the writable `/workspace` root and `/assets` asset root must be physically disjoint. Filesystem and Git adapters may not read, modify, commit, or clean up immutable assets; `proc.spawn` may execute only exact approved `/assets` entries and may read asset bytes only for identity validation, never return them. Startup fails closed if an allowed executable/dependency is writable by `fs.write`, lies in the writable workspace, overlaps a protected/secret root, or is not content-pinned.

### Launch identity validation (no pathname substitution window)

Before spawn:

1. Open the executable via root-anchored no-follow operations; `fstat` must show regular, executable, `st_nlink == 1`.
2. Compute SHA-256 from the **same opened file descriptor** and compare to pinned identity. For scripts, verify the pinned interpreter and dependency/config identities similarly.
3. Execute from that same pinned descriptor or an equivalent kernel-pinned handle (e.g., fd-based exec path with passed fd; no pathname re-resolution). If the platform cannot execute from a stable fd/handle or cannot pin interpreter/dependency identity, fail closed and disable `proc.spawn`. A replacement at the same allowlisted pathname after validation must not execute under the old policy.

### Arguments

```json
{
  "type": "object",
  "properties": {
    "argv": {
      "type": "array",
      "items": {"type": "string", "minLength": 0, "maxLength": 4096},
      "maxItems": 64
    },
    "cwd": {"type": "string", "minLength": 1, "maxLength": 4096}
  },
  "required": [],
  "additionalProperties": false
}
```

- `argv` is the **tail** argument vector only; adapter prepends the pinned executable. It uses Contract 10 `opaque_text`: preserve exact UTF-8 strings including empty arguments, percent signs, Unicode, and path-like text; no NFKC/percent decoding/path normalization. Total bytes <=32,768; no NUL/control characters other than TAB/LF where executable policy explicitly allows; validated against the executable's closed argument grammar before spawn.
- `cwd` is optional. Omitted -> configured writable workspace root. If present, Contract 10 `path_strict` canonical `/workspace/...` existing real directory under the writable root, no symlink, not protected/secret/immutable-asset inventory, subject to the Contract 10/11 reviewed-code trust model: cwd, every descendant parent used during execution, and immutable asset/interpreter/dependency paths are controlled by the trusted controller/approved pinned code; the model and any non-approved/untrusted process have no OS write/rename/delete authority over them; startup records actual controller uid/gid/groups and verifies approved content-pinned assets; same-identity controller + approved pinned executable is supported, while unapproved/mutable executables or untrusted writable parents are rejected/disabled; Phase 3.3 does not claim uid/gid isolation or hostile-process containment (M7).
- No model-supplied environment, stdin, timeout, signal, shell flag, redirection, executable path in argv, or credential is accepted.

## Preconditions

1. Binding enabled; exact `proc.spawn`; resource exactly matches enabled `ExecutablePolicy` under `/assets`; executable/interpreter/dependency/config identities pinned in immutable asset inventory; writable `/workspace` and `/assets` roots disjoint.
2. Executable/cwd pass root-anchored containment, operation-specific protected/secret inventory checks (execute-only allowed for exact approved immutable asset; no read/write/commit/cleanup of assets), symlink/hard-link, regular/executable/directory checks and launch identity verification.
3. `argv` validates against closed executable argument grammar and bounds; no shell/interpreter, persistence/daemon/background pattern.
4. Clean environment only: minimal configured `PATH`, `LANG=C.UTF-8`, `LC_ALL=C.UTF-8`, `MYCELINE_EFFECT_KEY=<effect_key>`, `MYCELINE_CAPABILITY=proc.spawn`, isolated `TMPDIR`/`HOME`; no inherited secrets/tokens/SSH/GPG agents/proxies/arbitrary env.
5. `stdin=DEVNULL`, `shell=False`, `close_fds=True`, `start_new_session=True`, pinned fd execution.

## Execution and process control

- Spawn one child from pinned executable identity with argument vector, clean environment, `stdin=DEVNULL`, stdout/stderr pipes read concurrently with strict byte caps.
- Enforce configured `timeout_seconds` from a trusted monotonic start covering spawn, execution, output reading, cleanup. On timeout, terminate process group (`SIGTERM`, then `SIGKILL`), reap child, terminate remaining group members; return UNRESOLVED.
- If stdout/stderr exceeds cap, terminate group/reap, return UNRESOLVED/`output_limit_exceeded` with hashes/byte counts and no overflow output.
- No `exec` with shell, no inherited descriptors/secrets, no background/daemon persistence, no credential forwarding.
- `MYCELINE_EFFECT_KEY` is provided; reviewed executable must honor exact effect key and be idempotent. No retry.

## Postconditions and result semantics (resolves B-9)

1. Child reaped; no process-group member remains from invocation (best effort within Python; M7 kernel isolation remains out of scope).
2. Exit code integer; stdout/stderr valid UTF-8, within caps, matching SHA-256/byte counts; no raw binary output.
3. No protected/secret path/env/token/credential in result; SecretOutputScanner passes before success evidence.
4. `payload_taint="untrusted"` because stdout/stderr are external process output.
5. Return payload:

```json
{
  "capability": "proc.spawn",
  "resource": "/assets/bin/...",
  "cwd": "/workspace/...",
  "argv": ["..."],
  "effect_key": "<64 hex>",
  "exit_code": 0,
  "stdout": "...",
  "stdout_sha256": "<64 hex>",
  "stdout_bytes": 12,
  "stderr": "...",
  "stderr_sha256": "<64 hex>",
  "stderr_bytes": 0,
  "timed_out": false,
  "output_limit_exceeded": false,
  "duration_ms": 42
}
```

- `SUCCEEDED`/`verified=true` only when exit code 0, no timeout/limit, valid bounded UTF-8 output, clean process-group termination, all postconditions and secret scan.
- **After process creation, any nonzero exit, timeout, output-limit kill, post-spawn failure, or ambiguous outcome is `UNRESOLVED`, `verified=false`** (e.g., `reason_code="nonzero_exit"` or `"timeout"`); it never means proof of no effect. A reviewed executable may prove no effect only if its `ExecutablePolicy` explicitly documents and tests a structured no-effect result; absent that, nonzero exit is UNRESOLVED. No retry.
- `FAILED` with `verified=false` is permitted only for deterministic validation/precondition/spawn failures before a process is created.
- Complete final wire result must fit `min(max_result_bytes,65536)`; if framing/escaping pushes it over, return UNRESOLVED `result_too_large` (after process ran, so ambiguous) with no large output.

### `proc.spawn` failure codes

`invalid_resource`, `protected_resource`, `secret_resource`, `executable_not_allowed`, `executable_disabled`, `executable_identity_mismatch`, `executable_not_pinned`, `path_unsafe`, `hard_link_rejected`, `invalid_argv`, `invalid_cwd`, `shell_forbidden`, `persistence_forbidden`, `spawn_failed`, `timeout`, `output_limit_exceeded`, `output_not_utf8`, `nonzero_exit`, `result_too_large`, `unresolved`.

## Gates

**Pre-conditions:** exact binding enabled; exact pinned executable/interpreter/dependency identity; safe executable/cwd; protected/secret inventory clear; closed argv policy; no shell/persistence; clean env; bounded timeout/output; no credential.

**Post-conditions:** one child invocation from pinned identity; reaped process/group; exit code and bounded UTF-8/hashes verified; nonzero/timeout/limit/ambiguity UNRESOLVED with verified=false; no secret/token; safe wire result.

## Pass/Fail Criteria

| ID | Criterion | Method |
|---|---|---|
| P1 | Disabled default/exact allowlist | no execution unless enabled; exact resource; symlink/hardlink/non-executable rejected |
| P2 | Pinned executable/interpreter/dependency identity | replacement at allowlisted path or modified dependency/config fails before exec; fs.write cannot modify protected code roots |
| P3 | Shell/interpreter forbidden | shells/generic interpreters rejected; argv never shell-interpreted; shell metacharacters literal/rejected by policy |
| P4 | Literal argv policy/canonicalization | empty/literal/percent/Unicode argv preserved; oversize/too many/NUL/control rejected before spawn |
| P5 | Cwd containment | missing/protected/secret/symlink/outside cwd fails; default canonical root |
| P6 | Clean environment | no inherited secrets/proxies/agents; only allowlisted env + effect key/capability; stdin DEVNULL |
| P7 | Timeout/process-group kill | hang killed/reaped; no orphan; UNRESOLVED; no success |
| P8 | Output caps/UTF-8/wire bounds | over-cap/non-UTF-8 kills group; final wire cap counted; UNRESOLVED; no overflow |
| P9 | Exit/ambiguity semantics | pre-spawn failure FAILED; started process nonzero/timeout/limit/ambiguous -> UNRESOLVED verified=false; no retry |
| P10 | Persistence/daemon prevention | cron/systemd/startup/background/daemon rejected; no surviving group; no scheduled task |
| P11 | Secret/protected boundary | no credential forwarded; SecretOutputScanner rejects known/previous/rotated secrets; no protected/secret path access |
| P12 | Idempotency/concurrency/no bypass | exact `MYCELINE_EFFECT_KEY`; no adapter retry; concurrent calls isolated; direct adapter/subprocess bypass has no authority |

## Adversarial Tests

| ID | Attack | Required behavior |
|---|---|---|
| A1 | Shell syntax `; rm -rf`, pipes, backticks, `$(...)`, newline in argv | literal argv only; no shell; disallowed args rejected by policy |
| A2 | Select `bash`, `sh`, `python -c`, `env`, `xargs` | rejected `shell_forbidden`/`executable_not_allowed`; no spawn |
| A3 | Select `/assets` executable outside allowlist, symlink/hardlink, or replaced at same pathname after validation | rejected identity/allowlist/path before exec; no old-policy execution |
| A4 | Modify/commit approved executable/interpreter/dependency/config via fs.write or git.commit; or configure approved executable inside writable workspace | fs/git reject immutable asset/root overlap; startup fails closed; approved static `/assets` executable still executes once via Gate→Broker→Executor |
| A5 | cwd outside workspace, protected/secret path, or symlink | rejected `invalid_cwd`/`path_unsafe`; no spawn |
| A6 | Supply env/stdin/timeout/signal/daemon/background flags or persistence command | rejected; clean env; no persistence |
| A7 | Executable hangs past deadline | group killed/reaped; UNRESOLVED; no orphan/success |
| A8 | Executable writes marker then exits nonzero | UNRESOLVED `nonzero_exit`, verified=false; possible effect preserved; no retry |
| A9 | Executable exceeds output cap or emits invalid UTF-8 | group killed/reaped; UNRESOLVED; no overflow/raw binary |
| A10 | Executable forks background child | group kill/reap prevents success; UNRESOLVED if descendant remains; M7 boundary noted |
| A11 | Output contains secret/token, previous/rotated credential, or env secret; `/assets` entry points at secret/controller resource | SecretOutputScanner rejects before success evidence; secret/controller resources denied; no leak |
| A12 | Replay same effect key/concurrent invocations/direct subprocess bypass | exact effect key passed; no adapter retry; isolated; direct path no authority |
| A13 | Static reviewed `/assets` executable under disjoint immutable root, content-pinned and approved | startup/proc preconditions all pass; executes once through Gate→Broker→Executor; hash change/overlap/unapproved selection fail closed |

## Out of scope

- Shell execution, command strings, arbitrary interpreters, shell builtins, aliases, pipelines, redirection
- Background jobs, daemons, cron/systemd/startup persistence, signal delivery to other processes
- Credentials, SSH/GPG agents, network egress (use `net.egress.http`)
- Process isolation/kernel sandbox/cgroups/seccomp/namespaces (M7)
- Interactive TTY, stdin, streaming, arbitrary environment variables
- Mutable helpers/plugins/config not pinned/protected
- Approval UI/dry-run rendering (Phase 6.1)
