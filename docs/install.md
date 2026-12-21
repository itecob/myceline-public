# Installing and launching Myceline

Myceline installs into a **per-user data directory**. It never uses `sudo`, never writes to system
site-packages, never edits your shell profile, and never downloads model weights.

## One-command install

```bash
curl -fsSL https://raw.githubusercontent.com/itecob/myceline-public/main/install.sh | bash
```

Equivalent alternative (clone, then run the same installer):

```bash
git clone https://github.com/itecob/myceline-public.git && cd myceline-public && ./install.sh
```

The installer clones **only** `itecob/myceline-public` over HTTPS and then:

1. checks prerequisites (`git`, Python >= 3.12, the `venv` module);
2. clones the public repository into `<data-dir>/src/myceline-public`;
3. creates `<data-dir>/venv` and runs `pip install <checkout>[tui]` **inside that venv only**;
4. writes one per-user launch command at `$HOME/.local/bin/myceline`;
5. records what it installed in `<data-dir>/install.json`.

`<data-dir>` is `$MYCELINE_HOME`, else `$XDG_DATA_HOME/myceline`, else
`$HOME/.local/share/myceline`.

### Options

```text
--home DIR      install into DIR instead of the default per-user data directory
--bin-dir DIR   directory for the launch command (default: $HOME/.local/bin)
--ref REF       git ref to install (default: main)
--repo-url URL  repository to clone; only the official HTTPS source is accepted
--extras LIST   optional extras to install (default: tui); use "" for none
--quiet         reduce output
```

### Upgrading

Re-run the installer. It only ever touches its own install: it fetches the requested ref into the
existing clone, re-installs into the same venv, and rewrites its own launch command. It **refuses**
to replace an existing `<data-dir>/src/myceline-public` that is not a Myceline clone, a
non-empty directory that is not a git checkout of this repository, a `<data-dir>/venv` it did not
create, or a `<bin-dir>/myceline` that does not carry the installer marker. Nothing is deleted
outside its own install; if a path is not ours, the installer stops and tells you to move it aside.

Ownership of the virtual environment is proved by a marker the installer writes
(`<data-dir>/.myceline-install-marker`) **before** it creates anything of its own. A clone of the
source does not prove an existing environment is ours, so an existing `<data-dir>/venv` that is not
empty and has no marker is refused and left exactly as it was. A first install that failed partway
still has the marker, so re-running it recreates only its own incomplete environment. Generated
paths (`<data-dir>`, `src/`, `venv/`, `install.json`, `.myceline-install-marker`, `<bin-dir>`, the
launch command) are never followed through symlinks: if one of them is a symlink, the installer
stops rather than writing through it.

An explicitly selected interpreter (`MYCELINE_PYTHON`) is used exactly as given, including a path
containing spaces, and may be a symlink or a wrapper script.

### Failure modes

| Condition | Behaviour |
|---|---|
| `git` missing | stops before changing anything, with the exact prerequisite |
| Python missing or older than 3.12 | stops before changing anything, naming the version found |
| `venv` module unavailable | stops before changing anything |
| Clone/fetch fails (network, proxy, bad ref) | stops, prints the git error, leaves any existing install untouched |
| `pip install` fails | stops; nothing outside `<data-dir>` was modified |
| `myceline` not on `PATH` | prints **one** command to run: the absolute path to the executable (by default `$HOME/.local/bin/myceline`). No profile or other configuration is edited. |

## Launch

```bash
myceline             # Textual TUI (default)
myceline --headless  # headless CLI, same runtime
myceline --version
myceline --help
```

The installer never edits shell profiles or other configuration. It reports whether `myceline`
resolves on your `PATH`; when it does not, it prints the **one** command to run instead:

```bash
$HOME/.local/bin/myceline
```

That absolute command works even when `$HOME/.local/bin` is not on your `PATH`. Adding the
directory to `PATH` yourself is optional and entirely your choice.

The headless interface remains available as `myceline-headless`, and the TUI as `myceline-tui`.

### Workspace and configuration

The launcher keeps one persistent per-user workspace **outside** any checkout:
`<data-dir>/workspace`. Override it with `--workspace DIR`, `MYCELINE_WORKSPACE`, or a config file.

An optional `<data-dir>/config.json` (or `$MYCELINE_CONFIG`) is read when it exists:

```json
{
  "workspace": "/absolute/or/relative/path",
  "model_manifest": "/path/to/model-manifest.json",
  "interface": "tui",
  "controlled": false
}
```

Precedence: command line, then environment, then config file, then defaults. Malformed JSON,
unknown keys, or invalid `interface` values fail closed with an error instead of being ignored.

| Variable | Effect |
|---|---|
| `MYCELINE_HOME` | per-user data directory (workspace default parent) |
| `MYCELINE_BIN_DIR` | directory for the launch command (install time only) |
| `MYCELINE_WORKSPACE` | explicit workspace directory |
| `MYCELINE_MODEL_MANIFEST` | path to a local model manifest |
| `MYCELINE_INTERFACE` | `tui` or `headless` |
| `MYCELINE_CONFIG` | launcher config file path |
| `MYCELINE_PYTHON` | interpreter used by the installer (install time only) |

## Models are not installed, downloaded, or chosen for you

Myceline ships **no** model weights, no inference backend, and no remote inference. It does not
contact a model host and does not read secrets on its own. On first launch with no manifest
configured it says so plainly and prints the configuration steps:

1. obtain model weights and a local inference backend yourself (that is your choice, including any
   licensing decision);
2. write a model manifest for that backend (Wave 4.2 manifest schema);
3. point Myceline at it with `MYCELINE_MODEL_MANIFEST=/path/to/model-manifest.json`, or place
   `model-manifest.json` in the workspace directory.

Until a manifest exists, the controller, journal, permissions, and interface work; proposals do not.

## Uninstalling

Remove the data directory the installer reported (default `$HOME/.local/share/myceline`) and, if you
want, the launch command at `$HOME/.local/bin/myceline`. Nothing else was created; the installer
never removes anything, and never touches a path it did not create.

## Source, mirrors, and tests

The installer clones one constant source — `https://github.com/itecob/myceline-public.git` over
HTTPS. There is no flag, environment variable, or configuration file that can point it at another
source.

`tests/test_install_launch.py` exercises the installer against a **local mirror** of this working
tree without weakening that rule: it redirects the official URL at the git client level with an
isolated `url.<file://...>.insteadOf` config (`GIT_CONFIG_GLOBAL` plus `GIT_ALLOW_PROTOCOL=file`).
The tests also pass `MYCELINE_EXTRAS=""` and `MYCELINE_PIP_ARGS` so the smoke install runs offline,
run in a temporary `HOME` with its own virtual environment, and assert that the installed package
imports from that environment rather than from any shared or editable install. The checkout the
installer produces records the official URL as its origin, and the tests verify it carries this
candidate commit file for file.
