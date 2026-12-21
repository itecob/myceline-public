"""Per-user launch command for Myceline.

`myceline` starts the Textual TUI by default; `myceline --headless` keeps the
headless CLI available for automation, debugging, and qualification. Both run
over the same native runtime and neither changes controller authority.

The launcher resolves one persistent per-user workspace *outside* any checkout,
honours an existing model manifest (``MYCELINE_MODEL_MANIFEST`` or
``model-manifest.json`` in the workspace), and never downloads weights, contacts
a remote inference endpoint, or reads secrets on its own.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path

PROGRAM = "myceline"
APP_DIRNAME = "myceline"
CONFIG_FILENAME = "config.json"
MODEL_MANIFEST_FILENAME = "model-manifest.json"

_CONFIG_KEYS = {"workspace", "model_manifest", "interface", "controlled"}
_INTERFACES = ("tui", "headless")

MODEL_UNAVAILABLE_NOTICE = """\
No local model is configured, so Myceline cannot produce proposals yet.
Myceline does not bundle, download, or pick model weights or inference backends;
that choice and any licensing decision are yours.
To configure a local model:
  1. Obtain model weights and a local inference backend yourself (none are included).
  2. Write a model manifest for that backend (see docs/install.md).
  3. Either export MYCELINE_MODEL_MANIFEST=/path/to/model-manifest.json or place
     model-manifest.json in the workspace directory below.
Until then Myceline runs without a provider: nothing is inferred and nothing is
fetched automatically. The controller, journal, and interface still work."""


class LaunchError(RuntimeError):
    """The launch configuration is invalid or unsafe."""


@dataclass(frozen=True)
class LaunchSettings:
    interface: str
    workspace: Path
    model_manifest: Path | None
    config_path: Path | None
    controlled: bool = False
    passthrough: tuple[str, ...] = field(default_factory=tuple)


def app_dir(env: dict[str, str] | None = None) -> Path | None:
    """The per-user Myceline data directory, when it can be determined."""
    env = os.environ if env is None else env
    home = env.get("MYCELINE_HOME")
    if home:
        return Path(home).expanduser()
    xdg = env.get("XDG_DATA_HOME")
    if xdg:
        return Path(xdg).expanduser() / APP_DIRNAME
    user_home = env.get("HOME")
    if user_home:
        return Path(user_home).expanduser() / ".local" / "share" / APP_DIRNAME
    return None


def default_workspace(env: dict[str, str] | None = None) -> Path:
    """Persistent workspace outside the checkout; never inside the package."""
    base = app_dir(env)
    if base is None:
        raise LaunchError(
            "cannot determine a per-user data directory: set MYCELINE_HOME, "
            "XDG_DATA_HOME, or HOME"
        )
    return base / "workspace"


def _config_path(args: argparse.Namespace, env: dict[str, str]) -> Path | None:
    if args.config:
        return Path(args.config).expanduser()
    explicit = env.get("MYCELINE_CONFIG")
    if explicit:
        return Path(explicit).expanduser()
    base = app_dir(env)
    if base is None:
        return None
    return base / CONFIG_FILENAME


def load_config(path: Path) -> dict[str, object]:
    """Read an existing launcher config. Malformed configuration fails closed."""
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as error:
        raise LaunchError(f"cannot read configuration file {path}: {error}") from error
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as error:
        raise LaunchError(f"configuration file {path} is not valid JSON: {error}") from error
    if not isinstance(data, dict):
        raise LaunchError(f"configuration file {path} must contain a JSON object")
    unknown = sorted(set(data) - _CONFIG_KEYS)
    if unknown:
        raise LaunchError(
            f"configuration file {path} has unsupported keys: {', '.join(unknown)}"
        )
    return data


def _config_path_value(data: dict[str, object], key: str, path: Path, base: Path) -> Path | None:
    value = data.get(key)
    if value is None:
        return None
    if not isinstance(value, str) or not value:
        raise LaunchError(f"configuration key '{key}' in {path} must be a non-empty string")
    candidate = Path(value).expanduser()
    if not candidate.is_absolute():
        candidate = base / candidate
    return candidate


def resolve_settings(
    args: argparse.Namespace,
    env: dict[str, str] | None = None,
    *,
    config: dict[str, object] | None = None,
    config_path: Path | None = None,
) -> LaunchSettings:
    env = os.environ if env is None else env
    if config is None:
        candidate = _config_path(args, env)
        config_path = candidate
        config = {}
        if candidate is not None and candidate.is_file():
            config = load_config(candidate)

    base = app_dir(env) or Path.cwd()
    config_workspace = _config_path_value(config, "workspace", config_path or base, base)

    workspace: Path | None = None
    if args.workspace:
        workspace = Path(args.workspace).expanduser()
    elif env.get("MYCELINE_WORKSPACE"):
        workspace = Path(env["MYCELINE_WORKSPACE"]).expanduser()
    elif config_workspace is not None:
        workspace = config_workspace
    else:
        workspace = default_workspace(env)
    if not workspace.is_absolute():
        workspace = workspace.resolve()
    workspace = Path(os.path.normpath(str(workspace)))

    interface = "headless" if args.headless else None
    if interface is None:
        env_interface = env.get("MYCELINE_INTERFACE")
        if env_interface:
            if env_interface not in _INTERFACES:
                raise LaunchError(
                    f"MYCELINE_INTERFACE must be one of {', '.join(_INTERFACES)}; got '{env_interface}'"
                )
            interface = env_interface
    if interface is None:
        configured = config.get("interface")
        if configured is not None:
            if configured not in _INTERFACES:
                raise LaunchError(
                    f"configuration key 'interface' must be one of {', '.join(_INTERFACES)}; got {configured!r}"
                )
            interface = str(configured)
    if interface is None:
        interface = "tui"

    manifest: Path | None = None
    if env.get("MYCELINE_MODEL_MANIFEST"):
        manifest = Path(env["MYCELINE_MODEL_MANIFEST"]).expanduser()
    elif config.get("model_manifest") is not None:
        manifest = _config_path_value(config, "model_manifest", config_path or base, base)
    else:
        candidate_manifest = workspace / MODEL_MANIFEST_FILENAME
        manifest = candidate_manifest if candidate_manifest.is_file() else None

    controlled = bool(args.controlled) or bool(config.get("controlled", False))

    return LaunchSettings(
        interface=interface,
        workspace=workspace,
        model_manifest=manifest,
        config_path=config_path,
        controlled=controlled,
        passthrough=tuple(args.passthrough),
    )


def version_string() -> str:
    try:
        from importlib.metadata import PackageNotFoundError, version

        try:
            return version("myceline")
        except PackageNotFoundError:
            pass
    except Exception:  # pragma: no cover - defensive
        pass
    return "0.1.0+source"


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROGRAM,
        description="Myceline — local, controller-governed agentic runtime (TUI by default).",
        epilog=(
            "Without arguments this starts the Textual TUI over a persistent per-user "
            "workspace. Use --headless for the CLI interface. Arguments after -- are passed "
            "to the selected interface."
        ),
    )
    parser.add_argument("--version", action="store_true", help="print the Myceline version and exit")
    parser.add_argument("--headless", action="store_true", help="run the headless CLI instead of the TUI")
    parser.add_argument("--workspace", metavar="DIR", help="workspace directory (default: per-user data directory)")
    parser.add_argument("--config", metavar="FILE", help="launcher configuration file (JSON)")
    parser.add_argument("--controlled", action="store_true", help="label scripted/controlled content as controlled (TUI)")
    parser.add_argument("passthrough", nargs=argparse.REMAINDER, help=argparse.SUPPRESS)
    return parser


def _interface_argv(settings: LaunchSettings) -> list[str]:
    argv = [PROGRAM, "--workspace", str(settings.workspace)]
    if settings.controlled and settings.interface == "tui":
        argv.append("--controlled")
    argv.extend(settings.passthrough)
    return argv


def _model_notice(settings: LaunchSettings) -> None:
    manifest = settings.model_manifest
    if manifest is not None and manifest.is_file():
        return
    print(MODEL_UNAVAILABLE_NOTICE, file=sys.stderr)
    print(f"Workspace: {settings.workspace}", file=sys.stderr)
    print("", file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    parser = _parser()
    try:
        if "--" in raw:
            index = raw.index("--")
            explicit = raw[index + 1 :]
            args = parser.parse_args(raw[:index])
            passthrough = explicit
        else:
            args = parser.parse_args(raw)
            passthrough = list(args.passthrough)
    except SystemExit as error:
        # argparse already reported --help or a usage error; propagate its status.
        code = error.code if isinstance(error.code, int) else 1
        return code
    if args.version:
        print(f"{PROGRAM} {version_string()}")
        return 0
    args.passthrough = passthrough

    try:
        settings = resolve_settings(args)
    except LaunchError as error:
        print(f"{PROGRAM}: error: {error}", file=sys.stderr)
        return 2

    _model_notice(settings)

    sys.argv = _interface_argv(settings)
    if settings.interface == "headless":
        from . import terminal

        return terminal.main()

    try:
        from . import tui
    except ImportError as error:
        print(
            f"{PROGRAM}: the Textual user interface is unavailable: {error}\n"
            f"Install the optional dependency with:\n"
            f"  {sys.executable} -m pip install 'myceline[tui]'\n"
            f"Or run the headless interface:\n"
            f"  {PROGRAM} --headless",
            file=sys.stderr,
        )
        return 1
    return tui.main()


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
