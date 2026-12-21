"""Tests for the public one-command installer and the per-user launch command.

Every test runs against a temporary ``HOME`` (never the real one) and the
installer tests run against a local mirror of this repository, so no network
access is required and the production HTTPS-only default is untouched.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import sysconfig
import types
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]

# Import the package under test from THIS checkout only. A shared or qualified
# environment may hold an editable install of another stage; never test that one.
SRC_ROOT = REPO_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

import myceline  # noqa: E402
import myceline.launch as launch  # noqa: E402

assert Path(myceline.__file__).resolve().is_relative_to(SRC_ROOT.resolve()), (
    f"tests must import the checkout under test, got {myceline.__file__}"
)

INSTALL_SH = REPO_ROOT / "install.sh"
INSTALLER = INSTALL_SH.read_text(encoding="utf-8")

GIT = shutil.which("git")
BASH = shutil.which("bash") or "/bin/bash"


class InterfaceDouble:
    """Records the argv the launcher hands to an interface."""

    def __init__(self) -> None:
        self.calls: list[list[str]] = []

    def main(self) -> int:
        self.calls.append(list(sys.argv))
        return 0


def _install_interface(monkeypatch: pytest.MonkeyPatch, name: str) -> InterfaceDouble:
    double = InterfaceDouble()
    module = types.ModuleType(f"myceline.{name}")
    module.main = double.main  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, f"myceline.{name}", module)
    monkeypatch.setattr(myceline, name, module, raising=False)
    return double


@pytest.fixture
def per_user_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path]:
    """A temporary HOME plus its per-user Myceline data directory."""
    home = tmp_path / "home with spaces"
    home.mkdir()
    data = home / ".local" / "share" / "myceline"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("MYCELINE_HOME", str(data))
    for name in (
        "XDG_DATA_HOME",
        "MYCELINE_WORKSPACE",
        "MYCELINE_MODEL_MANIFEST",
        "MYCELINE_INTERFACE",
        "MYCELINE_CONFIG",
    ):
        monkeypatch.delenv(name, raising=False)
    return home, data


# --- launcher -----------------------------------------------------------------


def test_help_and_version_never_require_the_tui(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture) -> None:
    monkeypatch.setattr(myceline, "tui", None, raising=False)
    monkeypatch.delitem(sys.modules, "myceline.tui", raising=False)

    assert launch.main(["--help"]) == 0
    assert "usage: myceline" in capsys.readouterr().out
    assert "myceline.tui" not in sys.modules

    assert launch.main(["--version"]) == 0
    assert capsys.readouterr().out.startswith("myceline ")


def test_default_launch_starts_the_tui_in_a_per_user_workspace_outside_the_checkout(
    per_user_env: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    _, data = per_user_env
    double = _install_interface(monkeypatch, "tui")

    assert launch.main([]) == 0

    assert len(double.calls) == 1
    argv = double.calls[0]
    workspace = Path(argv[argv.index("--workspace") + 1])
    assert workspace == data / "workspace"
    assert not str(workspace).startswith(str(REPO_ROOT))
    assert "--controlled" not in argv
    assert "No local model is configured" in capsys.readouterr().err


def test_headless_flag_keeps_the_existing_cli(per_user_env: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch) -> None:
    _, data = per_user_env
    double = _install_interface(monkeypatch, "terminal")

    assert launch.main(["--headless"]) == 0

    argv = double.calls[0]
    assert Path(argv[argv.index("--workspace") + 1]) == data / "workspace"
    assert "--controlled" not in argv


def test_controlled_flag_and_passthrough_reach_the_tui(
    per_user_env: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    double = _install_interface(monkeypatch, "tui")

    assert launch.main(["--controlled", "--", "--future-flag", "value"]) == 0

    argv = double.calls[0]
    assert "--controlled" in argv
    assert argv[-2:] == ["--future-flag", "value"]


def test_config_file_is_used_and_command_line_beats_environment(
    per_user_env: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    _, data = per_user_env
    data.mkdir(parents=True)
    configured = data / "workspace-from-config"
    (data / "config.json").write_text(
        json.dumps({"workspace": str(configured), "interface": "headless"}), encoding="utf-8"
    )
    double = _install_interface(monkeypatch, "terminal")

    assert launch.main([]) == 0
    argv = double.calls[0]
    assert Path(argv[argv.index("--workspace") + 1]) == configured

    monkeypatch.setenv("MYCELINE_WORKSPACE", str(data / "workspace-from-env"))
    assert launch.main([]) == 0
    argv = double.calls[1]
    assert Path(argv[argv.index("--workspace") + 1]) == data / "workspace-from-env"

    explicit = data / "workspace-from-cli"
    assert launch.main(["--workspace", str(explicit)]) == 0
    argv = double.calls[2]
    assert Path(argv[argv.index("--workspace") + 1]) == explicit


def test_malformed_or_unknown_configuration_fails_closed(
    per_user_env: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    _, data = per_user_env
    data.mkdir(parents=True)
    double = _install_interface(monkeypatch, "tui")
    config = data / "config.json"

    config.write_text("{not json", encoding="utf-8")
    assert launch.main([]) == 2
    assert "not valid JSON" in capsys.readouterr().err

    config.write_text(json.dumps({"workspace": str(data), "telemetry": True}), encoding="utf-8")
    assert launch.main([]) == 2
    assert "unsupported keys" in capsys.readouterr().err

    config.write_text(json.dumps({"interface": "remote-inference"}), encoding="utf-8")
    assert launch.main([]) == 2
    assert "interface" in capsys.readouterr().err

    assert double.calls == []


def test_model_notice_is_truthful_and_disappears_with_a_manifest(
    per_user_env: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    _, data = per_user_env
    _install_interface(monkeypatch, "tui")

    assert launch.main([]) == 0
    err = capsys.readouterr().err
    assert "No local model is configured" in err
    assert "does not bundle, download, or pick model weights" in err
    assert "MYCELINE_MODEL_MANIFEST" in err
    assert "docs/install.md" in err

    workspace = data / "workspace"
    workspace.mkdir(parents=True)
    (workspace / "model-manifest.json").write_text("{}", encoding="utf-8")
    assert launch.main([]) == 0
    assert "No local model is configured" not in capsys.readouterr().err


def test_missing_tui_reports_one_exact_remediation(per_user_env: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture) -> None:
    monkeypatch.setitem(sys.modules, "myceline.tui", None)
    monkeypatch.delattr(myceline, "tui", raising=False)

    assert launch.main([]) == 1

    err = capsys.readouterr().err
    assert sys.executable in err
    assert "myceline[tui]" in err
    assert "--headless" in err


def test_entry_points_keep_the_headless_and_tui_commands() -> None:
    import tomllib

    scripts = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["scripts"]
    assert scripts["myceline"] == "myceline.launch:main"
    assert scripts["myceline-headless"] == "myceline.terminal:main"
    assert scripts["myceline-tui"] == "myceline.tui:main"


def test_installer_never_uses_sudo_or_edits_shell_profiles() -> None:
    assert not re.search(r"^\s*sudo\b", INSTALLER, re.MULTILINE)
    for profile in (".bashrc", ".zshrc", ".profile", "config.fish"):
        assert profile not in INSTALLER
    assert '"$VENV_PY" -m pip install' in INSTALLER
    assert "github.com/itecob/myceline-public" in INSTALLER


# --- installer ----------------------------------------------------------------
#
# The installer clones one constant URL: https://github.com/itecob/myceline-public.
# These tests never weaken that. They redirect that exact URL to a local mirror
# with an isolated git config (``url.<file://...>.insteadOf``), which is a git
# client-side rewrite, not a production source override.

OFFICIAL_URL = "https://github.com/itecob/myceline-public.git"


@pytest.fixture(scope="module")
def mirror(tmp_path_factory: pytest.TempPathFactory) -> dict[str, object]:
    """A local mirror repository of this working tree plus its head commit."""
    root = tmp_path_factory.mktemp("mirror")
    repo = root / "myceline-public.git"
    shutil.copytree(
        REPO_ROOT,
        repo,
        ignore=shutil.ignore_patterns(
            ".git", ".private-evidence", ".pytest_cache", ".cache", "__pycache__", "*.pyc"
        ),
    )
    identity = ["-c", "user.email=myceline-installer-tests", "-c", "user.name=Myceline Installer Tests"]
    subprocess.run([GIT, "-C", str(repo), "init", "-q", "-b", "main"], check=True)
    subprocess.run([GIT, "-C", str(repo), *identity, "add", "-A"], check=True)
    subprocess.run([GIT, "-C", str(repo), *identity, "commit", "-q", "-m", "local mirror for installer tests"], check=True)
    commit = subprocess.run(
        [GIT, "-C", str(repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()
    return {"repo": repo, "base_uri": repo.as_uri(), "ref": "main", "commit": commit}


def _git_config(home: Path, base_uri: str) -> Path:
    """Isolated global git config that rewrites the official URL to the mirror."""
    config = home / "isolated.gitconfig"
    config.write_text(
        f'[url "{base_uri}"]\n\tinsteadOf = {OFFICIAL_URL}\n',
        encoding="utf-8",
    )
    return config


def _installer_env(
    home: Path,
    mirror: dict[str, object],
    *,
    path: str | None = None,
    base_uri: str | None = None,
) -> dict[str, str]:
    env = {
        "HOME": str(home),
        "PATH": path if path is not None else os.environ.get("PATH", ""),
        "LANG": "C.UTF-8",
        "MYCELINE_REF": str(mirror["ref"]),
        "MYCELINE_EXTRAS": "",
        # Offline smoke install: build backend from the interpreter's own
        # site-packages instead of downloading build dependencies.
        "MYCELINE_PIP_ARGS": "--no-index --no-build-isolation",
        "PYTHONPATH": sysconfig.get_paths()["purelib"],
        "GIT_CONFIG_GLOBAL": str(_git_config(home, base_uri or str(mirror["base_uri"]))),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_ALLOW_PROTOCOL": "file",
    }
    return env


def _run_installer(env: dict[str, str], cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [BASH, str(INSTALL_SH), *args],
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
    )


def test_installer_source_is_a_constant_official_https_url() -> None:
    assert OFFICIAL_URL in INSTALLER
    for bypass in ("MYCELINE_REPO_URL", "MYCELINE_ALLOW_LOCAL_REPO", "--repo-url", "ALLOW_LOCAL"):
        assert bypass not in INSTALLER, bypass
    # Every github.com URL in the installer is the one official source, and no
    # variable or flag can replace it.
    assert set(re.findall(r"https://github\.com/[^\s\"']+", INSTALLER)) == {OFFICIAL_URL}


@pytest.mark.skipif(GIT is None, reason="git is required for installer tests")
def test_install_from_public_clone_into_spaced_paths_and_launch(
    tmp_path: Path, mirror: dict[str, object]
) -> None:
    home = tmp_path / "home with spaces"
    home.mkdir()
    env = _installer_env(home, mirror)

    result = _run_installer(env, tmp_path)
    assert result.returncode == 0, result.stderr
    assert "Run it now with:" in result.stdout
    assert "Launch it with: myceline" not in result.stdout

    data = home / ".local" / "share" / "myceline"
    checkout = data / "src" / "myceline-public"
    assert (checkout / "install.sh").is_file()
    assert (checkout / "src" / "myceline" / "launch.py").is_file()

    # The clone is the official source URL; only the test git client rewrote transport.
    origin = subprocess.run(
        [GIT, "-C", str(checkout), "config", "--get", "remote.origin.url"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    assert origin == OFFICIAL_URL

    # The mirror really carried this candidate commit, file for file.
    assert _sha256(checkout / "src" / "myceline" / "launch.py") == _sha256(SRC_ROOT / "myceline" / "launch.py")
    assert _sha256(checkout / "tests" / "test_install_launch.py") == _sha256(REPO_ROOT / "tests" / "test_install_launch.py")

    launcher = home / ".local" / "bin" / "myceline"
    assert launcher.is_file()
    assert os.access(launcher, os.X_OK)
    assert "myceline-launcher (generated by install.sh)" in launcher.read_text(encoding="utf-8")

    # The single reported command is the absolute executable and it really runs.
    reported = result.stdout.split("Run it now with:", 1)[1].strip().splitlines()[0].strip()
    assert reported == str(launcher)
    run_env = {key: value for key, value in env.items() if key != "PYTHONPATH"}
    smoke = subprocess.run([reported, "--version"], env=run_env, capture_output=True, text=True, timeout=120)
    assert smoke.returncode == 0, smoke.stderr
    assert smoke.stdout.startswith("myceline ")

    # The venv holds its own genuine install, not a shared editable environment.
    probe = subprocess.run(
        [str(data / "venv" / "bin" / "python"), "-c", "import myceline; print(myceline.__file__)"],
        env=run_env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert probe.returncode == 0, probe.stderr
    installed_at = Path(probe.stdout.strip()).resolve()
    assert installed_at.is_relative_to((data / "venv").resolve()), installed_at
    assert not installed_at.is_relative_to(SRC_ROOT.resolve())

    record = json.loads((data / "install.json").read_text(encoding="utf-8"))
    assert record["repository"] == OFFICIAL_URL
    assert record["commit"] == mirror["commit"]
    assert record["extras"] == ""

    # The command lives in the conventional per-user bin directory, not inside
    # the data directory, and no shell configuration was touched.
    assert not (data / "bin").exists()
    assert not (home / ".config").exists()
    for profile in (".bashrc", ".zshrc", ".profile"):
        assert not (home / profile).exists()


@pytest.mark.skipif(GIT is None, reason="git is required for installer tests")
def test_reinstall_is_an_idempotent_upgrade_of_our_own_install(
    tmp_path: Path, mirror: dict[str, object]
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    env = _installer_env(home, mirror)
    data = home / ".local" / "share" / "myceline"

    assert _run_installer(env, tmp_path).returncode == 0
    first = json.loads((data / "install.json").read_text(encoding="utf-8"))["commit"]

    second = _run_installer(env, tmp_path)
    assert second.returncode == 0, second.stderr
    assert "updating:" in second.stdout
    assert json.loads((data / "install.json").read_text(encoding="utf-8"))["commit"] == first
    assert (home / ".local" / "bin" / "myceline").is_file()


@pytest.mark.skipif(GIT is None, reason="git is required for installer tests")
def test_reports_path_command_when_the_launcher_is_already_on_path(
    tmp_path: Path, mirror: dict[str, object]
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    env = _installer_env(home, mirror, path=f"{home / '.local' / 'bin'}:{os.environ.get('PATH', '')}")

    result = _run_installer(env, tmp_path)

    assert result.returncode == 0, result.stderr
    assert "Launch it with: myceline" in result.stdout
    assert "Run it now with:" not in result.stdout


@pytest.mark.skipif(GIT is None, reason="git is required for installer tests")
def test_refuses_unrelated_directory_and_foreign_command(
    tmp_path: Path, mirror: dict[str, object]
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    env = _installer_env(home, mirror)
    data = home / ".local" / "share" / "myceline"
    checkout = data / "src" / "myceline-public"
    checkout.mkdir(parents=True)
    (checkout / "someone-elses-file.txt").write_text("do not touch", encoding="utf-8")

    blocked = _run_installer(env, tmp_path)
    assert blocked.returncode != 0
    assert "refusing to overwrite unrelated directory" in blocked.stderr
    assert (checkout / "someone-elses-file.txt").read_text(encoding="utf-8") == "do not touch"

    shutil.rmtree(checkout)
    launcher = home / ".local" / "bin" / "myceline"
    launcher.parent.mkdir(parents=True)
    launcher.write_text("#!/bin/sh\necho not ours\n", encoding="utf-8")

    blocked = _run_installer(env, tmp_path)
    assert blocked.returncode != 0
    assert "refusing to overwrite existing command" in blocked.stderr
    assert launcher.read_text(encoding="utf-8") == "#!/bin/sh\necho not ours\n"


@pytest.mark.skipif(GIT is None, reason="git is required for installer tests")
def test_reports_missing_git_and_missing_or_old_python_cleanly(
    tmp_path: Path, mirror: dict[str, object]
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    empty = tmp_path / "empty-path"
    empty.mkdir()

    no_git = _run_installer(_installer_env(home, mirror, path=str(empty)), tmp_path)
    assert no_git.returncode != 0
    assert "git is required" in no_git.stderr

    shims = tmp_path / "shims"
    shims.mkdir()
    (shims / "git").symlink_to(GIT)
    no_python = _run_installer(_installer_env(home, mirror, path=str(shims)), tmp_path)
    assert no_python.returncode != 0
    assert "Python >= 3.12 is required" in no_python.stderr

    old = shims / "python3"
    old.write_text('#!/bin/sh\n[ "$1" = "-c" ] && echo 3.11.9\nexit 1\n', encoding="utf-8")
    old.chmod(0o755)
    too_old = _run_installer(_installer_env(home, mirror, path=str(shims)), tmp_path)
    assert too_old.returncode != 0
    assert "Python 3.11.9" in too_old.stderr

    assert not (home / ".local").exists()


@pytest.mark.skipif(GIT is None, reason="git is required for installer tests")
def test_clone_failure_is_clean_and_leaves_no_partial_install(
    tmp_path: Path, mirror: dict[str, object]
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    env = _installer_env(home, mirror, base_uri=(tmp_path / "missing-mirror" / "myceline-public.git").as_uri())

    result = _run_installer(env, tmp_path)

    assert result.returncode != 0
    assert "failed to clone" in result.stderr
    assert "No changes were made" in result.stderr
    data = home / ".local" / "share" / "myceline"
    assert not (data / "src" / "myceline-public").exists()
    leftovers = list((data / "src").glob(".myceline-public.tmp.*")) if (data / "src").exists() else []
    assert leftovers == []
    assert not (home / ".local" / "bin" / "myceline").exists()


@pytest.mark.skipif(GIT is None, reason="git is required for installer tests")
def test_explicit_interpreter_in_a_path_with_spaces_is_honoured(
    tmp_path: Path, mirror: dict[str, object]
) -> None:
    """MYCELINE_PYTHON must not be word-split; a symlink or a wrapper may be used."""
    home = tmp_path / "home"
    home.mkdir()
    shims = tmp_path / "shims"
    shims.mkdir()
    for tool in ("git", "mkdir", "ls", "grep", "chmod", "mv", "rmdir", "rm", "cat", "sed", "tr", "ln", "awk"):
        found = shutil.which(tool)
        if found:
            (shims / tool).symlink_to(found)
    interpreters = tmp_path / "interpreter dir"
    interpreters.mkdir()
    real = Path(sys.executable)
    symlinked = interpreters / "python3"
    symlinked.symlink_to(real)
    sentinel = tmp_path / "wrapper-invoked"
    wrapper = interpreters / "pywrap"
    wrapper.write_text(f'#!/bin/sh\necho invoked >> "{sentinel}"\nexec "{real}" "$@"\n', encoding="utf-8")
    wrapper.chmod(0o755)

    env = _installer_env(home, mirror, path=str(shims))
    env["MYCELINE_PYTHON"] = str(symlinked)
    (tmp_path / "run-symlink").mkdir()
    assert _run_installer(env, tmp_path / "run-symlink").returncode == 0

    env["MYCELINE_PYTHON"] = str(wrapper)
    (tmp_path / "run-wrapper").mkdir()
    result = _run_installer(env, tmp_path / "run-wrapper")
    assert result.returncode == 0, result.stderr

    # The spaced path was executed verbatim: the wrapper really ran.
    assert sentinel.is_file()
    record = json.loads((home / ".local" / "share" / "myceline" / "install.json").read_text(encoding="utf-8"))
    expected = subprocess.run(
        [str(real), "-c", 'import sys; print("%d.%d" % sys.version_info[:2])'],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    assert record["python"] == expected

    # Static guard: the selected interpreter is an array element, never an unquoted expansion.
    assert 'PYTHON_CANDIDATES+=("$MYCELINE_PYTHON")' in INSTALLER
    assert "${MYCELINE_PYTHON:-} python3" not in INSTALLER


@pytest.mark.skipif(GIT is None, reason="git is required for installer tests")
def test_preexisting_unrelated_venv_is_refused_and_left_untouched(
    tmp_path: Path, mirror: dict[str, object]
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    env = _installer_env(home, mirror)
    data = home / ".local" / "share" / "myceline"
    venv = data / "venv"
    (venv / "bin").mkdir(parents=True)
    (venv / "bin" / "python").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    (venv / "bin" / "python").chmod(0o755)
    (venv / "someone-elses-venv.txt").write_text("keep me", encoding="utf-8")

    refused = _run_installer(env, tmp_path)

    assert refused.returncode != 0
    assert "refusing to reuse" in refused.stderr
    assert "did not create it" in refused.stderr
    assert (venv / "someone-elses-venv.txt").read_text(encoding="utf-8") == "keep me"
    assert (venv / "bin" / "python").read_text(encoding="utf-8") == "#!/bin/sh\nexit 0\n"
    # Nothing of ours was written into the pre-existing environment or its data dir.
    assert not (data / ".myceline-install-marker").exists()
    assert not (home / ".local" / "bin" / "myceline").exists()


@pytest.mark.skipif(GIT is None, reason="git is required for installer tests")
def test_failed_first_install_can_be_rerun(tmp_path: Path, mirror: dict[str, object]) -> None:
    """A marker written before our venv means a partial first install can retry."""
    home = tmp_path / "home"
    home.mkdir()
    env = _installer_env(home, mirror)
    data = home / ".local" / "share" / "myceline"
    venv = data / "venv"
    (venv / "bin").mkdir(parents=True)
    (venv / "bin" / "junk").write_text("partial", encoding="utf-8")
    (data / ".myceline-install-marker").write_text("myceline-install-marker v1 (install.sh)\n", encoding="utf-8")

    result = _run_installer(env, tmp_path)

    assert result.returncode == 0, result.stderr
    assert "recreating incomplete" in result.stdout
    assert not (venv / "bin" / "junk").exists()
    assert os.access(venv / "bin" / "python", os.X_OK)
    assert (home / ".local" / "bin" / "myceline").is_file()
    assert "myceline-install-marker v1 (install.sh)" in INSTALLER


@pytest.mark.skipif(GIT is None, reason="git is required for installer tests")
def test_symlinked_critical_paths_are_refused_not_followed(
    tmp_path: Path, mirror: dict[str, object]
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    data = home / ".local" / "share" / "myceline"
    data.mkdir(parents=True)
    outside = tmp_path / "outside.json"
    outside.write_text("original", encoding="utf-8")

    for name, make in (
        ("install.json", lambda: (data / "install.json").symlink_to(outside)),
        ("venv", lambda: _symlink_venv(tmp_path, data)),
    ):
        env = _installer_env(home, mirror)
        make()
        refused = _run_installer(env, tmp_path)
        assert refused.returncode != 0, name
        assert "symlink" in refused.stderr, name
        assert outside.read_text(encoding="utf-8") == "original", name
        assert not (home / ".local" / "bin" / "myceline").exists(), name
        _cleanup_link(data, name)


def _symlink_venv(tmp_path: Path, data: Path) -> None:
    target = tmp_path / "elsewhere-venv"
    (target / "bin").mkdir(parents=True)
    (target / "bin" / "python").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    (data / "venv").symlink_to(target)


def _cleanup_link(data: Path, name: str) -> None:
    link = data / name
    if link.is_symlink():
        link.unlink()
    elif link.is_dir():
        shutil.rmtree(link)
    elif link.exists():
        link.unlink()
    shutil.rmtree(data / "src", ignore_errors=True)


def _sha256(path: Path) -> str:
    import hashlib

    return hashlib.sha256(path.read_bytes()).hexdigest()
