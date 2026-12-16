from __future__ import annotations

import importlib.util
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def load_checker():
    path = REPO / "scripts" / "public_safety_check.py"
    spec = importlib.util.spec_from_file_location("public_safety_check", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


checker = load_checker()


def test_clean_public_text_passes() -> None:
    assert checker.scan_text("docs/example.md", "Nexus Auto requests `nexus/auto`. Example user test@example.com.\n") == []


def test_placeholder_home_model_path_is_allowed() -> None:
    assert checker.scan_text("tests/example.py", "path = '/home/model/.profile'\n") == []


def test_local_absolute_path_is_flagged() -> None:
    text = "path = '/" + "mnt/" + "development/projects/private'\n"
    assert any("local absolute path" in item for item in checker.scan_text("docs/example.md", text))


def test_personal_email_is_flagged() -> None:
    text = "contact alice@" + "internal.invalid\n"
    assert any("personal email" in item for item in checker.scan_text("docs/example.md", text))


def test_uuid_outside_tests_is_flagged() -> None:
    text = "session " + "12345678-1234-4234-8234-123456789abc\n"
    assert any("UUID/session" in item for item in checker.scan_text("docs/example.md", text))


def test_zero_uuid_fixture_is_allowed() -> None:
    text = "00000000-0000-4000-8000-000000000000\n"
    assert checker.scan_text("docs/example.md", text) == []


def test_machine_fingerprint_is_flagged() -> None:
    text = "GPU: " + "RTX " + "3060\n"
    assert any("machine fingerprint" in item for item in checker.scan_text("docs/example.md", text))


def test_credential_shape_is_flagged() -> None:
    text = "token=" + "ghp_" + "A" * 36 + "\n"
    assert any("credential-shaped secret" in item for item in checker.scan_text("docs/example.md", text))


def test_private_key_marker_is_flagged() -> None:
    text = "-----BEGIN " + "PRIVATE KEY-----\n"
    assert any("credential-shaped secret" in item for item in checker.scan_text("docs/example.md", text))
