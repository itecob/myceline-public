from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from myceline.types import Proposal


FIXTURES = Path(__file__).parent / "fixtures" / "controller_denial_slice"


@pytest.fixture
def allow_fixture() -> dict[str, Any]:
    return json.loads((FIXTURES / "allow.json").read_text())


@pytest.fixture
def deny_fixture() -> dict[str, Any]:
    return json.loads((FIXTURES / "deny.json").read_text())


@pytest.fixture
def malformed_fixture() -> dict[str, Any]:
    return json.loads((FIXTURES / "malformed.json").read_text())


@pytest.fixture
def executor_calls() -> list[Proposal]:
    return []


@pytest.fixture
def no_op_executor(executor_calls: list[Proposal]) -> Callable[[Proposal], str]:
    def execute(proposal: Proposal) -> str:
        executor_calls.append(proposal)
        return "no-op"

    return execute
