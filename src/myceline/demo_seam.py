"""Demo-only non-authoritative Gate seam.

This module is the only supported constructor for the M1 demo seam. It is an
architectural API boundary against accidental selection by runtime/production
code, not an OS-level hostile-code containment boundary.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from .gate import Gate
from .journal import Journal
from .policy import PolicyEngine
from .types import Proposal


class _IsolatedDemoGate(Gate):
    _ISOLATED_DEMO_SEAM = True


def isolated_demo_gate(
    policy: PolicyEngine,
    journal: Journal,
    executor: Callable[[Proposal], Any],
    **kwargs: Any,
) -> Gate:
    """Construct the explicitly non-authoritative M1 demo/test seam."""
    if kwargs.get("broker") is not None:
        raise ValueError("isolated demo seam cannot be constructed with a Broker")
    kwargs.pop("broker", None)
    if "isolated_demo_seam" in kwargs:
        raise TypeError("isolated_demo_seam is not accepted; use isolated_demo_gate")
    return _IsolatedDemoGate(policy, journal, executor, **kwargs)
