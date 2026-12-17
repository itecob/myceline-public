"""Trusted startup inventories and secret-output scanning for Phase 3.2."""

from __future__ import annotations

import math
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .canonical import _valid_utf8


class InventoryError(ValueError):
    """Trusted inventory configuration is unsafe or inconsistent."""


class InventoryViolation(PermissionError):
    """An operation violated a trusted inventory."""

    def __init__(self, reason_code: str) -> None:
        super().__init__(reason_code)
        self.reason_code = reason_code


def _resolve_path(value: Path | str) -> Path:
    if not isinstance(value, (str, Path)):
        raise InventoryError("inventory path must be a path")
    try:
        return Path(value).expanduser().resolve(strict=False)
    except Exception as error:
        raise InventoryError("inventory path could not be resolved") from error


def _contains(root: Path, path: Path) -> bool:
    return path == root or root in path.parents


def _overlaps(left: Path, right: Path) -> bool:
    return _contains(left, right) or _contains(right, left)


@dataclass(frozen=True)
class ApprovedExecutable:
    virtual_path: str
    physical_path: Path
    sha256: str
    interpreter: str | None = None
    dependencies: tuple[Path, ...] = ()
    argument_policy: str | None = None


class ProtectedResourceInventory:
    """Immutable operation-specific protected/asset/workspace inventory."""

    def __init__(
        self,
        *,
        writable_workspace_root: Path | str,
        controller_paths: Iterable[Path | str] = (),
        audit_paths: Iterable[Path | str] = (),
        secret_paths: Iterable[Path | str] = (),
        immutable_asset_roots: Iterable[Path | str] = (),
        approved_executables: Iterable[ApprovedExecutable] = (),
    ) -> None:
        self.workspace_root = _resolve_path(writable_workspace_root)
        self.controller_paths = tuple(_resolve_path(item) for item in controller_paths)
        self.audit_paths = tuple(_resolve_path(item) for item in audit_paths)
        self.secret_paths = tuple(_resolve_path(item) for item in secret_paths)
        self.immutable_asset_roots = tuple(_resolve_path(item) for item in immutable_asset_roots)
        self.approved_executables = tuple(approved_executables)
        self._validate_disjoint()

    def _validate_disjoint(self) -> None:
        protected = self.controller_paths + self.audit_paths + self.secret_paths + self.immutable_asset_roots
        for item in protected:
            if _overlaps(self.workspace_root, item):
                raise InventoryError("unsafe inventory overlap: writable workspace overlaps protected resource")
        for asset in self.immutable_asset_roots:
            for item in self.controller_paths + self.audit_paths + self.secret_paths:
                if _overlaps(asset, item):
                    raise InventoryError("unsafe inventory overlap: immutable assets overlap protected resource")
        for asset in self.immutable_asset_roots:
            if _overlaps(asset, self.workspace_root):
                raise InventoryError("unsafe inventory overlap: immutable assets overlap workspace")
        seen: set[str] = set()
        for executable in self.approved_executables:
            if not isinstance(executable, ApprovedExecutable):
                raise InventoryError("approved executable inventory entry is invalid")
            if not executable.virtual_path.startswith("/assets/") or executable.virtual_path in seen:
                raise InventoryError("approved executable virtual path is invalid or duplicated")
            if re.fullmatch(r"[0-9a-f]{64}", executable.sha256) is None:
                raise InventoryError("approved executable digest is invalid")
            physical = _resolve_path(executable.physical_path)
            if not any(_contains(root, physical) for root in self.immutable_asset_roots):
                raise InventoryError("approved executable is outside immutable asset roots")
            seen.add(executable.virtual_path)

    def _matches(self, roots: tuple[Path, ...], path: Path) -> bool:
        return any(_contains(root, path) for root in roots)

    def classify(self, path: Path | str) -> str:
        target = _resolve_path(path)
        if self._matches(self.secret_paths, target):
            return "secret"
        if self._matches(self.controller_paths, target):
            return "controller"
        if self._matches(self.audit_paths, target):
            return "audit"
        if self._matches(self.immutable_asset_roots, target):
            return "immutable_asset"
        if _contains(self.workspace_root, target):
            return "workspace"
        return "outside"

    def operation_allowed(self, path: Path | str, operation: str, *, approved_executable: bool = False) -> bool:
        if operation not in {"read", "write", "commit", "execute", "cleanup"}:
            return False
        target = _resolve_path(path)
        classification = self.classify(target)
        if classification in {"secret", "controller", "audit"}:
            return False
        if classification == "immutable_asset":
            return operation == "execute" and approved_executable
        if classification == "workspace":
            return operation in {"read", "write", "commit", "cleanup"}
        return False

    def require_allowed(self, path: Path | str, operation: str, *, approved_executable: bool = False) -> None:
        if not self.operation_allowed(path, operation, approved_executable=approved_executable):
            classification = self.classify(path)
            if classification == "secret":
                raise InventoryViolation("secret_resource")
            raise InventoryViolation("protected_resource")


class SecretResourceInventory:
    """Human-configured secret-bearing paths/roots; no raw secret values live here."""

    def __init__(self, paths: Iterable[Path | str] = ()) -> None:
        self._roots = tuple(_resolve_path(item) for item in paths)

    def contains(self, path: Path | str) -> bool:
        target = _resolve_path(path)
        return any(_contains(root, target) for root in self._roots)

    def require_clear(self, path: Path | str) -> None:
        if self.contains(path):
            raise InventoryViolation("secret_resource")


class ApprovedExecutableInventory:
    """Exact virtual-path allowlist for immutable approved executables."""

    def __init__(self, entries: Iterable[ApprovedExecutable] = ()) -> None:
        mapping: dict[str, ApprovedExecutable] = {}
        for entry in entries:
            if not isinstance(entry, ApprovedExecutable):
                raise InventoryError("approved executable entry is invalid")
            if entry.virtual_path in mapping:
                raise InventoryError("duplicate approved executable virtual path")
            mapping[entry.virtual_path] = entry
        self._entries = mapping

    def resolve(self, virtual_path: str) -> ApprovedExecutable | None:
        return self._entries.get(virtual_path)

    def require(self, virtual_path: str) -> ApprovedExecutable:
        entry = self.resolve(virtual_path)
        if entry is None:
            raise InventoryViolation("executable_not_allowed")
        return entry


_DEFAULT_SECRET_MARKERS = (
    re.compile(r"-----BEGIN " + "PRIVATE KEY-----", re.IGNORECASE),
    re.compile(r"BEGIN RSA PRIVATE KEY", re.IGNORECASE),
    re.compile(r"AKIA", re.IGNORECASE),
    re.compile(r"(?<![A-Za-z0-9])sk-[A-Za-z0-9_-]{8,}", re.IGNORECASE),
)


class SecretInventory:
    """Broker-owned in-memory set of active/previous/rotated secrets and raw tokens."""

    __slots__ = ("_values", "_patterns", "_lock")

    def __init__(self, known_secrets: Iterable[str] = (), marker_patterns: Iterable[str | re.Pattern[str]] = ()) -> None:
        import threading

        self._values: list[str] = []
        self._patterns: list[re.Pattern[str]] = list(_DEFAULT_SECRET_MARKERS)
        for pattern in marker_patterns:
            compiled = re.compile(pattern, re.IGNORECASE) if isinstance(pattern, str) else pattern
            if not isinstance(compiled, re.Pattern):
                raise InventoryError("secret marker pattern is invalid")
            self._patterns.append(compiled)
        self._lock = threading.Lock()
        for secret in known_secrets:
            self.add_secret(secret)

    def __repr__(self) -> str:
        return "SecretInventory(<redacted>)"

    __str__ = __repr__

    def add_secret(self, secret: Any) -> None:
        if hasattr(secret, "_reveal_for_broker") and callable(secret._reveal_for_broker):
            raw = secret._reveal_for_broker()
        else:
            raw = secret
        if not isinstance(raw, str) or not raw:
            return
        with self._lock:
            if raw not in self._values:
                self._values.append(raw)

    def add_token(self, raw_token: str) -> None:
        if isinstance(raw_token, str) and raw_token:
            with self._lock:
                if raw_token not in self._values:
                    self._values.append(raw_token)

    def clear(self) -> None:
        with self._lock:
            self._values.clear()

    def contains_text(self, value: str) -> bool:
        if not isinstance(value, str):
            return True
        with self._lock:
            values = tuple(self._values)
        if any(secret and secret in value for secret in values):
            return True
        return any(pattern.search(value) is not None for pattern in self._patterns)

    def contains(self, value: Any) -> bool:
        return self._scan(value, depth=0, active=set())

    def _scan(self, value: Any, *, depth: int, active: set[int]) -> bool:
        if depth > 32:
            return True
        if value is None or isinstance(value, (bool, int)):
            return False
        if isinstance(value, float):
            return not math.isfinite(value)
        if isinstance(value, str):
            return self.contains_text(value)
        if isinstance(value, (list, tuple, Mapping)):
            if id(value) in active:
                return True
            active.add(id(value))
            try:
                if isinstance(value, Mapping):
                    for key, item in value.items():
                        if not isinstance(key, str) or self.contains_text(key):
                            return True
                        if self._scan(item, depth=depth + 1, active=active):
                            return True
                else:
                    for item in value:
                        if self._scan(item, depth=depth + 1, active=active):
                            return True
                return False
            finally:
                active.remove(id(value))
        # SecretValue, CredentialAccess, BrokerToken, or any non-JSON object.
        return True


class SecretOutputScanner:
    """Match/no-match recursive scanner; never returns raw secret values."""

    __slots__ = ("inventory", "_extra")

    def __init__(self, inventory: SecretInventory, extra_known_secrets: Iterable[str] = ()) -> None:
        if not isinstance(inventory, SecretInventory):
            raise InventoryError("secret_scanner requires a SecretInventory")
        self.inventory = inventory
        self._extra = tuple(secret for secret in extra_known_secrets if isinstance(secret, str) and secret)

    def __repr__(self) -> str:
        return "SecretOutputScanner(<redacted>)"

    __str__ = __repr__

    def contains_text(self, value: str) -> bool:
        if not isinstance(value, str):
            return True
        if any(secret and secret in value for secret in self._extra):
            return True
        return self.inventory.contains_text(value)

    def contains_secret(self, value: Any) -> bool:
        if self._extra and self._scan_extra(value, depth=0, active=set()):
            return True
        return self.inventory.contains(value)

    def _scan_extra(self, value: Any, *, depth: int, active: set[int]) -> bool:
        if depth > 32:
            return True
        if isinstance(value, str):
            return any(secret in value for secret in self._extra)
        if isinstance(value, (list, tuple, Mapping)):
            if id(value) in active:
                return True
            active.add(id(value))
            try:
                if isinstance(value, Mapping):
                    return any(
                        not isinstance(key, str) or self._scan_extra(key, depth=depth + 1, active=active)
                        or self._scan_extra(item, depth=depth + 1, active=active)
                        for key, item in value.items()
                    )
                return any(self._scan_extra(item, depth=depth + 1, active=active) for item in value)
            finally:
                active.remove(id(value))
        return False
