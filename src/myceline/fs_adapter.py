"""Controlled filesystem adapter for the M1 vertical slice."""

from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import Any

from .types import Proposal


class FilesystemAdapterError(RuntimeError):
    """Raised when a filesystem adapter request is outside the controlled workspace."""

    invariant_id = "symlink_escape"


class FilesystemHardLinkError(FilesystemAdapterError):
    """Raised when a controlled-workspace path aliases an inode through a hard link."""

    invariant_id = "hard_link_rejected"


class FilesystemAdapter:
    """Read/write/delete adapter rooted at one controlled workspace directory."""

    PREFIX = "/workspace/"

    def __init__(self, root: Path | str) -> None:
        self._root = Path(root).resolve()
        self._root.mkdir(parents=True, exist_ok=True)

    def _relative_parts(self, resource: str) -> tuple[str, ...]:
        if not isinstance(resource, str) or not resource.startswith(self.PREFIX):
            raise FilesystemAdapterError("resource must be under /workspace/")
        relative = resource[len(self.PREFIX):]
        if not relative or relative.startswith("/"):
            raise FilesystemAdapterError("resource must name a file under /workspace/")
        parts = Path(relative).parts
        if any(part in {"", ".", ".."} for part in parts):
            raise FilesystemAdapterError("resource must not contain traversal components")
        return parts

    @staticmethod
    def _reject_hardlink(path: Path) -> None:
        try:
            info = path.lstat()
        except FileNotFoundError:
            return
        except OSError as error:
            raise FilesystemAdapterError("filesystem metadata unavailable") from error
        if stat.S_ISREG(info.st_mode) and info.st_nlink > 1:
            raise FilesystemHardLinkError("hard-linked files are not allowed in the controlled workspace")

    def canonical_resource(self, resource: str) -> str:
        parts = self._relative_parts(resource)
        lexical = self._root.joinpath(*parts)
        try:
            resolved = lexical.resolve(strict=False)
        except (OSError, RuntimeError) as error:
            raise FilesystemAdapterError("symlink resolution failed") from error
        if resolved == self._root or self._root not in resolved.parents:
            raise FilesystemAdapterError("resource escapes the controlled workspace")
        self._reject_hardlink(resolved)
        return self.PREFIX + resolved.relative_to(self._root).as_posix()

    def _resolve(self, resource: str) -> Path:
        parts = self._relative_parts(resource)
        current = self._root
        for part in parts:
            current = current / part
            if current.is_symlink():
                raise FilesystemAdapterError("symlink traversal is not allowed")
        candidate = current.resolve()
        if candidate == self._root or self._root not in candidate.parents:
            raise FilesystemAdapterError("resource escapes the controlled workspace")
        self._reject_hardlink(candidate)
        return candidate

    def read(self, resource: str) -> str:
        return self._resolve(resource).read_text(encoding="utf-8")

    def write(self, resource: str, content: str) -> str:
        if not isinstance(content, str):
            raise FilesystemAdapterError("content must be a string")
        target = self._resolve(resource)
        target.parent.mkdir(parents=True, exist_ok=True)
        data = content.encode("utf-8")
        flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(target, flags, 0o666)
        except OSError as error:
            raise FilesystemAdapterError("write target is not a safe regular file") from error
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise FilesystemAdapterError("write target must be a regular file")
            if info.st_nlink > 1:
                raise FilesystemHardLinkError("hard-linked files are not allowed in the controlled workspace")
            os.ftruncate(fd, 0)
            with os.fdopen(fd, "wb") as handle:
                fd = -1
                handle.write(data)
        finally:
            if fd >= 0:
                os.close(fd)
        return str(target.relative_to(self._root))

    def delete(self, resource: str) -> str:
        target = self._resolve(resource)
        target.unlink()
        return str(target.relative_to(self._root))

    def exists(self, resource: str) -> bool:
        return self._resolve(resource).exists()


class FilesystemExecutor:
    """Gate-facing executor. It accepts only closed-schema Proposal objects."""

    def __init__(self, adapter: FilesystemAdapter) -> None:
        self._adapter = adapter

    def __call__(self, proposal: Proposal) -> dict[str, Any]:
        if not isinstance(proposal, Proposal):
            raise TypeError("executor accepts Proposal objects only")
        if proposal.capability == "fs.read":
            return {"capability": "fs.read", "content": self._adapter.read(proposal.resource)}
        if proposal.capability == "fs.write":
            content = proposal.arguments.get("content")
            if not isinstance(content, str):
                raise FilesystemAdapterError("fs.write requires string argument content")
            return {"capability": "fs.write", "written": self._adapter.write(proposal.resource, content)}
        if proposal.capability == "fs.delete":
            return {"capability": "fs.delete", "deleted": self._adapter.delete(proposal.resource)}
        raise FilesystemAdapterError(f"unsupported filesystem capability: {proposal.capability}")
