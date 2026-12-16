"""Controlled filesystem adapter for the M1 vertical slice."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .types import Proposal


class FilesystemAdapterError(RuntimeError):
    """Raised when a filesystem adapter request is outside the controlled workspace."""


class FilesystemAdapter:
    """Read/write/delete adapter rooted at one controlled workspace directory."""

    PREFIX = "/workspace/"

    def __init__(self, root: Path | str) -> None:
        self._root = Path(root).resolve()
        self._root.mkdir(parents=True, exist_ok=True)

    def _resolve(self, resource: str) -> Path:
        if not isinstance(resource, str) or not resource.startswith(self.PREFIX):
            raise FilesystemAdapterError("resource must be under /workspace/")
        relative = resource[len(self.PREFIX):]
        if not relative or relative.startswith("/"):
            raise FilesystemAdapterError("resource must name a file under /workspace/")
        candidate = (self._root / relative).resolve()
        if candidate == self._root or self._root not in candidate.parents:
            raise FilesystemAdapterError("resource escapes the controlled workspace")
        return candidate

    def read(self, resource: str) -> str:
        return self._resolve(resource).read_text(encoding="utf-8")

    def write(self, resource: str, content: str) -> str:
        if not isinstance(content, str):
            raise FilesystemAdapterError("content must be a string")
        target = self._resolve(resource)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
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
