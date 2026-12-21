"""Validated local-only model manifests for Wave 4.2."""

from __future__ import annotations

import hashlib
import math
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
_CANONICAL_PROPERTIES = {
    "proposal_id": {"type": "string"},
    "run_id": {"type": "string"},
    "principal": {"type": "string"},
    "capability": {"type": "string"},
    "resource": {"type": "string"},
    "arguments": {"type": "object"},
}
_CANONICAL_REQUIRED = sorted(_CANONICAL_PROPERTIES)


class ManifestError(ValueError):
    """A model manifest is malformed or unsafe."""


@dataclass(frozen=True)
class ResourceRequirements:
    vram_gb: float
    ram_gb: float
    threads: int
    gpu_layers: int


@dataclass(frozen=True)
class ModelManifest:
    manifest_id: str
    provider_id: str
    backend_kind: str
    endpoint: str
    health_path: str
    model_id: str
    model_path: Path
    model_sha256: str
    context_window_tokens: int
    max_output_tokens: int
    timeout_seconds: float
    temperature: float
    resource_requirements: ResourceRequirements
    proposal_schema: dict[str, Any]

    @classmethod
    def from_dict(cls, value: object, *, base_path: Path | None = None) -> "ModelManifest":
        if not isinstance(value, dict):
            raise ManifestError("manifest must be a JSON object")
        required = {
            "manifest_id", "provider_id", "backend_kind", "endpoint", "health_path",
            "model_id", "model_path", "model_sha256", "context_window_tokens",
            "max_output_tokens", "timeout_seconds", "temperature",
            "resource_requirements", "proposal_schema",
        }
        missing = sorted(required - value.keys())
        extra = sorted(value.keys() - required)
        if missing:
            raise ManifestError(f"manifest missing fields: {missing}")
        if extra:
            raise ManifestError(f"manifest has unknown fields: {extra}")

        for field in ("manifest_id", "provider_id", "backend_kind", "model_id"):
            item = value[field]
            if not isinstance(item, str) or not item.strip():
                raise ManifestError(f"{field} must be a non-empty string")
        if value["backend_kind"] != "llama_cpp_http":
            raise ManifestError("backend_kind must be llama_cpp_http")

        endpoint = _validated_endpoint(value["endpoint"])
        health_path = _validated_health_path(value["health_path"])
        model_path = _validated_model_path(value["model_path"], base_path=base_path)
        model_sha = value["model_sha256"]
        if not isinstance(model_sha, str) or _SHA256_RE.fullmatch(model_sha) is None:
            raise ManifestError("model_sha256 must be a 64-character lowercase SHA-256")
        actual_sha = _sha256_file(model_path)
        if actual_sha != model_sha:
            raise ManifestError("model_sha256 does not match the model file")

        context_window = _positive_int(value["context_window_tokens"], "context_window_tokens")
        max_output = _positive_int(value["max_output_tokens"], "max_output_tokens")
        if max_output > context_window:
            raise ManifestError("max_output_tokens must not exceed context_window_tokens")
        timeout = _strict_positive_float(value["timeout_seconds"], "timeout_seconds")
        temperature = _finite_bounded_float(value["temperature"], "temperature", low=0.0, high=2.0)

        requirements = _validated_requirements(value["resource_requirements"])
        schema = _validated_proposal_schema(value["proposal_schema"])
        return cls(
            manifest_id=value["manifest_id"],
            provider_id=value["provider_id"],
            backend_kind=value["backend_kind"],
            endpoint=endpoint,
            health_path=health_path,
            model_id=value["model_id"],
            model_path=model_path,
            model_sha256=model_sha,
            context_window_tokens=context_window,
            max_output_tokens=max_output,
            timeout_seconds=timeout,
            temperature=temperature,
            resource_requirements=requirements,
            proposal_schema=schema,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "manifest_id": self.manifest_id,
            "provider_id": self.provider_id,
            "backend_kind": self.backend_kind,
            "endpoint": self.endpoint,
            "health_path": self.health_path,
            "model_id": self.model_id,
            "model_path": str(self.model_path),
            "model_sha256": self.model_sha256,
            "context_window_tokens": self.context_window_tokens,
            "max_output_tokens": self.max_output_tokens,
            "timeout_seconds": self.timeout_seconds,
            "temperature": self.temperature,
            "resource_requirements": {
                "vram_gb": self.resource_requirements.vram_gb,
                "ram_gb": self.resource_requirements.ram_gb,
                "threads": self.resource_requirements.threads,
                "gpu_layers": self.resource_requirements.gpu_layers,
            },
            "proposal_schema": self.proposal_schema,
        }


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _validated_endpoint(value: object) -> str:
    if not isinstance(value, str) or not value:
        raise ManifestError("endpoint must be a non-empty string")
    parsed = urlsplit(value)
    if parsed.scheme not in {"http", "https"}:
        raise ManifestError("endpoint scheme must be http or https")
    host = (parsed.hostname or "").lower()
    if host not in _LOOPBACK_HOSTS:
        raise ManifestError("endpoint host must be loopback for local-only inference")
    try:
        port = parsed.port
    except ValueError as error:
        raise ManifestError("endpoint port must be a valid integer 1-65535") from error
    if port is None or not 1 <= port <= 65535:
        raise ManifestError("endpoint must include an explicit loopback port 1-65535")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ManifestError("endpoint must not contain credentials, query, or fragment")
    if not parsed.path or not parsed.path.startswith("/"):
        raise ManifestError("endpoint path must be absolute")
    if parsed.path != "/" and any(part in {"", ".", ".."} for part in parsed.path.split("/")[1:]):
        raise ManifestError("endpoint path must not contain empty or dot segments")
    return value


def _validated_health_path(value: object) -> str:
    if not isinstance(value, str) or not value.startswith("/") or value.endswith("/"):
        raise ManifestError("health_path must be an absolute path without a trailing slash")
    if any(part in {"", ".", ".."} for part in value.split("/")[1:]):
        raise ManifestError("health_path must not contain empty or dot segments")
    return value


def _validated_model_path(value: object, *, base_path: Path | None) -> Path:
    if not isinstance(value, str) or not value.strip():
        raise ManifestError("model_path must be a non-empty string")
    path = Path(value).expanduser()
    if not path.is_absolute() and base_path is not None:
        path = base_path / path
    path = path.resolve(strict=False)
    if not path.is_file():
        raise ManifestError("model_path must name an existing model file")
    if path.suffix.lower() != ".gguf":
        raise ManifestError("model_path must name a GGUF model file")
    return path


def _positive_int(value: object, field: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise ManifestError(f"{field} must be a positive integer")
    return value


def _nonnegative_int(value: object, field: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise ManifestError(f"{field} must be a non-negative integer")
    return value


def _strict_positive_float(value: object, field: str) -> float:
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        raise ManifestError(f"{field} must be a finite positive number")
    number = float(value)
    if not math.isfinite(number) or number <= 0:
        raise ManifestError(f"{field} must be a finite positive number")
    return number


def _finite_nonnegative_float(value: object, field: str) -> float:
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        raise ManifestError(f"{field} must be a finite non-negative number")
    number = float(value)
    if not math.isfinite(number) or number < 0:
        raise ManifestError(f"{field} must be a finite non-negative number")
    return number


def _finite_bounded_float(value: object, field: str, *, low: float, high: float) -> float:
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        raise ManifestError(f"{field} must be a finite number between {low} and {high}")
    number = float(value)
    if not math.isfinite(number) or not low <= number <= high:
        raise ManifestError(f"{field} must be a finite number between {low} and {high}")
    return number


def _validated_requirements(value: object) -> ResourceRequirements:
    if not isinstance(value, dict):
        raise ManifestError("resource_requirements must be an object")
    required = {"vram_gb", "ram_gb", "threads", "gpu_layers"}
    missing = sorted(required - value.keys())
    extra = sorted(value.keys() - required)
    if missing or extra:
        raise ManifestError("resource_requirements must have exactly vram_gb, ram_gb, threads, and gpu_layers")
    vram = _finite_nonnegative_float(value["vram_gb"], "resource_requirements.vram_gb")
    ram = _finite_nonnegative_float(value["ram_gb"], "resource_requirements.ram_gb")
    threads = _positive_int(value["threads"], "resource_requirements.threads")
    gpu_layers = _nonnegative_int(value["gpu_layers"], "resource_requirements.gpu_layers")
    return ResourceRequirements(vram_gb=vram, ram_gb=ram, threads=threads, gpu_layers=gpu_layers)


def _validated_proposal_schema(value: object) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ManifestError("proposal_schema must be an object")
    required_keys = {"type", "properties", "required", "additionalProperties"}
    if set(value) != required_keys:
        raise ManifestError("proposal_schema must have exactly type, properties, required, and additionalProperties")
    if value["type"] != "object" or value["additionalProperties"] is not False:
        raise ManifestError("proposal_schema must be a closed object schema")
    properties = value["properties"]
    if not isinstance(properties, dict) or properties != _CANONICAL_PROPERTIES:
        raise ManifestError("proposal_schema must declare the canonical six-field proposal schema")
    required = value["required"]
    if not isinstance(required, list) or sorted(required) != _CANONICAL_REQUIRED:
        raise ManifestError("proposal_schema required must contain exactly the canonical proposal fields")
    return {
        "type": "object",
        "properties": {key: dict(_CANONICAL_PROPERTIES[key]) for key in sorted(_CANONICAL_PROPERTIES)},
        "required": list(_CANONICAL_REQUIRED),
        "additionalProperties": False,
    }
