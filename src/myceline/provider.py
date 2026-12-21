"""Local-only model providers for Wave 4.2 structured proposals."""

from __future__ import annotations

import json
import socket
import threading
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlsplit

from .manifest import ManifestError, ModelManifest
from .types import MalformedProposal, Proposal


class LocalModelError(RuntimeError):
    """A local model provider failed closed."""


@dataclass(frozen=True)
class ProviderStatus:
    provider_id: str
    model_id: str
    available: bool
    inference_state: str
    detail: str
    endpoint_scope: str = "loopback"

    def render(self) -> str:
        state = "available" if self.available else "unavailable"
        rendered = (
            f"Provider {self.provider_id} · Model {self.model_id} · {state} · "
            f"inference={self.inference_state} · scope={self.endpoint_scope} · {self.detail}"
        )
        if self.inference_state == "controlled_fixture":
            return "CONTROLLED FIXTURE — NOT LIVE LOCAL INFERENCE · " + rendered
        return rendered


class LocalModelProvider(Protocol):
    def status(self) -> ProviderStatus: ...

    def propose(
        self, prompt: str, *, request_id: str, run_id: str | None = None, principal: str = "model"
    ) -> Proposal: ...


class _NoProxyHandler(urllib.request.ProxyHandler):
    def __init__(self) -> None:
        super().__init__({})


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any):  # type: ignore[override]
        raise urllib.error.HTTPError(
            args[0] if args else "local-provider-request",
            302,
            "local provider redirects are forbidden",
            {"Location": "redacted"},
            None,
        )


class LlamaCppHttpProvider:
    """OpenAI-compatible local HTTP provider for llama.cpp or LM Studio."""

    def __init__(self, manifest: ModelManifest) -> None:
        self.manifest = manifest
        self._opener = urllib.request.build_opener(_NoProxyHandler(), _NoRedirectHandler())
        self._lock = threading.RLock()
        self._inference_state = "idle"
        self._last_error: str | None = None
        self._available: bool | None = None
        self._observed_model_id: str | None = None
        self._generation = 0

    def _current_snapshot_locked(self) -> ProviderStatus:
        if self._inference_state == "running":
            return self._status(
                available=self._available is not False,
                inference_state="running",
                detail="local inference in progress",
            )
        if self._inference_state == "failed":
            return self._status(
                available=self._available is True,
                inference_state="failed",
                detail=self._last_error or "local inference failed",
            )
        if self._available is False:
            return self._status(
                available=False,
                inference_state="unavailable",
                detail="local backend unavailable",
            )
        detail = "local backend reachable"
        if self._last_error is not None:
            detail = f"recovered after last failure: {self._last_error}"
        return self._status(available=True, inference_state="idle", detail=detail)

    def status(self) -> ProviderStatus:
        with self._lock:
            if self._inference_state == "running":
                return self._current_snapshot_locked()
            generation = self._generation
            prior_failure = self._last_error if self._inference_state == "failed" else None
        try:
            with self._request(self.manifest.health_path, method="GET") as response:
                if response.status != 200 or not response.read(1024):
                    raise LocalModelError("health endpoint returned an invalid response")
            observed = self._query_observed_model()
        except Exception as error:
            suffix = str(error) if isinstance(error, LocalModelError) else type(error).__name__
            with self._lock:
                if self._generation != generation or self._inference_state == "running":
                    return self._current_snapshot_locked()
                self._available = False
                if self._inference_state == "failed" or prior_failure is not None:
                    previous = self._last_error if self._inference_state == "failed" else prior_failure
                    detail = f"local backend unavailable after prior failure: {suffix}"
                    if previous and previous not in detail:
                        detail = f"{detail}; last={previous}"
                    self._inference_state = "failed"
                    return self._status(available=False, inference_state="failed", detail=detail)
                return self._status(
                    available=False,
                    inference_state="unavailable",
                    detail=f"local backend unavailable: {suffix}",
                )
        with self._lock:
            if self._generation != generation or self._inference_state == "running":
                return self._current_snapshot_locked()
            self._available = True
            self._observed_model_id = observed
            last_failure = self._last_error if self._inference_state == "failed" else prior_failure
            self._inference_state = "idle"
            self._last_error = None
            detail = "local backend reachable"
            if last_failure is not None:
                detail = f"recovered after last failure: {last_failure}"
            return self._status(available=True, inference_state="idle", detail=detail)

    def propose(
        self, prompt: str, *, request_id: str, run_id: str | None = None, principal: str = "model"
    ) -> Proposal:
        if not isinstance(prompt, str) or not prompt.strip():
            raise LocalModelError("prompt must be a non-empty string")
        if not isinstance(request_id, str) or not request_id.strip():
            raise LocalModelError("request_id must be a non-empty string")
        if run_id is not None and (not isinstance(run_id, str) or not run_id.strip()):
            raise LocalModelError("run_id must be a non-empty string when provided")
        if not isinstance(principal, str) or not principal.strip():
            raise LocalModelError("principal must be a non-empty string")
        with self._lock:
            if self._inference_state == "running":
                raise LocalModelError("local inference already running")
            self._inference_state = "running"
            self._last_error = None
            self._generation += 1
        payload = self._proposal_payload(prompt, request_id, run_id=run_id, principal=principal)
        try:
            with self._request("/v1/chat/completions", payload=payload, method="POST") as response:
                raw = response.read(1024 * 1024)
                if response.status != 200:
                    raise LocalModelError("local backend returned a non-200 response")
            proposal, response_model = self._decode_proposal(raw)
            if response_model is not None and not self._model_matches(response_model):
                raise LocalModelError("local backend served model identity mismatch")
            with self._lock:
                self._inference_state = "idle"
                self._available = True
                self._last_error = None
                self._generation += 1
                if response_model is not None:
                    self._observed_model_id = self._safe_model_name(response_model)
            return proposal
        except Exception as error:
            failure = error if isinstance(error, LocalModelError) else LocalModelError(
                f"local inference failed: {type(error).__name__}"
            )
            transport_failed = isinstance(
                error, (urllib.error.URLError, socket.timeout, TimeoutError, OSError)
            )
            with self._lock:
                self._inference_state = "failed"
                self._last_error = str(failure)
                self._generation += 1
                if transport_failed:
                    self._available = False
            raise failure from error

    def _status(self, *, available: bool, inference_state: str, detail: str) -> ProviderStatus:
        return ProviderStatus(
            provider_id=self.manifest.provider_id,
            model_id=self._observed_model_id or self.manifest.model_id,
            available=available,
            inference_state=inference_state,
            detail=detail,
        )

    def _proposal_payload(
        self, prompt: str, request_id: str, *, run_id: str | None, principal: str
    ) -> dict[str, Any]:
        schema = self.manifest.proposal_schema
        system = (
            "You are a local proposal generator. Return exactly one JSON object matching the supplied schema. "
            "Do not add prose, markdown, comments, or extra fields. You have no execution or approval authority."
        )
        user = (
            f"request_id={request_id}\n"
            f"run_id={run_id or '<active-project-id>'}\n"
            f"principal={principal}\n"
            f"prompt={prompt}\n"
            "Return the proposal JSON object now with these exact request_id, run_id, and principal values."
        )
        return {
            "model": self.manifest.model_id,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "temperature": self.manifest.temperature,
            "max_tokens": self.manifest.max_output_tokens,
            "response_format": {
                "type": "json_schema",
                "json_schema": {
                    "name": "myceline_proposal",
                    "schema": schema,
                    "strict": True,
                },
            },
        }

    def _decode_proposal(self, raw: bytes) -> tuple[Proposal, str | None]:
        try:
            document = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise LocalModelError("local model response is not valid JSON") from error
        if not isinstance(document, dict):
            raise LocalModelError("local model response must be a JSON object")
        choices = document.get("choices")
        if not isinstance(choices, list) or not choices:
            raise LocalModelError("local model response has no choices")
        message = choices[0].get("message") if isinstance(choices[0], dict) else None
        content = message.get("content") if isinstance(message, dict) else None
        if not isinstance(content, str) or not content.strip():
            raise LocalModelError("local model response has no content")
        try:
            proposal_value = json.loads(content)
        except json.JSONDecodeError as error:
            raise LocalModelError("local model content is not valid JSON") from error
        self._validate_schema_value(proposal_value, self.manifest.proposal_schema)
        proposal = Proposal.from_dict(proposal_value)
        response_model = document.get("model")
        if not isinstance(response_model, str) or not response_model.strip():
            raise LocalModelError("completion response model identity is missing")
        return proposal, response_model

    def _validate_schema_value(self, value: object, schema: dict[str, Any], path: str = "proposal") -> None:
        expected_type = schema.get("type")
        if expected_type == "object":
            if not isinstance(value, dict):
                raise LocalModelError(f"{path} must be an object")
            required = schema.get("required", [])
            if not isinstance(required, list):
                raise LocalModelError(f"{path} schema has invalid required list")
            if any(key not in value for key in required):
                raise LocalModelError(f"{path} is missing required fields")
            properties = schema.get("properties", {})
            if not isinstance(properties, dict):
                raise LocalModelError(f"{path} schema has invalid properties")
            if schema.get("additionalProperties") is False and set(value) - set(properties):
                raise LocalModelError(f"{path} has unknown fields")
            for key, child in properties.items():
                if key in value:
                    if not isinstance(child, dict):
                        raise LocalModelError(f"{path}.{key} schema must be an object")
                    self._validate_schema_value(value[key], child, f"{path}.{key}")
        elif expected_type == "string":
            if not isinstance(value, str):
                raise LocalModelError(f"{path} must be a string")
        else:
            raise LocalModelError(f"{path} schema type is unsupported")

    def _query_observed_model(self) -> str:
        with self._request("/v1/models", method="GET") as response:
            raw = response.read(1024 * 1024)
            if response.status != 200:
                raise LocalModelError("model listing returned a non-200 response")
        try:
            document = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise LocalModelError("model listing is invalid JSON") from error
        candidates: list[str] = []
        if isinstance(document, dict):
            for collection in ("data", "models"):
                items = document.get(collection)
                if isinstance(items, list):
                    for item in items:
                        if isinstance(item, dict):
                            for key in ("id", "model", "name"):
                                candidate = item.get(key)
                                if isinstance(candidate, str) and candidate.strip():
                                    candidates.append(candidate)
        matches = [self._safe_model_name(item) for item in candidates if self._model_matches(item)]
        if not matches:
            raise LocalModelError("backend model identity mismatch")
        return matches[0]

    def _model_matches(self, observed: str) -> bool:
        name = self._safe_model_name(observed)
        expected = {self.manifest.model_id, self.manifest.model_path.stem}
        return name in expected

    @staticmethod
    def _safe_model_name(value: str) -> str:
        name = Path(value.replace("\\", "/")).name
        if name.lower().endswith(".gguf"):
            name = name[:-5]
        return name or "unknown-model"

    def _request(
        self,
        path: str,
        *,
        payload: dict[str, Any] | None = None,
        method: str = "GET",
    ):
        endpoint = self.manifest.endpoint.rstrip("/")
        if not path.startswith("/"):
            path = "/" + path
        url = endpoint + path
        parsed = urlsplit(url)
        if parsed.hostname is None or parsed.hostname.lower() not in {"127.0.0.1", "localhost", "::1"}:
            raise LocalModelError("provider endpoint is not loopback")
        data = None
        headers = {"Accept": "application/json"}
        if payload is not None:
            data = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        return self._opener.open(request, timeout=self.manifest.timeout_seconds)


class ControlledLocalProvider:
    """Explicitly labeled controlled fixture; never presented as live inference."""

    def status(self) -> ProviderStatus:
        return ProviderStatus(
            provider_id="controlled-fixture",
            model_id="controlled-fixture",
            available=True,
            inference_state="controlled_fixture",
            detail="CONTROLLED FIXTURE — NOT LIVE LOCAL INFERENCE",
        )

    def propose(
        self, prompt: str, *, request_id: str, run_id: str | None = None, principal: str = "model"
    ) -> Proposal:
        return Proposal(
            proposal_id=request_id,
            run_id=run_id or "controlled",
            principal=principal,
            capability="fs.read",
            resource="/workspace/controlled-fixture.txt",
            arguments={"controlled": True},
        )


def provider_from_manifest(manifest: ModelManifest) -> LocalModelProvider:
    if manifest.backend_kind != "llama_cpp_http":
        raise ManifestError(f"unsupported backend kind: {manifest.backend_kind}")
    return LlamaCppHttpProvider(manifest)


def unconfigured_provider_status() -> ProviderStatus:
    return ProviderStatus(
        provider_id="unconfigured",
        model_id="unconfigured",
        available=False,
        inference_state="unavailable",
        detail="no local model manifest configured",
    )
