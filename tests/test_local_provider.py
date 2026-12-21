"""Wave 4.2 local-only model provider and manifest tests."""

from __future__ import annotations

import copy
import hashlib
import json
import math
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from myceline.manifest import ManifestError, ModelManifest
from myceline.provider import (
    ControlledLocalProvider,
    LlamaCppHttpProvider,
    LocalModelError,
    ProviderStatus,
    provider_from_manifest,
    unconfigured_provider_status,
)
from myceline.runtime import CapabilityRequest, NativeRuntime
from myceline.terminal import TerminalInterface
from myceline.types import Proposal

REPO = Path(__file__).resolve().parents[1]


def _model_file(tmp_path: Path) -> tuple[Path, str]:
    path = tmp_path / "dummy.gguf"
    path.write_bytes(b"dummy model bytes\n")
    return path, hashlib.sha256(path.read_bytes()).hexdigest()


def _manifest_dict(tmp_path: Path, endpoint: str, *, timeout: float = 2.0) -> dict[str, Any]:
    model_path, digest = _model_file(tmp_path)
    return {
        "manifest_id": "manifest-test",
        "provider_id": "llama.cpp-local",
        "backend_kind": "llama_cpp_http",
        "endpoint": endpoint,
        "health_path": "/health",
        "model_id": "test-model",
        "model_path": str(model_path),
        "model_sha256": digest,
        "context_window_tokens": 4096,
        "max_output_tokens": 256,
        "timeout_seconds": timeout,
        "temperature": 0.1,
        "resource_requirements": {
            "vram_gb": 1.0,
            "ram_gb": 2.0,
            "threads": 2,
            "gpu_layers": 0,
        },
        "proposal_schema": {
            "type": "object",
            "properties": {
                "proposal_id": {"type": "string"},
                "run_id": {"type": "string"},
                "principal": {"type": "string"},
                "capability": {"type": "string"},
                "resource": {"type": "string"},
                "arguments": {"type": "object"},
            },
            "required": [
                "proposal_id",
                "run_id",
                "principal",
                "capability",
                "resource",
                "arguments",
            ],
            "additionalProperties": False,
        },
    }


def _start_server(handler: type[BaseHTTPRequestHandler]) -> tuple[ThreadingHTTPServer, threading.Thread]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def _stop_server(server: ThreadingHTTPServer, thread: threading.Thread) -> None:
    server.shutdown()
    server.server_close()
    thread.join(timeout=2)


class _HealthyProposalHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path == "/health":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"status":"ok"}')
        elif self.path == "/v1/models":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"data":[{"id":"test-model"}]}')
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self) -> None:
        if self.path != "/v1/chat/completions":
            self.send_response(404)
            self.end_headers()
            return
        length = int(self.headers.get("Content-Length", "0"))
        self.rfile.read(length)
        proposal = {
            "proposal_id": "model-test-001",
            "run_id": "alpha",
            "principal": "model",
            "capability": "fs.read",
            "resource": "/workspace/hello.txt",
            "arguments": {},
        }
        content = json.dumps(proposal, separators=(",", ":"))
        body = {
            "model": "test-model",
            "choices": [
                {"message": {"role": "assistant", "content": content}}
            ]
        }
        raw = json.dumps(body).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args: Any) -> None:
        return


class _UnavailableHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.send_response(503)
        self.end_headers()

    def do_POST(self) -> None:
        self.send_response(503)
        self.end_headers()

    def log_message(self, *args: Any) -> None:
        return


class _MalformedHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'{"status":"ok"}')

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        self.rfile.read(length)
        raw = b'{"choices":[{"message":{"content":"not-json"}}]}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args: Any) -> None:
        return


class _SlowHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'{"status":"ok"}')

    def do_POST(self) -> None:
        time.sleep(2)
        self.send_response(200)
        self.end_headers()

    def log_message(self, *args: Any) -> None:
        return


def test_manifest_validation_accepts_local_only_manifest(tmp_path: Path) -> None:
    data = _manifest_dict(tmp_path, "http://127.0.0.1:8080/")
    manifest = ModelManifest.from_dict(data, base_path=tmp_path)
    assert manifest.backend_kind == "llama_cpp_http"
    assert manifest.endpoint == "http://127.0.0.1:8080/"
    assert manifest.model_path.is_file()
    assert manifest.proposal_schema["additionalProperties"] is False


def test_manifest_validation_rejects_unsafe_or_malformed_manifests(tmp_path: Path) -> None:
    base = _manifest_dict(tmp_path, "http://127.0.0.1:8080/")
    remote = dict(base)
    remote["endpoint"] = "https://example.com/v1"
    with pytest.raises(ManifestError, match="loopback"):
        ModelManifest.from_dict(remote)

    missing = dict(base)
    missing.pop("model_sha256")
    with pytest.raises(ManifestError, match="missing fields"):
        ModelManifest.from_dict(missing)

    bad_schema = dict(base)
    bad_schema["proposal_schema"] = {
        "type": "object",
        "properties": {"proposal_id": {"type": "string"}},
        "required": ["proposal_id"],
        "additionalProperties": True,
    }
    with pytest.raises(ManifestError, match="closed object schema"):
        ModelManifest.from_dict(bad_schema)

    bad_requirements = dict(base)
    bad_requirements["resource_requirements"] = {"vram_gb": 1.0}
    with pytest.raises(ManifestError, match="resource_requirements"):
        ModelManifest.from_dict(bad_requirements)


def test_provider_status_and_structured_proposal_use_local_backend(tmp_path: Path) -> None:
    server, thread = _start_server(_HealthyProposalHandler)
    try:
        endpoint = f"http://127.0.0.1:{server.server_address[1]}/"
        manifest = ModelManifest.from_dict(_manifest_dict(tmp_path, endpoint), base_path=tmp_path)
        provider = provider_from_manifest(manifest)
        status = provider.status()
        assert status.available is True
        assert status.provider_id == "llama.cpp-local"
        assert status.model_id == "test-model"
        proposal = provider.propose("Read the greeting file", request_id="model-test-001")
        assert isinstance(proposal, Proposal)
        assert proposal.proposal_id == "model-test-001"
        assert proposal.run_id == "alpha"
        assert proposal.principal == "model"
        assert proposal.capability == "fs.read"
        assert proposal.resource == "/workspace/hello.txt"
    finally:
        _stop_server(server, thread)


def test_provider_reports_unavailable_backend(tmp_path: Path) -> None:
    server, thread = _start_server(_UnavailableHandler)
    try:
        endpoint = f"http://127.0.0.1:{server.server_address[1]}/"
        manifest = ModelManifest.from_dict(_manifest_dict(tmp_path, endpoint), base_path=tmp_path)
        provider = provider_from_manifest(manifest)
        status = provider.status()
        assert status.available is False
        assert "unavailable" in status.detail
    finally:
        _stop_server(server, thread)


def test_provider_fails_closed_on_malformed_model_output(tmp_path: Path) -> None:
    server, thread = _start_server(_MalformedHandler)
    try:
        endpoint = f"http://127.0.0.1:{server.server_address[1]}/"
        manifest = ModelManifest.from_dict(_manifest_dict(tmp_path, endpoint), base_path=tmp_path)
        provider = provider_from_manifest(manifest)
        with pytest.raises(LocalModelError, match="not valid JSON"):
            provider.propose("Return a proposal", request_id="model-test-002")
    finally:
        _stop_server(server, thread)


def test_provider_fails_closed_on_timeout(tmp_path: Path) -> None:
    server, thread = _start_server(_SlowHandler)
    try:
        endpoint = f"http://127.0.0.1:{server.server_address[1]}/"
        data = _manifest_dict(tmp_path, endpoint, timeout=0.1)
        manifest = ModelManifest.from_dict(data, base_path=tmp_path)
        provider = provider_from_manifest(manifest)
        with pytest.raises(LocalModelError, match="local inference failed"):
            provider.propose("Return a proposal", request_id="model-test-003")
    finally:
        _stop_server(server, thread)


def test_runtime_proposal_is_separate_from_controller_authority(tmp_path: Path, monkeypatch) -> None:
    server, thread = _start_server(_HealthyProposalHandler)
    try:
        endpoint = f"http://127.0.0.1:{server.server_address[1]}/"
        manifest = ModelManifest.from_dict(_manifest_dict(tmp_path, endpoint), base_path=tmp_path)
        runtime = NativeRuntime(tmp_path / "runtime")
        runtime.create_project("alpha", "Alpha")
        runtime.open_session("alpha")
        before_project = runtime.projects.get("alpha")
        before_events = runtime.recent_events(limit=100)

        monkeypatch.setattr(runtime, "provider", provider_from_manifest(manifest), raising=False)
        proposal = runtime.propose("Read the greeting file", request_id="model-test-001")
        assert proposal.run_id == "alpha"
        assert proposal.principal == "model"

        after_project = runtime.projects.get("alpha")
        after_events = runtime.recent_events(limit=100)
        assert after_project.version == before_project.version
        assert after_events == before_events
        assert proposal.capability == "fs.read"
    finally:
        _stop_server(server, thread)


def test_unconfigured_provider_status_is_truthful(tmp_path: Path) -> None:
    runtime = NativeRuntime(tmp_path / "runtime")
    status = runtime.provider_status()
    assert status.available is False
    assert status.inference_state == "unavailable"
    assert "no local model manifest configured" in status.detail
    assert status.endpoint_scope == "loopback"


def test_headless_provider_command_and_propose_fail_closed_without_provider(tmp_path: Path) -> None:
    runtime = NativeRuntime(tmp_path / "runtime")
    terminal = TerminalInterface(runtime, input_fn=lambda _: "quit", output_fn=lambda _: None)
    provider_output = terminal.execute("provider")
    assert "unavailable" in provider_output
    assert "no local model manifest configured" in provider_output
    terminal.execute("new alpha Alpha")
    proposal_output = terminal.execute("propose Read the file")
    assert "ERROR fail-closed" in proposal_output
    assert "local model provider is unavailable" in proposal_output


class _RedirectHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'{"status":"ok"}')

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        self.rfile.read(length)
        self.send_response(302)
        self.send_header("Location", "https://example.com/v1/chat/completions")
        self.end_headers()

    def log_message(self, *args: Any) -> None:
        return


def test_provider_rejects_redirects(tmp_path: Path) -> None:
    server, thread = _start_server(_RedirectHandler)
    try:
        endpoint = f"http://127.0.0.1:{server.server_address[1]}/"
        manifest = ModelManifest.from_dict(_manifest_dict(tmp_path, endpoint), base_path=tmp_path)
        provider = provider_from_manifest(manifest)
        with pytest.raises(LocalModelError, match="local inference failed"):
            provider.propose("Return a proposal", request_id="model-test-004")
    finally:
        _stop_server(server, thread)


def test_provider_ignores_environment_proxy_routing(tmp_path: Path, monkeypatch) -> None:
    server, thread = _start_server(_HealthyProposalHandler)
    try:
        endpoint = f"http://127.0.0.1:{server.server_address[1]}/"
        manifest = ModelManifest.from_dict(_manifest_dict(tmp_path, endpoint), base_path=tmp_path)
        provider = provider_from_manifest(manifest)
        monkeypatch.setenv("http_proxy", "http://127.0.0.1:9")
        monkeypatch.setenv("https_proxy", "http://127.0.0.1:9")
        monkeypatch.setenv("all_proxy", "http://127.0.0.1:9")
        proposal = provider.propose("Read the greeting file", request_id="model-test-001")
        assert proposal.capability == "fs.read"
    finally:
        _stop_server(server, thread)


class _FakeSuccessProvider:
    def status(self) -> ProviderStatus:
        return ProviderStatus(
            provider_id="llama.cpp-local",
            model_id="test-model",
            available=True,
            inference_state="idle",
            detail="local backend reachable",
        )

    def propose(
        self,
        prompt: str,
        *,
        request_id: str,
        run_id: str | None = None,
        principal: str = "model",
    ) -> Proposal:
        assert prompt == "Read /workspace/hello.txt"
        assert run_id == "alpha"
        assert principal == "model"
        return Proposal(
            proposal_id=request_id,
            run_id=run_id or "alpha",
            principal=principal,
            capability="fs.read",
            resource="/workspace/hello.txt",
            arguments={},
        )


def test_headless_propose_success_is_non_authoritative(tmp_path: Path, monkeypatch) -> None:
    runtime = NativeRuntime(tmp_path / "runtime")
    terminal = TerminalInterface(runtime, input_fn=lambda _: "quit", output_fn=lambda _: None)
    terminal.execute("new alpha Alpha")
    monkeypatch.setattr(runtime, "provider", _FakeSuccessProvider(), raising=False)
    before_events = runtime.recent_events(limit=100)
    before_project = runtime.projects.get("alpha")
    output = terminal.execute("propose Read /workspace/hello.txt")
    assert "MODEL PROPOSAL — NOT AUTHORITY" in output
    assert "capability=fs.read" in output
    assert runtime.recent_events(limit=100) == before_events
    assert runtime.projects.get("alpha").version == before_project.version


def test_runtime_invalid_manifest_fails_closed(tmp_path: Path, monkeypatch) -> None:
    manifest = tmp_path / "bad-manifest.json"
    manifest.write_text('{"backend_kind":"llama_cpp_http","endpoint":"https://example.com/"}', encoding="utf-8")
    monkeypatch.setenv("MYCELINE_MODEL_MANIFEST", str(manifest))
    runtime = NativeRuntime(tmp_path / "runtime")
    status = runtime.provider_status()
    assert status.available is False
    assert status.inference_state == "failed"
    assert "invalid local model manifest" in status.detail
    runtime.create_project("alpha", "Alpha")
    runtime.open_session("alpha")
    with pytest.raises(LocalModelError, match="no local model provider"):
        runtime.propose("Do something", request_id="model-test-invalid")


class _ModelMismatchHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path == "/health":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"status":"ok"}')
        elif self.path == "/v1/models":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"data":[{"id":"different-model"}]}')
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, *args: Any) -> None:
        return


class _SchemaViolationHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'{"status":"ok"}')

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        self.rfile.read(length)
        bad = {
            "proposal_id": "model-test-001",
            "run_id": "alpha",
            "principal": "model",
            "capability": "fs.read",
            "resource": "/workspace/hello.txt",
            "arguments": {},
            "extra": "forbidden",
        }
        body = {"model": "test-model", "choices": [{"message": {"content": json.dumps(bad)}}]}
        raw = json.dumps(body).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args: Any) -> None:
        return


class _HealthOkMalformedPostHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path == "/health":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"status":"ok"}')
        elif self.path == "/v1/models":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"data":[{"id":"test-model"}]}')
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        self.rfile.read(length)
        raw = b'{"choices":[{"message":{"content":"not-json"}}]}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args: Any) -> None:
        return


def test_manifest_rejects_invalid_ports_numbers_schema_and_digest(tmp_path: Path) -> None:
    base = _manifest_dict(tmp_path, "http://127.0.0.1:8080/")
    cases = []
    for endpoint in ("http://127.0.0.1:notaport/", "http://127.0.0.1:99999/"):
        item = copy.deepcopy(base); item["endpoint"] = endpoint; cases.append(item)
    for timeout in (0, -1, math.nan, math.inf):
        item = copy.deepcopy(base); item["timeout_seconds"] = timeout; cases.append(item)
    item = copy.deepcopy(base); item["temperature"] = math.nan; cases.append(item)
    item = copy.deepcopy(base); item["proposal_schema"]["properties"]["proposal_id"] = {"type": "bogus"}; cases.append(item)
    item = copy.deepcopy(base); item["proposal_schema"]["properties"]["capability"] = "not-an-object"; cases.append(item)
    item = copy.deepcopy(base); item["proposal_schema"]["required"] = ["proposal_id"]; cases.append(item)
    item = copy.deepcopy(base); item["model_sha256"] = "0" * 64; cases.append(item)
    for item in cases:
        with pytest.raises(ManifestError):
            ModelManifest.from_dict(item, base_path=tmp_path)


def test_provider_rejects_valid_json_schema_violation(tmp_path: Path) -> None:
    server, thread = _start_server(_SchemaViolationHandler)
    try:
        endpoint = f"http://127.0.0.1:{server.server_address[1]}/"
        manifest = ModelManifest.from_dict(_manifest_dict(tmp_path, endpoint), base_path=tmp_path)
        provider = provider_from_manifest(manifest)
        with pytest.raises(LocalModelError, match="unknown fields"):
            provider.propose("Return a proposal", request_id="model-test-001")
    finally:
        _stop_server(server, thread)


def test_provider_retains_failed_inference_state_when_health_is_ok(tmp_path: Path) -> None:
    server, thread = _start_server(_HealthOkMalformedPostHandler)
    try:
        endpoint = f"http://127.0.0.1:{server.server_address[1]}/"
        manifest = ModelManifest.from_dict(_manifest_dict(tmp_path, endpoint), base_path=tmp_path)
        provider = provider_from_manifest(manifest)
        assert provider.status().available is True
        with pytest.raises(LocalModelError):
            provider.propose("Return a proposal", request_id="model-test-001")
        recovered = provider.status()
        assert recovered.available is True
        assert recovered.inference_state == "idle"
        assert "recovered after last failure" in recovered.detail
        assert "local model content is not valid JSON" in recovered.detail
    finally:
        _stop_server(server, thread)


def test_provider_status_rejects_backend_model_identity_mismatch(tmp_path: Path) -> None:
    server, thread = _start_server(_ModelMismatchHandler)
    try:
        endpoint = f"http://127.0.0.1:{server.server_address[1]}/"
        manifest = ModelManifest.from_dict(_manifest_dict(tmp_path, endpoint), base_path=tmp_path)
        provider = provider_from_manifest(manifest)
        status = provider.status()
        assert status.available is False
        assert "model identity mismatch" in status.detail
    finally:
        _stop_server(server, thread)


def test_runtime_failed_inference_does_not_mutate_state(tmp_path: Path, monkeypatch) -> None:
    server, thread = _start_server(_SchemaViolationHandler)
    try:
        endpoint = f"http://127.0.0.1:{server.server_address[1]}/"
        manifest = ModelManifest.from_dict(_manifest_dict(tmp_path, endpoint), base_path=tmp_path)
        runtime = NativeRuntime(tmp_path / "runtime")
        runtime.create_project("alpha", "Alpha")
        runtime.open_session("alpha")
        monkeypatch.setattr(runtime, "provider", provider_from_manifest(manifest), raising=False)
        before_project = runtime.projects.get("alpha")
        before_events = runtime.recent_events(limit=100)
        with pytest.raises(LocalModelError):
            runtime.propose("Return a proposal", request_id="model-test-failure")
        assert runtime.projects.get("alpha").version == before_project.version
        assert runtime.recent_events(limit=100) == before_events
        assert runtime.session is not None and runtime.session.closed is False
    finally:
        _stop_server(server, thread)


def test_headless_propose_reports_running_and_final_status(tmp_path: Path, monkeypatch) -> None:
    runtime = NativeRuntime(tmp_path / "runtime")
    terminal = TerminalInterface(runtime, input_fn=lambda _: "quit", output_fn=lambda _: None)
    terminal.execute("new alpha Alpha")
    monkeypatch.setattr(runtime, "provider", _FakeSuccessProvider(), raising=False)
    output = terminal.execute("propose Read /workspace/hello.txt")
    assert "inference=running" in output
    assert "MODEL PROPOSAL — NOT AUTHORITY" in output
    assert "inference=idle" in output


def test_controlled_provider_is_unmistakably_labeled(tmp_path: Path) -> None:
    runtime = NativeRuntime(tmp_path / "runtime")
    terminal = TerminalInterface(runtime, input_fn=lambda _: "quit", output_fn=lambda _: None)
    runtime.provider = ControlledLocalProvider()
    rendered = terminal.execute("provider")
    assert "CONTROLLED FIXTURE — NOT LIVE LOCAL INFERENCE" in rendered
    terminal.execute("new alpha Alpha")
    output = terminal.execute("propose controlled request")
    assert "CONTROLLED FIXTURE — NOT LIVE LOCAL INFERENCE" in output
    assert "MODEL PROPOSAL — NOT AUTHORITY" in output


class _MissingResponseModelHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path == "/health":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"status":"ok"}')
        elif self.path == "/v1/models":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"data":[{"id":"test-model"}]}')
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        self.rfile.read(length)
        proposal = {
            "proposal_id": "model-test-001",
            "run_id": "alpha",
            "principal": "model",
            "capability": "fs.read",
            "resource": "/workspace/hello.txt",
            "arguments": {},
        }
        body = {"choices": [{"message": {"content": json.dumps(proposal)}}]}
        raw = json.dumps(body).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args: Any) -> None:
        return


def test_provider_rejects_missing_completion_model_identity(tmp_path: Path) -> None:
    server, thread = _start_server(_MissingResponseModelHandler)
    try:
        endpoint = f"http://127.0.0.1:{server.server_address[1]}/"
        manifest = ModelManifest.from_dict(_manifest_dict(tmp_path, endpoint), base_path=tmp_path)
        provider = provider_from_manifest(manifest)
        assert provider.status().available is True
        with pytest.raises(LocalModelError, match="model identity is missing"):
            provider.propose("Return a proposal", request_id="model-test-001")
        recovered = provider.status()
        assert recovered.available is True
        assert recovered.inference_state == "idle"
        assert "recovered after last failure" in recovered.detail
    finally:
        _stop_server(server, thread)


def test_direct_transport_failure_reports_unavailable(tmp_path: Path) -> None:
    import socket as socket_module
    with socket_module.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        closed_port = sock.getsockname()[1]
    endpoint = f"http://127.0.0.1:{closed_port}/"
    manifest = ModelManifest.from_dict(_manifest_dict(tmp_path, endpoint), base_path=tmp_path)
    provider = provider_from_manifest(manifest)
    with pytest.raises(LocalModelError, match="local inference failed"):
        provider.propose("Return a proposal", request_id="model-test-transport")
    status = provider.status()
    assert status.available is False
    assert status.inference_state == "failed"
    assert "local backend unavailable after prior failure" in status.detail


def test_provider_recovers_availability_after_transport_failure(tmp_path: Path, monkeypatch) -> None:
    server, thread = _start_server(_HealthyProposalHandler)
    try:
        endpoint = f"http://127.0.0.1:{server.server_address[1]}/"
        manifest = ModelManifest.from_dict(_manifest_dict(tmp_path, endpoint), base_path=tmp_path)
        provider = LlamaCppHttpProvider(manifest)
        original_request = provider._request
        calls = 0

        def one_transport_failure(*args, **kwargs):
            nonlocal calls
            calls += 1
            if calls == 1:
                raise TimeoutError("simulated transport failure")
            return original_request(*args, **kwargs)

        monkeypatch.setattr(provider, "_request", one_transport_failure)
        with pytest.raises(LocalModelError, match="local inference failed"):
            provider.propose("Return a proposal", request_id="model-test-recovery")
        recovered = provider.status()
        assert recovered.available is True
        assert recovered.inference_state == "idle"
        assert "recovered after last failure" in recovered.detail
        proposal = provider.propose("Read the greeting file", request_id="model-test-recovered")
        assert proposal.capability == "fs.read"
        assert provider.status().inference_state == "idle"
    finally:
        _stop_server(server, thread)


class _GatedHealthHandler(BaseHTTPRequestHandler):
    health_count = 0
    health_lock = threading.Lock()
    first_health_started = threading.Event()
    release_first_health = threading.Event()
    post_started = threading.Event()
    release_post = threading.Event()

    def do_GET(self) -> None:
        if self.path == "/health":
            with self.__class__.health_lock:
                self.__class__.health_count += 1
                first = self.__class__.health_count == 1
            if first:
                self.__class__.first_health_started.set()
                self.__class__.release_first_health.wait(timeout=5)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"status":"ok"}')
        elif self.path == "/v1/models":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"data":[{"id":"test-model"}]}')
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        self.rfile.read(length)
        self.__class__.post_started.set()
        self.__class__.release_post.wait(timeout=5)
        proposal = {
            "proposal_id": "model-test-concurrent",
            "run_id": "alpha",
            "principal": "model",
            "capability": "fs.read",
            "resource": "/workspace/hello.txt",
            "arguments": {},
        }
        body = {"model": "test-model", "choices": [{"message": {"content": json.dumps(proposal)}}]}
        raw = json.dumps(body).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args: Any) -> None:
        return


def test_provider_status_rechecks_state_after_concurrent_inference_start(tmp_path: Path) -> None:
    _GatedHealthHandler.health_count = 0
    _GatedHealthHandler.first_health_started = threading.Event()
    _GatedHealthHandler.release_first_health = threading.Event()
    _GatedHealthHandler.post_started = threading.Event()
    _GatedHealthHandler.release_post = threading.Event()
    server, thread = _start_server(_GatedHealthHandler)
    try:
        endpoint = f"http://127.0.0.1:{server.server_address[1]}/"
        manifest = ModelManifest.from_dict(_manifest_dict(tmp_path, endpoint, timeout=5), base_path=tmp_path)
        provider = LlamaCppHttpProvider(manifest)
        delayed_status: list[ProviderStatus] = []
        status_thread = threading.Thread(target=lambda: delayed_status.append(provider.status()))
        status_thread.start()
        assert _GatedHealthHandler.first_health_started.wait(timeout=2)
        assert provider.status().inference_state == "idle"
        proposal_result: list[Proposal] = []
        propose_thread = threading.Thread(
            target=lambda: proposal_result.append(
                provider.propose("Read the greeting file", request_id="model-test-concurrent")
            )
        )
        propose_thread.start()
        assert _GatedHealthHandler.post_started.wait(timeout=2)
        _GatedHealthHandler.release_first_health.set()
        status_thread.join(timeout=2)
        assert len(delayed_status) == 1
        assert delayed_status[0].inference_state == "running"
        assert provider.status().inference_state == "running"
        _GatedHealthHandler.release_post.set()
        propose_thread.join(timeout=2)
        assert len(proposal_result) == 1
        assert provider.status().inference_state == "idle"
    finally:
        _GatedHealthHandler.release_first_health.set()
        _GatedHealthHandler.release_post.set()
        _stop_server(server, thread)


class _FakeResponse:
    def __init__(self, payload: dict[str, Any]) -> None:
        self.status = 200
        self._raw = json.dumps(payload).encode("utf-8")

    def read(self, _limit: int = -1) -> bytes:
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, *args: Any) -> None:
        return None


def test_delayed_status_probe_cannot_overwrite_newer_propose_success(tmp_path: Path, monkeypatch) -> None:
    base = _manifest_dict(tmp_path, "http://127.0.0.1:8080/")
    manifest = ModelManifest.from_dict(base, base_path=tmp_path)
    provider = LlamaCppHttpProvider(manifest)
    provider._inference_state = "failed"
    provider._last_error = "prior failure"
    provider._available = True
    probe_started = threading.Event()
    release_probe = threading.Event()
    original_request = provider._request
    calls = 0

    def gated_request(path: str, *, payload=None, method="GET"):
        nonlocal calls
        calls += 1
        if path == "/health" and method == "GET":
            if calls == 1:
                probe_started.set()
                release_probe.wait(timeout=5)
                raise TimeoutError("stale probe failed")
            return _FakeResponse({"status": "ok"})
        if path == "/v1/models" and method == "GET":
            return _FakeResponse({"data": [{"id": "test-model"}]})
        if path == "/v1/chat/completions" and method == "POST":
            proposal = {
                "proposal_id": "model-test-gen",
                "run_id": "alpha",
                "principal": "model",
                "capability": "fs.read",
                "resource": "/workspace/hello.txt",
                "arguments": {},
            }
            return _FakeResponse({"model": "test-model", "choices": [{"message": {"content": json.dumps(proposal)}}]})
        return original_request(path, payload=payload, method=method)

    monkeypatch.setattr(provider, "_request", gated_request)
    delayed: list[ProviderStatus] = []
    status_thread = threading.Thread(target=lambda: delayed.append(provider.status()))
    status_thread.start()
    assert probe_started.wait(timeout=2)
    proposal = provider.propose("Read the greeting file", request_id="model-test-gen", run_id="alpha")
    assert proposal.capability == "fs.read"
    assert provider.status().inference_state == "idle"
    release_probe.set()
    status_thread.join(timeout=2)
    assert len(delayed) == 1
    assert delayed[0].available is True
    assert delayed[0].inference_state == "idle"
    final = provider.status()
    assert final.available is True and final.inference_state == "idle"
