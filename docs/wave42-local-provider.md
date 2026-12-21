# Myceline Wave 4.2 — Local model provider and manifests

Wave 4.2 adds a replaceable, local-only model provider and validated model manifests. The provider produces closed-schema structured proposals and has no execution, approval, policy, Gate, Broker, or adapter authority. Model output is always untrusted proposal data, never a controller decision.

## Requirements

- Use a llama.cpp-compatible local HTTP backend, such as LM Studio or `llama-server`, on a loopback endpoint.
- The manifest must identify:
  - provider identity
  - backend kind
  - loopback endpoint
  - health path
  - model identity
  - model file
  - model SHA-256
  - context window
  - maximum output tokens
  - timeout
  - temperature
  - VRAM, RAM, CPU threads, and GPU layers
  - a closed JSON schema for structured proposals
- Non-loopback endpoints, redirects, environment-proxy routing, malformed manifests, unavailable providers, timeouts, malformed/non-JSON output, and schema violations fail closed.
- The provider never receives execution, approval, policy, or adapter authority.
- The TUI and headless CLI display truthful provider/model identity, availability, inference activity, and failures.
- Controlled test fixtures are clearly labeled and never presented as live local inference.

## Manifest template

Create a private manifest file, for example `~/.config/myceline/model-manifest.json`, and set `MYCELINE_MODEL_MANIFEST` to its path. Do not commit local absolute paths or machine-specific model locations.

```json
{
  "manifest_id": "local-qwen",
  "provider_id": "llama.cpp-local",
  "backend_kind": "llama_cpp_http",
  "endpoint": "http://127.0.0.1:8080/",
  "health_path": "/health",
  "model_id": "qwen3-4b-q4_k_m",
  "model_path": "<local-model.gguf>",
  "model_sha256": "<64-character-sha256>",
  "context_window_tokens": 8192,
  "max_output_tokens": 256,
  "timeout_seconds": 30,
  "temperature": 0.1,
  "resource_requirements": {
    "vram_gb": 4,
    "ram_gb": 8,
    "threads": 8,
    "gpu_layers": 35
  },
  "proposal_schema": {
    "type": "object",
    "properties": {
      "proposal_id": {"type": "string"},
      "run_id": {"type": "string"},
      "principal": {"type": "string"},
      "capability": {"type": "string"},
      "resource": {"type": "string"},
      "arguments": {"type": "object"}
    },
    "required": ["proposal_id", "run_id", "principal", "capability", "resource", "arguments"],
    "additionalProperties": false
  }
}
```

## Start a local backend

Use your existing local LM Studio or llama.cpp environment. For a llama.cpp server, start it on loopback, for example:

```bash
llama-server \
  --host 127.0.0.1 \
  --port 8080 \
  --model <local-model.gguf>
```

The exact model, port, and resource settings depend on your local environment. Keep the endpoint loopback-only.

## Headless CLI

```bash
export MYCELINE_MODEL_MANIFEST=~/.config/myceline/model-manifest.json
./scripts/demo-wave42-local.sh --headless
```

Inside the CLI:

```text
provider
propose Read /workspace/hello.txt and return a structured proposal
```

## Textual TUI

```bash
export MYCELINE_MODEL_MANIFEST=~/.config/myceline/model-manifest.json
./scripts/demo-wave42-local.sh
```

Inside the TUI:

```text
/provider
/propose Read /workspace/hello.txt and return a structured proposal
```

The TUI shows a dedicated provider status line. During a proposal request it reports `inference=running`; after completion it reports the actual provider status. Model proposals are labeled `MODEL PROPOSAL — NOT AUTHORITY`.

## Fail-closed behavior

The following conditions never produce a controller event or mutate project/session state:

- no manifest configured
- manifest invalid
- backend unavailable
- health check fails
- request times out
- backend returns malformed JSON
- backend returns a schema-invalid proposal
- proposal identity, run, or principal does not match the active session

## Security boundary

- Model output is untrusted.
- Proposals cannot approve themselves.
- Proposals cannot execute effects.
- Proposals cannot alter policy, floor, Gate, Broker, or Executor state.
- Controller authorization remains separate and explicit.

## Qualification evidence

The sanitized result of one real local-model run is recorded in `docs/wave42-local-qualification.json`. It captures:

- provider identity
- backend kind
- model identity
- loopback scope
- request identity
- structured proposal
- structured-proposal SHA-256
- pass/fail result

The record intentionally excludes local absolute paths, credentials, raw session identifiers, and machine specifications.
