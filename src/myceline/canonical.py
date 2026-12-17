"""Capability-aware canonicalization and result hash codecs for Phase 3.2."""

from __future__ import annotations

import hashlib
import json
import math
import re
import unicodedata
from collections.abc import Mapping
from types import MappingProxyType
from typing import Any
from urllib.parse import unquote_to_bytes, urlsplit

CANONICALIZATION_PROFILE_ID = "myceline_capability_canon_v1"
ENVELOPE_SCHEMA_VERSION = "myceline_gate_envelope_v3"
LEGACY_ENVELOPE_SCHEMA_VERSION = "myceline_gate_envelope_v2"
RESULT_HASH_CODEC = "myceline_result_hash_v1"
SUPPORTED_PROFILES = frozenset({"path_strict", "url_strict", "opaque_text", "literal_path", "host_strict"})

DEFAULT_FIELD_PROFILES: dict[str, dict[str, str]] = {
    "fs.read": {"resource": "path_strict"},
    "fs.write": {"resource": "path_strict", "arguments.content": "opaque_text"},
    "git.commit": {"resource": "path_strict", "arguments.message": "opaque_text", "arguments.paths": "literal_path"},
    "proc.spawn": {"resource": "path_strict", "arguments.cwd": "path_strict", "arguments.argv": "opaque_text"},
    "net.egress.http": {"resource": "url_strict", "arguments.destination": "host_strict"},
}

_LITERAL_COMPONENT_RE = re.compile(r"^[A-Za-z0-9._@+~-]+$")
_JOURNAL_BASENAME_RE = re.compile(r"^journal(?:-\d+)?\.jsonl$")
_PROTECTED_COMPONENTS = frozenset({".git", ".myceline", ".private-evidence"})
_MAX_JSON_DEPTH = 64
_MAX_URL_BYTES = 2048
_MAX_LITERAL_PATH_BYTES = 512


class CanonicalizationError(ValueError):
    """Canonicalization rejected a noncanonical or unsafe value."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _valid_utf8(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        value.encode("utf-8")
        return True
    except UnicodeEncodeError:
        return False


def _has_control(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F or 0x80 <= ord(ch) <= 0x9F for ch in value)


def _has_whitespace(value: str) -> bool:
    return any(ch.isspace() for ch in value)


def _validate_percent_encoding(value: str, field: str) -> None:
    index = 0
    length = len(value)
    while index < length:
        if value[index] != "%":
            index += 1
            continue
        if index + 2 >= length or re.fullmatch(r"[0-9A-Fa-f]{2}", value[index + 1:index + 3]) is None:
            raise CanonicalizationError(f"{field}: malformed percent encoding")
        escape = value[index + 1:index + 3].upper()
        # Reject a double-encoded delimiter/literal-percent followed by another escape.
        if escape == "25" and index + 5 <= length and re.fullmatch(r"[0-9A-Fa-f]{2}", value[index + 3:index + 5]):
            raise CanonicalizationError(f"{field}: nested percent encoding")
        index += 3


def _path_strict(value: Any, root: str, field: str = "resource") -> str:
    if not isinstance(value, str) or not value or not _valid_utf8(value):
        raise CanonicalizationError(f"{field}: invalid UTF-8 path")
    if unicodedata.normalize("NFC", value) != value:
        raise CanonicalizationError(f"{field}: path is not NFC canonical")
    if any(ch in value for ch in ("\\", "%")):
        raise CanonicalizationError(f"{field}: backslash or percent encoding is forbidden")
    if _has_control(value):
        raise CanonicalizationError(f"{field}: control character is forbidden")
    if not value.startswith(root):
        raise CanonicalizationError(f"{field}: path must be under {root}")
    relative = value[len(root):]
    if not relative or relative.endswith("/"):
        raise CanonicalizationError(f"{field}: path must name a non-root entry without trailing slash")
    segments = relative.split("/")
    if any(segment in {"", ".", ".."} for segment in segments):
        raise CanonicalizationError(f"{field}: empty or dot path component is forbidden")
    return value


def _url_strict(value: Any, field: str = "resource") -> str:
    if not isinstance(value, str) or not value or not _valid_utf8(value):
        raise CanonicalizationError(f"{field}: invalid UTF-8 URL")
    if len(value.encode("utf-8")) > _MAX_URL_BYTES:
        raise CanonicalizationError(f"{field}: URL exceeds maximum size")
    if _has_control(value) or _has_whitespace(value) or any(ch in value for ch in ("\\", "#")):
        raise CanonicalizationError(f"{field}: whitespace, control, backslash, or fragment is forbidden")
    if value.count("@") > 0:
        raise CanonicalizationError(f"{field}: userinfo is forbidden")
    _validate_percent_encoding(value, field)
    try:
        parsed = urlsplit(value)
    except ValueError as error:
        raise CanonicalizationError(f"{field}: invalid URL") from error
    scheme = parsed.scheme
    if scheme not in {"http", "https"} or value.split("://", 1)[0] != scheme:
        raise CanonicalizationError(f"{field}: scheme must be canonical http or https")
    if not parsed.netloc or parsed.netloc != value.split("://", 1)[1].split("/", 1)[0].split("?", 1)[0]:
        raise CanonicalizationError(f"{field}: malformed authority")
    host, port = _split_host_port(parsed.netloc, field)
    if "%" in host:
        raise CanonicalizationError(f"{field}: percent-encoded host is forbidden")
    if host != host.lower() or not host.isascii():
        raise CanonicalizationError(f"{field}: host must be lowercase canonical ASCII/IDNA")
    if scheme == "http" and host not in {"127.0.0.1", "localhost", "[::1]"}:
        raise CanonicalizationError(f"{field}: http is allowed only for explicit loopback test destinations")
    if port is not None:
        if port == (443 if scheme == "https" else 80):
            raise CanonicalizationError(f"{field}: default port must be omitted")
    if not parsed.path or not parsed.path.startswith("/"):
        raise CanonicalizationError(f"{field}: URL path must be absolute")
    # Preserve escaped path/query semantics; validate dot segments only for rejection.
    decoded_path_bytes = unquote_to_bytes(parsed.path)
    try:
        decoded_path = decoded_path_bytes.decode("utf-8")
    except UnicodeDecodeError as error:
        raise CanonicalizationError(f"{field}: path percent-encoding is not valid UTF-8") from error
    if any(segment in {".", ".."} for segment in decoded_path.split("/")):
        raise CanonicalizationError(f"{field}: dot segments are forbidden")
    if "//" in parsed.path:
        raise CanonicalizationError(f"{field}: empty path segment is forbidden")
    if parsed.query:
        _validate_percent_encoding(parsed.query, field)
    return value


def _split_host_port(authority: str, field: str) -> tuple[str, int | None]:
    if not authority or "@" in authority or any(ch in authority for ch in ("/", "?", "#", "\\")):
        raise CanonicalizationError(f"{field}: malformed host authority")
    if authority.startswith("["):
        closing = authority.find("]")
        if closing == -1:
            raise CanonicalizationError(f"{field}: malformed IPv6 literal")
        host = authority[:closing + 1]
        rest = authority[closing + 1:]
        if rest and not rest.startswith(":"):
            raise CanonicalizationError(f"{field}: malformed port separator")
        port_text = rest[1:] if rest.startswith(":") else None
    else:
        if ":" in authority:
            host, port_text = authority.rsplit(":", 1)
            if ":" in host:
                raise CanonicalizationError(f"{field}: malformed authority")
        else:
            host, port_text = authority, None
    if not host or host != host.lower() or not host.isascii():
        raise CanonicalizationError(f"{field}: host must be lowercase canonical ASCII/IDNA")
    port: int | None = None
    if port_text is not None:
        if not port_text or not port_text.isdigit():
            raise CanonicalizationError(f"{field}: invalid port")
        if len(port_text) > 1 and port_text.startswith("0"):
            raise CanonicalizationError(f"{field}: noncanonical port")
        port = int(port_text)
        if not 1 <= port <= 65535:
            raise CanonicalizationError(f"{field}: port out of range")
    return host, port


def _host_strict(value: Any, field: str = "destination") -> str:
    if not isinstance(value, str) or not value or not _valid_utf8(value):
        raise CanonicalizationError(f"{field}: invalid UTF-8 host")
    if _has_control(value) or _has_whitespace(value) or any(ch in value for ch in ("\\", "%", "@", "/", "?", "#")):
        raise CanonicalizationError(f"{field}: malformed host")
    _split_host_port(value, field)
    return value


def _opaque_text(value: Any, field: str = "text") -> str:
    if not isinstance(value, str) or not _valid_utf8(value):
        raise CanonicalizationError(f"{field}: invalid UTF-8 text")
    return value


def _literal_path(value: Any, field: str = "path") -> str:
    if not isinstance(value, str) or not value or not _valid_utf8(value):
        raise CanonicalizationError(f"{field}: invalid UTF-8 literal path")
    if len(value.encode("utf-8")) > _MAX_LITERAL_PATH_BYTES:
        raise CanonicalizationError(f"{field}: literal path exceeds maximum size")
    if _has_control(value) or value.startswith("/") or value.endswith("/") or "\\" in value:
        raise CanonicalizationError(f"{field}: malformed literal path")
    segments = value.split("/")
    for segment in segments:
        if segment in {"", ".", ".."} or segment.startswith("-") or _LITERAL_COMPONENT_RE.fullmatch(segment) is None:
            raise CanonicalizationError(f"{field}: forbidden literal path component")
        if segment in _PROTECTED_COMPONENTS or _JOURNAL_BASENAME_RE.fullmatch(segment):
            raise CanonicalizationError(f"{field}: protected literal path component")
    return value


def _validate_json_native(value: Any, depth: int = 0, active: set[int] | None = None) -> None:
    if depth > _MAX_JSON_DEPTH:
        raise CanonicalizationError("arguments: maximum nesting depth exceeded")
    if value is None or isinstance(value, (bool, int)):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise CanonicalizationError("arguments: non-finite number")
        return
    if isinstance(value, str):
        if not _valid_utf8(value):
            raise CanonicalizationError("arguments: invalid UTF-8 string")
        return
    if isinstance(value, (list, tuple, Mapping)):
        active = set() if active is None else active
        if id(value) in active:
            raise CanonicalizationError("arguments: cyclic value")
        active.add(id(value))
        try:
            if isinstance(value, Mapping):
                for key, item in value.items():
                    if not isinstance(key, str) or not key or not _valid_utf8(key):
                        raise CanonicalizationError("arguments: keys must be non-empty UTF-8 strings")
                    _validate_json_native(item, depth + 1, active)
            else:
                for item in value:
                    _validate_json_native(item, depth + 1, active)
        finally:
            active.remove(id(value))
        return
    raise CanonicalizationError("arguments: non-JSON value")


class CapabilityCanonicalizer:
    """Frozen capability/field profile map shared by Gate, Policy, Floor, Broker, and Executor."""

    def __init__(
        self,
        registry: Any = None,
        *,
        profile_id: str = CANONICALIZATION_PROFILE_ID,
        schema_version: str = ENVELOPE_SCHEMA_VERSION,
        field_profiles: Mapping[str, Mapping[str, str]] | None = None,
    ) -> None:
        if not isinstance(profile_id, str) or not profile_id:
            raise CanonicalizationError("profile_id must be non-empty")
        if schema_version != ENVELOPE_SCHEMA_VERSION:
            raise CanonicalizationError("unsupported envelope schema version")
        namespaces = set(registry.namespaces()) if registry is not None and hasattr(registry, "namespaces") else None
        if field_profiles is None:
            source = {
                capability: mapping
                for capability, mapping in DEFAULT_FIELD_PROFILES.items()
                if namespaces is None or capability in namespaces
            }
        else:
            source = field_profiles
        normalized: dict[str, Mapping[str, str]] = {}
        for capability, mapping in source.items():
            if not isinstance(capability, str) or not capability or not isinstance(mapping, Mapping):
                raise CanonicalizationError("invalid capability field profile mapping")
            fields: dict[str, str] = {}
            for field, profile in mapping.items():
                if not isinstance(field, str) or profile not in SUPPORTED_PROFILES:
                    raise CanonicalizationError("unsupported canonicalization profile")
                fields[field] = profile
            normalized[capability] = MappingProxyType(fields)
        if namespaces is not None:
            for capability in normalized:
                if capability not in namespaces:
                    raise CanonicalizationError(f"profile registered for unknown capability {capability}")
        self.profile_id = profile_id
        self.schema_version = schema_version
        self._field_profiles = MappingProxyType(normalized)

    def field_profiles(self) -> Mapping[str, Mapping[str, str]]:
        return self._field_profiles

    def profile_for(self, capability: str, field: str) -> str | None:
        mapping = self._field_profiles.get(capability)
        return None if mapping is None else mapping.get(field)

    def canonicalize_resource(self, capability: str, value: Any) -> str:
        profile = self.profile_for(capability, "resource")
        if profile is None:
            raise CanonicalizationError("unsupported_canonicalization_profile")
        if profile == "path_strict":
            root = "/assets/" if capability == "proc.spawn" else "/workspace/"
            return _path_strict(value, root, "resource")
        if profile == "url_strict":
            return _url_strict(value, "resource")
        if profile == "opaque_text":
            return _opaque_text(value, "resource")
        if profile == "literal_path":
            return _literal_path(value, "resource")
        if profile == "host_strict":
            return _host_strict(value, "resource")
        raise CanonicalizationError("unsupported_canonicalization_profile")

    def _apply_argument_profile(self, capability: str, field: str, profile: str, value: Any) -> Any:
        if profile == "path_strict":
            root = "/assets/" if capability == "proc.spawn" and field == "resource" else "/workspace/"
            return _path_strict(value, root, field)
        if profile == "url_strict":
            return _url_strict(value, field)
        if profile == "opaque_text":
            return _opaque_text(value, field)
        if profile == "literal_path":
            return _literal_path(value, field)
        if profile == "host_strict":
            return _host_strict(value, field)
        raise CanonicalizationError("unsupported_canonicalization_profile")

    def canonicalize_arguments(self, capability: str, arguments: Any) -> dict[str, Any]:
        if not isinstance(arguments, Mapping):
            raise CanonicalizationError("arguments must be an object")
        _validate_json_native(arguments)
        mapping = self._field_profiles.get(capability)
        if mapping is None:
            raise CanonicalizationError("unsupported_canonicalization_profile")
        result: dict[str, Any] = {}
        for key, value in arguments.items():
            if not isinstance(key, str):
                raise CanonicalizationError("arguments keys must be strings")
            result[key] = value
        for field_key, profile in mapping.items():
            if not field_key.startswith("arguments."):
                continue
            key = field_key[len("arguments."):]
            if key not in result:
                continue
            value = result[key]
            if key in {"paths", "argv"}:
                if not isinstance(value, list):
                    raise CanonicalizationError(f"arguments.{key} must be an array")
                result[key] = [
                    self._apply_argument_profile(capability, f"arguments.{key}[{index}]", profile, item)
                    for index, item in enumerate(value)
                ]
            else:
                result[key] = self._apply_argument_profile(capability, f"arguments.{key}", profile, value)
        return result

    def canonicalize(self, capability: str, resource: Any, arguments: Any) -> tuple[str, dict[str, Any]]:
        return self.canonicalize_resource(capability, resource), self.canonicalize_arguments(capability, arguments)


def canonical_json_bytes(value: Any) -> bytes:
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False) + "\n"
    return text.encode("utf-8")


def payload_digest(payload: Any) -> tuple[str, int]:
    raw = canonical_json_bytes(payload)
    return hashlib.sha256(raw).hexdigest(), len(raw)


def result_projection(result: Mapping[str, Any]) -> dict[str, Any]:
    projection = dict(result)
    projection["evidence_id"] = None
    projection["payload_evidence_id"] = None
    return projection


def result_digest(result: Mapping[str, Any]) -> tuple[str, int]:
    raw = canonical_json_bytes(result_projection(result))
    return hashlib.sha256(raw).hexdigest(), len(raw)


def scope_sha256(projection: Mapping[str, Any]) -> str:
    raw = canonical_json_bytes(dict(projection))
    return hashlib.sha256(raw).hexdigest()


def sha256_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()
