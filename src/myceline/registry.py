"""Frozen, exact-match Capability Registry for Phase 2.1."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any


_NAMESPACE_RE = re.compile(r"^[a-z]+(\.[a-z_]+)*$")
_JSON_TYPES = {"object", "array", "string", "number", "integer", "boolean", "null"}
_REQUIRED_FIELDS = (
    "namespace", "input_schema", "preconditions", "postconditions",
    "dry_run", "risk_class", "reversibility", "egress", "resource_pattern",
)
_ALLOWED_SCHEMA_KEYWORDS = {
    "$schema", "$id", "$ref", "$defs", "title", "description", "default", "examples",
    "type", "enum", "const", "properties", "required", "additionalProperties",
    "patternProperties", "propertyNames", "minProperties", "maxProperties",
    "dependentRequired", "dependentSchemas",
    "items", "prefixItems", "minItems", "maxItems", "uniqueItems", "contains",
    "minLength", "maxLength", "pattern", "format",
    "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf",
    "allOf", "anyOf", "oneOf", "not",
}
_ALLOWED_SCHEMA_DIALECTS = {"https://json-schema.org/draft/2020-12/schema"}
_MAX_SCHEMA_DEPTH = 64
_UNRESERVED = r"A-Za-z0-9\-._~"
_SUB_DELIMS = r"!$&'()*+,;="
_PCT = r"%[0-9A-Fa-f]{2}"
_PCHAR = rf"(?:[{_UNRESERVED}{_SUB_DELIMS}:@]|{_PCT})"
_SEGMENT_RE = re.compile(rf"^{_PCHAR}*$")
_QUERY_FRAGMENT_RE = re.compile(rf"^(?:{_PCHAR}|[/?])*$")
_REG_NAME_RE = re.compile(rf"^(?:[{_UNRESERVED}{_SUB_DELIMS}]|{_PCT})*$")
_USERINFO_RE = re.compile(rf"^(?:[{_UNRESERVED}{_SUB_DELIMS}:]|{_PCT})*$")


class CapabilityNotFound(LookupError):
    """Exact-match lookup failed; there is no fallback or suggestion."""

    code = "NOT_FOUND"

    def __init__(self, namespace: object) -> None:
        self.namespace = namespace
        super().__init__(f"NOT_FOUND: capability {namespace!r} is not registered")


class RegistryValidationError(ValueError):
    """An adapter definition failed load-time validation."""


class RegistryFrozenError(RuntimeError):
    """Runtime registration was attempted after the registry was frozen."""


class RegistryIntegrityError(RuntimeError):
    """The frozen registry was modified in memory after load."""


@dataclass(frozen=True)
class CapabilityAdapter:
    """Declarative adapter metadata. Execution behavior arrives in Phase 3."""

    namespace: str
    input_schema: dict[str, Any]
    preconditions: tuple[str, ...]
    postconditions: tuple[str, ...]
    dry_run: bool
    risk_class: int
    reversibility: str
    egress: bool
    resource_pattern: str


def _canonical_json(value: Any) -> str | None:
    try:
        text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
        text.encode("utf-8")
        return text
    except (TypeError, ValueError, UnicodeEncodeError, RecursionError):
        return None


def _utf8_string(value: Any) -> bool:
    if not isinstance(value, str) or not value:
        return False
    return _utf8_text(value)


def _utf8_text(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        value.encode("utf-8")
        return True
    except UnicodeEncodeError:
        return False


def _valid_ip_literal(host: str) -> bool:
    if not host.startswith("[") or not host.endswith("]"):
        return False
    inside = host[1:-1]
    if inside[:1] in {"v", "V"}:
        return re.fullmatch(r"[vV][0-9A-Fa-f]+\.[A-Za-z0-9\-._~!$&'()*+,;=:]+", inside) is not None
    if "%" in inside:
        return False
    try:
        ipaddress.IPv6Address(inside)
        return True
    except ValueError:
        return False


def _authority_errors(authority: str, path: str) -> list[str]:
    if authority.count("@") > 1:
        return [f"{path} authority contains more than one @"]
    hostport = authority.rsplit("@", 1)[-1]
    if "@" in authority and _USERINFO_RE.fullmatch(authority.rsplit("@", 1)[0]) is None:
        return [f"{path} has invalid userinfo"]
    if "[" in hostport or "]" in hostport:
        if not hostport.startswith("["):
            return [f"{path} has malformed IP-literal brackets"]
        closing = hostport.find("]")
        if closing == -1:
            return [f"{path} has malformed IP-literal brackets"]
        host, rest = hostport[:closing + 1], hostport[closing + 1:]
        if not _valid_ip_literal(host):
            return [f"{path} has an invalid IP-literal host"]
        if rest and not rest.startswith(":"):
            return [f"{path} has malformed authority after IP-literal"]
        port = rest[1:] if rest.startswith(":") else ""
    else:
        if ":" in hostport:
            host, port = hostport.rsplit(":", 1)
            if ":" in host:
                return [f"{path} has multiple port separators"]
        else:
            host, port = hostport, ""
        if _REG_NAME_RE.fullmatch(host) is None:
            return [f"{path} has an invalid host"]
    if port:
        if re.fullmatch(r"[0-9]*", port) is None:
            return [f"{path} has an invalid port"]
        stripped = port.lstrip("0") or "0"
        if len(stripped) > 5 or int(stripped) > 65535:
            return [f"{path} has an invalid port"]
    return []


def _uri_reference_errors(value: Any, path: str, *, forbid_nonempty_fragment: bool = False) -> list[str]:
    if not isinstance(value, str) or not _utf8_text(value):
        return [f"{path} must be a UTF-8 URI-reference"]
    if any(char.isspace() or ord(char) < 0x20 or ord(char) == 0x7F or 0x80 <= ord(char) <= 0x9F for char in value):
        return [f"{path} must not contain whitespace or control characters"]
    if value == "":
        return []
    if value.count("#") > 1:
        return [f"{path} must contain at most one fragment"]
    before_fragment, separator, fragment = value.partition("#")
    if forbid_nonempty_fragment and separator and fragment:
        return [f"{path} must not contain a non-empty fragment"]
    if _QUERY_FRAGMENT_RE.fullmatch(fragment) is None:
        return [f"{path} has an invalid fragment"]
    before_query, _query_sep, query = before_fragment.partition("?")
    if _QUERY_FRAGMENT_RE.fullmatch(query) is None:
        return [f"{path} has an invalid query"]
    rest = before_query
    colon, slash = rest.find(":"), rest.find("/")
    if colon != -1 and (slash == -1 or colon < slash):
        candidate = rest[:colon]
        if re.fullmatch(r"[A-Za-z][A-Za-z0-9+.-]*", candidate) is None:
            return [f"{path} has an invalid scheme or relative first segment"]
        rest = rest[colon + 1:]
    if rest.startswith("//"):
        after = rest[2:]
        slash_index = after.find("/")
        authority, path_part = (after, "") if slash_index == -1 else (after[:slash_index], after[slash_index:])
        authority_errors = _authority_errors(authority, path)
        if authority_errors:
            return authority_errors
    else:
        path_part = rest
    if any(_SEGMENT_RE.fullmatch(segment) is None for segment in path_part.split("/")):
        return [f"{path} has invalid path characters"]
    return []


def _pattern_errors(pattern: Any, path: str) -> list[str]:
    if not isinstance(pattern, str):
        return [f"{path} must be a string"]
    try:
        re.compile(pattern)
    except (re.error, OverflowError, RecursionError, ValueError):
        return [f"{path} is not a valid Python re regular expression"]
    return []


def _type_errors(schema: dict[str, Any], path: str) -> list[str]:
    if "type" not in schema:
        return []
    value = schema["type"]
    if isinstance(value, str):
        return [] if value in _JSON_TYPES else [f"{path}.type is not a valid JSON Schema type"]
    if isinstance(value, list) and value and all(isinstance(item, str) and item in _JSON_TYPES for item in value) and len(set(value)) == len(value):
        return []
    return [f"{path}.type must be a JSON Schema type or unique list of types"]


def _enum_errors(schema: dict[str, Any], path: str) -> list[str]:
    errors: list[str] = []
    if "enum" in schema:
        values = schema["enum"]
        if not isinstance(values, list) or not values:
            errors.append(f"{path}.enum must be a non-empty list")
        else:
            canonical = [_canonical_json(item) for item in values]
            if any(item is None for item in canonical):
                errors.append(f"{path}.enum values must be canonical JSON")
            elif len(set(canonical)) != len(canonical):
                errors.append(f"{path}.enum values must be unique")
    if "const" in schema and _canonical_json(schema["const"]) is None:
        errors.append(f"{path}.const must be canonical JSON")
    return errors


def _object_keyword_errors(schema: dict[str, Any], path: str) -> list[str]:
    errors: list[str] = []
    for keyword in ("properties", "patternProperties", "$defs"):
        if keyword not in schema:
            continue
        mapping = schema[keyword]
        if not isinstance(mapping, dict):
            errors.append(f"{path}.{keyword} must be an object")
            continue
        for key, subschema in mapping.items():
            if not _utf8_text(key):
                errors.append(f"{path}.{keyword} keys must be UTF-8 strings")
                continue
            if keyword == "patternProperties":
                errors.extend(_pattern_errors(key, f"{path}.patternProperties key"))
            errors.extend(_subschema_errors(subschema, f"{path}.{keyword}.{key}"))
    if "required" in schema:
        required = schema["required"]
        if not isinstance(required, list) or any(not _utf8_text(item) for item in required) or len(set(required)) != len(required):
            errors.append(f"{path}.required must be a list of unique UTF-8 strings")
    if "additionalProperties" in schema:
        extra = schema["additionalProperties"]
        if isinstance(extra, dict):
            errors.extend(_subschema_errors(extra, f"{path}.additionalProperties"))
        elif not isinstance(extra, bool):
            errors.append(f"{path}.additionalProperties must be a boolean or schema")
    if "propertyNames" in schema:
        errors.extend(_subschema_errors(schema["propertyNames"], f"{path}.propertyNames"))
    for keyword in ("minProperties", "maxProperties"):
        if keyword in schema and (isinstance(schema[keyword], bool) or not isinstance(schema[keyword], int) or schema[keyword] < 0):
            errors.append(f"{path}.{keyword} must be a non-negative integer")
    if "dependentRequired" in schema:
        dependent = schema["dependentRequired"]
        if not isinstance(dependent, dict):
            errors.append(f"{path}.dependentRequired must be an object")
        else:
            for key, required in dependent.items():
                if not _utf8_text(key):
                    errors.append(f"{path}.dependentRequired keys must be UTF-8 strings")
                elif not isinstance(required, list) or any(not _utf8_text(item) for item in required) or len(set(required)) != len(required):
                    errors.append(f"{path}.dependentRequired.{key} must be a list of unique UTF-8 strings")
    if "dependentSchemas" in schema:
        dependent = schema["dependentSchemas"]
        if not isinstance(dependent, dict):
            errors.append(f"{path}.dependentSchemas must be an object")
        else:
            for key, subschema in dependent.items():
                if not _utf8_text(key):
                    errors.append(f"{path}.dependentSchemas keys must be UTF-8 strings")
                else:
                    errors.extend(_subschema_errors(subschema, f"{path}.dependentSchemas.{key}"))
    return errors


def _array_keyword_errors(schema: dict[str, Any], path: str) -> list[str]:
    errors: list[str] = []
    if "items" in schema:
        errors.extend(_subschema_errors(schema["items"], f"{path}.items"))
    if "prefixItems" in schema:
        prefix = schema["prefixItems"]
        if not isinstance(prefix, list) or not prefix:
            errors.append(f"{path}.prefixItems must be a non-empty list of schemas")
        else:
            for index, subschema in enumerate(prefix):
                errors.extend(_subschema_errors(subschema, f"{path}.prefixItems[{index}]"))
    if "contains" in schema:
        errors.extend(_subschema_errors(schema["contains"], f"{path}.contains"))
    for keyword in ("minItems", "maxItems"):
        if keyword in schema and (isinstance(schema[keyword], bool) or not isinstance(schema[keyword], int) or schema[keyword] < 0):
            errors.append(f"{path}.{keyword} must be a non-negative integer")
    if "uniqueItems" in schema and not isinstance(schema["uniqueItems"], bool):
        errors.append(f"{path}.uniqueItems must be a boolean")
    return errors


def _scalar_keyword_errors(schema: dict[str, Any], path: str) -> list[str]:
    errors: list[str] = []
    for keyword in ("minLength", "maxLength"):
        if keyword in schema and (isinstance(schema[keyword], bool) or not isinstance(schema[keyword], int) or schema[keyword] < 0):
            errors.append(f"{path}.{keyword} must be a non-negative integer")
    if "pattern" in schema:
        errors.extend(_pattern_errors(schema["pattern"], f"{path}.pattern"))
    if "format" in schema and not isinstance(schema["format"], str):
        errors.append(f"{path}.format must be a string")
    for keyword in ("minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"):
        if keyword in schema and (isinstance(schema[keyword], bool) or not isinstance(schema[keyword], (int, float))):
            errors.append(f"{path}.{keyword} must be a number")
    if "multipleOf" in schema and (isinstance(schema["multipleOf"], bool) or not isinstance(schema["multipleOf"], (int, float)) or schema["multipleOf"] <= 0):
        errors.append(f"{path}.multipleOf must be a number greater than zero")
    return errors


def _composition_keyword_errors(schema: dict[str, Any], path: str) -> list[str]:
    errors: list[str] = []
    for keyword in ("allOf", "anyOf", "oneOf"):
        if keyword not in schema:
            continue
        options = schema[keyword]
        if not isinstance(options, list) or not options:
            errors.append(f"{path}.{keyword} must be a non-empty list of schemas")
        else:
            for index, subschema in enumerate(options):
                errors.extend(_subschema_errors(subschema, f"{path}.{keyword}[{index}]"))
    if "not" in schema:
        errors.extend(_subschema_errors(schema["not"], f"{path}.not"))
    if "$ref" in schema:
        errors.extend(_uri_reference_errors(schema["$ref"], f"{path}.$ref"))
    if "$schema" in schema:
        dialect = schema["$schema"]
        if not isinstance(dialect, str) or dialect not in _ALLOWED_SCHEMA_DIALECTS:
            errors.append(f"{path}.$schema must be one of the supported dialects: {sorted(_ALLOWED_SCHEMA_DIALECTS)}")
    if "$id" in schema:
        errors.extend(_uri_reference_errors(schema["$id"], f"{path}.$id", forbid_nonempty_fragment=True))
    for keyword in ("title", "description"):
        if keyword in schema and not _utf8_text(schema[keyword]):
            errors.append(f"{path}.{keyword} must be a UTF-8 string")
    if "examples" in schema and not isinstance(schema["examples"], list):
        errors.append(f"{path}.examples must be a list")
    return errors


def _json_children_errors(value: Any, path: str, depth: int, active: set[int]) -> list[str]:
    errors: list[str] = []
    if isinstance(value, list):
        for index, item in enumerate(value):
            errors.extend(_json_value_errors(item, f"{path}[{index}]", depth + 1, active))
        return errors
    for key, item in value.items():
        if not _utf8_text(key):
            errors.append(f"{path} keys must be UTF-8 strings")
            continue
        errors.extend(_json_value_errors(item, f"{path}.{key}", depth + 1, active))
    return errors


def _json_value_errors(value: Any, path: str, depth: int = 0, active: set[int] | None = None) -> list[str]:
    if depth > _MAX_SCHEMA_DEPTH:
        return [f"{path} exceeds maximum JSON nesting depth {_MAX_SCHEMA_DEPTH}"]
    if value is None or isinstance(value, (bool, int)):
        return []
    if isinstance(value, float):
        return [] if math.isfinite(value) else [f"{path} must be a finite JSON number"]
    if isinstance(value, str):
        return [] if _utf8_text(value) else [f"{path} must be a UTF-8 string"]
    if isinstance(value, (list, dict)):
        active = set() if active is None else active
        if id(value) in active:
            return [f"{path} contains a cyclic reference"]
        active.add(id(value))
        try:
            return _json_children_errors(value, path, depth, active)
        finally:
            active.remove(id(value))
    return [f"{path} must be a JSON value"]


def _subschema_errors(schema: Any, path: str) -> list[str]:
    if isinstance(schema, bool):
        return []
    if isinstance(schema, dict):
        return _schema_errors(schema, path)
    return [f"{path} must be a schema (object or boolean)"]


def _schema_errors(schema: Any, path: str) -> list[str]:
    if not isinstance(schema, dict):
        return [f"{path} must be a JSON object"]
    value_errors = _json_value_errors(schema, path)
    if value_errors:
        return value_errors
    if any(not _utf8_string(key) for key in schema):
        return [f"{path} keys must be non-empty UTF-8 strings"]
    unsupported = sorted(set(schema) - _ALLOWED_SCHEMA_KEYWORDS)
    if unsupported:
        return [f"{path} has unsupported JSON Schema keyword(s): {unsupported}"]
    errors = _type_errors(schema, path)
    errors.extend(_enum_errors(schema, path))
    errors.extend(_object_keyword_errors(schema, path))
    errors.extend(_array_keyword_errors(schema, path))
    errors.extend(_scalar_keyword_errors(schema, path))
    errors.extend(_composition_keyword_errors(schema, path))
    return errors


def _input_schema_errors(schema: Any) -> list[str]:
    try:
        errors = _schema_errors(schema, "input_schema")
    except RecursionError:
        return ["input_schema exceeds supported nesting complexity"]
    if not isinstance(schema, dict):
        return errors
    if schema.get("type") != "object":
        errors.append("input_schema root must declare type object")
    if schema.get("additionalProperties") is not False:
        errors.append("input_schema must set additionalProperties to false")
    return errors


def _sequence_errors(value: Any, field: str) -> list[str]:
    if not isinstance(value, tuple):
        return [f"{field} must be a tuple of non-empty UTF-8 strings"]
    if any(not _utf8_string(item) for item in value):
        return [f"{field} must be a tuple of non-empty UTF-8 strings"]
    return []


def _adapter_errors(adapter: object) -> list[str]:
    missing = [field for field in _REQUIRED_FIELDS if not hasattr(adapter, field)]
    if missing:
        return [f"adapter missing required field: {field}" for field in missing]
    errors: list[str] = []
    if not isinstance(adapter, CapabilityAdapter):
        errors.append("adapter must be a CapabilityAdapter instance")
    namespace = getattr(adapter, "namespace")
    if not isinstance(namespace, str) or _NAMESPACE_RE.fullmatch(namespace) is None:
        errors.append("namespace must match ^[a-z]+(\\.[a-z_]+)*$")
    errors.extend(_input_schema_errors(getattr(adapter, "input_schema")))
    errors.extend(_sequence_errors(getattr(adapter, "preconditions"), "preconditions"))
    errors.extend(_sequence_errors(getattr(adapter, "postconditions"), "postconditions"))
    if not isinstance(getattr(adapter, "dry_run"), bool):
        errors.append("dry_run must be a boolean")
    risk = getattr(adapter, "risk_class")
    if isinstance(risk, bool) or not isinstance(risk, int) or not 0 <= risk <= 4:
        errors.append("risk_class must be an integer from 0 to 4")
    if not _utf8_string(getattr(adapter, "reversibility")):
        errors.append("reversibility must be a non-empty UTF-8 string")
    if not isinstance(getattr(adapter, "egress"), bool):
        errors.append("egress must be a boolean")
    if not _utf8_string(getattr(adapter, "resource_pattern")):
        errors.append("resource_pattern must be a non-empty UTF-8 string")
    return errors


def _tagged(value: Any) -> Any:
    if value is None:
        return ["null"]
    if isinstance(value, bool):
        return ["bool", value]
    if isinstance(value, int):
        return ["int", value]
    if isinstance(value, float):
        return ["float", repr(value)]
    if isinstance(value, str):
        return ["str", value]
    if isinstance(value, tuple):
        return ["tuple", [_tagged(item) for item in value]]
    if isinstance(value, list):
        return ["list", [_tagged(item) for item in value]]
    if isinstance(value, set):
        tagged = [_tagged(item) for item in value]
        return ["set", sorted(tagged, key=lambda item: json.dumps(item, sort_keys=True, separators=(",", ":")))]
    if isinstance(value, dict):
        pairs = [[_tagged(key), _tagged(item)] for key, item in value.items()]
        pairs.sort(key=lambda pair: json.dumps(pair[0], sort_keys=True, separators=(",", ":")))
        return ["dict", pairs]
    return ["other", type(value).__name__, repr(value)]


def _adapter_digest(adapter: CapabilityAdapter) -> str:
    payload = [
        "adapter",
        ["namespace", _tagged(adapter.namespace)],
        ["input_schema", _tagged(adapter.input_schema)],
        ["preconditions", _tagged(adapter.preconditions)],
        ["postconditions", _tagged(adapter.postconditions)],
        ["dry_run", _tagged(adapter.dry_run)],
        ["risk_class", _tagged(adapter.risk_class)],
        ["reversibility", _tagged(adapter.reversibility)],
        ["egress", _tagged(adapter.egress)],
        ["resource_pattern", _tagged(adapter.resource_pattern)],
    ]
    serialized = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False) + "\n"
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def _fingerprint(adapters: Mapping[str, CapabilityAdapter]) -> str:
    digests = {namespace: _adapter_digest(adapter) for namespace, adapter in sorted(adapters.items())}
    serialized = json.dumps(digests, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False) + "\n"
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


class CapabilityRegistry:
    """Immutable exact-match map from declared namespace to adapter definition."""

    def __init__(self, adapters: Iterable[object]) -> None:
        loaded: dict[str, CapabilityAdapter] = {}
        for adapter in adapters:
            errors = _adapter_errors(adapter)
            if errors:
                raise RegistryValidationError("; ".join(errors))
            namespace = adapter.namespace  # type: ignore[attr-defined]
            overlap = _overlap(loaded, namespace)
            if overlap is not None:
                raise RegistryValidationError(f"overlapping capability namespace: {namespace} overlaps {overlap}")
            loaded[namespace] = adapter  # type: ignore[assignment]
        self._adapters = MappingProxyType(loaded)
        self._adapters_id = id(self._adapters)
        self._expected_len = len(loaded)
        self._identity_by_namespace = {namespace: id(adapter) for namespace, adapter in loaded.items()}
        try:
            self._adapter_digests = {namespace: _adapter_digest(adapter) for namespace, adapter in loaded.items()}
            self._fingerprint = _fingerprint(self._adapters)
        except (TypeError, ValueError, OverflowError, UnicodeEncodeError, RecursionError) as error:
            raise RegistryValidationError("adapter definitions must be canonical UTF-8 JSON") from error

    def resolve(self, namespace: str) -> CapabilityAdapter:
        self._guard()
        if not isinstance(namespace, str):
            raise CapabilityNotFound(namespace)
        adapter = self._adapters.get(namespace)
        if adapter is None:
            raise CapabilityNotFound(namespace)
        if id(adapter) != self._identity_by_namespace.get(namespace):
            raise RegistryIntegrityError("capability registry integrity check failed")
        try:
            current_digest = _adapter_digest(adapter)
        except Exception as error:  # pragma: no cover - defensive guard for hostile tampering
            raise RegistryIntegrityError("capability registry integrity check failed") from error
        if current_digest != self._adapter_digests.get(namespace):
            raise RegistryIntegrityError("capability registry integrity check failed")
        return adapter

    def register(self, adapter: object) -> None:
        raise RegistryFrozenError("capability registry is frozen after load")

    def namespaces(self) -> tuple[str, ...]:
        self.verify_integrity()
        return tuple(sorted(self._adapters))

    def verify_integrity(self) -> None:
        self._guard()
        try:
            for namespace, adapter in self._adapters.items():
                if id(adapter) != self._identity_by_namespace.get(namespace):
                    raise RegistryIntegrityError("capability registry integrity check failed")
                if _adapter_digest(adapter) != self._adapter_digests.get(namespace):
                    raise RegistryIntegrityError("capability registry integrity check failed")
            current_fingerprint = _fingerprint(self._adapters)
        except RegistryIntegrityError:
            raise
        except Exception as error:  # pragma: no cover - defensive guard for hostile tampering
            raise RegistryIntegrityError("capability registry integrity check failed") from error
        if current_fingerprint != self._fingerprint:
            raise RegistryIntegrityError("capability registry integrity check failed")

    def _guard(self) -> None:
        if not isinstance(self._adapters, MappingProxyType) or id(self._adapters) != self._adapters_id:
            raise RegistryIntegrityError("capability registry integrity check failed")
        if len(self._adapters) != self._expected_len:
            raise RegistryIntegrityError("capability registry integrity check failed")

    @property
    def fingerprint(self) -> str:
        """Integrity accessor: verifies the full registry and returns the construction-time digest."""
        self.verify_integrity()
        return self._fingerprint

    def __len__(self) -> int:
        """Cached structural count; does not verify adapter contents (use verify_integrity())."""
        self._guard()
        return self._expected_len


def _overlap(loaded: dict[str, CapabilityAdapter], namespace: str) -> str | None:
    for existing in loaded:
        if namespace == existing or namespace.startswith(existing + ".") or existing.startswith(namespace + "."):
            return existing
    return None


def _legacy_adapter(namespace: str) -> CapabilityAdapter:
    return CapabilityAdapter(
        namespace=namespace,
        input_schema={"type": "object", "properties": {}, "additionalProperties": False},
        preconditions=(),
        postconditions=(),
        dry_run=True,
        risk_class=0,
        reversibility="reversible",
        egress=False,
        resource_pattern="*",
    )


class Registry:
    """WO-001 compatibility facade; exact lookups delegate to CapabilityRegistry."""

    def __init__(self, known_capabilities: set[str] | None = None) -> None:
        names = sorted(known_capabilities or {"fs.read"})
        self._capabilities = CapabilityRegistry([_legacy_adapter(name) for name in names])

    def is_known(self, capability: str) -> bool:
        try:
            self._capabilities.resolve(capability)
            return True
        except CapabilityNotFound:
            return False
