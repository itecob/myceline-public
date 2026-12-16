from __future__ import annotations

from types import MappingProxyType, SimpleNamespace

import pytest

from myceline.registry import (
    CapabilityAdapter,
    CapabilityNotFound,
    CapabilityRegistry,
    Registry,
    RegistryFrozenError,
    RegistryIntegrityError,
    RegistryValidationError,
)


def make_adapter(namespace: str = "fs.read", **overrides) -> CapabilityAdapter:
    values = dict(
        namespace=namespace,
        input_schema={
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
            "additionalProperties": False,
        },
        preconditions=("resource exists",),
        postconditions=("result recorded",),
        dry_run=True,
        risk_class=1,
        reversibility="reversible",
        egress=False,
        resource_pattern="workspace/*",
    )
    values.update(overrides)
    return CapabilityAdapter(**values)


def test_exact_lookup_resolves_every_loaded_adapter() -> None:
    adapters = [make_adapter("fs.read"), make_adapter("fs.write"), make_adapter("net.egress.http")]
    registry = CapabilityRegistry(adapters)
    for adapter in adapters:
        assert registry.resolve(adapter.namespace) is adapter


def test_unknown_namespace_raises_not_found() -> None:
    registry = CapabilityRegistry([make_adapter("fs.read")])
    with pytest.raises(CapabilityNotFound) as error:
        registry.resolve("does.not.exist")
    assert error.value.code == "NOT_FOUND"
    assert "NOT_FOUND" in str(error.value)


def test_near_miss_and_case_variants_are_not_found() -> None:
    registry = CapabilityRegistry([make_adapter("fs.write")])
    for candidate in ("fs.writ", "fs.Write", "FS.WRITE", "fs.write ", " fs.write", "fs.write.extra"):
        with pytest.raises(CapabilityNotFound):
            registry.resolve(candidate)


def test_duplicate_namespaces_rejected_at_load() -> None:
    with pytest.raises(RegistryValidationError, match="overlapping capability namespace: fs.read"):
        CapabilityRegistry([make_adapter("fs.read"), make_adapter("fs.read", risk_class=2)])


@pytest.mark.parametrize("namespaces", [("fs", "fs.read"), ("fs.read", "fs")])
def test_ancestor_descendant_namespace_overlap_rejected(namespaces: tuple[str, str]) -> None:
    with pytest.raises(RegistryValidationError, match="overlapping capability namespace"):
        CapabilityRegistry([make_adapter(namespaces[0]), make_adapter(namespaces[1])])


def test_sibling_namespaces_are_allowed() -> None:
    registry = CapabilityRegistry([make_adapter("fs.read"), make_adapter("fs.write"), make_adapter("fs.reader")])
    assert registry.namespaces() == ("fs.read", "fs.reader", "fs.write")


@pytest.mark.parametrize("missing", [
    "namespace", "input_schema", "preconditions", "postconditions",
    "dry_run", "risk_class", "reversibility", "egress", "resource_pattern",
])
def test_incomplete_adapter_rejected(missing: str) -> None:
    adapter = make_adapter()
    fields = {field: getattr(adapter, field) for field in (
        "namespace", "input_schema", "preconditions", "postconditions",
        "dry_run", "risk_class", "reversibility", "egress", "resource_pattern",
    )}
    del fields[missing]
    with pytest.raises(RegistryValidationError, match=f"missing required field: {missing}"):
        CapabilityRegistry([SimpleNamespace(**fields)])


@pytest.mark.parametrize("schema", [
    {"type": "object", "properties": "not-an-object", "additionalProperties": False},
    {"type": "object", "additionalProperties": True},
    {"type": "object", "properties": {}},
    {"type": "not-a-type", "additionalProperties": False},
    {"type": "object", "required": "path", "additionalProperties": False},
    {"type": "object", "properties": {"path": {"type": "bogus"}}, "additionalProperties": False},
    {"type": "object", "properties": {"path": {"type": ["string", "string"]}}, "additionalProperties": False},
    {"type": "object", "anyOf": [], "additionalProperties": False},
    {"type": "object", "enum": [], "additionalProperties": False},
    {"type": "object", "properties": {"path": {"type": "string", "minimum": "x"}}, "additionalProperties": False},
    {"additionalProperties": False},
    {"type": "string", "additionalProperties": False},
    {"type": "object", "not": [], "additionalProperties": False},
    {"type": "object", "patternProperties": [], "additionalProperties": False},
    {"type": "object", "$defs": [], "additionalProperties": False},
    {"type": "object", "multipleOf": 0, "additionalProperties": False},
    {"type": "object", "uniqueItems": "yes", "additionalProperties": False},
    {"type": "object", "minProperties": -1, "additionalProperties": False},
    {"type": "object", "pattern": "[", "additionalProperties": False},
    {"type": "object", "enum": [1, 1], "additionalProperties": False},
    {"type": "object", "if": {}, "additionalProperties": False},
    {"type": "object", "properties": {"path": {"type": "string", "minLength": -1}}, "additionalProperties": False},
    {"type": "object", "$schema": "https://json-schema.org/draft/2020-12/schema extra", "additionalProperties": False},
    {"type": "object", "$schema": "https://example.test/other-dialect", "additionalProperties": False},
    {"type": "object", "$id": "https://example.test/bad id", "additionalProperties": False},
    {"type": "object", "$ref": "#/$defs/x y", "additionalProperties": False},
    {"type": "object", "dependentRequired": {"path": "mode"}, "additionalProperties": False},
    {"type": "object", "dependentSchemas": {"path": []}, "additionalProperties": False},
    {"type": "object", "items": [{"type": "string"}], "additionalProperties": False},
    {"type": "object", "$id": "https://example.test/\x7f", "additionalProperties": False},
    {"type": "object", "$id": "https://example.test/\\bad", "additionalProperties": False},
    {"type": "object", "$id": "https://example.test/{x}", "additionalProperties": False},
    {"type": "object", "$id": "https://example.test/\u0085", "additionalProperties": False},
    {"type": "object", "$ref": "https://example.test/\\bad", "additionalProperties": False},
    {"type": "object", "$id": "http://[::1", "additionalProperties": False},
    {"type": "object", "$ref": "https://example.test/#a#b", "additionalProperties": False},
    {"type": "object", "$ref": "1abc:foo", "additionalProperties": False},
    {"type": "object", "$ref": "https://example.test:99999/x", "additionalProperties": False},
    {"type": "object", "$id": "https://example.test/schema#frag", "additionalProperties": False},
    {"type": "object", "prefixItems": [], "additionalProperties": False},
    {"type": "object", "const": (1, 2), "additionalProperties": False},
    {"type": "object", "default": {1: "x"}, "additionalProperties": False},
    {"type": "object", "enum": [(1, 2)], "additionalProperties": False},
    {"type": "object", "examples": [{"a": (1, 2)}], "additionalProperties": False},
    {"type": "object", "$id": "https://example.test:\u00b2/x", "additionalProperties": False},
    {"type": "object", "$ref": "https://example.test:" + "9" * 5000 + "/x", "additionalProperties": False},
    {"type": "object", "$id": "https://example.test:\u0661\u0662\u0663/x", "additionalProperties": False},
    {"type": "object", "$ref": "https://[fe80::1%eth0]/x", "additionalProperties": False},
    {"type": "object", "$ref": "https://[fe80::1%25eth0]/x", "additionalProperties": False},
])
def test_invalid_input_schema_rejected(schema: dict) -> None:
    with pytest.raises(RegistryValidationError):
        CapabilityRegistry([make_adapter(input_schema=schema)])


def test_valid_nested_json_schema_accepted() -> None:
    schema = {
        "type": "object",
        "properties": {
            "path": {"type": "string", "minLength": 1, "pattern": "^/"},
            "tags": {"type": "array", "items": {"type": "string"}, "uniqueItems": True},
            "mode": {"enum": ["read", "write"]},
        },
        "required": ["path"],
        "patternProperties": {"^x-": {"type": "string"}},
        "additionalProperties": False,
    }
    registry = CapabilityRegistry([make_adapter(input_schema=schema)])
    assert registry.resolve("fs.read").input_schema == schema


def test_documented_json_schema_subset_valid_features_accepted() -> None:
    schema = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://example.test/schemas/fs-read.json",
        "type": "object",
        "description": "",
        "properties": {
            "path": {"type": "string", "pattern": "^/"},
            "flag": True,
            "mode": {"$ref": "#/$defs/mode"},
        },
        "$defs": {"mode": {"enum": ["read", "write"]}},
        "dependentRequired": {"path": ["mode"]},
        "dependentSchemas": {"path": {"required": ["mode"]}},
        "additionalProperties": False,
    }
    registry = CapabilityRegistry([make_adapter(input_schema=schema)])
    assert registry.resolve("fs.read").input_schema == schema


def test_cyclic_input_schema_rejected() -> None:
    schema = {"type": "object", "additionalProperties": False}
    schema["properties"] = {"self": schema}
    with pytest.raises(RegistryValidationError, match="cyclic"):
        CapabilityRegistry([make_adapter(input_schema=schema)])
    for field in ("default", "enum", "examples"):
        cyclic: dict = {"x": 1}
        cyclic["self"] = cyclic
        schema = {"type": "object", "additionalProperties": False, field: [cyclic] if field != "default" else cyclic}
        with pytest.raises(RegistryValidationError, match="cyclic"):
            CapabilityRegistry([make_adapter(input_schema=schema)])


def test_deeply_nested_input_schema_rejected_with_validation_error() -> None:
    schema: dict = {"type": "object", "additionalProperties": False}
    node = schema
    for _ in range(350):
        child = {"type": "object", "additionalProperties": False}
        node["properties"] = {"child": child}
        node = child
    with pytest.raises(RegistryValidationError, match="nesting"):
        CapabilityRegistry([make_adapter(input_schema=schema)])


@pytest.mark.parametrize("mutation", [
    lambda adapter: object.__setattr__(adapter, "preconditions", ["resource exists"]),
    lambda adapter: object.__setattr__(adapter, "preconditions", {"resource exists"}),
    lambda adapter: object.__setattr__(adapter, "preconditions", "resource exists"),
    lambda adapter: object.__setattr__(adapter, "postconditions", ["result recorded"]),
    lambda adapter: adapter.input_schema.__setitem__("required", ("path",)),
])
def test_type_preserving_integrity_mutations_detected(mutation) -> None:
    adapter = make_adapter("fs.read")
    registry = CapabilityRegistry([adapter])
    mutation(adapter)
    with pytest.raises(RegistryIntegrityError, match="integrity"):
        registry.resolve("fs.read")
    with pytest.raises(RegistryIntegrityError, match="integrity"):
        registry.verify_integrity()


def test_numeric_property_key_type_mutation_detected() -> None:
    schema = {"type": "object", "properties": {"1": {"type": "string"}}, "additionalProperties": False}
    adapter = make_adapter("fs.read", input_schema=schema)
    registry = CapabilityRegistry([adapter])
    adapter.input_schema["properties"] = {1: {"type": "string"}}
    with pytest.raises(RegistryIntegrityError, match="integrity"):
        registry.resolve("fs.read")
    with pytest.raises(RegistryIntegrityError, match="integrity"):
        registry.verify_integrity()


def test_uri_reference_component_boundaries_accepted() -> None:
    for uri in ["", "schemas/fs.json", "#/$defs/mode", "https://example.test:443/a?b=c#frag", "mailto:user@example.test", "https://[V1.a]/x"]:
        schema = {"type": "object", "$ref": uri, "additionalProperties": False}
        registry = CapabilityRegistry([make_adapter(input_schema=schema)])
        assert registry.resolve("fs.read").input_schema["$ref"] == uri


@pytest.mark.parametrize("exc", [RecursionError, OverflowError])
def test_pattern_compile_engine_errors_are_validation_errors(monkeypatch, exc) -> None:
    import myceline.registry as registry_module

    real_compile = registry_module.re.compile

    def fake_compile(pattern, *args, **kwargs):
        if pattern == "ENGINE_ERROR":
            raise exc("simulated regex engine failure")
        return real_compile(pattern, *args, **kwargs)

    monkeypatch.setattr(registry_module.re, "compile", fake_compile)
    schema = {"type": "object", "properties": {"path": {"type": "string", "pattern": "ENGINE_ERROR"}}, "additionalProperties": False}
    with pytest.raises(RegistryValidationError, match="regular expression"):
        CapabilityRegistry([make_adapter(input_schema=schema)])


def test_draft2020_items_prefixitems_and_empty_names_accepted() -> None:
    schema = {
        "type": "object",
        "properties": {"": {"type": "string"}},
        "required": [""],
        "prefixItems": [{"type": "string"}, True],
        "items": False,
        "$defs": {"": {"type": "string"}},
        "dependentRequired": {"": [""]},
        "additionalProperties": False,
    }
    registry = CapabilityRegistry([make_adapter(input_schema=schema)])
    assert registry.resolve("fs.read").input_schema == schema


def test_python_re_dialect_accepts_named_group() -> None:
    schema = {
        "type": "object",
        "properties": {"path": {"type": "string", "pattern": "(?P<n>a)"}},
        "additionalProperties": False,
    }
    registry = CapabilityRegistry([make_adapter(input_schema=schema)])
    assert registry.resolve("fs.read").input_schema == schema


@pytest.mark.parametrize("value", [0, 4])
def test_risk_class_valid_boundaries(value: int) -> None:
    adapter = make_adapter(risk_class=value)
    assert CapabilityRegistry([adapter]).resolve("fs.read").risk_class == value


@pytest.mark.parametrize("value", [-1, 5, True])
def test_risk_class_invalid_values(value) -> None:
    with pytest.raises(RegistryValidationError, match="risk_class"):
        CapabilityRegistry([make_adapter(risk_class=value)])


def test_mixed_key_schema_raises_validation_error() -> None:
    schema = {"type": "object", 1: "x", "additionalProperties": False}
    with pytest.raises(RegistryValidationError):
        CapabilityRegistry([make_adapter(input_schema=schema)])


@pytest.mark.parametrize("overrides", [
    {"reversibility": "\ud800"},
    {"resource_pattern": "\ud800"},
    {"preconditions": ("\ud800",)},
    {"input_schema": {"type": "object", "description": "\ud800", "additionalProperties": False}},
])
def test_lone_surrogate_fields_raise_validation_error(overrides: dict) -> None:
    with pytest.raises(RegistryValidationError):
        CapabilityRegistry([make_adapter(**overrides)])


def test_duck_typed_adapter_is_rejected() -> None:
    adapter = make_adapter()
    fields = {field: getattr(adapter, field) for field in (
        "namespace", "input_schema", "preconditions", "postconditions",
        "dry_run", "risk_class", "reversibility", "egress", "resource_pattern",
    )}
    with pytest.raises(RegistryValidationError, match="CapabilityAdapter"):
        CapabilityRegistry([SimpleNamespace(**fields)])


@pytest.mark.parametrize("namespace", ["fs", "fs.read", "net.egress.http", "fs.read_meta"])
def test_valid_namespace_grammar_accepted(namespace: str) -> None:
    registry = CapabilityRegistry([make_adapter(namespace)])
    assert registry.resolve(namespace).namespace == namespace


@pytest.mark.parametrize("namespace", ["", "fs.", ".fs", "fs..read", "fs.Read", "FS.read", "fs.re-ad", "1fs.read", "fs_read"])
def test_invalid_namespace_grammar_rejected(namespace: str) -> None:
    with pytest.raises(RegistryValidationError, match="namespace must match"):
        CapabilityRegistry([make_adapter(namespace)])


@pytest.mark.parametrize("overrides,message", [
    ({"preconditions": "not-a-tuple"}, "preconditions"),
    ({"preconditions": ["mutable"]}, "preconditions"),
    ({"preconditions": ("",)}, "preconditions"),
    ({"postconditions": ["mutable"]}, "postconditions"),
    ({"postconditions": ("",)}, "postconditions"),
    ({"postconditions": (1,)}, "postconditions"),
    ({"dry_run": "yes"}, "dry_run"),
    ({"risk_class": True}, "risk_class"),
    ({"risk_class": 5}, "risk_class"),
    ({"reversibility": ""}, "reversibility"),
    ({"egress": 1}, "egress"),
    ({"resource_pattern": ""}, "resource_pattern"),
])
def test_adapter_field_types_validated(overrides: dict, message: str) -> None:
    with pytest.raises(RegistryValidationError, match=message):
        CapabilityRegistry([make_adapter(**overrides)])


def test_post_load_registration_is_rejected() -> None:
    registry = CapabilityRegistry([make_adapter("fs.read")])
    with pytest.raises(RegistryFrozenError, match="frozen"):
        registry.register(make_adapter("fs.write"))
    with pytest.raises(CapabilityNotFound):
        registry.resolve("fs.write")
    assert registry.namespaces() == ("fs.read",)


def test_namespaces_are_sorted_and_lookup_is_deterministic() -> None:
    registry = CapabilityRegistry([make_adapter("net.egress.http"), make_adapter("fs.read"), make_adapter("fs.write")])
    assert registry.namespaces() == ("fs.read", "fs.write", "net.egress.http")
    first = [registry.resolve("fs.read") for _ in range(1000)]
    assert all(item is first[0] for item in first)
    assert registry.fingerprint == registry.fingerprint


def test_registry_does_not_repair_or_normalize_input() -> None:
    adapter = make_adapter("fs.read")
    original_schema = dict(adapter.input_schema)
    registry = CapabilityRegistry([adapter])
    with pytest.raises(CapabilityNotFound):
        registry.resolve("fs.read ")
    assert registry.resolve("fs.read") is adapter
    assert adapter.namespace == "fs.read"
    assert adapter.input_schema == original_schema


def test_in_place_schema_mutation_is_detected() -> None:
    registry = CapabilityRegistry([make_adapter("fs.read"), make_adapter("fs.write")])
    adapter = registry.resolve("fs.read")
    adapter.input_schema["additionalProperties"] = True
    with pytest.raises(RegistryIntegrityError, match="integrity"):
        registry.resolve("fs.read")
    with pytest.raises(RegistryIntegrityError, match="integrity"):
        registry.verify_integrity()


def test_original_reference_and_object_setattr_mutation_detected() -> None:
    original = make_adapter("fs.read")
    registry = CapabilityRegistry([original])
    original.input_schema["properties"]["path"]["type"] = "integer"
    with pytest.raises(RegistryIntegrityError, match="integrity"):
        registry.resolve("fs.read")
    with pytest.raises(RegistryIntegrityError, match="integrity"):
        registry.verify_integrity()

    scalar = make_adapter("fs.read")
    scalar_registry = CapabilityRegistry([scalar])
    object.__setattr__(scalar, "risk_class", 4)
    with pytest.raises(RegistryIntegrityError, match="integrity"):
        scalar_registry.resolve("fs.read")
    with pytest.raises(RegistryIntegrityError, match="integrity"):
        scalar_registry.verify_integrity()


def test_equal_size_map_substitution_is_detected_for_missing_and_present_keys() -> None:
    registry = CapabilityRegistry([make_adapter("fs.read"), make_adapter("fs.write")])
    replacement = MappingProxyType({"fs.other": make_adapter("fs.other"), "fs.write": make_adapter("fs.write")})
    object.__setattr__(registry, "_adapters", replacement)
    with pytest.raises(RegistryIntegrityError, match="integrity"):
        registry.resolve("fs.read")
    with pytest.raises(RegistryIntegrityError, match="integrity"):
        registry.resolve("fs.other")
    with pytest.raises(RegistryIntegrityError, match="integrity"):
        registry.verify_integrity()


def test_map_insertion_and_deletion_substitution_detected() -> None:
    inserted = CapabilityRegistry([make_adapter("fs.read")])
    object.__setattr__(inserted, "_adapters", MappingProxyType({"fs.read": make_adapter("fs.read"), "fs.write": make_adapter("fs.write")}))
    with pytest.raises(RegistryIntegrityError, match="integrity"):
        inserted.resolve("fs.read")
    with pytest.raises(RegistryIntegrityError, match="integrity"):
        inserted.verify_integrity()
    deleted = CapabilityRegistry([make_adapter("fs.read"), make_adapter("fs.write")])
    object.__setattr__(deleted, "_adapters", MappingProxyType({"fs.read": make_adapter("fs.read")}))
    with pytest.raises(RegistryIntegrityError, match="integrity"):
        deleted.resolve("fs.read")
    with pytest.raises(RegistryIntegrityError, match="integrity"):
        deleted.verify_integrity()


def test_fingerprint_and_len_post_tamper_behavior() -> None:
    registry = CapabilityRegistry([make_adapter("fs.read")])
    assert len(registry) == 1
    assert isinstance(registry.fingerprint, str)
    adapter = registry.resolve("fs.read")
    adapter.input_schema["additionalProperties"] = True
    with pytest.raises(RegistryIntegrityError, match="integrity"):
        _ = registry.fingerprint
    assert len(registry) == 1
    other = CapabilityRegistry([make_adapter("fs.read")])
    object.__setattr__(other, "_adapters", MappingProxyType({"fs.other": make_adapter("fs.other")}))
    with pytest.raises(RegistryIntegrityError, match="integrity"):
        _ = other.fingerprint
    with pytest.raises(RegistryIntegrityError, match="integrity"):
        _ = len(other)


def test_resolve_is_constant_work_without_full_fingerprinting(monkeypatch) -> None:
    import myceline.registry as registry_module

    names = [f"fs.{chr(ord('a') + index // 26)}{chr(ord('a') + index % 26)}" for index in range(100)]
    adapters = [make_adapter(name) for name in names]
    registry = CapabilityRegistry(adapters)
    expected = adapters[0]
    real_digest = registry_module._adapter_digest
    digest_calls: list[str] = []

    def counting_digest(adapter):
        digest_calls.append(adapter.namespace)
        return real_digest(adapter)

    def forbidden(*_args, **_kwargs):
        raise AssertionError("resolve() must not recompute the registry-wide fingerprint")

    monkeypatch.setattr(registry_module, "_adapter_digest", counting_digest)
    monkeypatch.setattr(registry_module, "_fingerprint", forbidden)
    for _ in range(1000):
        assert registry.resolve(names[0]) is expected
    assert len(digest_calls) == 1000
    assert set(digest_calls) == {names[0]}


def test_legacy_registry_facade_preserves_wo001_behavior() -> None:
    default = Registry()
    assert default.is_known("fs.read") is True
    assert default.is_known("fs.writ") is False
    custom = Registry({"fs.write"})
    assert custom.is_known("fs.write") is True
    assert custom.is_known("fs.read") is False


# --- F-053/F-054 before_phase_3 regression coverage ---

def _nested_not_schema(depth: int) -> dict:
    root: dict = {"type": "object", "additionalProperties": False, "properties": {"x": {"type": "string"}}}
    node = root
    for _ in range(depth):
        child: dict = {"not": {}}
        node["not"] = child
        node = child
    node["const"] = True
    return root


def test_f053_deepest_accepted_and_first_rejected_schema_nesting() -> None:
    deepest = CapabilityRegistry([make_adapter(input_schema=_nested_not_schema(63))])
    assert deepest.resolve("fs.read").namespace == "fs.read"
    with pytest.raises(RegistryValidationError, match="nesting"):
        CapabilityRegistry([make_adapter(input_schema=_nested_not_schema(64))])


@pytest.mark.parametrize("schema", [
    {"type": "object", "additionalProperties": False, "default": 10 ** 5000},
    {"type": "object", "additionalProperties": False, "properties": {"x": {"type": "integer", "minimum": 10 ** 5000}}},
])
def test_f054_oversized_json_integer_raises_registry_validation_error(schema: dict) -> None:
    with pytest.raises(RegistryValidationError):
        CapabilityRegistry([make_adapter(input_schema=schema)])
