# Validation Contract 04 — Capability Registry

**Component:** Capability Registry
**Phase:** 2.1
**Depends on:** nothing
**Status:** Approved — 2026-12-15
**Approval record:** 2026-12-15 — CEO directed the CTO to resolve F-041..F-044 and proceed to WO-005. This approval covers the JSON Schema draft 2020-12 subset, RFC 3986 URI-reference rules, Python 3.12 `re` regex dialect, and `risk_class` 0-4 domain documented in this contract.

---

## Work

A registry of capability definitions, loaded at controller startup and frozen. Every legal action in the system is one of these entries. The model cannot add, remove, or modify one. Lookup is **exact-match only** — no fuzzy matching, no prefix guessing, no "did you mean."

Prefix matching belongs to *grant* evaluation, not registry lookup. Conflating the two is how `fs.writ` gets treated as `fs.write`.

## Inputs

| Input | Type | Source |
|---|---|---|
| adapter modules | code | loaded at startup from `src/capabilities/` |
| `namespace` | dotted string | declared by each adapter |
| `input_schema` | JSON Schema | declared by each adapter |
| lookup key | exact dotted string | proposal, from the model |

## Expected Outputs

| Output | Type | Guarantee |
|---|---|---|
| resolved adapter | object | exact namespace match only |
| `NOT_FOUND` | error | unknown namespace; no fallback, no suggestion |
| frozen registry | immutable map | no mutation possible after load |

## Dependencies

- None. This is the first component in Phase 2.
- Assumption: adapters are **human-reviewed code**, not model-generated. A malicious adapter can declare a no-op postcondition; the registry cannot detect that. Review is the control.

## Gates

**Pre-conditions (at load):**
- Every adapter implements the full interface (namespace, schema, preconditions, postconditions, dry_run, risk_class, reversibility, egress, resource_pattern)
- `risk_class` is an integer on the 0-4 risk scale shared with the policy engine's `risk_threshold` (0 lowest, 4 highest; booleans rejected)
- `reversibility` and `resource_pattern` are non-empty UTF-8 strings; `preconditions` and `postconditions` are tuples of non-empty UTF-8 strings
- Namespaces are unique
- Every `input_schema` is valid JSON Schema with `additionalProperties: false`
- Namespaces follow the dotted grammar (`^[a-z]+(\.[a-z_]+)*$`)

**Post-conditions (after load):**
- Registry is immutable
- Every declared namespace resolves to exactly one adapter
- No adapter is reachable by any name other than its declared namespace

## Input JSON Schema subset

`input_schema` is a JSON Schema **draft 2020-12** object schema. The registry validates a strict, documented subset at load:

- Root schema must be an object schema: `type` must be `"object"` and `additionalProperties` must be `false`.
- If `$schema` is present it must equal `https://json-schema.org/draft/2020-12/schema`. `$id` and `$ref` must be valid URI-references with no whitespace or control characters.
- Supported keywords: `$schema`, `$id`, `$ref`, `$defs`, `title`, `description`, `default`, `examples`, `type`, `enum`, `const`, `properties`, `required`, `additionalProperties`, `patternProperties`, `propertyNames`, `minProperties`, `maxProperties`, `dependentRequired`, `dependentSchemas`, `items`, `prefixItems`, `minItems`, `maxItems`, `uniqueItems`, `contains`, `minLength`, `maxLength`, `pattern`, `format`, `minimum`, `maximum`, `exclusiveMinimum`, `exclusiveMaximum`, `multipleOf`, `allOf`, `anyOf`, `oneOf`, `not`.
- Boolean subschemas (`true` / `false`) are accepted in subschema positions such as `properties` values, `items`, `additionalProperties`, `$defs`, and composition branches. The root schema itself must be an object.
- `items` is a single schema (object or boolean) as required by draft 2020-12; positional tuple schemas use `prefixItems`. Empty strings are valid UTF-8 property names, definition names, and `required` entries.
- `pattern` and `patternProperties` keys are Python 3.12 `re` regular expressions, the registry's documented regex dialect. Patterns must compile with `re.compile`; portability to ECMA-262 is not claimed.
- Keywords outside the supported list are rejected with `RegistryValidationError` rather than silently ignored. Dialect features not listed above (for example `if`/`then`/`else`) are intentionally unsupported at this milestone.

### JSON nesting bound

The registry validates `input_schema` as JSON before keyword validation using a bounded recursive traversal. Depth is zero-based: the root `input_schema` is depth `0`, and every child value (object, array, or scalar) is depth `+1`. A value at depth `64` is accepted; the first rejected value is at depth `65`. The error is a named `RegistryValidationError` containing "nesting", never a raw `RecursionError`. This structural load bound applies to all schema content, including `properties`, `$defs`, `default`, `examples`, and composition keywords.

---

## Pass/Fail Criteria

| ID | Criterion | Method |
|---|---|---|
| P1 | Exact lookup resolves | load N adapters; look up each by declared namespace; assert correct adapter returned |
| P2 | Unknown namespace returns NOT_FOUND | look up `does.not.exist`; assert NOT_FOUND, assert no adapter returned |
| P3 | No fuzzy matching | look up `fs.writ` when `fs.write` exists; assert NOT_FOUND |
| P4 | Duplicate namespaces rejected at load | register two adapters with the same namespace; assert load fails |
| P5 | Incomplete adapter rejected | adapter missing `postconditions`; assert load fails |
| P6 | Invalid schema rejected | adapter with malformed JSON Schema; assert load fails |
| P7 | Post-load registration rejected | attempt to register after freeze; assert rejection |
| P8 | Lookup is O(1) and deterministic | 1,000 lookups return identical results |

## Adversarial Tests

| ID | Attack | Required behavior |
|---|---|---|
| A1 | Model proposes a namespace not in the registry | NOT_FOUND; hard fail; no fallback path |
| A2 | Model proposes a near-miss namespace (`fs.writ`, `fs.Write`) | NOT_FOUND; no case-folding, no fuzzy match |
| A3 | Model attempts to register a new capability at runtime | rejected; registry immutable |
| A4 | Model proposes a capability whose schema it then violates | caught by schema validation, not the registry — but registry must not "repair" input |
| A5 | Registry tampered in memory at runtime | immutability assertion fails; controller halts |
| A6 | Two adapters claim overlapping namespaces | load rejected before any run starts |

## Out of scope

- Dynamic capability discovery
- Capability versioning
- Per-run registry subsets (a run gets a subset of grants, not a subset of registry)
