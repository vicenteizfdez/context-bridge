import string

import pytest
from hypothesis import given
from hypothesis import strategies as st

from context_bridge.contracts import (
    Contract,
    PayloadError,
    load_contract,
    parse_contract,
    parse_payload,
    validate_schema,
)

from .conftest import EXAMPLE

CONTRACT = load_contract(EXAMPLE)
VALID = {"ticket_id": "T-123456", "severity": "high", "customer_tier": "pro"}

# Marcadores que no pueden coincidir con nombres del contrato ni con códigos de hallazgo.
_marked_keys = st.text(alphabet=string.ascii_letters, min_size=3, max_size=12).map("Zq9".__add__)
_marked_text = st.text(max_size=30).map("Vq7".__add__)
_scalars = st.none() | st.booleans() | st.integers() | st.floats(allow_nan=False) | _marked_text
_values = st.recursive(
    _scalars,
    lambda c: st.lists(c, max_size=3) | st.dictionaries(st.text(max_size=5), c, max_size=3),
    max_leaves=6,
)
_keys = st.sampled_from([*CONTRACT.fields, *CONTRACT.forbidden]) | _marked_keys
_payloads = st.dictionaries(_keys, _values, max_size=12)

_valid_payloads = st.fixed_dictionaries(
    {
        "ticket_id": st.from_regex(r"T-[0-9]{6}", fullmatch=True, alphabet=string.digits + "T-"),
        "severity": st.sampled_from(["low", "medium", "high"]),
    },
    optional={
        "affected_version": st.from_regex(r"[0-9]\.[0-9]{1,3}\.[0-9]{1,3}", fullmatch=True),
        "error_signature": st.text(max_size=200),
        "repro_steps": st.text(max_size=400),
        "customer_tier": st.sampled_from(["free", "pro", "enterprise"]),
    },
)


@given(_payloads)
def test_only_allowed_fields_ever_cross(payload: dict[str, object]) -> None:
    result = validate_schema(CONTRACT, payload)
    assert set(result.clean) <= set(CONTRACT.fields)
    assert all(result.clean[name] == payload[name] for name in result.clean)
    if result.decision == "block":
        assert result.clean == {}


@given(_payloads, st.sampled_from(CONTRACT.forbidden), _values)
def test_forbidden_field_always_blocks(
    payload: dict[str, object], name: str, value: object
) -> None:
    result = validate_schema(CONTRACT, {**payload, name: value})
    assert result.decision == "block"
    assert result.clean == {}


@given(_payloads)
def test_findings_never_leak_values_or_unknown_names(payload: dict[str, object]) -> None:
    dumped = repr(validate_schema(CONTRACT, payload))
    if validate_schema(CONTRACT, payload).decision == "block":
        assert "Vq7" not in dumped
    assert "Zq9" not in dumped
    assert "Vq7" not in repr(validate_schema(CONTRACT, payload).findings)


@given(_valid_payloads, st.dictionaries(_marked_keys, _values, max_size=4))
def test_valid_payload_crosses_intact_and_unknowns_are_dropped(
    payload: dict[str, object], unknown: dict[str, object]
) -> None:
    result = validate_schema(CONTRACT, {**unknown, **payload})
    assert result.decision == "allow"
    assert result.clean == payload
    counts = [f.count for f in result.findings if f.kind == "unknown_field"]
    assert counts == ([len(unknown)] if unknown else [])


def test_critical_severity_escalates() -> None:
    result = validate_schema(CONTRACT, {**VALID, "severity": "critical"})
    assert result.decision == "escalate"
    assert result.human_reasons == ("field:severity",)
    assert result.clean["severity"] == "critical"


@pytest.mark.parametrize(
    ("change", "kind"),
    [
        ({"ticket_id": "T-123456\n"}, "pattern_mismatch"),
        ({"ticket_id": "T-１２３４５６"}, "pattern_mismatch"),
        ({"ticket_id": 123456}, "invalid_type"),
        ({"ticket_id": "T-12345\ud800"}, "invalid_type"),
        ({"severity": "urgent"}, "not_in_enum"),
        ({"severity": ["high"]}, "invalid_type"),
        ({"affected_version": "1." + "0" * 40}, "too_long"),
        ({"repro_steps": "x" * 4001}, "too_long"),
        ({"repro_steps": {"nested": "x"}}, "invalid_type"),
        ({"customer_email": "x"}, "forbidden_field"),
    ],
)
def test_invalid_values_block(change: dict[str, object], kind: str) -> None:
    result = validate_schema(CONTRACT, {**VALID, **change})
    assert result.decision == "block"
    assert kind in {f.kind for f in result.findings}


def test_missing_required_blocks() -> None:
    result = validate_schema(CONTRACT, {"severity": "low"})
    assert result.decision == "block"
    assert [(f.kind, f.field) for f in result.findings] == [("missing_required", "ticket_id")]


@pytest.mark.parametrize(
    "payload", [None, [], "texto", 3, {1: "x"}, {str(i): 1 for i in range(300)}]
)
def test_non_object_payload_blocks(payload: object) -> None:
    result = validate_schema(CONTRACT, payload)
    assert result.decision == "block"
    assert result.findings[0].kind == "invalid_payload"


def _mini(spec: str, **extra: str) -> Contract:
    tail = "".join(f"{k}: {v}\n" for k, v in extra.items())
    return parse_contract(
        f"contract: a_to_b@v1\nsource: a\ndestination: b\nfields:\n  x: {spec}\n{tail}"
    )


def test_integer_and_boolean_are_strict() -> None:
    integer = _mini("{type: integer, minimum: 0, maximum: 10}")
    assert validate_schema(integer, {"x": 5}).decision == "allow"
    for bad in (True, 5.0, "5", 11, -1):
        assert validate_schema(integer, {"x": bad}).decision == "block"
    boolean = _mini("{type: boolean}")
    assert validate_schema(boolean, {"x": False}).decision == "allow"
    for wrong in (0, "true", None):
        assert validate_schema(boolean, {"x": wrong}).decision == "block"


def test_policies_are_configurable() -> None:
    strict = _mini("{type: boolean}", on_unknown="block")
    assert validate_schema(strict, {"x": True, "otro": 1}).decision == "block"
    lax = _mini("{type: boolean}", forbidden="[secreto]", on_forbidden="drop")
    result = validate_schema(lax, {"x": True, "secreto": "s"})
    assert result.decision == "allow"
    assert result.clean == {"x": True}


def test_default_length_cap_applies_without_max_len() -> None:
    contract = _mini("{type: string}")
    assert validate_schema(contract, {"x": "a" * 256}).decision == "allow"
    assert validate_schema(contract, {"x": "a" * 257}).decision == "block"


@pytest.mark.parametrize(
    "text",
    [
        '{"a": 1, "a": 2}',
        '{"a": NaN}',
        '{"a": Infinity}',
        "{",
        "",
        "[" * 100_000,
        '"' + "x" * 1_100_000 + '"',
    ],
)
def test_parse_payload_is_strict(text: str) -> None:
    with pytest.raises(PayloadError):
        parse_payload(text)


def test_parse_payload_accepts_plain_json() -> None:
    assert parse_payload('{"ticket_id": "T-123456"}') == {"ticket_id": "T-123456"}
