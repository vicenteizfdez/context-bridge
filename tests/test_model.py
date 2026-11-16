import contextlib

import pytest
import yaml
from hypothesis import given
from hypothesis import strategies as st

from context_bridge.contracts import Contract, ContractError, parse_contract

BASE = {
    "contract": "a_to_b@v1",
    "source": "a",
    "destination": "b",
    "fields": {"ticket_id": {"type": "string", "pattern": "^T-[0-9]{6}$"}},
}


def _parse(**overrides: object) -> Contract:
    return parse_contract(yaml.safe_dump({**BASE, **overrides}))


def test_example_contract_loads(contract: Contract) -> None:
    assert contract.name == "support_to_engineering"
    assert contract.version == 1
    assert contract.require_human_if.field_equals == {"severity": ("critical",)}
    assert contract.require_human_if.any_finding == ("secrets",)


@pytest.mark.parametrize(
    "overrides",
    [
        {"contract": "sin_version"},
        {"contract": "a_to_b@v0"},
        {"source": "Soporte"},
        {"fields": {}},
        {"fields": {"Mal Nombre": {"type": "string"}}},
        {"fields": {"x": {"type": "string", "desconocido": 1}}},
        {"fields": {"x": {"type": "enum"}}},
        {"fields": {"x": {"type": "enum", "values": ["a", "a"]}}},
        {"fields": {"x": {"type": "integer", "max_len": 3}}},
        {"fields": {"x": {"type": "text", "pattern": "a"}}},
        {"fields": {"x": {"type": "string", "pattern": "(a)\\1"}}},
        {"fields": {"x": {"type": "string", "pattern": "(?=a)a"}}},
        {"fields": {"x": {"type": "integer", "minimum": 5, "maximum": 1}}},
        {"fields": {"x": {"type": "boolean", "scan": ["pii"]}}},
        {"fields": {"x": {"type": "string", "on_pii": "ignorar"}}},
        {"fields": {"any_finding": {"type": "string"}}},
        {"forbidden": ["ticket_id"]},
        {"forbidden": ["a", "a"]},
        {"on_unknown": "allow"},
        {"require_human_if": {"ticket_id": "x"}},
        {"require_human_if": {"no_existe": "x"}},
        {"campo_extra": 1},
    ],
)
def test_invalid_contracts_are_rejected(overrides: dict[str, object]) -> None:
    with pytest.raises(ContractError):
        _parse(**overrides)


def test_require_human_if_values_must_be_declared() -> None:
    fields = {"sev": {"type": "enum", "values": ["low", "high"]}}
    assert _parse(fields=fields, require_human_if={"sev": ["high"]})
    with pytest.raises(ContractError):
        _parse(fields=fields, require_human_if={"sev": "critical"})


def test_yaml_aliases_are_rejected() -> None:
    head = "contract: a_to_b@v1\nsource: a\ndestination: b\n"
    text = head + "fields:\n  x: &f {type: boolean}\n  y: *f\n"
    with pytest.raises(ContractError, match="alias"):
        parse_contract(text)


def test_oversized_contract_is_rejected() -> None:
    with pytest.raises(ContractError, match="tamaño"):
        parse_contract("# " + "x" * 300_000)


@pytest.mark.parametrize("text", ["", "[]", "42", "a: [", "fecha: 2001-13-45", "\x00"])
def test_garbage_yaml_is_rejected(text: str) -> None:
    with pytest.raises(ContractError):
        parse_contract(text)


# --- Fuzzing ligero del parser: solo Contract o ContractError, nunca otra excepción ---

_scalars = st.none() | st.booleans() | st.integers() | st.floats() | st.text(max_size=20)
_values = st.recursive(
    _scalars,
    lambda c: st.lists(c, max_size=4) | st.dictionaries(st.text(max_size=10), c, max_size=4),
    max_leaves=12,
)
_field_keys = st.sampled_from(
    ["type", "required", "max_len", "pattern", "values", "minimum", "maximum", "scan", "on_pii"]
)
_field_specs = st.dictionaries(_field_keys, _values, max_size=6)
_top_keys = st.sampled_from(
    ["contract", "source", "destination", "fields", "forbidden", "on_unknown", "require_human_if"]
)


def _never_crashes(text: str) -> None:
    with contextlib.suppress(ContractError):
        parse_contract(text)


@given(st.text(max_size=400))
def test_fuzz_raw_text(text: str) -> None:
    _never_crashes(text)


@given(_values)
def test_fuzz_arbitrary_yaml(data: object) -> None:
    _never_crashes(yaml.safe_dump(data, allow_unicode=True))


@given(
    st.dictionaries(_top_keys, _values, max_size=7),
    st.dictionaries(st.text(max_size=8), _field_specs, max_size=4),
)
def test_fuzz_contract_shaped(top: dict[str, object], fields: dict[str, object]) -> None:
    _never_crashes(yaml.safe_dump({**BASE, **top, "fields": fields or BASE["fields"]}))
