"""Validación de esquema de un traspaso contra su contrato (etapa 3 del pipeline).

Solo decide QUÉ campos pueden cruzar y si su forma es válida. No analiza el
contenido (secretos, PII, inyección): eso son etapas posteriores.

Los hallazgos nunca contienen valores del traspaso ni nombres de campo que no
vengan del contrato: los nombres de campos desconocidos los controla el origen
y pueden llevar datos, así que solo se cuentan.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from functools import lru_cache
from typing import Any, Final, Literal, cast

from context_bridge.contracts.model import Contract, FieldSpec, compile_pattern, effective_max_len

Decision = Literal["allow", "block", "escalate"]
FindingAction = Literal["drop", "block"]
FindingKind = Literal[
    "invalid_payload",
    "unknown_field",
    "forbidden_field",
    "missing_required",
    "invalid_type",
    "too_long",
    "pattern_mismatch",
    "not_in_enum",
    "out_of_range",
]
Scalar = str | int | bool

MAX_PAYLOAD_BYTES: Final = 1024 * 1024
MAX_PAYLOAD_FIELDS: Final = 256
INT_BOUND: Final = 2**53


class PayloadError(ValueError):
    """El traspaso no es JSON válido o es ambiguo."""


@dataclass(frozen=True, slots=True)
class Finding:
    kind: FindingKind
    action: FindingAction
    field: str | None = None  # solo nombres declarados en el contrato
    count: int = 1


@dataclass(frozen=True, slots=True)
class ValidationResult:
    decision: Decision
    clean: dict[str, Scalar]
    findings: tuple[Finding, ...]
    human_reasons: tuple[str, ...] = ()


@lru_cache(maxsize=512)
def _compiled(pattern: str) -> Any:
    return compile_pattern(pattern)


def _check_value(spec: FieldSpec, value: object) -> FindingKind | None:
    if spec.type in ("string", "text"):
        if not isinstance(value, str):
            return "invalid_type"
        limit = effective_max_len(spec)
        if limit is not None and len(value) > limit:
            return "too_long"
        try:
            value.encode("utf-8")
        except UnicodeEncodeError:  # sustitutos sueltos: no es texto válido
            return "invalid_type"
        if spec.pattern is not None and _compiled(spec.pattern).fullmatch(value) is None:
            return "pattern_mismatch"
        return None
    if spec.type == "enum":
        if not isinstance(value, str):
            return "invalid_type"
        return None if value in spec.values else "not_in_enum"
    if spec.type == "boolean":
        return None if isinstance(value, bool) else "invalid_type"
    # integer
    if isinstance(value, bool) or not isinstance(value, int):
        return "invalid_type"
    low = spec.minimum if spec.minimum is not None else -INT_BOUND
    high = spec.maximum if spec.maximum is not None else INT_BOUND
    return None if low <= value <= high else "out_of_range"


def validate_schema(contract: Contract, payload: object) -> ValidationResult:
    """Aplica la lista de permitidos del contrato a un traspaso ya decodificado."""
    if (
        not isinstance(payload, dict)
        or len(payload) > MAX_PAYLOAD_FIELDS
        or not all(isinstance(key, str) for key in payload)
    ):
        return ValidationResult("block", {}, (Finding("invalid_payload", "block"),))

    findings: list[Finding] = []
    clean: dict[str, Scalar] = {}
    unknown = 0
    forbidden = frozenset(contract.forbidden)

    for name, value in payload.items():
        if name in forbidden:
            findings.append(Finding("forbidden_field", contract.on_forbidden, name))
            continue
        spec = contract.fields.get(name)
        if spec is None:
            unknown += 1
            continue
        problem = _check_value(spec, value)
        if problem is not None:
            findings.append(Finding(problem, "block", name))
        else:
            clean[name] = cast(Scalar, value)

    if unknown:
        findings.append(Finding("unknown_field", contract.on_unknown, None, unknown))
    for name, spec in contract.fields.items():
        if spec.required and name not in payload:
            findings.append(Finding("missing_required", "block", name))

    if any(f.action == "block" for f in findings):
        return ValidationResult("block", {}, tuple(findings))

    reasons = tuple(
        f"field:{name}"
        for name, allowed in contract.require_human_if.field_equals.items()
        if clean.get(name) in allowed
    )
    return ValidationResult("escalate" if reasons else "allow", clean, tuple(findings), reasons)


def _reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise PayloadError("el JSON contiene claves duplicadas")
        result[key] = value
    return result


def _reject_constant(_: str) -> Any:
    raise PayloadError("el JSON contiene NaN o Infinity")


def parse_payload(text: str) -> object:
    """Decodifica un traspaso JSON de forma estricta (sin claves duplicadas ni NaN)."""
    if len(text.encode("utf-8", errors="replace")) > MAX_PAYLOAD_BYTES:
        raise PayloadError("el traspaso supera el tamaño máximo permitido")
    try:
        return json.loads(
            text, object_pairs_hook=_reject_duplicates, parse_constant=_reject_constant
        )
    except PayloadError:
        raise
    except (ValueError, RecursionError) as exc:
        raise PayloadError("JSON no válido") from exc
