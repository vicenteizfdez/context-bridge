"""Modelo y carga de contratos de traspaso.

Un contrato describe, para una pareja origen→destino, qué campos pueden cruzar
(lista de permitidos) y con qué restricciones. Lo que no aparece en ``fields``
no cruza.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Final, Literal, Self

import re2
import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

FieldType = Literal["string", "text", "enum", "integer", "boolean"]
ScanKind = Literal["secrets", "pii", "injection"]
Action = Literal["allow", "redact", "tokenize", "block", "escalate"]
RejectPolicy = Literal["drop", "block"]

MAX_CONTRACT_BYTES: Final = 256 * 1024
MAX_FIELDS: Final = 200
MAX_LEN_LIMIT: Final = 100_000
DEFAULT_MAX_LEN: Final[dict[str, int]] = {"string": 256, "text": 4000}

_NAME_RE: Final = re.compile(r"[a-z][a-z0-9_]{0,63}")
_CONTRACT_ID_RE: Final = re.compile(r"(?P<name>[a-z][a-z0-9_]{0,63})@v(?P<version>[1-9][0-9]{0,5})")
_RESERVED_FIELD_NAMES: Final = frozenset({"any_finding"})


class ContractError(ValueError):
    """El contrato no se puede cargar o no es válido."""


def compile_pattern(pattern: str) -> Any:
    """Compila un patrón con RE2 (tiempo lineal; sin retroreferencias ni lookaround)."""
    options = re2.Options()
    options.log_errors = False
    try:
        return re2.compile(pattern, options)
    except re2.error as exc:
        raise ValueError(f"pattern no válido para RE2: {exc}") from exc


class FieldSpec(BaseModel):
    """Restricciones de un campo permitido."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    type: FieldType
    required: bool = False
    max_len: int | None = Field(default=None, ge=1, le=MAX_LEN_LIMIT)
    pattern: str | None = Field(default=None, min_length=1, max_length=500)
    values: tuple[str, ...] = ()
    minimum: int | None = None
    maximum: int | None = None
    scan: tuple[ScanKind, ...] = ()
    on_pii: Action = "redact"
    on_secret: Action = "block"  # noqa: S105 (es una acción, no una clave)
    on_injection: Action = "escalate"

    @model_validator(mode="after")
    def _coherent(self) -> Self:
        kind = self.type
        if self.pattern is not None:
            if kind != "string":
                raise ValueError("pattern solo se admite en campos string")
            compile_pattern(self.pattern)
        if self.max_len is not None and kind not in ("string", "text"):
            raise ValueError("max_len solo se admite en campos string o text")
        if kind == "enum":
            if not self.values:
                raise ValueError("un campo enum necesita values")
            if len(set(self.values)) != len(self.values):
                raise ValueError("values contiene duplicados")
            if any(not v or len(v) > 128 for v in self.values):
                raise ValueError("cada valor de enum debe tener entre 1 y 128 caracteres")
        elif self.values:
            raise ValueError("values solo se admite en campos enum")
        if kind != "integer" and (self.minimum is not None or self.maximum is not None):
            raise ValueError("minimum/maximum solo se admiten en campos integer")
        if self.minimum is not None and self.maximum is not None and self.minimum > self.maximum:
            raise ValueError("minimum es mayor que maximum")
        if self.scan and kind not in ("string", "text"):
            raise ValueError("scan solo se admite en campos string o text")
        if len(set(self.scan)) != len(self.scan):
            raise ValueError("scan contiene duplicados")
        return self


def effective_max_len(spec: FieldSpec) -> int | None:
    """Longitud máxima que se aplica de verdad (con el valor por defecto si no se declara)."""
    if spec.type not in DEFAULT_MAX_LEN:
        return None
    return spec.max_len if spec.max_len is not None else DEFAULT_MAX_LEN[spec.type]


def _as_list(value: Any) -> list[Any]:
    return list(value) if isinstance(value, (list, tuple)) else [value]


class HumanReviewRule(BaseModel):
    """Condiciones (unidas por OR) que envían el traspaso a revisión humana.

    Formato compacto en el contrato: ``{severity: critical, any_finding: secrets}``.
    Toda clave distinta de ``any_finding`` es el nombre de un campo enum.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    field_equals: dict[str, tuple[str, ...]] = Field(default_factory=dict)
    any_finding: tuple[ScanKind, ...] = ()

    @model_validator(mode="before")
    @classmethod
    def _from_compact(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        return {
            "any_finding": _as_list(data.get("any_finding", ())),
            "field_equals": {k: _as_list(v) for k, v in data.items() if k != "any_finding"},
        }

    @property
    def is_empty(self) -> bool:
        return not self.field_equals and not self.any_finding


class Contract(BaseModel):
    """Contrato de traspaso para una pareja origen→destino."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    contract: str
    source: str
    destination: str
    fields: dict[str, FieldSpec] = Field(min_length=1, max_length=MAX_FIELDS)
    forbidden: tuple[str, ...] = Field(default=(), max_length=MAX_FIELDS)
    on_unknown: RejectPolicy = "drop"
    on_forbidden: RejectPolicy = "block"
    require_human_if: HumanReviewRule = Field(default_factory=HumanReviewRule)

    @property
    def name(self) -> str:
        return self.contract.split("@v")[0]

    @property
    def version(self) -> int:
        return int(self.contract.split("@v")[1])

    @model_validator(mode="after")
    def _coherent(self) -> Self:
        if _CONTRACT_ID_RE.fullmatch(self.contract) is None:
            raise ValueError(
                "contract debe tener la forma nombre@vN (p. ej. support_to_engineering@v1)"
            )
        for label, value in (("source", self.source), ("destination", self.destination)):
            if _NAME_RE.fullmatch(value) is None:
                raise ValueError(f"{label} debe ser un identificador en minúsculas")
        for name in (*self.fields, *self.forbidden):
            if _NAME_RE.fullmatch(name) is None:
                raise ValueError("nombre de campo no válido: usa [a-z][a-z0-9_]* (máx. 64)")
        if _RESERVED_FIELD_NAMES & set(self.fields):
            raise ValueError("any_finding es un nombre reservado")
        if len(set(self.forbidden)) != len(self.forbidden):
            raise ValueError("forbidden contiene duplicados")
        overlap = sorted(set(self.fields) & set(self.forbidden))
        if overlap:
            raise ValueError(f"campos a la vez permitidos y prohibidos: {', '.join(overlap)}")
        for name, allowed in self.require_human_if.field_equals.items():
            spec = self.fields.get(name)
            if spec is None or spec.type != "enum":
                raise ValueError(f"require_human_if: '{name}' debe ser un campo enum del contrato")
            extra = sorted(set(allowed) - set(spec.values))
            if extra or not allowed:
                raise ValueError(f"require_human_if: valores no declarados en '{name}'")
        return self


def parse_contract(text: str) -> Contract:
    """Carga un contrato desde YAML. Lanza ``ContractError`` ante cualquier problema."""
    if len(text.encode("utf-8", errors="replace")) > MAX_CONTRACT_BYTES:
        raise ContractError("el contrato supera el tamaño máximo permitido")
    try:
        for event in yaml.parse(text, Loader=yaml.SafeLoader):
            if isinstance(event, yaml.AliasEvent):
                raise ContractError("no se admiten alias YAML en los contratos")
        data = yaml.safe_load(text)
    except (yaml.YAMLError, ValueError, OverflowError, RecursionError) as exc:
        if isinstance(exc, ContractError):
            raise
        raise ContractError("YAML no válido") from exc
    if not isinstance(data, dict):
        raise ContractError("el contrato debe ser un mapa YAML")
    try:
        return Contract.model_validate(data)
    except ValidationError as exc:
        problems = [
            f"{'.'.join(str(part) for part in err['loc']) or '<raíz>'}: {err['msg']}"
            for err in exc.errors(include_input=False, include_url=False)
        ]
        raise ContractError("; ".join(problems)) from None
    except RecursionError as exc:
        raise ContractError("el contrato tiene demasiados niveles de anidamiento") from exc


def load_contract(path: Path) -> Contract:
    """Carga un contrato desde un fichero YAML."""
    try:
        if path.stat().st_size > MAX_CONTRACT_BYTES:
            raise ContractError("el contrato supera el tamaño máximo permitido")
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ContractError(f"no se puede leer el contrato: {type(exc).__name__}") from exc
    return parse_contract(text)
