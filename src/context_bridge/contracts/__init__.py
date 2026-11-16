"""Contratos de traspaso: modelo, validación de esquema, linter y diff."""

from context_bridge.contracts.diff import Change, diff_contracts
from context_bridge.contracts.linter import LintIssue, lint_contract
from context_bridge.contracts.model import (
    Contract,
    ContractError,
    FieldSpec,
    load_contract,
    parse_contract,
)
from context_bridge.contracts.validate import (
    Finding,
    PayloadError,
    ValidationResult,
    parse_payload,
    validate_schema,
)

__all__ = [
    "Change",
    "Contract",
    "ContractError",
    "FieldSpec",
    "Finding",
    "LintIssue",
    "PayloadError",
    "ValidationResult",
    "diff_contracts",
    "lint_contract",
    "load_contract",
    "parse_contract",
    "parse_payload",
    "validate_schema",
]
