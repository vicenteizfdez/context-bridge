"""Linter de contratos: detecta configuraciones que permiten cruzar demasiado."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Final, Literal

from context_bridge.contracts.model import Contract

Level = Literal["error", "warning"]

SENSITIVE_TOKENS: Final = frozenset(
    {
        "name", "nombre", "apellido", "apellidos", "email", "correo", "phone", "telefono",
        "movil", "dni", "nie", "nif", "iban", "address", "direccion", "password", "token",
        "secret", "apikey", "credential", "credentials", "log", "logs", "attachment",
        "attachments", "adjunto", "adjuntos",
    }
)  # fmt: skip
LARGE_TEXT: Final = 10_000
# Quita clases de caracteres y escapes para no confundir `[.+-]` o `\.` con un comodín.
_CLASS_OR_ESCAPE: Final = re.compile(r"\[(?:\\.|[^\]\\])*\]|\\.")


@dataclass(frozen=True, slots=True)
class LintIssue:
    code: str
    level: Level
    field: str | None
    message: str


def lint_contract(contract: Contract) -> list[LintIssue]:
    issues: list[LintIssue] = []

    def add(code: str, level: Level, field: str | None, message: str) -> None:
        issues.append(LintIssue(code, level, field, message))

    for name, spec in contract.fields.items():
        scan = set(spec.scan)
        if spec.type == "text":
            if not {"secrets", "pii"} <= scan:
                add("CB001", "error", name, "campo de texto libre sin scan de secrets y pii")
            if "injection" not in scan:
                add("CB002", "warning", name, "campo de texto libre sin scan de injection")
        if spec.type == "string" and spec.pattern is None and not scan:
            add("CB003", "warning", name, "string sin pattern ni scan: texto corto sin analizar")
        if spec.type in ("string", "text") and spec.max_len is None and spec.pattern is None:
            add("CB004", "warning", name, "sin max_len: se aplica el límite por defecto")
        for kind, action in (
            ("pii", spec.on_pii),
            ("secrets", spec.on_secret),
            ("injection", spec.on_injection),
        ):
            if kind in scan and action == "allow":
                add("CB005", "warning", name, f"se detecta {kind} pero la acción es allow")
        bare = _CLASS_OR_ESCAPE.sub("", spec.pattern or "")
        if ".*" in bare or ".+" in bare:
            add("CB006", "warning", name, "pattern demasiado permisivo (.* o .+)")
        if SENSITIVE_TOKENS & set(name.split("_")):
            add("CB007", "warning", name, "el nombre sugiere datos sensibles y está permitido")
        if spec.max_len is not None and spec.max_len > LARGE_TEXT:
            add("CB010", "warning", name, f"max_len superior a {LARGE_TEXT}")

    if not contract.forbidden:
        add("CB008", "warning", None, "sin lista forbidden: ningún campo provoca bloqueo explícito")
    if contract.require_human_if.is_empty:
        add("CB009", "warning", None, "sin require_human_if: nada se escala a revisión humana")
    if contract.forbidden and contract.on_forbidden == "drop":
        add("CB011", "warning", None, "on_forbidden: drop descarta campos prohibidos sin bloquear")
    return issues
