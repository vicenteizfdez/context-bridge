"""CLI de context-bridge."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer

from context_bridge.contracts import (
    Contract,
    ContractError,
    PayloadError,
    diff_contracts,
    lint_contract,
    load_contract,
    parse_payload,
    validate_schema,
)
from context_bridge.contracts.validate import MAX_PAYLOAD_BYTES

EXIT_BLOCK = 1
EXIT_BAD_INPUT = 2
EXIT_ESCALATE = 3

app = typer.Typer(no_args_is_help=True, add_completion=False, help="Traspasos entre agentes.")
contract_app = typer.Typer(no_args_is_help=True, help="Contratos de traspaso.")
app.add_typer(contract_app, name="contract")

FilePath = Annotated[Path, typer.Argument(exists=True, dir_okay=False, readable=True)]


def _load(path: Path) -> Contract:
    try:
        return load_contract(path)
    except ContractError as exc:
        typer.echo(f"contrato no válido ({path.name}): {exc}", err=True)
        raise typer.Exit(EXIT_BAD_INPUT) from None


@contract_app.command("lint")
def lint_cmd(
    path: FilePath,
    strict: Annotated[bool, typer.Option("--strict", help="Los avisos también fallan.")] = False,
) -> None:
    """Revisa un contrato en busca de configuraciones demasiado permisivas."""
    issues = lint_contract(_load(path))
    for issue in issues:
        where = f" {issue.field}:" if issue.field else ""
        typer.echo(f"{issue.code} [{issue.level}]{where} {issue.message}")
    errors = sum(1 for i in issues if i.level == "error")
    typer.echo(f"{errors} errores, {len(issues) - errors} avisos")
    if errors or (strict and issues):
        raise typer.Exit(1)


@contract_app.command("diff")
def diff_cmd(old: FilePath, new: FilePath) -> None:
    """Muestra qué cambia entre dos contratos y qué amplía lo que puede cruzar."""
    changes = diff_contracts(_load(old), _load(new))
    for change in changes:
        tag = "AMPLÍA" if change.widening else "reduce"
        typer.echo(f"[{tag}] {change.scope}.{change.kind}: {change.detail}")
    widening = sum(1 for c in changes if c.widening)
    typer.echo(f"{len(changes)} cambios, {widening} amplían lo que puede cruzar")
    if widening:
        raise typer.Exit(1)


@contract_app.command("check")
def check_cmd(contract_path: FilePath, payload_path: FilePath) -> None:
    """Valida un traspaso JSON contra el esquema del contrato (no analiza el contenido)."""
    contract = _load(contract_path)
    try:
        if payload_path.stat().st_size > MAX_PAYLOAD_BYTES:
            raise PayloadError("el traspaso supera el tamaño máximo permitido")
        payload = parse_payload(payload_path.read_text(encoding="utf-8"))
    except (PayloadError, OSError, UnicodeDecodeError) as exc:
        reason = str(exc) if isinstance(exc, PayloadError) else type(exc).__name__
        typer.echo(f"traspaso no válido: {reason}", err=True)
        raise typer.Exit(EXIT_BAD_INPUT) from None

    result = validate_schema(contract, payload)
    typer.echo(f"contrato: {contract.contract} ({contract.source} → {contract.destination})")
    typer.echo(f"decisión: {result.decision}")
    typer.echo(f"campos que cruzan: {', '.join(result.clean) or '(ninguno)'}")
    for finding in result.findings:
        target = finding.field if finding.field else f"×{finding.count}"
        typer.echo(f"  - {finding.kind} [{finding.action}] {target}")
    for reason in result.human_reasons:
        typer.echo(f"  - revisión humana: {reason}")
    typer.echo("aviso: solo se ha validado el esquema; el contenido de los campos no se analiza.")
    if result.decision == "block":
        raise typer.Exit(EXIT_BLOCK)
    if result.decision == "escalate":
        raise typer.Exit(EXIT_ESCALATE)
