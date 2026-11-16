"""Diff de contratos: qué datos nuevos podrían empezar a cruzar tras un cambio."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

from context_bridge.contracts.model import Contract, FieldSpec, effective_max_len

# Cuanto mayor, más restrictiva es la acción.
ACTION_RANK: Final[dict[str, int]] = {
    "allow": 0,
    "tokenize": 1,
    "redact": 2,
    "escalate": 3,
    "block": 4,
}
_POLICY_RANK: Final[dict[str, int]] = {"drop": 0, "block": 1}


@dataclass(frozen=True, slots=True)
class Change:
    scope: str  # nombre de campo o "contract"
    kind: str
    widening: bool  # True si puede dejar cruzar más que antes
    detail: str


def _diff_field(name: str, old: FieldSpec, new: FieldSpec) -> list[Change]:
    out: list[Change] = []
    if old.type != new.type:
        out.append(Change(name, "type", True, f"{old.type} → {new.type} (revisar a mano)"))
        return out
    if old.required != new.required:
        out.append(Change(name, "required", False, f"{old.required} → {new.required}"))
    old_len, new_len = effective_max_len(old), effective_max_len(new)
    if old_len is not None and new_len is not None and old_len != new_len:
        out.append(Change(name, "max_len", new_len > old_len, f"{old_len} → {new_len}"))
    if old.pattern != new.pattern:
        if new.pattern is None:
            out.append(Change(name, "pattern", True, "pattern eliminado"))
        elif old.pattern is None:
            out.append(Change(name, "pattern", False, "pattern añadido"))
        else:
            out.append(Change(name, "pattern", True, "pattern cambiado (revisar a mano)"))
    added = sorted(set(new.values) - set(old.values))
    removed = sorted(set(old.values) - set(new.values))
    if added:
        out.append(Change(name, "values", True, f"valores añadidos: {', '.join(added)}"))
    if removed:
        out.append(Change(name, "values", False, f"valores eliminados: {', '.join(removed)}"))
    if (old.minimum, old.maximum) != (new.minimum, new.maximum):
        wider = (
            old.minimum is not None and (new.minimum is None or new.minimum < old.minimum)
        ) or (old.maximum is not None and (new.maximum is None or new.maximum > old.maximum))
        out.append(Change(name, "range", wider, "rango de enteros modificado"))
    lost = sorted(set(old.scan) - set(new.scan))
    gained = sorted(set(new.scan) - set(old.scan))
    if lost:
        out.append(Change(name, "scan", True, f"deja de analizarse: {', '.join(lost)}"))
    if gained:
        out.append(Change(name, "scan", False, f"pasa a analizarse: {', '.join(gained)}"))
    for attr in ("on_pii", "on_secret", "on_injection"):
        before, after = getattr(old, attr), getattr(new, attr)
        if before != after:
            weaker = ACTION_RANK[after] < ACTION_RANK[before]
            out.append(Change(name, attr, weaker, f"{before} → {after}"))
    return out


def diff_contracts(old: Contract, new: Contract) -> list[Change]:
    """Lista los cambios entre dos contratos, marcando los que amplían lo que cruza."""
    changes: list[Change] = []

    if (old.source, old.destination) != (new.source, new.destination):
        changes.append(Change("contract", "pair", True, "cambia la pareja origen→destino"))

    for name in sorted(set(new.fields) - set(old.fields)):
        changes.append(Change(name, "field_added", True, "campo nuevo permitido"))
    for name in sorted(set(old.fields) - set(new.fields)):
        changes.append(Change(name, "field_removed", False, "campo ya no permitido"))
    for name in sorted(set(old.fields) & set(new.fields)):
        changes.extend(_diff_field(name, old.fields[name], new.fields[name]))

    for name in sorted(set(old.forbidden) - set(new.forbidden)):
        changes.append(Change(name, "forbidden_removed", True, "deja de estar prohibido"))
    for name in sorted(set(new.forbidden) - set(old.forbidden)):
        changes.append(Change(name, "forbidden_added", False, "pasa a estar prohibido"))

    for attr in ("on_unknown", "on_forbidden"):
        before, after = getattr(old, attr), getattr(new, attr)
        if before != after:
            weaker = _POLICY_RANK[after] < _POLICY_RANK[before]
            changes.append(Change("contract", attr, weaker, f"{before} → {after}"))

    old_rule, new_rule = old.require_human_if, new.require_human_if
    old_conds = {(f, v) for f, vals in old_rule.field_equals.items() for v in vals}
    new_conds = {(f, v) for f, vals in new_rule.field_equals.items() for v in vals}
    old_conds |= {("any_finding", k) for k in old_rule.any_finding}
    new_conds |= {("any_finding", k) for k in new_rule.any_finding}
    for field, value in sorted(old_conds - new_conds):
        changes.append(Change("contract", "human_review", True, f"ya no escala si {field}={value}"))
    for field, value in sorted(new_conds - old_conds):
        changes.append(Change("contract", "human_review", False, f"escala si {field}={value}"))

    if changes and old.name == new.name and new.version <= old.version:
        changes.insert(
            0, Change("contract", "version", True, "hay cambios sin subir la versión del contrato")
        )
    return changes
