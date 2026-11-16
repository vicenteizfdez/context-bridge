import json
from pathlib import Path

from typer.testing import CliRunner

from context_bridge.cli import app
from context_bridge.contracts import Contract, diff_contracts, lint_contract, parse_contract

runner = CliRunner()

HEAD = "contract: a_to_b@v{v}\nsource: a\ndestination: b\n"


def _c(body: str, v: int = 1) -> Contract:
    return parse_contract(HEAD.format(v=v) + body)


def _codes(contract: Contract) -> set[str]:
    return {issue.code for issue in lint_contract(contract)}


# --- linter ---


def test_example_contract_is_clean(contract: Contract) -> None:
    assert lint_contract(contract) == []


def test_linter_flags_permissive_contracts() -> None:
    bad = _c(
        "fields:\n"
        "  notes: {type: text}\n"
        "  customer_email: {type: string}\n"
        "  blob: {type: string, pattern: '^.*$'}\n"
        "  body: {type: text, max_len: 50000, scan: [secrets, pii], on_pii: allow}\n"
    )
    issues = lint_contract(bad)
    assert {i.code for i in issues} == {
        "CB001", "CB002", "CB003", "CB004", "CB005", "CB006", "CB007", "CB008", "CB009", "CB010",
    }  # fmt: skip
    assert [i.field for i in issues if i.level == "error"] == ["notes"]


def test_linter_flags_silent_drop_of_forbidden() -> None:
    contract = _c("fields:\n  ok: {type: boolean}\nforbidden: [x]\non_forbidden: drop\n")
    assert "CB011" in _codes(contract)


# --- diff ---

OLD = (
    "fields:\n"
    "  sev: {type: enum, values: [low, high]}\n"
    "  note: {type: text, max_len: 100, scan: [secrets, pii, injection]}\n"
    "  ref: {type: string, pattern: '^R[0-9]+$'}\n"
    "  n: {type: integer, minimum: 0, maximum: 9}\n"
    "forbidden: [email]\n"
    "require_human_if: {sev: high, any_finding: secrets}\n"
)


def _kinds(old: Contract, new: Contract, widening: bool) -> set[tuple[str, str]]:
    return {(c.scope, c.kind) for c in diff_contracts(old, new) if c.widening is widening}


def test_identical_contracts_have_no_changes() -> None:
    assert diff_contracts(_c(OLD), _c(OLD)) == []


def test_diff_detects_everything_that_widens() -> None:
    new = _c(
        "fields:\n"
        "  sev: {type: enum, values: [low, high, critical]}\n"
        "  note: {type: text, max_len: 500, scan: [secrets], on_secret: redact}\n"
        "  ref: {type: string}\n"
        "  n: {type: integer, minimum: 0}\n"
        "  extra: {type: boolean}\n"
        "on_unknown: drop\n",
        v=2,
    )
    assert _kinds(_c(OLD), new, True) == {
        ("sev", "values"),
        ("note", "max_len"),
        ("note", "scan"),
        ("note", "on_secret"),
        ("ref", "pattern"),
        ("n", "range"),
        ("extra", "field_added"),
        ("email", "forbidden_removed"),
        ("contract", "human_review"),
    }


def test_diff_marks_restrictions_as_not_widening() -> None:
    new = _c(
        "fields:\n"
        "  sev: {type: enum, values: [low]}\n"
        "  note: {type: text, max_len: 50, scan: [secrets, pii, injection], on_pii: block}\n"
        "  n: {type: integer, minimum: 1, maximum: 5}\n"
        "forbidden: [email, phone]\n"
        "on_unknown: block\n"
        "require_human_if: {any_finding: [secrets, pii]}\n",
        v=2,
    )
    changes = diff_contracts(_c(OLD), new)
    # Lo único que amplía: quitar la condición de escalado sev=high.
    assert [(c.scope, c.detail) for c in changes if c.widening] == [
        ("contract", "ya no escala si sev=high")
    ]
    assert ("ref", "field_removed") in _kinds(_c(OLD), new, False)


def test_diff_requires_version_bump() -> None:
    new = _c(OLD.replace("max_len: 100", "max_len: 50"))
    first = diff_contracts(_c(OLD), new)[0]
    assert (first.kind, first.widening) == ("version", True)


# --- CLI ---


def _payload(tmp_path: Path, data: object) -> str:
    path = tmp_path / "payload.json"
    path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
    return str(path)


def test_cli_lint_ok(example_path: Path) -> None:
    result = runner.invoke(app, ["contract", "lint", str(example_path)])
    assert result.exit_code == 0
    assert "0 errores, 0 avisos" in result.output


def test_cli_lint_fails_on_error_and_invalid_contract(tmp_path: Path) -> None:
    bad = tmp_path / "bad.yaml"
    bad.write_text(HEAD.format(v=1) + "fields:\n  notes: {type: text}\n", encoding="utf-8")
    assert runner.invoke(app, ["contract", "lint", str(bad)]).exit_code == 1
    bad.write_text("fields: [", encoding="utf-8")
    assert runner.invoke(app, ["contract", "lint", str(bad)]).exit_code == 2


def test_cli_diff_exit_code(example_path: Path, tmp_path: Path) -> None:
    same = runner.invoke(app, ["contract", "diff", str(example_path), str(example_path)])
    assert same.exit_code == 0
    wider = tmp_path / "v2.yaml"
    text = example_path.read_text(encoding="utf-8").replace("@v1", "@v2")
    wider.write_text(text.replace("max_len: 4000", "max_len: 9000"), encoding="utf-8")
    result = runner.invoke(app, ["contract", "diff", str(example_path), str(wider)])
    assert result.exit_code == 1
    assert "[AMPLÍA] repro_steps.max_len: 4000 → 9000" in result.output


def test_cli_check_decisions(example_path: Path, tmp_path: Path) -> None:
    ok = {"ticket_id": "T-000001", "severity": "low"}
    cases: list[tuple[object, int]] = [
        (ok, 0),
        ({**ok, "customer_email": "CANARIO@example.test"}, 1),
        ({**ok, "severity": "critical"}, 3),
        ('{"ticket_id": "T-000001", "ticket_id": "T-000002"}', 2),
    ]
    for data, code in cases:
        result = runner.invoke(
            app, ["contract", "check", str(example_path), _payload(tmp_path, data)]
        )
        assert result.exit_code == code, result.output
        assert "CANARIO" not in result.output


def test_cli_check_does_not_print_unknown_field_names(example_path: Path, tmp_path: Path) -> None:
    data = {"ticket_id": "T-000001", "severity": "low", "dni_00000000T": "x"}
    result = runner.invoke(app, ["contract", "check", str(example_path), _payload(tmp_path, data)])
    assert result.exit_code == 0
    assert "unknown_field [drop] ×1" in result.output
    assert "dni_" not in result.output
