from pathlib import Path

import pytest

from context_bridge.contracts import Contract, load_contract

EXAMPLE = Path(__file__).parents[1] / "contracts" / "examples" / "support_to_engineering.yaml"


@pytest.fixture(scope="session")
def example_path() -> Path:
    return EXAMPLE


@pytest.fixture(scope="session")
def contract() -> Contract:
    return load_contract(EXAMPLE)
