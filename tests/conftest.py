from pathlib import Path

import pytest

FIXTURE_DIR = Path(__file__).resolve().parent.parent / "fixtures" / "dbt_fixture"
TARGET_DIR = FIXTURE_DIR / "target"


@pytest.fixture(scope="session")
def fixture_dir() -> Path:
    return FIXTURE_DIR


@pytest.fixture(scope="session")
def target_dir() -> Path:
    if not (TARGET_DIR / "manifest.json").exists():
        pytest.skip("fixture artifacts not built; run `make fixture`")
    return TARGET_DIR
