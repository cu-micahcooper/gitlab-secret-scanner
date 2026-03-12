# Shared fixtures go here as needed
import pytest
from pathlib import Path


@pytest.fixture(autouse=True)
def clean_state_file():
    """Remove the default scan state file before and after each test for isolation."""
    state_path = Path(".scan-state.json")
    state_path.unlink(missing_ok=True)
    yield
    state_path.unlink(missing_ok=True)
