"""Baseline smoke tests for Milestone 0 package skeleton."""

from __future__ import annotations

import pytest

import revertx
from revertx import adapters, cli, core, dashboard


def test_package_imports_and_version() -> None:
    """Verify core package layout and version metadata are importable."""
    assert revertx.__version__ == "0.2.0"
    assert core is not None
    assert adapters is not None
    assert dashboard is not None


def test_cli_version_flag(capsys: pytest.CaptureFixture[str]) -> None:
    """Verify CLI entrypoint responds cleanly to --version."""
    with pytest.raises(SystemExit) as exc_info:
        cli.main(["--version"])
    assert exc_info.value.code == 0
    captured = capsys.readouterr()
    assert "0.2.0" in captured.out
