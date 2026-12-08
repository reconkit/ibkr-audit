"""Release integrity checks: package metadata must not drift from the code."""

from __future__ import annotations

from importlib.metadata import PackageNotFoundError, version

import pytest

import ibkr_audit


def test_declared_version_matches_installed_distribution_metadata() -> None:
    """``__version__`` and ``pyproject.toml`` are two independent sources.

    ``publish.yml`` only compares the git tag against ``pyproject.toml``, so a stale
    ``__version__`` would ship inside the wheel and show up in every audit report.
    """
    try:
        installed = version("ibkr-audit")
    except PackageNotFoundError:  # pragma: no cover - source tree without an install
        pytest.skip("ibkr-audit is not installed in this environment")
    else:
        assert ibkr_audit.__version__ == installed
