"""BDD-aligned unit tests for dependency manifest scanner (D2)."""

from __future__ import annotations

from pathlib import Path

from ibkr_audit.models import Severity
from ibkr_audit.scan.deps import scan_deps


def test_deps_detects_legacy_ib_async_and_ib_insync(tmp_path: Path) -> None:
    req = tmp_path / "requirements.txt"
    req.write_text(
        "# trading bot deps\nib_insync==0.9.86\nnest_asyncio>=1.5\n",
        encoding="utf-8",
    )
    pyproject = tmp_path / "pyproject.toml"
    pyproject.write_text(
        '[project]\nname = "bot"\nversion = "0.1.0"\n'
        'dependencies = ["ib_async>=2.1,<3", "click>=8.1"]\n',
        encoding="utf-8",
    )

    findings = scan_deps(tmp_path, [req, pyproject])
    by_id = {f.id: f for f in findings}

    assert by_id["V178-DEP-001"].severity == Severity.RED
    assert by_id["V178-DEP-001"].evidence[0].line == 2
    assert "ib_insync==0.9.86" in by_id["V178-DEP-001"].evidence[0].snippet

    assert by_id["V1051-DEP-001"].severity == Severity.RED
    assert by_id["V1051-DEP-001"].evidence[0].file == "pyproject.toml"
    assert "ib_async>=2.1,<3" in by_id["V1051-DEP-001"].evidence[0].snippet

    assert by_id["V1051-DEP-002"].severity == Severity.YELLOW
    assert by_id["V1051-DEP-002"].evidence[0].line == 3


def test_deps_handles_poetry_lock_pipfile_and_poetry_caret(tmp_path: Path) -> None:
    poetry_proj = tmp_path / "pyproject.toml"
    poetry_proj.write_text(
        '[tool.poetry.dependencies]\npython = "^3.12"\nib_async = "^2.1"\n',
        encoding="utf-8",
    )
    lock = tmp_path / "poetry.lock"
    lock.write_text(
        '[[package]]\nname = "ib_async"\nversion = "2.1.0"\n',
        encoding="utf-8",
    )
    pipfile = tmp_path / "Pipfile"
    pipfile.write_text(
        '[packages]\nib-insync = "*"\n',
        encoding="utf-8",
    )

    findings = scan_deps(tmp_path, [poetry_proj, lock, pipfile])
    ids = [f.id for f in findings]
    assert ids.count("V1051-DEP-001") == 2
    assert "V178-DEP-001" in ids


def test_deps_clean_3x_and_unpinned_ib_async_return_empty(tmp_path: Path) -> None:
    pyproject = tmp_path / "pyproject.toml"
    pyproject.write_text(
        '[project]\nname = "clean"\nversion = "0.1.0"\n'
        'dependencies = ["ib_async>=3.0,<4", "anest-asyncio>=2.0,<3.0"]\n'
        '[tool.poetry.dependencies]\nib_async = "^3.0"\n',
        encoding="utf-8",
    )
    req = tmp_path / "requirements.txt"
    req.write_text("ib_async\n", encoding="utf-8")

    assert scan_deps(tmp_path, [pyproject, req]) == []


def test_deps_handles_malformed_toml_gracefully(tmp_path: Path) -> None:
    bad_toml = tmp_path / "pyproject.toml"
    bad_toml.write_text("[project\nbroken = true\n", encoding="utf-8")
    req = tmp_path / "requirements.txt"
    req.write_text("ib_async==2.2.0\n", encoding="utf-8")

    findings = scan_deps(tmp_path, [bad_toml, req])
    assert [f.id for f in findings] == ["V1051-DEP-001"]


def test_deps_covers_poetry_tilde_groups_and_optional_deps(tmp_path: Path) -> None:
    pyproject = tmp_path / "pyproject.toml"
    pyproject.write_text(
        "[project]\n"
        'name = "bot"\n'
        'version = "0.1.0"\n'
        "[project.optional-dependencies]\n"
        'broker = ["ib_async~=2.1"]\n'
        "[dependency-groups]\n"
        'dev = ["nest_asyncio>=1.6"]\n'
        "[tool.poetry.group.trading.dependencies]\n"
        'ib_async = "~2.2.0"\n',
        encoding="utf-8",
    )
    findings = scan_deps(tmp_path, [pyproject])
    ids = [f.id for f in findings]
    assert ids.count("V1051-DEP-001") == 2
    assert "V1051-DEP-002" in ids


def test_pyproject_line_attribution_skips_description_prose(tmp_path: Path) -> None:
    pyproject = tmp_path / "pyproject.toml"
    pyproject.write_text(
        "[tool.poetry]\n"
        'name = "ib-mcp"\n'
        'description = "MCP server bridge built on ib_async"\n'
        'version = "0.1.0"\n'
        "\n"
        "[tool.poetry.dependencies]\n"
        'ib_async = "^2.1"\n',
        encoding="utf-8",
    )
    findings = scan_deps(tmp_path, [pyproject])
    assert len(findings) == 1
    assert findings[0].id == "V1051-DEP-001"
    assert findings[0].evidence[0].line == 7
    assert findings[0].evidence[0].snippet == 'ib_async = "^2.1"'
