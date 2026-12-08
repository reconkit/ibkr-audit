"""Repository hygiene tests: English-only enforcement, fixtures SOURCE.md, README guarantees."""

from __future__ import annotations

import pathlib
import re

_REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
_FIXTURES_DIR = pathlib.Path(__file__).resolve().parent / "fixtures"

# Covers CJK symbols/punctuation, Extension A, Unified Ideographs, and Halfwidth/Fullwidth forms.
_CJK_FULLWIDTH_RE = re.compile(r"[\u3000-\u303f\u3400-\u4dbf\u4e00-\u9fff\uff00-\uffef]")

_SKIP_DIRS = frozenset(
    {
        ".git",
        ".venv",
        ".smoke-venv",
        "venv",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "dist",
        "build",
    }
)
_BINARY_SKIP_SUFFIXES = frozenset(
    {
        ".zip",
        ".so",
        ".pyc",
        ".pyo",
        ".whl",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".pdf",
        ".sqlite",
        ".db",
    }
)


def test_repo_files_contain_no_cjk_or_fullwidth_characters() -> None:
    hits: list[str] = []
    for path in _REPO_ROOT.rglob("*"):
        if not path.is_file():
            continue
        rel_parts = path.relative_to(_REPO_ROOT).parts
        if any(part in _SKIP_DIRS for part in rel_parts):
            continue
        if path.name in {"uv.lock", ".coverage", ".DS_Store"}:
            continue
        if path.suffix.lower() in _BINARY_SKIP_SUFFIXES:
            continue

        text = path.read_text(encoding="utf-8", errors="ignore")
        match = _CJK_FULLWIDTH_RE.search(text)
        if match:
            hits.append(f"{path.relative_to(_REPO_ROOT).as_posix()}: {match.group(0)!r}")

    assert not hits, f"Found unexpected CJK/fullwidth characters: {hits}"


def test_every_fixture_directory_has_non_empty_source_md() -> None:
    subdirs = sorted(p for p in _FIXTURES_DIR.iterdir() if p.is_dir())
    assert len(subdirs) >= 8
    for fixture_dir in subdirs:
        source_md = fixture_dir / "SOURCE.md"
        assert source_md.is_file(), f"Missing SOURCE.md in {fixture_dir.name}"
        content = source_md.read_text(encoding="utf-8").strip()
        assert len(content) >= 40, f"Empty/minimal SOURCE.md in {fixture_dir.name}"


def test_readme_first_screen_must_guarantees() -> None:
    readme = (_REPO_ROOT / "README.md").read_text(encoding="utf-8")
    low = readme.lower()
    assert "100% offline" in low
    assert "zero code execution" in low
    assert "never imported or executed" in low
    assert "uvx ibkr-audit scan ." in readme
    assert "pipx install ibkr-audit" in readme
    assert "ibkr-audit probe --port 4002 --client-id 99" in readme
    assert "schemas/report-v1.schema.json" in readme
    for code in ("`0`", "`1`", "`2`"):
        assert code in readme
