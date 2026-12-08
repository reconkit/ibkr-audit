"""Static workspace scanner orchestration."""

from __future__ import annotations

import os
from pathlib import Path

from ibkr_audit.models import (
    AuditReport,
    CheckResult,
    ScanTarget,
    build_report,
    check_sort_key,
)
from ibkr_audit.scan.calendar import scan_calendar
from ibkr_audit.scan.compose import scan_compose
from ibkr_audit.scan.deps import scan_deps
from ibkr_audit.scan.py_ast import scan_python_ast
from ibkr_audit.scan.regexes import scan_regexes

_IGNORED_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        "dist",
        "build",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".tox",
        "site-packages",
    }
)

_BINARY_SUFFIXES = frozenset(
    {
        ".zip",
        ".so",
        ".dylib",
        ".dll",
        ".exe",
        ".pyc",
        ".pyo",
        ".whl",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".pdf",
        ".tar",
        ".gz",
        ".sqlite",
        ".db",
        ".bin",
    }
)

_EXT_LANGUAGE_MAP: dict[str, str] = {
    ".py": "python",
    ".pyi": "python",
    ".yml": "yaml",
    ".yaml": "yaml",
    ".toml": "toml",
    ".json": "json",
    ".ini": "ini",
    ".cfg": "ini",
    ".cron": "cron",
    ".timer": "systemd",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".sh": "shell",
}


def _detect_language(path: Path) -> str | None:
    """Classify a scanned file into a concise language/config label."""
    name = path.name.lower()
    if name == "dockerfile" or name.startswith("dockerfile."):
        return "dockerfile"
    if name == "pipfile" or (name.startswith("requirements") and name.endswith(".txt")):
        return "requirements"
    if name == "poetry.lock":
        return "toml"
    return _EXT_LANGUAGE_MAP.get(path.suffix.lower())


def _is_vendored_sdk_dir(dir_path: Path) -> bool:
    """Return True when dir_path looks like a vendored IBKR or ib_async SDK tree."""
    name = dir_path.name
    if name == "ibapi" and (
        (dir_path / "wrapper.py").is_file() or (dir_path / "client.py").is_file()
    ):
        return True
    if (
        name in {"ib_insync", "ib_async"}
        and (dir_path / "ib.py").is_file()
        and (dir_path / "wrapper.py").is_file()
    ):
        return True
    return name == "Testbed" and (dir_path / "Program.py").is_file()


def _collect_files(root: Path) -> tuple[list[Path], list[str]]:
    """Collect non-ignored, non-binary files under root and detect sorted languages."""
    if root.is_file():
        if root.suffix.lower() in _BINARY_SUFFIXES:
            return [], []
        lang = _detect_language(root)
        return [root], ([lang] if lang else [])

    collected: list[Path] = []
    languages: set[str] = set()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in _IGNORED_DIRS and not _is_vendored_sdk_dir(Path(dirpath) / d)
        )
        for filename in sorted(filenames):
            file_path = Path(dirpath) / filename
            if file_path.suffix.lower() in _BINARY_SUFFIXES:
                continue
            collected.append(file_path)
            lang = _detect_language(file_path)
            if lang is not None:
                languages.add(lang)
    return collected, sorted(languages)


def _dedupe_checks(checks: list[CheckResult]) -> list[CheckResult]:
    """Remove duplicate findings sharing identical (id, file, line, column)."""
    seen: set[tuple[str, str, int | None, int | None]] = set()
    unique: list[CheckResult] = []
    for item in checks:
        first_ev = item.evidence[0] if item.evidence else None
        key = (
            item.id,
            first_ev.file if first_ev is not None else "",
            first_ev.line if first_ev is not None else None,
            first_ev.column if first_ev is not None else None,
        )
        if key in seen:
            continue
        seen.add(key)
        unique.append(item)
    return unique


def run_scan(
    target_path: Path,
    *,
    display_timezone: str = "America/New_York",
) -> AuditReport:
    """Run offline static audit checks on target_path and return Report v1."""
    resolved = target_path.resolve()
    if not resolved.exists():
        raise FileNotFoundError(f"Scan target does not exist: {target_path}")

    files, languages = _collect_files(resolved)
    checks: list[CheckResult] = []
    if files:
        checks.extend(scan_deps(resolved, files))
        checks.extend(scan_python_ast(resolved, files))
        checks.extend(scan_compose(resolved, files))
        checks.extend(scan_regexes(resolved, files))
        checks.extend(scan_calendar(resolved, files))
    checks = _dedupe_checks(checks)
    checks.sort(key=check_sort_key)

    target = ScanTarget(
        path=str(target_path),
        files_scanned=len(files),
        languages=languages,
    )
    return build_report(checks, target=target, display_timezone=display_timezone)
