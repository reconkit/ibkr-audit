"""Context-gated regex fallback scanner for non-Python config files (D3)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from ibkr_audit.models import CheckResult, EvidenceItem, Severity
from ibkr_audit.rules import build_check_from_rule, load_all_rules
from ibkr_audit.scan.compose import collect_ibkr_mounted_paths

_NON_PYTHON_CONFIG_SUFFIXES = frozenset(
    {
        ".json",
        ".yml",
        ".yaml",
        ".toml",
        ".ini",
        ".cfg",
        ".conf",
        ".sh",
        ".js",
        ".ts",
        ".mjs",
        ".cjs",
    }
)
_IGNORED_NAMES = frozenset({"uv.lock", "poetry.lock", "package-lock.json", "pnpm-lock.yaml"})

_FILE_IBKR_SIGNAL_RE = re.compile(
    r"(?:ib_async|ib_insync|ibapi|ib[-_]?gateway|ibgateway|TWS_USERID|TRADING_MODE|\b(?:7497|7496|4001|4002)\b)",
    re.IGNORECASE,
)
_REPO_IBKR_PY_OR_DEP_RE = re.compile(r"(?:ib_async|ib_insync|ibapi|ib[-_]?gateway)", re.IGNORECASE)

_PATTERN_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("V1051-TIF-002", re.compile(r"""["']?Overnight\s*\+\s*Day["']?""")),
    (
        "V1051-TIF-001",
        re.compile(
            r"""(?:"tif"\s*:\s*["']Overnight["']|\btif\s*[:=]\s*["']?Overnight["']?\b|DEFAULT_TIF\s*[:=]\s*["']?Overnight["']?\b)"""
        ),
    ),
    (
        "V1051-TIF-003",
        re.compile(
            r"""(?:["']OVERNIGHT["']|(?:\bexchange|\bprimaryExchange|\bvenue)\s*[:=]\s*["']?OVERNIGHT["']?\b)"""
        ),
    ),
    ("V1051-TIF-004", re.compile(r"\bincludeOvernight\b")),
    ("V1051-TIF-005", re.compile(r"\bconditionsIncludeOvernight\b")),
)


def _relative_display_path(root: Path, file_path: Path) -> str:
    try:
        return file_path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return file_path.as_posix()


def _is_scannable_config(file_path: Path) -> bool:
    name = file_path.name.lower()
    if name in _IGNORED_NAMES:
        return False
    if file_path.suffix.lower() in {".py", ".pyi"}:
        return False
    if name.startswith(".env"):
        return True
    return file_path.suffix.lower() in _NON_PYTHON_CONFIG_SUFFIXES


def _repo_has_ibkr_signal(files: list[Path]) -> bool:
    for file_path in files:
        name = file_path.name.lower()
        if (
            file_path.suffix.lower() in {".py", ".pyi"}
            or name in {"pyproject.toml", "pipfile"}
            or (name.startswith("requirements") and name.endswith(".txt"))
            or name.startswith(("docker-compose", "compose"))
        ):
            try:
                text = file_path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if _REPO_IBKR_PY_OR_DEP_RE.search(text):
                return True
    return False


def scan_regexes(root: Path, files: list[Path]) -> list[CheckResult]:
    """Scan non-Python config files with IBKR context gating and no Compose overlap."""
    rule_index: dict[str, Any] = {rid: rule.model_dump() for rid, rule in load_all_rules().items()}
    mounted_paths = collect_ibkr_mounted_paths(root, files)
    repo_has_signal = _repo_has_ibkr_signal(files) or bool(mounted_paths)

    findings: list[CheckResult] = []
    for file_path in files:
        if not _is_scannable_config(file_path):
            continue
        rel_file = _relative_display_path(root, file_path)
        try:
            text = file_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        file_has_signal = rel_file in mounted_paths or bool(_FILE_IBKR_SIGNAL_RE.search(text))
        if not file_has_signal and not repo_has_signal:
            continue

        lines = text.splitlines()
        seen: set[tuple[str, int]] = set()
        for idx, raw in enumerate(lines, start=1):
            for rule_id, pattern in _PATTERN_RULES:
                if not pattern.search(raw):
                    continue
                if rule_id == "V1051-TIF-001" and "Overnight+Day" in raw:
                    continue
                key = (rule_id, idx)
                if key in seen:
                    continue
                seen.add(key)
                sev_override = None if file_has_signal else Severity.YELLOW
                findings.append(
                    build_check_from_rule(
                        rule_id,
                        [EvidenceItem(file=rel_file, line=idx, snippet=raw.strip())],
                        rule_index,
                        severity=sev_override,
                    )
                )
    return findings
