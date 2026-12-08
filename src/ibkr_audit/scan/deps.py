"""Dependency manifest scanner for ib_insync and ib_async constraints (D2)."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path
from typing import Any

from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from ibkr_audit.models import CheckResult, EvidenceItem
from ibkr_audit.rules import build_check_from_rule, get_rule_index

_VERSION_3_0 = Version("3.0.0")
_LEGACY_PROBE_VERSIONS = (Version("2.0.0"), Version("2.1.0"), Version("2.2.0"))
_TRACKED_PACKAGES = {
    "ib-insync": "V178-DEP-001",
    "nest-asyncio": "V1051-DEP-002",
}


def _relative_display_path(root: Path, file_path: Path) -> str:
    """Return POSIX path relative to root when possible."""
    try:
        return file_path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return file_path.as_posix()


_METADATA_KEY_RE = re.compile(
    r"^\s*(?:name|description|readme|summary|authors|keywords|homepage|repository|documentation|license)\s*=",
    re.IGNORECASE,
)


def _find_line(lines: list[str], needles: tuple[str, ...]) -> tuple[int | None, str]:
    """Find the first matching 1-based line number and trimmed snippet."""
    lowered_needles = tuple(n.lower() for n in needles if n)
    for idx, raw_line in enumerate(lines, start=1):
        low = raw_line.lower()
        if any(needle in low for needle in lowered_needles):
            return idx, raw_line.strip()
    return None, ""


def _find_pyproject_dep_line(
    lines: list[str],
    pkg_name: str,
    raw_req: str | None = None,
) -> tuple[int | None, str]:
    """Locate a dependency line in pyproject.toml without matching prose metadata."""
    if raw_req:
        needle = raw_req.lower()
        for idx, raw_line in enumerate(lines, start=1):
            stripped = raw_line.strip()
            if stripped.startswith("#") or _METADATA_KEY_RE.match(stripped):
                continue
            if needle in stripped.lower():
                return idx, stripped

    canon = canonicalize_name(pkg_name)
    pkg_pat = re.escape(canon).replace(r"\-", r"[-_]")
    decl_re = re.compile(
        rf"""^\s*{pkg_pat}\s*=|["']\s*{pkg_pat}(?:\s*\[[^\]]*\])?\s*(?:==|>=|<=|!=|~=|<|>|["'@\s,])""",
        re.IGNORECASE,
    )
    for idx, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if stripped.startswith("#") or _METADATA_KEY_RE.match(stripped):
            continue
        if decl_re.search(stripped):
            return idx, stripped

    return _find_line(lines, (pkg_name, pkg_name.replace("-", "_")))


def _poetry_constraint_to_specifier(raw_constraint: str) -> SpecifierSet | None:
    """Convert a Poetry caret/tilde/PEP440 constraint string into SpecifierSet."""
    cleaned = raw_constraint.strip()
    if not cleaned or cleaned == "*":
        return SpecifierSet()
    if "," in cleaned and not cleaned.startswith(("^", "~")):
        try:
            return SpecifierSet(cleaned)
        except InvalidSpecifier:
            return None
    match = re.match(r"^\^(\d+)(?:\.(\d+))?(?:\.(\d+))?$", cleaned)
    if match:
        major = int(match.group(1))
        minor = int(match.group(2) or 0)
        patch = int(match.group(3) or 0)
        lower = f">={major}.{minor}.{patch}"
        if major > 0:
            upper = f"<{major + 1}.0.0"
        elif minor > 0:
            upper = f"<0.{minor + 1}.0"
        else:
            upper = f"<0.0.{patch + 1}"
        return SpecifierSet(f"{lower},{upper}")
    tilde = re.match(r"^~(\d+)(?:\.(\d+))?(?:\.(\d+))?$", cleaned)
    if tilde:
        t_major = int(tilde.group(1))
        t_minor = tilde.group(2)
        t_patch = tilde.group(3)
        if t_minor is None:
            return SpecifierSet(f">={t_major}.0.0,<{t_major + 1}.0.0")
        m_int = int(t_minor)
        p_int = int(t_patch or 0)
        return SpecifierSet(f">={t_major}.{m_int}.{p_int},<{t_major}.{m_int + 1}.0")
    if re.match(r"^\d", cleaned):
        cleaned = f"=={cleaned}"
    try:
        return SpecifierSet(cleaned)
    except InvalidSpecifier:
        return None


def _ib_async_spec_allows_legacy(spec: SpecifierSet) -> bool:
    """Return True if an explicit ib_async SpecifierSet allows <3.0 or blocks 3.0.0."""
    if not str(spec):
        return False
    if _VERSION_3_0 not in spec:
        return True
    return any(legacy in spec for legacy in _LEGACY_PROBE_VERSIONS)


def _evaluate_package_spec(
    pkg_name: str,
    spec: SpecifierSet | None,
    rel_file: str,
    line_no: int | None,
    snippet: str,
    rule_index: dict[str, dict[str, Any]],
) -> CheckResult | None:
    """Evaluate a normalized package name + optional SpecifierSet against D2 rules."""
    canonical = canonicalize_name(pkg_name)
    if canonical in _TRACKED_PACKAGES:
        rule_id = _TRACKED_PACKAGES[canonical]
        return build_check_from_rule(
            rule_id,
            [EvidenceItem(file=rel_file, line=line_no, snippet=snippet)],
            rule_index,
        )
    if canonical == "ib-async" and spec is not None and _ib_async_spec_allows_legacy(spec):
        return build_check_from_rule(
            "V1051-DEP-001",
            [EvidenceItem(file=rel_file, line=line_no, snippet=snippet)],
            rule_index,
        )
    return None


def _scan_requirements_txt(
    file_path: Path,
    rel_file: str,
    rule_index: dict[str, dict[str, Any]],
) -> list[CheckResult]:
    """Scan a requirements*.txt file for legacy IBKR or nest_asyncio constraints."""
    results: list[CheckResult] = []
    text = file_path.read_text(encoding="utf-8", errors="ignore")
    for idx, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.split("#", 1)[0].strip()
        if not stripped or stripped.startswith(("-", "git+", "http:", "https:", "file:")):
            continue
        # Strip inline environment markers or hashes safely via Requirement
        try:
            req = Requirement(stripped)
        except InvalidRequirement:
            continue
        finding = _evaluate_package_spec(
            req.name,
            req.specifier,
            rel_file,
            idx,
            raw_line.strip(),
            rule_index,
        )
        if finding is not None:
            results.append(finding)
    return results


def _extract_pep621_strings(data: dict[str, Any]) -> list[str]:
    """Collect dependency strings from PEP 621 project and dependency-groups sections."""
    dep_strings: list[str] = []
    project = data.get("project")
    if isinstance(project, dict):
        deps = project.get("dependencies")
        if isinstance(deps, list):
            dep_strings.extend(str(item) for item in deps if isinstance(item, str))
        opt_deps = project.get("optional-dependencies")
        if isinstance(opt_deps, dict):
            for group in opt_deps.values():
                if isinstance(group, list):
                    dep_strings.extend(str(item) for item in group if isinstance(item, str))
    dep_groups = data.get("dependency-groups")
    if isinstance(dep_groups, dict):
        for group in dep_groups.values():
            if isinstance(group, list):
                dep_strings.extend(str(item) for item in group if isinstance(item, str))
    return dep_strings


def _extract_poetry_tables(data: dict[str, Any]) -> list[tuple[str, str]]:
    """Collect (package_name, constraint) pairs from Poetry dependency tables."""
    pairs: list[tuple[str, str]] = []
    poetry = data.get("tool", {}).get("poetry") if isinstance(data.get("tool"), dict) else None
    if not isinstance(poetry, dict):
        return pairs

    tables: list[Any] = [poetry.get("dependencies"), poetry.get("dev-dependencies")]
    groups = poetry.get("group")
    if isinstance(groups, dict):
        for grp in groups.values():
            if isinstance(grp, dict):
                tables.append(grp.get("dependencies"))

    for table in tables:
        if not isinstance(table, dict):
            continue
        for pkg, val in table.items():
            if not isinstance(pkg, str) or pkg.lower() == "python":
                continue
            if isinstance(val, str):
                pairs.append((pkg, val))
            elif isinstance(val, dict) and isinstance(val.get("version"), str):
                pairs.append((pkg, val["version"]))
    return pairs


def _scan_pyproject_toml(
    file_path: Path,
    rel_file: str,
    rule_index: dict[str, dict[str, Any]],
) -> list[CheckResult]:
    """Scan pyproject.toml PEP 621 and Poetry dependency tables."""
    text = file_path.read_text(encoding="utf-8", errors="ignore")
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return []

    lines = text.splitlines()
    results: list[CheckResult] = []
    for raw_req in _extract_pep621_strings(data):
        try:
            req = Requirement(raw_req)
        except InvalidRequirement:
            continue
        line_no, snippet = _find_pyproject_dep_line(lines, req.name, raw_req=raw_req)
        finding = _evaluate_package_spec(
            req.name,
            req.specifier,
            rel_file,
            line_no,
            snippet or raw_req,
            rule_index,
        )
        if finding is not None:
            results.append(finding)

    for pkg_name, raw_constraint in _extract_poetry_tables(data):
        spec = _poetry_constraint_to_specifier(raw_constraint)
        line_no, snippet = _find_pyproject_dep_line(lines, pkg_name)
        finding = _evaluate_package_spec(
            pkg_name,
            spec,
            rel_file,
            line_no,
            snippet or f"{pkg_name} = {raw_constraint!r}",
            rule_index,
        )
        if finding is not None:
            results.append(finding)
    return results


def _scan_poetry_lock(
    file_path: Path,
    rel_file: str,
    rule_index: dict[str, dict[str, Any]],
) -> list[CheckResult]:
    """Scan poetry.lock package entries for pinned legacy versions."""
    text = file_path.read_text(encoding="utf-8", errors="ignore")
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return []

    packages = data.get("package")
    if not isinstance(packages, list):
        return []

    lines = text.splitlines()
    results: list[CheckResult] = []
    for pkg in packages:
        if not isinstance(pkg, dict):
            continue
        name = pkg.get("name")
        version_str = pkg.get("version")
        if not isinstance(name, str) or not isinstance(version_str, str):
            continue
        try:
            spec = SpecifierSet(f"=={Version(version_str)}")
        except InvalidVersion:
            spec = None
        line_no, snippet = _find_line(lines, (f'name = "{name}"', name))
        finding = _evaluate_package_spec(
            name,
            spec,
            rel_file,
            line_no,
            snippet or f"{name}=={version_str}",
            rule_index,
        )
        if finding is not None:
            results.append(finding)
    return results


def _scan_pipfile(
    file_path: Path,
    rel_file: str,
    rule_index: dict[str, dict[str, Any]],
) -> list[CheckResult]:
    """Scan Pipfile [packages] and [dev-packages] sections."""
    text = file_path.read_text(encoding="utf-8", errors="ignore")
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return []

    lines = text.splitlines()
    results: list[CheckResult] = []
    for section in ("packages", "dev-packages"):
        table = data.get(section)
        if not isinstance(table, dict):
            continue
        for pkg_name, raw_val in table.items():
            if not isinstance(pkg_name, str):
                continue
            spec: SpecifierSet | None = None
            if isinstance(raw_val, str) and raw_val.strip() != "*":
                try:
                    spec = SpecifierSet(raw_val.strip())
                except InvalidSpecifier:
                    spec = None
            elif isinstance(raw_val, dict) and isinstance(raw_val.get("version"), str):
                ver = raw_val["version"].strip()
                if ver != "*":
                    try:
                        spec = SpecifierSet(ver)
                    except InvalidSpecifier:
                        spec = None
            line_no, snippet = _find_line(lines, (pkg_name, pkg_name.replace("-", "_")))
            finding = _evaluate_package_spec(
                pkg_name,
                spec,
                rel_file,
                line_no,
                snippet or pkg_name,
                rule_index,
            )
            if finding is not None:
                results.append(finding)
    return results


def scan_deps(root: Path, files: list[Path]) -> list[CheckResult]:
    """Inspect pyproject.toml, requirements*.txt, poetry.lock, and Pipfile."""
    rule_index = get_rule_index()
    findings: list[CheckResult] = []
    for file_path in files:
        name = file_path.name.lower()
        rel_file = _relative_display_path(root, file_path)
        try:
            if name.startswith("requirements") and name.endswith(".txt"):
                findings.extend(_scan_requirements_txt(file_path, rel_file, rule_index))
            elif name == "pyproject.toml":
                findings.extend(_scan_pyproject_toml(file_path, rel_file, rule_index))
            elif name == "poetry.lock":
                findings.extend(_scan_poetry_lock(file_path, rel_file, rule_index))
            elif name == "pipfile":
                findings.extend(_scan_pipfile(file_path, rel_file, rule_index))
        except OSError:
            continue
    return findings
