"""Pydantic v2 data contracts for Report v1."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as dist_version
from typing import Any, Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import BaseModel, ConfigDict, Field, field_validator

import ibkr_audit
from ibkr_audit import SCHEMA_VERSION

_TRACKED_DISTS = ("click", "pydantic", "packaging", "PyYAML", "tzdata", "ib_async")


class Severity(StrEnum):
    """Audit check severity and overall report verdict."""

    RED = "RED"
    YELLOW = "YELLOW"
    GREEN = "GREEN"


SEVERITY_RANK: dict[Severity, int] = {
    Severity.RED: 0,
    Severity.YELLOW: 1,
    Severity.GREEN: 2,
}


class EvidenceItem(BaseModel):
    """Source file or configuration location backing a finding."""

    file: str
    line: int | None = None
    column: int | None = None
    snippet: str = ""


class CheckResult(BaseModel):
    """Single deterministic or heuristic audit check finding."""

    id: str
    category: str
    severity: Severity
    since_server_version: int | None = None
    effective_date: str | None = None
    title: str
    evidence: list[EvidenceItem] = Field(default_factory=list)
    impact: str
    fix_hint: str


class ScanTarget(BaseModel):
    """Metadata describing the scanned workspace directory."""

    path: str
    files_scanned: int = 0
    languages: list[str] = Field(default_factory=list)


MARKET_DATA_LINES_NOTE = (
    "Account-wide quota is not exposed by TWS API; check TWS Ctrl+Alt+= / Cmd+Opt++"
)


class MarketDataLinesInfo(BaseModel):
    """Observable session-level market data lines note."""

    api_observable: bool = False
    session_subscriptions: int | None = None
    note: str = MARKET_DATA_LINES_NOTE


class LiveProbeResult(BaseModel):
    """Read-only paper gateway probe output."""

    connected: bool
    server_version: int | None = None
    inferred_gateway_version: str | None = None
    client_lib: str | None = None
    version_aligned: bool | None = None
    accounts_verified_paper: bool | None = None
    read_only: bool | None = None
    market_data_lines: MarketDataLinesInfo | None = None
    error: str | None = None


def collect_resolved_deps() -> dict[str, str]:
    """Collect installed versions of runtime and optional live dependencies."""
    resolved: dict[str, str] = {}
    for dist_name in _TRACKED_DISTS:
        try:
            resolved[dist_name] = dist_version(dist_name)
        except PackageNotFoundError:
            if dist_name != "ib_async":
                resolved[dist_name] = "missing"
    return resolved


def validate_timezone(tz_name: str) -> ZoneInfo:
    """Validate an IANA timezone name and return its ZoneInfo object."""
    try:
        return ZoneInfo(tz_name)
    except ZoneInfoNotFoundError as exc:
        raise ValueError(f"Unknown IANA timezone: {tz_name!r}") from exc


REPORT_V1_SCHEMA_ID = (
    "https://raw.githubusercontent.com/reconkit/ibkr-audit/main/schemas/report-v1.schema.json"
)


class AuditReport(BaseModel):
    """Top-level Report v1 schema."""

    model_config = ConfigDict(
        extra="ignore",
        json_schema_extra={
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": REPORT_V1_SCHEMA_ID,
            "description": (
                "Report v1 contract. "
                "Additive optional fields are minor (1.x); renaming or removing fields requires v2."
            ),
        },
    )

    schema_version: Literal["1.0"] = SCHEMA_VERSION
    tool_version: str
    rules_version: str
    resolved_deps: dict[str, str] = Field(default_factory=collect_resolved_deps)
    generated_at: datetime
    display_timezone: str = "America/New_York"
    target: ScanTarget | None = None
    verdict: Severity
    summary: dict[Severity, int]
    checks: list[CheckResult] = Field(default_factory=list)
    live: LiveProbeResult | None = None

    @field_validator("display_timezone")
    @classmethod
    def _check_timezone(cls, value: str) -> str:
        validate_timezone(value)
        return value


def evidence_sort_key(item: EvidenceItem) -> tuple[str, int, int, str]:
    """Canonical sort key for evidence items within or across checks."""
    return (
        item.file,
        item.line if item.line is not None else 0,
        item.column if item.column is not None else 0,
        item.snippet,
    )


def _dedupe_and_sort_evidence(items: list[EvidenceItem]) -> list[EvidenceItem]:
    """Deduplicate identical evidence locations and order them deterministically."""
    unique: list[EvidenceItem] = []
    seen: set[tuple[str, int | None, int | None, str]] = set()
    for ev in items:
        key = (ev.file, ev.line, ev.column, ev.snippet)
        if key in seen:
            continue
        seen.add(key)
        unique.append(ev)
    return sorted(unique, key=evidence_sort_key)


def merge_same_line_checks(checks: list[CheckResult]) -> list[CheckResult]:
    """Merge findings sharing (id, file, line) into one CheckResult with ordered evidence."""
    grouped: dict[tuple[str, str, int | None], list[CheckResult]] = {}
    for item in checks:
        first_ev = item.evidence[0] if item.evidence else None
        group_key = (
            item.id,
            first_ev.file if first_ev is not None else "",
            first_ev.line if first_ev is not None else None,
        )
        grouped.setdefault(group_key, []).append(item)

    merged: list[CheckResult] = []
    for group in grouped.values():
        base = group[0]
        all_evidence = [ev for finding in group for ev in finding.evidence]
        merged_evidence = _dedupe_and_sort_evidence(all_evidence)
        merged.append(base.model_copy(update={"evidence": merged_evidence}))
    return merged


def check_sort_key(item: CheckResult) -> tuple[int, str, int, int, str, str]:
    """Canonical total-order sort key shared by scanners, renderers, and tests."""
    first_ev = item.evidence[0] if item.evidence else None
    file_name = first_ev.file if first_ev is not None else ""
    line_num = first_ev.line if first_ev is not None and first_ev.line is not None else 0
    col_num = first_ev.column if first_ev is not None and first_ev.column is not None else 0
    snippet = first_ev.snippet if first_ev is not None else ""
    return (
        SEVERITY_RANK[item.severity],
        file_name,
        line_num,
        col_num,
        item.id,
        snippet,
    )


def export_report_v1_schema() -> dict[str, Any]:
    """Export canonical Report v1 JSON Schema directly from Pydantic models."""
    return AuditReport.model_json_schema()


def build_report(
    checks: list[CheckResult],
    *,
    target: ScanTarget | None = None,
    live: LiveProbeResult | None = None,
    display_timezone: str = "America/New_York",
    tool_version: str | None = None,
    rules_version: str | None = None,
) -> AuditReport:
    """Assemble an AuditReport with deterministic ordering, counts, and verdict."""
    tz = validate_timezone(display_timezone)
    ordered_checks = sorted(checks, key=check_sort_key)
    counts: dict[Severity, int] = {
        Severity.RED: 0,
        Severity.YELLOW: 0,
        Severity.GREEN: 0,
    }
    for item in ordered_checks:
        counts[item.severity] += 1

    if counts[Severity.RED] > 0:
        verdict = Severity.RED
    elif counts[Severity.YELLOW] > 0:
        verdict = Severity.YELLOW
    else:
        verdict = Severity.GREEN

    return AuditReport(
        tool_version=tool_version if tool_version is not None else ibkr_audit.__version__,
        rules_version=rules_version if rules_version is not None else ibkr_audit.RULES_VERSION,
        generated_at=datetime.now(tz).replace(microsecond=0),
        display_timezone=display_timezone,
        target=target,
        verdict=verdict,
        summary=counts,
        checks=ordered_checks,
        live=live,
    )
