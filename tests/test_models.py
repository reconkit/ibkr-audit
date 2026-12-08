"""Unit tests for Report v1 Pydantic models and paper-account safety guards."""

from __future__ import annotations

import pytest

from ibkr_audit.live.orders import all_paper_accounts, is_paper_account
from ibkr_audit.models import (
    AuditReport,
    CheckResult,
    EvidenceItem,
    ScanTarget,
    Severity,
    build_report,
)


def test_empty_report_defaults_to_green_and_exports_json_schema() -> None:
    report = build_report(
        [],
        target=ScanTarget(path=".", files_scanned=0, languages=[]),
    )
    assert report.schema_version == "1.0"
    assert report.verdict == Severity.GREEN
    assert report.summary == {
        Severity.RED: 0,
        Severity.YELLOW: 0,
        Severity.GREEN: 0,
    }
    schema = AuditReport.model_json_schema()
    assert schema["title"] == "AuditReport"
    assert "verdict" in schema["properties"]
    assert "resolved_deps" in report.model_dump()
    assert "requires_architecture_work" not in CheckResult.model_fields


def test_verdict_precedence_red_over_yellow() -> None:
    yellow = CheckResult(
        id="V1051-DAY-001",
        category="execution_semantics",
        severity=Severity.YELLOW,
        title="Heuristic datetime check",
        impact="Potential rollover mismatch",
        fix_hint="Use ZoneInfo('America/New_York')",
    )
    red = CheckResult(
        id="V1051-TIF-001",
        category="execution_semantics",
        severity=Severity.RED,
        since_server_version=228,
        title="Deprecated Overnight TIF",
        evidence=[EvidenceItem(file="bot.py", line=10, snippet="order.tif = 'Overnight'")],
        impact="Order rejected",
        fix_hint="Use Early",
    )

    yellow_only = build_report([yellow])
    assert yellow_only.verdict == Severity.YELLOW

    with_red = build_report([yellow, red])
    assert with_red.verdict == Severity.RED
    assert with_red.summary[Severity.RED] == 1
    assert with_red.summary[Severity.YELLOW] == 1


def test_invalid_timezone_raises_value_error() -> None:
    with pytest.raises(ValueError, match="Unknown IANA timezone"):
        build_report([], display_timezone="Mars/Olympus_Mons")


@pytest.mark.parametrize(
    ("account", "expected"),
    [
        ("DU1234567", True),
        ("DF987654", True),
        (" du12345 ", True),
        ("U1234567", False),
        ("F1234567", False),
        ("DU", False),
        ("", False),
    ],
)
def test_is_paper_account_guard(account: str, expected: bool) -> None:
    assert is_paper_account(account) is expected


def test_all_paper_accounts_rejects_mixed_or_empty() -> None:
    assert all_paper_accounts(["DU1234567", "DF1234567"]) is True
    assert all_paper_accounts(["DU1234567", "U1234567"]) is False
    assert all_paper_accounts([]) is False
