"""Fixture verdict, desensitized JSON snapshot, and robustness tests (D5)."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Any

import pytest
from syrupy.assertion import SnapshotAssertion

from ibkr_audit.models import AuditReport, Severity, check_sort_key
from ibkr_audit.report import render_markdown, render_three_line_summary
from ibkr_audit.rules import get_architecture_work_rule_ids
from ibkr_audit.scan import run_scan

_REPO_ROOT = Path(__file__).resolve().parents[1]
_FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
_HEADING_RE = re.compile(r"^### \[(RED|YELLOW|GREEN)\] ([^:]+): ", re.MULTILINE)

_EXPECTED_FIXTURES: dict[str, Severity] = {
    "bot_ib_insync": Severity.RED,
    "bot_async2": Severity.RED,
    "overnight_user": Severity.RED,
    "multi_account": Severity.YELLOW,
    "docker_compose": Severity.RED,
    "docker_compose_modern": Severity.YELLOW,
    "ibcontroller_migrated": Severity.YELLOW,
    "clean_3x": Severity.GREEN,
}


def _normalize_report_for_snapshot(report: AuditReport, fixture_name: str) -> dict[str, Any]:
    """Desensitize volatile fields while keeping full CheckResult fidelity."""
    payload: dict[str, Any] = json.loads(report.model_dump_json())
    payload["generated_at"] = "2026-12-07T00:00:00-05:00"
    payload["tool_version"] = "0.0.0"
    payload["rules_version"] = "TEST"
    payload["resolved_deps"] = {}
    if payload.get("target") is not None:
        payload["target"]["path"] = fixture_name
    return payload


def _assert_markdown_structure(report: AuditReport, md_text: str) -> None:
    """Assert structural invariants of Markdown & summary without brittle full-text snapshots."""
    summary_lines = render_three_line_summary(report).splitlines()
    assert len(summary_lines) == 3

    assert md_text.startswith("# IBKR 10.51+ API Audit Report")
    matches = _HEADING_RE.findall(md_text)
    assert len(matches) == len(report.checks)

    ordered_checks = sorted(report.checks, key=check_sort_key)
    for (sev_str, check_id), check in zip(matches, ordered_checks, strict=True):
        assert sev_str == check.severity.value
        assert check_id == check.id

    arch_ids = get_architecture_work_rule_ids()
    expect_next_steps = any(c.id in arch_ids or c.severity == Severity.RED for c in ordered_checks)
    assert ("## Next Steps" in md_text) is expect_next_steps


@pytest.mark.parametrize(("fixture_name", "expected_verdict"), list(_EXPECTED_FIXTURES.items()))
def test_all_fixtures_verdict_and_json_snapshots(
    fixture_name: str,
    expected_verdict: Severity,
    snapshot: SnapshotAssertion,
) -> None:
    fixture_dir = _FIXTURES_DIR / fixture_name
    report = run_scan(fixture_dir)

    assert report.verdict == expected_verdict
    if expected_verdict == Severity.GREEN:
        assert report.checks == []
        assert report.summary[Severity.RED] == 0
        assert report.summary[Severity.YELLOW] == 0
    elif expected_verdict == Severity.YELLOW:
        assert report.summary[Severity.RED] == 0
        assert report.summary[Severity.YELLOW] > 0

    assert report.checks == sorted(report.checks, key=check_sort_key)
    _assert_markdown_structure(report, render_markdown(report))

    normalized = _normalize_report_for_snapshot(report, fixture_name)
    assert normalized == snapshot(name=fixture_name)


def test_large_non_ibkr_project_produces_zero_findings(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "analytics"\nversion = "0.1.0"\n'
        'dependencies = ["pandas>=2.2", "typer>=0.12"]\n',
        encoding="utf-8",
    )
    lines = [
        "import math",
        "from dataclasses import dataclass",
        "from typing import NamedTuple",
        "",
        "@dataclass",
        "class BarRow:",
        "    bid: float",
        "    close: float",
        "",
    ]
    for idx in range(130):
        lines.extend(
            [
                f"def compute_metric_{idx}(row: BarRow, ticker) -> float:",
                "    spread = ticker.bid * 1.01",
                "    if math.isnan(row.close):",
                "        return 0.0",
                "    return spread + row.close",
                "",
            ]
        )
    content = "\n".join(lines)
    assert len(lines) >= 500
    (tmp_path / "pipeline.py").write_text(content, encoding="utf-8")

    report = run_scan(tmp_path)
    assert report.verdict == Severity.GREEN
    assert report.checks == []


def test_binary_and_invalid_utf8_files_do_not_crash_scanner(tmp_path: Path) -> None:
    zip_path = tmp_path / "archive.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("inner.txt", "overnight")

    (tmp_path / "native.so").write_bytes(b"\x7fELF\x02\x01\x01\x00\xff\xfe\xfd")
    (tmp_path / "corrupt.py").write_bytes(b"\xff\xfe\x00from ib_async import IB\n")
    (tmp_path / "docker-compose.yml").write_bytes(b"services:\n  gw:\n    image: \xff\xfe:bad\n")

    report = run_scan(tmp_path)
    assert report.verdict == Severity.GREEN
    assert report.checks == []


def test_scan_determinism_and_same_line_column_total_order(tmp_path: Path) -> None:
    (tmp_path / "multi_col.py").write_text(
        "\n".join(
            [
                "import math",
                "from ib_async import LimitOrder",
                "",
                "a = LimitOrder('BUY', 1, 10.0)",
                "b = LimitOrder('BUY', 1, 20.0)",
                "flag = math.isnan(a.lmtPrice) or math.isnan(b.lmtPrice)",
                "mixed = b.lmtPrice * 1.01 if math.isnan(a.lmtPrice) else 0",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    first = run_scan(tmp_path)
    second = run_scan(tmp_path)

    assert _normalize_report_for_snapshot(first, "det") == _normalize_report_for_snapshot(
        second, "det"
    )
    assert len(first.checks) == 3

    line6 = [c for c in first.checks if c.evidence[0].line == 6]
    assert len(line6) == 1
    assert line6[0].id == "V1051-NUM-001"
    cols6 = [ev.column for ev in line6[0].evidence]
    assert cols6[0] is not None and cols6[1] is not None
    assert cols6[0] < cols6[1]

    line7 = [c for c in first.checks if c.evidence[0].line == 7]
    assert [c.id for c in line7] == ["V1051-NUM-002", "V1051-NUM-001"]
    assert first.checks == sorted(first.checks, key=check_sort_key)


def test_crlf_line_endings_preserve_line_numbers_and_snippets(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_bytes(b"# comment\r\nib_async==2.1.0\r\n")
    (tmp_path / "bot.py").write_bytes(
        b"from ib_async import LimitOrder\r\n"
        b"o = LimitOrder('BUY', 1, 10.0)\r\n"
        b"x = o.lmtPrice * 1.01\r\n"
    )
    (tmp_path / "docker-compose.yml").write_bytes(
        b"services:\r\n  gw:\r\n    image: ghcr.io/gnzsnz/ib-gateway:stable\r\n"
    )
    (tmp_path / "restart.cron").write_bytes(b"0 4 * * 1-5 /usr/local/bin/restart.sh\r\n")

    report = run_scan(tmp_path)
    assert report.verdict == Severity.RED
    by_id = {c.id: c for c in report.checks}
    assert by_id["V1051-DEP-001"].evidence[0].line == 2
    assert by_id["V1051-NUM-002"].evidence[0].line == 3
    assert by_id["V1051-VER-004"].evidence[0].line == 3
    for check in report.checks:
        for ev in check.evidence:
            assert "\r" not in ev.snippet


def test_vendored_ibapi_sdk_directory_is_skipped(tmp_path: Path) -> None:
    ibapi_dir = tmp_path / "ibapi"
    ibapi_dir.mkdir()
    (ibapi_dir / "wrapper.py").write_text(
        "from ibapi.common import UNSET_DOUBLE\n"
        "class EWrapper:\n"
        "    def fundamentalData(self, reqId, data):\n"
        "        _ = UNSET_DOUBLE\n",
        encoding="utf-8",
    )
    (ibapi_dir / "client.py").write_text("class EClient:\n    pass\n", encoding="utf-8")

    testbed_dir = tmp_path / "Testbed"
    testbed_dir.mkdir()
    (testbed_dir / "Program.py").write_text(
        "from ibapi.client import EClient\nclient.reqFundamentalData(1, c, 'x', [])\n",
        encoding="utf-8",
    )

    report = run_scan(tmp_path)
    assert report.verdict == Severity.GREEN
    assert report.checks == []


def test_fp_audit_collector_runs_on_local_manifest(tmp_path: Path) -> None:
    clean_copy = tmp_path / "clean_with_data"
    shutil.copytree(_FIXTURES_DIR / "clean_3x", clean_copy)
    (clean_copy / "scanners.txt").write_text("AAPL\n" * 500, encoding="utf-8")
    (clean_copy / "requirements.txt").write_text("ib_async>=3.0,<4\n", encoding="utf-8")

    manifest = tmp_path / "repos.yaml"
    manifest.write_text(
        "\n".join(
            [
                "repos:",
                "  - name: local-clean-3x",
                f"    path: {clean_copy}",
                "  - name: local-multi-account",
                f"    path: {_FIXTURES_DIR / 'multi_account'}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    json_out = tmp_path / "raw.json"
    md_out = tmp_path / "raw.md"

    proc = subprocess.run(
        [
            sys.executable,
            str(_REPO_ROOT / "scripts" / "fp_audit.py"),
            "--repos-file",
            str(manifest),
            "--json-out",
            str(json_out),
            "--markdown-out",
            str(md_out),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    assert proc.returncode == 0
    raw = json.loads(json_out.read_text(encoding="utf-8"))
    assert raw["totals"]["repos"] == 2
    assert raw["totals"]["red_hits"] == 0
    assert raw["totals"]["yellow_hits"] == 1
    assert 0 < raw["totals"]["loc"] < 150
    assert "fp_whitelist" not in raw
    md_text = md_out.read_text(encoding="utf-8")
    assert "_TBD_" in md_text
