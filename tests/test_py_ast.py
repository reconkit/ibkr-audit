"""BDD-aligned unit tests for Python AST static scanner (D2)."""

from __future__ import annotations

import json
from pathlib import Path

import jsonschema

from ibkr_audit.models import Severity
from ibkr_audit.report import render_markdown
from ibkr_audit.scan import run_scan
from ibkr_audit.scan.py_ast import scan_python_ast
from ibkr_audit.schemas import load_report_v1_schema


def test_py_ast_detects_decimal_dataclass_and_overnight_with_exact_severities(
    tmp_path: Path,
) -> None:
    bot = tmp_path / "bot.py"
    bot.write_text(
        """
import math
import ib_insync
from ib_async import IB, LimitOrder, Stock, util

def run(ib: IB, order: LimitOrder, pos: object) -> None:
    if math.isnan(order.lmtPrice):
        return
    if util.isNan(pos.avgCost):
        return
    price = order.lmtPrice * 1.01
    row = pos._asdict()
    order.tif = "Overnight"
    order.includeOvernight = True
    c = Stock("AAPL", "SMART", "USD")
    ib.reqFundamentalsDataProtoBuf(c, "ReportsFinStatements")
""".lstrip(),
        encoding="utf-8",
    )

    findings = scan_python_ast(tmp_path, [bot])
    by_id = {f.id: f for f in findings}

    assert by_id["V178-DEP-002"].severity == Severity.RED
    assert by_id["V1051-NUM-001"].severity == Severity.RED
    assert by_id["V1051-NUM-006"].severity == Severity.YELLOW
    assert by_id["V1051-NUM-002"].severity == Severity.RED
    assert by_id["V1051-REC-001"].severity == Severity.RED
    assert by_id["V1051-TIF-001"].severity == Severity.RED
    assert by_id["V1051-TIF-001"].since_server_version is None
    assert by_id["V1051-TIF-001"].effective_date == "2026-12-06"
    assert by_id["V1051-TIF-004"].severity == Severity.YELLOW
    assert by_id["V1051-TIF-004"].since_server_version == 228
    assert by_id["V1051-DEP-003"].severity == Severity.RED
    assert len(findings) == 8


def test_py_ast_detects_all_1047_fundamentals_and_num_rec_variants(tmp_path: Path) -> None:
    bot = tmp_path / "variants.py"
    bot.write_text(
        """
import json
import nest_asyncio
from ib_async import IB, Contract, HistogramData, Order

class CustomClient:
    def fundamentalData(self, reqId, data):
        pass

    def fundamentalsDataProtoBuf(self, reqId, data):
        pass

def inspect_items(ib: IB) -> None:
    c = Contract(symbol="MSFT", secType="STK", exchange="OVERNIGHT", currency="USD")
    o = Order(tif="Overnight+Day", conditionsIncludeOvernight=True)
    ib.reqFundamentalData(c, "ReportsFinSummary")
    ib.reqFundamentalDataAsync(c, "ReportsFinSummary")
    ib.cancelFundamentalData(1)
    ib.cancelFundamentalsDataProtoBuf(2)
    t = ib.reqMktData(c, "47", False, False)
    _ = t.fundamentalRatios
    hist = HistogramData(price=100.0, size=1)
    total = hist.count
    fee = o.commission
    for p in ib.positions():
        _ = p[1]
        _ = json.dumps(p)
""".lstrip(),
        encoding="utf-8",
    )

    findings = scan_python_ast(tmp_path, [bot])
    ids = {f.id for f in findings}
    by_id = {f.id: f for f in findings}

    assert {
        "V1051-DEP-002",
        "V1051-DEP-003",
        "V1051-TIF-002",
        "V1051-TIF-003",
        "V1051-TIF-005",
        "V1051-NUM-003",
        "V1051-NUM-004",
        "V1051-NUM-005",
        "V1051-REC-002",
    }.issubset(ids)

    assert by_id["V1051-NUM-003"].severity == Severity.RED
    assert by_id["V1051-NUM-004"].severity == Severity.YELLOW
    assert by_id["V1051-NUM-005"].severity == Severity.YELLOW
    assert by_id["V1051-REC-002"].severity == Severity.YELLOW
    assert by_id["V1051-TIF-002"].severity == Severity.RED
    assert by_id["V1051-TIF-003"].severity == Severity.RED
    assert by_id["V1051-TIF-005"].severity == Severity.YELLOW


def test_py_ast_clean_3x_returns_empty(tmp_path: Path) -> None:
    clean = tmp_path / "clean_bot.py"
    clean.write_text(
        """
import dataclasses
import json
from decimal import Decimal
from ib_async import IB, LimitOrder, Stock

def execute(ib: IB) -> list[dict[str, object]]:
    contract = Stock("SPY", "SMART", "USD")
    ticker = ib.reqMktData(contract)
    target = ticker.bid * 1.01
    ask_cap = ticker.ask * 0.99
    last_ref = ticker.last + 0.5
    order = LimitOrder("BUY", Decimal("1"), Decimal("100.5"))
    order.tif = "Early"
    order.includeEarly = True
    if order.lmtPrice is not None and order.lmtPrice > 1.0:
        _ = target + ask_cap + last_ref

    positions = ib.positions()
    first = positions[0]
    _ = first.avgCost

    # Rebound variable must not trigger REC-002
    p = ib.positions()
    p = {"sym": "AAPL"}
    _ = p[0]

    rows = [dataclasses.asdict(pos) for pos in positions]
    _ = json.dumps(rows, default=str)
    return rows
""".lstrip(),
        encoding="utf-8",
    )

    assert scan_python_ast(tmp_path, [clean]) == []


def test_py_ast_zero_false_positives_on_large_non_ibkr_codebase(tmp_path: Path) -> None:
    lines = [
        "import dataclasses",
        "import json",
        "import math",
        "import pandas as pd",
        "import typer",
        "",
        "@dataclasses.dataclass",
        "class QuoteRow:",
        "    bid: float",
        "    close: float",
        "    lmtPrice: float",
        "    def _asdict(self) -> dict[str, float]:",
        "        return {'bid': self.bid}",
        "",
    ]
    for i in range(1, 130):
        lines.extend(
            [
                f"def compute_metric_{i}(row: QuoteRow, rows: list[dict[str, float]]) -> str:",
                "    val = row.bid * 1.01 + row.close * 0.99",
                "    if math.isnan(val):",
                "        return ''",
                "    first = rows[0]",
                "    _ = row._asdict()",
                "    return json.dumps(first)",
                "",
            ]
        )
    large_file = tmp_path / "analytics_pipeline.py"
    content = "\n".join(lines)
    assert len(content.splitlines()) >= 500
    large_file.write_text(content, encoding="utf-8")

    assert scan_python_ast(tmp_path, [large_file]) == []


def test_py_ast_handles_syntax_error_gracefully(tmp_path: Path) -> None:
    broken = tmp_path / "broken.py"
    broken.write_text("def oops(:\n    pass\n", encoding="utf-8")
    legacy = tmp_path / "legacy.py"
    legacy.write_text("import ib_insync\n", encoding="utf-8")

    findings = scan_python_ast(tmp_path, [broken, legacy])
    assert [f.id for f in findings] == ["V178-DEP-002"]


def test_native_ibapi_skips_ib_async_numeric_rules_but_keeps_gateway_rules(
    tmp_path: Path,
) -> None:
    native = tmp_path / "native_app.py"
    native.write_text(
        "from ibapi.client import EClient\n"
        "from ibapi.common import UNSET_DOUBLE\n"
        "from ibapi.order import Order\n"
        "from ibapi.contract import Contract\n"
        "def run(client: EClient) -> None:\n"
        "    order = Order()\n"
        "    if order.lmtPrice == UNSET_DOUBLE:\n"
        "        x = order.lmtPrice * 1.01\n"
        "    nan_val = float('nan')\n"
        "    contract = Contract()\n"
        "    contract.exchange = 'OVERNIGHT'\n"
        "    client.reqFundamentalData(1, contract, 'ReportSnapshot', [])\n"
        "    _ = (x, nan_val, order._asdict())\n",
        encoding="utf-8",
    )

    ids = {f.id for f in scan_python_ast(tmp_path, [native])}
    assert not any(fid.startswith(("V1051-NUM-", "V1051-REC-")) for fid in ids)
    assert {"V1051-DEP-003", "V1051-TIF-003"}.issubset(ids)


def test_same_line_num006_merges_into_single_check_with_sorted_columns(
    tmp_path: Path,
) -> None:
    bot = tmp_path / "bot.py"
    bot.write_text(
        "from ib_async import util\n"
        "UNSET_DOUBLE = 1.7976931348623157e308\n"
        "\n"
        "def on_tick(t):\n"
        "    if util.isNan(t.bid) or t.bid == UNSET_DOUBLE:\n"
        "        return None\n",
        encoding="utf-8",
    )

    ast_findings = scan_python_ast(tmp_path, [bot])
    num006_ast = [f for f in ast_findings if f.id == "V1051-NUM-006"]
    assert len(num006_ast) == 1
    assert [ev.line for ev in num006_ast[0].evidence] == [5, 5]
    assert [ev.column for ev in num006_ast[0].evidence] == [8, 38]

    report = run_scan(tmp_path)
    num006_report = [c for c in report.checks if c.id == "V1051-NUM-006"]
    assert len(num006_report) == 1
    assert [ev.column for ev in num006_report[0].evidence] == [8, 38]

    payload = json.loads(report.model_dump_json())
    jsonschema.Draft202012Validator(load_report_v1_schema()).validate(payload)

    md = render_markdown(report)
    assert md.count("### [YELLOW] V1051-NUM-006:") == 1
    assert "bot.py:5:8" in md
    assert "bot.py:5:38" in md


def test_same_line_merging_variants_and_distinct_rules_stay_separate(
    tmp_path: Path,
) -> None:
    sample = tmp_path / "variants.py"
    sample.write_text(
        "import math\n"
        "from ib_async import LimitOrder, util\n"
        "UNSET_DOUBLE = 1.7976931348623157e308\n"
        "\n"
        "def check(order: LimitOrder, t) -> None:\n"
        "    if float('nan') == t.bid or util.isNan(t.ask):\n"
        "        pass\n"
        "    if t.bid == UNSET_DOUBLE or util.isNan(t.bid):\n"
        "        pass\n"
        "    spread = order.lmtPrice * 1.01 - order.auxPrice * 0.99\n"
        "    if math.isnan(order.lmtPrice) or util.isNan(t.bid):\n"
        "        pass\n"
        "    _ = spread\n",
        encoding="utf-8",
    )

    findings = scan_python_ast(tmp_path, [sample])
    by_rule_line = {(f.id, f.evidence[0].line): f for f in findings}

    # float("nan") + util.isNan(...) on line 6 -> 1 finding, 2 ordered columns.
    f6 = by_rule_line[("V1051-NUM-006", 6)]
    cols6 = [ev.column for ev in f6.evidence]
    assert len(cols6) == 2
    assert cols6 == sorted(col for col in cols6 if col is not None)

    # Reversed order on line 8 (UNSET_DOUBLE before util.isNan) -> left-to-right columns.
    f8 = by_rule_line[("V1051-NUM-006", 8)]
    cols8 = [ev.column for ev in f8.evidence]
    assert cols8 == [17, 33]

    # Two V1051-NUM-002 hits on line 10 -> 1 finding, 2 ordered columns.
    f10 = by_rule_line[("V1051-NUM-002", 10)]
    cols10 = [ev.column for ev in f10.evidence]
    assert len(cols10) == 2
    assert cols10 == sorted(col for col in cols10 if col is not None)

    # Different rules on line 11 -> remain 2 separate CheckResults.
    line11_ids = [f.id for f in findings if f.evidence[0].line == 11]
    assert sorted(line11_ids) == ["V1051-NUM-001", "V1051-NUM-006"]
