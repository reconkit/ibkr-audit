"""BDD-aligned unit tests for 23x5 calendar, timezone, and scheduler audits (D3)."""

from __future__ import annotations

from pathlib import Path

from ibkr_audit.models import Severity
from ibkr_audit.scan.calendar import scan_calendar


def test_calendar_flags_naive_datetime_fixed_offset_risk_and_client_id_as_yellow(
    tmp_path: Path,
) -> None:
    bot = tmp_path / "bot.py"
    bot.write_text(
        """
from datetime import datetime, timedelta, timezone
from ib_async import IB, LimitOrder, Stock

EST_FIXED = timezone(timedelta(hours=-5))
ACCOUNTS = ["U111", "U222"]
daily_orders = 0

def run(ib: IB) -> None:
    ib.connect("127.0.0.1", 7497, clientId=1)
    today = datetime.now().date()
    if datetime.utcnow().hour == 0:
        daily_orders_reset = True
    c = Stock("AAPL", "SMART", "USD")
    o = LimitOrder("BUY", 1, 100, tif="DAY", outsideRth=False)
    # pre-market overnight check
    if datetime.now(EST_FIXED).hour < 9:
        ib.placeOrder(c, o)
    _ = (today, daily_orders_reset)
""".lstrip(),
        encoding="utf-8",
    )

    findings = scan_calendar(tmp_path, [bot])
    by_id = {f.id: f for f in findings}

    assert {
        "V1051-DAY-001",
        "V1051-DAY-002",
        "V1051-RISK-001",
        "V1051-TIF-006",
        "V1051-OPS-002",
    }.issubset(by_id.keys())

    for item in findings:
        assert item.severity == Severity.YELLOW
    assert by_id["V1051-DAY-001"].since_server_version is None
    assert by_id["V1051-DAY-001"].effective_date == "2026-12-06"


def test_calendar_crontab_rejects_tz_as_schedule_fix_and_checks_active_window(
    tmp_path: Path,
) -> None:
    cron_file = tmp_path / "restart.cron"
    cron_file.write_text(
        "TZ=America/New_York\n0 4 * * 1-5 docker restart ib-gateway\n",
        encoding="utf-8",
    )

    findings = scan_calendar(tmp_path, [cron_file])
    by_id = {f.id: f for f in findings}

    assert by_id["V1051-OPS-001"].severity == Severity.YELLOW
    assert "TZ=" in by_id["V1051-OPS-001"].fix_hint
    assert "does not change cron schedule" in by_id["V1051-OPS-001"].fix_hint.lower()
    assert by_id["V1051-OPS-005"].severity == Severity.YELLOW

    clean_cron = tmp_path / "clean.cron"
    clean_cron.write_text(
        "CRON_TZ=America/New_York\n5 20 * * 1-5 docker restart ib-gateway\n",
        encoding="utf-8",
    )
    assert scan_calendar(tmp_path, [clean_cron]) == []


def test_calendar_systemd_timer_requires_inline_oncalendar_timezone(tmp_path: Path) -> None:
    bad_timer = tmp_path / "ibgw-restart.timer"
    bad_timer.write_text(
        "[Unit]\nDescription=Restart IBGW\n\n"
        "[Timer]\nOnCalendar=Mon..Fri 20:05:00\nPersistent=true\n",
        encoding="utf-8",
    )

    findings = scan_calendar(tmp_path, [bad_timer])
    assert len(findings) == 1
    assert findings[0].id == "V1051-OPS-001"
    assert findings[0].severity == Severity.YELLOW
    assert "OnCalendar=" in findings[0].fix_hint
    assert "America/New_York" in findings[0].fix_hint
    assert "Timezone=" not in findings[0].fix_hint

    good_timer = tmp_path / "ibgw-good.timer"
    good_timer.write_text(
        "[Timer]\nOnCalendar=Mon..Fri 20:05:00 America/New_York\n",
        encoding="utf-8",
    )
    assert scan_calendar(tmp_path, [good_timer]) == []
