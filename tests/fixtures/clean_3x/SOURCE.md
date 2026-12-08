# Fixture Source: `clean_3x`

- **Verified Clean Baseline**: Idiomatic `ib_async >= 3.0,<4` strategy combining dataclass records (`dataclasses.asdict`), `float | None` market quotes (`ticker.bid * 1.01`), legal `Decimal > float` comparison (`Decimal("100.5") > 1.0`), `Early+Day` TIF, `ZoneInfo("America/New_York")`, pinned neutral `10.53.1` gateway image, and `CRON_TZ=America/New_York` during the `20:00-21:00 ET` pause.
- **Primary Sources**:
  - `ib_async/objects.py` (`Position` dataclass) & `ib_async/ticker.py:125-131` (`bid: float | EmptyT | None`)
  - Python `decimal.Decimal` rich comparison with `float` & IBKR 23x5 pause schedule
- **Expected Verdict**: `GREEN` (`0` RED, `0` YELLOW).
