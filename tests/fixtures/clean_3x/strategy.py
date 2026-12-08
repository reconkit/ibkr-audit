from dataclasses import asdict
from datetime import datetime
from decimal import Decimal
from zoneinfo import ZoneInfo

from ib_async import IB, LimitOrder

NY_TZ = ZoneInfo("America/New_York")


def evaluate_clean_3x(ib: IB, ticker_bid: float) -> dict[str, object]:
    positions = ib.positions()
    first_pos = asdict(positions[0]) if positions else {}
    adjusted_bid = ticker_bid * 1.01
    above_floor = Decimal("100.5") > 1.0
    now_et = datetime.now(NY_TZ)
    order = LimitOrder("BUY", Decimal("1"), Decimal("100.00"), tif="Early+Day")
    return {
        "first_pos": first_pos,
        "adjusted_bid": adjusted_bid,
        "above_floor": above_floor,
        "now_et": now_et.isoformat(),
        "tif": order.tif,
    }
