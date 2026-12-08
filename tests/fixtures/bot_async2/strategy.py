import math

from ib_async import IB, LimitOrder, Stock, util


def run_strategy(ib: IB) -> None:
    order = LimitOrder("BUY", 1, 100.0)
    is_unset = math.isnan(order.lmtPrice)
    legacy_nan = util.isNan(order.lmtPrice)
    shaded = order.lmtPrice * 1.01
    for pos in ib.positions():
        _ = pos._asdict()
    contract = Stock("AAPL", "SMART", "USD")
    ib.reqFundamentalData(contract, "ReportSnapshot")
    _ = (is_unset, legacy_nan, shaded)
