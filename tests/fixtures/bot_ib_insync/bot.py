from ib_insync import IB, LimitOrder


def submit_extended_order(ib: IB) -> None:
    # Extended-hours session order mistakenly left on DAY + outsideRth=False.
    order = LimitOrder("BUY", 10, 100.0, tif="DAY", outsideRth=False)
    ib.sleep(0)
    _ = order
