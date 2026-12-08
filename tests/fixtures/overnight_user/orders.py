from ib_async import LimitOrder, Stock

contract = Stock("AAPL", "OVERNIGHT", "USD")
order = LimitOrder("BUY", 1, 150.0, tif="Overnight", includeOvernight=True)
