from ib_async import IB

ACCOUNTS = ["DU111111", "DU222222"]
ib = IB()
ib.connect("127.0.0.1", 4002, clientId=1)
