# Fixture Source: `multi_account`

- **Production Failure Pattern**: Multi-account workflows sharing a single hardcoded literal `clientId` collide with TWS API `Error 326` (`Unable to connect as the client id is already in use`) when run concurrently.
- **Primary Sources**:
  - IBKR TWS API Error Code `326` & `ib_async/client.py:495-505`
- **Expected Verdict**: `YELLOW` (`V1051-OPS-002` YELLOW; 0 RED).
