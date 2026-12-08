# Fixture Source: `overnight_user`

- **Production Failure Pattern**: Hardcoded legacy `OVERNIGHT` venue and `tif="Overnight"` rejected once IBKR's 23x5 schedule retired the dedicated `OVERNIGHT` destination on `2026-12-06`, alongside deprecated `includeOvernight` attribute in 10.53.
- **Primary Sources**:
  - IBKR 23x5 US Equities Launch Notice (`2026-12-06`): `OVERNIGHT` destination -> SMART/`IBEOS` + `Early` / `Early+Day`
  - `ib_async/order.py:145-149` (`includeOvernight` deprecated in 10.53 in favor of `includeEarly`)
- **Expected Verdict**: `RED` (`V1051-TIF-003`, `V1051-TIF-001` RED; `V1051-TIF-004` YELLOW).
