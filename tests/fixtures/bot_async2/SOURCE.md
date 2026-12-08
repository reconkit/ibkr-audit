# Fixture Source: `bot_async2`

- **Production Failure Pattern**: Upgrading from `ib_async 2.x` to `3.0.0` triggers `TypeError` on `Decimal | None` fields (`math.isnan(None)`, `Decimal * float`), `AttributeError` on dataclass records (`._asdict()`), and `AttributeError` on removed IBKR 10.47 `reqFundamentalData`.
- **Primary Sources**:
  - `ib-api-reloaded/ib_async` `docs/migration/v3.md` (`Decimal` money/quantity fields, dataclass records, removed `reqFundamentalData`)
  - `ib-api-reloaded/ib_async` `ib_async/order.py:42` & `ib_async/objects.py:210-212,637`
- **Expected Verdict**: `RED` (`V1051-DEP-001`, `V1051-NUM-001`, `V1051-NUM-002`, `V1051-REC-001`, `V1051-DEP-003` RED; `V1051-NUM-006` YELLOW).
