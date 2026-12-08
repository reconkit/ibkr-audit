# Fixture Source: `bot_ib_insync`

- **Production Failure Pattern**: Legacy `ib_insync==0.9.86` bots failing handshake against TWS/IBGW 10.51+ protobuf requirements, misconfigured `DAY` + `outsideRth=False` in 23x5 extended sessions, and unanchored `04:00` cron restarts that cut directly into active US 23x5 hours.
- **Primary Sources**:
  - `erdewit/ib_insync` archived notice & `ib-api-reloaded/ib_async` `docs/changelog.rst#3.0.0` (protobuf `MIN_CLIENT_VER=226`)
  - Vixie/Debian cron behavior (`CRON_TZ` vs `TZ`) & IBKR 23x5 maintenance pause (`20:00-21:00 ET`)
- **Expected Verdict**: `RED` (`V178-DEP-001` RED; `V178-DEP-002`, `V1051-TIF-006`, `V1051-OPS-001`, `V1051-OPS-005` YELLOW).
