# Fixture Source: `ibcontroller_migrated`

- **Production Failure Pattern**: Custom or migrated `ibcontroller` / `IBC` deployment using a neutral Docker image name (`myorg/trading-gw:10.53.1`) plus `IBC_INI` and `ibcstart.sh` entrypoint, proving IBC/ibcontroller detection works independently of Docker image name.
- **Primary Sources**:
  - `gnzsnz/ib-gateway-docker` README migration notice (`IBC` -> `ibcontroller` breaking compose/env transition)
- **Expected Verdict**: `YELLOW` (`V1051-OPS-003` YELLOW; 0 RED).
