# Fixture Source: `docker_compose_modern`

- **Production Failure Pattern**: Real-world `ghcr.io/gnzsnz/ib-gateway:stable` deployment using a floating tag (unverifiable statically) and `AUTO_RESTART_TIME: "04:00"` inside a UTC Docker container without explicit `TZ=America/New_York`, causing restarts inside active 23x5 hours.
- **Primary Sources**:
  - `gnzsnz/ib-gateway-docker` README (moving `stable` tag & `ibcontroller` migration warning)
  - Container `AUTO_RESTART_TIME` timezone drift under Docker default `UTC`
- **Expected Verdict**: `YELLOW` (`V1051-VER-004`, `V1051-OPS-003`, `V1051-OPS-001`, `V1051-OPS-005` YELLOW; 0 RED).
