# Fixture Source: `docker_compose`

- **Production Failure Pattern**: Pinned IB Gateway / IBC container version below `10.51` (`10.48`) rejects `ib_async 3.0.0` handshakes, while archived `IbcAlpha/IBC` automation carries end-of-maintenance risk.
- **Primary Sources**:
  - `ib_async._server_versions` (`MIN_CLIENT_VER=226` requires TWS/IBGW `>= 10.51`)
  - `IbcAlpha/IBC` GitHub repository archived `2026-09-01`
- **Expected Verdict**: `RED` (`V1051-VER-001` RED; `V1051-OPS-003` YELLOW).
