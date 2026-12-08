# ibkr-audit

Offline static scanner and read-only paper-account probe for **IBKR TWS / IB Gateway 10.51+ / 10.53 (23x5)** and **`ib_async` 3.0** migrations.

## Offline & Privacy Guarantee

- **100% offline by default**: `scan` reads local files only—no outbound HTTP requests, no telemetry, no crash reporting, and no local cache or database writes.
- **Zero code execution**: static analysis uses Python `ast` and config parsing only; your trading strategies are never imported or executed.
- **Safe paper-only probing**: `probe` connects only to your local gateway socket (`127.0.0.1:4002` by default for IB Gateway paper; use `--port 7497` for TWS paper) and refuses live accounts (`U*`/`F*`) on any write-side check.

## Scope

- **Python `ib_insync` / `ib_async` apps**: catches `ib_async` 3.0 breaking type/record changes (`Decimal | None`, frozen dataclasses), retired `OVERNIGHT` venues/TIFs, discontinued `reqFundamentalData*` calls, and naive `America/New_York` rollover logic.
- **IB Gateway / TWS deployments**: audits Docker Compose, `Dockerfile`, `IBC` / `ibcontroller`, `cron`, and `systemd` configs for 23x5 restart-window collisions, UTC timezone drift, floating image tags, and archived `IBC` usage.
- **Native `ibapi` repositories (safe & noise-free)**: `ib_async`-only numeric/record rules are gated off and vendored `ibapi/` / `Testbed/` SDK trees are skipped automatically; only gateway-wide 23x5 and discontinued endpoints are checked.
- **Explicit non-goals**: does not replace a full native `ibapi` (`EClient`/`EWrapper` protobuf/version) or C++/Java/C# SDK migration audit, and never executes trades or restarts gateway processes.

## Quick Start

```bash
# 1. Zero-install static scan (outputs 3-line summary)
uvx ibkr-audit scan .

# 2. Install as a local CLI tool
pipx install ibkr-audit

# 3. Read-only paper gateway probe (optional [live] extra)
uvx --from "ibkr-audit[live]" ibkr-audit probe --port 4002 --client-id 99
```

For full machine-readable output or Markdown reports:

```bash
ibkr-audit scan . --format json
ibkr-audit scan . --format md -o audit-report.md
ibkr-audit scan . --fail-on-red
```

## Exit Codes

| Code | Meaning |
|---|---|
| `0` | Scan or probe completed with no `RED` verdict (or `--fail-on-red` is disabled). |
| `1` | Completed with `VERDICT=RED` while `--fail-on-red` is enabled. |
| `2` | Invalid CLI usage, missing target path, or runtime/IO execution error. |

## Report v1 JSON Schema

All JSON reports conform to the versioned Report v1 contract:

- Canonical repository schema: `schemas/report-v1.schema.json`
- Bundled package resource: `importlib.resources.files("ibkr_audit.schemas").joinpath("report-v1.schema.json")`

## When the scan isn't enough

`ibkr-audit` tells you *what* is broken and stops there, on purpose. Three classes of finding need a decision about your own system rather than a rule:

- **`Decimal | None` propagation** — once price and quantity fields flow through sizing, rounding, and reconciliation, the fix is a type contract across modules, not a find-and-replace.
- **23x5 trade-date rollover** — attributing fills to the right trading day across the 20:00 ET boundary depends on how *your* ledger identifies a session.
- **Disconnect and restart reconciliation** — not re-sending an order after a gateway restart is a state machine with an idempotency key; no static rule can prove it correct.

If a scan is `RED` and the fix is one of those, it is a design problem rather than a typo. Open an issue with the JSON report attached (`ibkr-audit scan . --format json`) and describe what has to keep working. That is also the fastest route for false positives and missed detections.

If you would rather not post code publicly, email **reconkit@foxmail.com** with your stack and the failing error; that is also where fixed-scope migration or hardening questions go.
