"""Optional ib_async read-only paper session checks (D4)."""

from __future__ import annotations

import importlib
import re
from dataclasses import dataclass
from typing import Any

from ibkr_audit.live.orders import all_paper_accounts, check_read_only_via_whatif

_ERROR_326_RE = re.compile(r"\bError\s+326\b", re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class SessionProbeOutcome:
    """Structured output from optional ib_async session and paper-order checks."""

    ib_async_available: bool
    connected: bool
    client_lib: str | None = None
    accounts_verified_paper: bool | None = None
    read_only: bool | None = None
    read_only_321: bool = False
    error_326: bool = False
    error: str | None = None


def inspect_paper_session(
    host: str,
    port: int,
    client_id: int,
    *,
    check_orders: bool = False,
    probe_conid: int = 265598,
    timeout: float = 4.0,
) -> SessionProbeOutcome:
    """Connect via optional ib_async, verify paper accounts, and optionally run whatIfOrder."""
    if client_id <= 0:
        raise ValueError("client_id must be >= 1 (clientId=0 binds manual TWS orders).")

    try:
        ib_async_mod: Any = importlib.import_module("ib_async")
    except ImportError:
        return SessionProbeOutcome(
            ib_async_available=False,
            connected=False,
            error=(
                "Optional extra `ibkr-audit[live]` is not installed; install it to enable "
                "full ib_async session, account verification, and Read-Only checks."
            ),
        )

    client_lib = f"ib_async {getattr(ib_async_mod, '__version__', 'unknown')}"
    ib = ib_async_mod.IB()

    try:
        ib.connect(
            host,
            port,
            clientId=client_id,
            timeout=timeout,
            readonly=not check_orders,
        )
    except Exception as exc:
        msg = str(exc)
        # Only confirmed Error 326 triggers V1051-RES-001; ignore guess-only 'already in use?' text.
        return SessionProbeOutcome(
            ib_async_available=True,
            connected=False,
            client_lib=client_lib,
            error_326=bool(_ERROR_326_RE.search(msg)),
            error=f"ib_async session connection failed: {msg}",
        )

    try:
        accounts = [str(acc) for acc in (ib.managedAccounts() or [])]
        verified_paper = all_paper_accounts(accounts)

        if check_orders and not verified_paper:
            return SessionProbeOutcome(
                ib_async_available=True,
                connected=True,
                client_lib=client_lib,
                accounts_verified_paper=False,
                read_only=None,
                error=(
                    "Safety guard aborted --check-orders: requires non-empty DU*/DF* paper "
                    f"accounts, got {accounts!r}."
                ),
            )

        if check_orders and verified_paper:
            outcome = check_read_only_via_whatif(ib, probe_conid=probe_conid)
            return SessionProbeOutcome(
                ib_async_available=True,
                connected=True,
                client_lib=client_lib,
                accounts_verified_paper=True,
                read_only=outcome.read_only,
                read_only_321=outcome.read_only_321,
                error=outcome.note,
            )

        return SessionProbeOutcome(
            ib_async_available=True,
            connected=True,
            client_lib=client_lib,
            accounts_verified_paper=verified_paper,
            read_only=None,
        )
    finally:
        ib.disconnect()
