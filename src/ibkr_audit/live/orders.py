"""Safe Read-Only probing helpers using paper-account hard guard + whatIfOrder (D4)."""

from __future__ import annotations

import importlib
from dataclasses import dataclass
from decimal import Decimal
from typing import Any

_MARGIN_FIELDS = (
    "initMarginChange",
    "maintMarginChange",
    "initMarginAfter",
    "maintMarginAfter",
    "equityWithLoanChange",
)
_UNSET_MARGIN_VALUES = {
    "",
    "none",
    "null",
    "unset",
    "nan",
    "1.7976931348623157e308",
    "2147483647",
}


@dataclass(frozen=True, slots=True)
class ReadOnlyCheckOutcome:
    """Tri-state Read-Only probe outcome derived from whatIfOrder."""

    read_only: bool | None
    read_only_321: bool = False
    note: str | None = None


def is_paper_account(account: str) -> bool:
    """Return True strictly for IBKR simulated/paper account prefixes (DU* / DF*)."""
    normalized = account.strip().upper()
    if len(normalized) < 3:
        return False
    return normalized.startswith(("DU", "DF"))


def all_paper_accounts(accounts: list[str]) -> bool:
    """Return True only when accounts is non-empty and every account is a paper account."""
    return bool(accounts) and all(is_paper_account(acc) for acc in accounts)


def _is_populated_margin_value(value: Any) -> bool:
    """Return True when an OrderState margin field contains a real value."""
    if value is None or isinstance(value, bool):
        return False
    return str(value).strip().lower() not in _UNSET_MARGIN_VALUES


def evaluate_whatif_order_state(state: Any) -> ReadOnlyCheckOutcome:
    """Evaluate OrderState returned by ib.whatIfOrder with tri-state Read-Only precision."""
    if state is None:
        return ReadOnlyCheckOutcome(
            read_only=None,
            note="whatIfOrder returned None; Read-Only status remains unknown.",
        )

    refused = bool(getattr(state, "whatIfRefused", False))
    err_code = getattr(state, "whatIfErrorCode", 0)
    err_msg = str(getattr(state, "whatIfErrorString", "") or "").strip()

    if refused:
        if err_code == 321 and "read-only mode" in err_msg.lower():
            return ReadOnlyCheckOutcome(
                read_only=True,
                read_only_321=True,
                note=err_msg,
            )
        reason = err_msg or "refused without diagnostic text"
        return ReadOnlyCheckOutcome(
            read_only=None,
            read_only_321=False,
            note=f"whatIfOrder refused (Error {err_code}): {reason}; Read-Only status unknown.",
        )

    has_margin = any(
        _is_populated_margin_value(getattr(state, field, None)) for field in _MARGIN_FIELDS
    )
    if has_margin:
        return ReadOnlyCheckOutcome(read_only=False)

    return ReadOnlyCheckOutcome(
        read_only=None,
        note="whatIfOrder returned no populated margin fields; Read-Only status remains unknown.",
    )


def check_read_only_via_whatif(ib: Any, *, probe_conid: int = 265598) -> ReadOnlyCheckOutcome:
    """Verify Read-Only status safely using qualifyContracts + whatIfOrder (zero real orders)."""
    ib_async_mod: Any = importlib.import_module("ib_async")

    qualified = ib.qualifyContracts(ib_async_mod.Contract(conId=probe_conid))
    if not qualified:
        return ReadOnlyCheckOutcome(
            read_only=None,
            note=(
                f"Failed to qualify probe contract conId={probe_conid}; "
                "Read-Only status remains unknown."
            ),
        )

    # Zero-fill preview only: never call IB.placeOrder or client.placeOrder(..., whatIf=False).
    order = ib_async_mod.LimitOrder("BUY", Decimal("1"), Decimal("1.00"))
    order.whatIf = True

    try:
        state = ib.whatIfOrder(qualified[0], order)
    except Exception as exc:  # Defensive fallback when RaiseRequestErrors is enabled
        msg = str(exc)
        err_code = getattr(exc, "code", None)
        is_321 = err_code == 321 or "321" in msg
        if is_321 and "read-only mode" in msg.lower():
            return ReadOnlyCheckOutcome(read_only=True, read_only_321=True, note=msg)
        return ReadOnlyCheckOutcome(
            read_only=None,
            note=f"whatIfOrder raised exception without Read-Only marker: {msg}",
        )

    return evaluate_whatif_order_state(state)
