"""TDD tests for D4 zero-dependency socket handshake & safe paper-only live probe."""

from __future__ import annotations

import importlib
import os
import socket
import struct
import sys
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from decimal import Decimal
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

from ibkr_audit.live import run_probe
from ibkr_audit.live.socket_probe import probe_server_version
from ibkr_audit.models import Severity
from ibkr_audit.rules import load_server_versions


def _unused_local_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@contextmanager
def _tcp_handshake_server(payload: bytes) -> Iterator[tuple[int, list[bytes]]]:
    """Threaded mock TWS/IBGW TCP server validating v100..300 handshake frames."""
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(8)
    server.settimeout(0.2)
    port = int(server.getsockname()[1])
    stop_event = threading.Event()
    received_frames: list[bytes] = []

    def _serve() -> None:
        while not stop_event.is_set():
            try:
                conn, _ = server.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            with conn:
                header = conn.recv(8)
                if len(header) == 8 and header.startswith(b"API\x00"):
                    (body_len,) = struct.unpack("!I", header[4:8])
                    body = conn.recv(body_len)
                    received_frames.append(header + body)
                conn.sendall(struct.pack("!I", len(payload)) + payload)

    thread = threading.Thread(target=_serve, daemon=True)
    thread.start()
    try:
        yield port, received_frames
    finally:
        stop_event.set()
        server.close()
        thread.join(timeout=2.0)


def _install_fake_ib_async(
    monkeypatch: pytest.MonkeyPatch,
    *,
    accounts: list[str] | None = None,
    connect_exc: BaseException | None = None,
    qualified_contracts: list[Any] | None = None,
    whatif_result: Any = None,
    whatif_exc: BaseException | None = None,
) -> dict[str, Any]:
    """Install a controllable fake ib_async module into sys.modules."""
    calls: dict[str, Any] = {
        "connect": [],
        "disconnect": 0,
        "qualifyContracts": [],
        "whatIfOrder": [],
        "placeOrder": [],
    }

    class FakeContract:
        def __init__(self, **kwargs: Any) -> None:
            for key, val in kwargs.items():
                setattr(self, key, val)

    class FakeLimitOrder:
        def __init__(self, action: str, totalQuantity: Decimal, lmtPrice: Decimal) -> None:
            self.action = action
            self.totalQuantity = totalQuantity
            self.lmtPrice = lmtPrice
            self.whatIf = False

    class FakeOrderState:
        def __init__(self, **kwargs: Any) -> None:
            self.initMarginChange = kwargs.get("initMarginChange", "")
            self.maintMarginChange = kwargs.get("maintMarginChange", "")
            self.initMarginAfter = kwargs.get("initMarginAfter", "")
            self.maintMarginAfter = kwargs.get("maintMarginAfter", "")
            self.equityWithLoanChange = kwargs.get("equityWithLoanChange", "")
            self.whatIfRefused = kwargs.get("whatIfRefused", False)
            self.whatIfErrorCode = kwargs.get("whatIfErrorCode", 0)
            self.whatIfErrorString = kwargs.get("whatIfErrorString", "")

    class FakeIB:
        def __init__(self) -> None:
            self._connected = False
            self.client = SimpleNamespace(
                placeOrder=lambda *args, **kwargs: calls["placeOrder"].append((args, kwargs))
            )

        def connect(
            self,
            host: str,
            port: int,
            *,
            clientId: int,
            timeout: float = 4.0,
            readonly: bool = True,
        ) -> None:
            calls["connect"].append(
                {
                    "host": host,
                    "port": port,
                    "clientId": clientId,
                    "timeout": timeout,
                    "readonly": readonly,
                }
            )
            if connect_exc is not None:
                raise connect_exc
            self._connected = True

        def isConnected(self) -> bool:
            return self._connected

        def disconnect(self) -> None:
            calls["disconnect"] += 1
            self._connected = False

        def managedAccounts(self) -> list[str]:
            return list(accounts) if accounts is not None else []

        def qualifyContracts(self, *contracts: Any) -> list[Any]:
            calls["qualifyContracts"].append(contracts)
            if qualified_contracts is None:
                return list(contracts)
            return list(qualified_contracts)

        def whatIfOrder(self, contract: Any, order: Any) -> Any:
            calls["whatIfOrder"].append((contract, order))
            if whatif_exc is not None:
                raise whatif_exc
            return whatif_result

        def placeOrder(self, contract: Any, order: Any) -> Any:
            calls["placeOrder"].append((contract, order))
            raise AssertionError("IB.placeOrder must never be called by ibkr-audit")

    fake_mod = ModuleType("ib_async")
    fake_mod.__version__ = "3.0.0"  # type: ignore[attr-defined]
    fake_mod.IB = FakeIB  # type: ignore[attr-defined]
    fake_mod.Contract = FakeContract  # type: ignore[attr-defined]
    fake_mod.LimitOrder = FakeLimitOrder  # type: ignore[attr-defined]
    fake_mod.OrderState = FakeOrderState  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "ib_async", fake_mod)
    return calls


def test_socket_probe_parses_server_version_and_flags_below_226(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setitem(sys.modules, "ib_async", None)

    for wire_payload in (
        b"228\x0020261207 09:00:00 EST\x00",
        b"v228\x0020261207 09:00:00 EST\x00",
        b"v100..228\x0020261207 09:00:00 EST\x00",
    ):
        with _tcp_handshake_server(wire_payload) as (port, frames):
            sv, conn_time = probe_server_version("127.0.0.1", port)
            assert sv == 228
            assert conn_time == "20261207 09:00:00 EST"
            assert frames == [b"API\x00" + struct.pack("!I", len(b"v100..300")) + b"v100..300"]

    with _tcp_handshake_server(b"228\x0020261207 09:00:00 EST\x00") as (port, _):
        report_228 = run_probe(host="127.0.0.1", port=port)
        assert report_228.live is not None
        assert report_228.live.connected is True
        assert report_228.live.server_version == 228
        assert report_228.live.inferred_gateway_version == "10.53"
        assert report_228.live.version_aligned is True
        assert report_228.live.market_data_lines is None
        assert report_228.verdict == Severity.GREEN

    with _tcp_handshake_server(b"178\x0020261207 09:00:00 EST\x00") as (port, _):
        report_178 = run_probe(host="127.0.0.1", port=port)
        assert report_178.live is not None
        assert report_178.live.connected is True
        assert report_178.live.server_version == 178
        assert report_178.live.version_aligned is False
        assert report_178.verdict == Severity.RED
        assert any(
            c.id == "V1051-VER-002" and c.severity == Severity.RED for c in report_178.checks
        )

    with _tcp_handshake_server(b"226\x0020261207 09:00:00 EST\x00") as (port, _):
        report_226 = run_probe(host="127.0.0.1", port=port)
        assert report_226.live is not None
        assert report_226.live.inferred_gateway_version == "10.51"
        assert report_226.live.version_aligned is True
        assert report_226.verdict == Severity.YELLOW
        assert any(
            c.id == "V1051-VER-003" and c.severity == Severity.YELLOW for c in report_226.checks
        )


@pytest.mark.parametrize(
    "accounts",
    [
        ["U1234567"],
        ["DU123456", "U1234567"],
        [],
    ],
)
def test_check_orders_refuses_live_account_even_on_paper_port(
    monkeypatch: pytest.MonkeyPatch,
    accounts: list[str],
) -> None:
    calls = _install_fake_ib_async(monkeypatch, accounts=accounts)
    with _tcp_handshake_server(b"228\x0020261207 09:00:00 EST\x00") as (port, _):
        report = run_probe(host="127.0.0.1", port=port, check_orders=True)

    assert report.live is not None
    assert report.live.connected is True
    assert report.live.accounts_verified_paper is False
    assert report.live.read_only is None
    assert report.live.error and "aborted" in report.live.error.lower()
    assert len(calls["qualifyContracts"]) == 0
    assert len(calls["whatIfOrder"]) == 0
    assert len(calls["placeOrder"]) == 0
    assert calls["disconnect"] == 1


def test_check_orders_uses_whatif_and_detects_read_only_321(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = _install_fake_ib_async(
        monkeypatch,
        accounts=["DU1234567"],
        whatif_result=SimpleNamespace(
            whatIfRefused=True,
            whatIfErrorCode=321,
            whatIfErrorString=(
                "Error validating request.-'bS' : cause - "
                "The API interface is currently in Read-Only mode."
            ),
            initMarginChange="",
            maintMarginChange="",
            initMarginAfter="",
            maintMarginAfter="",
            equityWithLoanChange="",
        ),
    )
    with _tcp_handshake_server(b"228\x0020261207 09:00:00 EST\x00") as (port, _):
        report = run_probe(host="127.0.0.1", port=port, check_orders=True)

    assert report.live is not None
    assert report.live.connected is True
    assert report.live.accounts_verified_paper is True
    assert report.live.read_only is True
    assert report.verdict == Severity.RED
    assert any(c.id == "V1051-OPS-004" and c.severity == Severity.RED for c in report.checks)
    assert len(calls["qualifyContracts"]) == 1
    assert len(calls["whatIfOrder"]) == 1
    assert len(calls["placeOrder"]) == 0
    _contract, order = calls["whatIfOrder"][0]
    assert order.whatIf is True
    assert isinstance(order.totalQuantity, Decimal)


def test_check_orders_error_321_without_read_only_marker_stays_unknown(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_fake_ib_async(
        monkeypatch,
        accounts=["DU1234567"],
        whatif_result=SimpleNamespace(
            whatIfRefused=True,
            whatIfErrorCode=321,
            whatIfErrorString=(
                "Error validating request.-'bS' : cause - "
                "No security definition has been found for the request"
            ),
            initMarginChange="",
            maintMarginChange="",
            initMarginAfter="",
            maintMarginAfter="",
            equityWithLoanChange="",
        ),
    )
    with _tcp_handshake_server(b"228\x0020261207 09:00:00 EST\x00") as (port, _):
        report = run_probe(host="127.0.0.1", port=port, check_orders=True)

    assert report.live is not None
    assert report.live.accounts_verified_paper is True
    assert report.live.read_only is None
    assert not any(c.id == "V1051-OPS-004" for c in report.checks)
    assert report.live.error and "321" in report.live.error


def test_check_orders_read_only_tri_state_false_and_unknown_cases(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls_false = _install_fake_ib_async(
        monkeypatch,
        accounts=["DF7654321"],
        whatif_result=SimpleNamespace(
            whatIfRefused=False,
            whatIfErrorCode=0,
            whatIfErrorString="",
            initMarginChange="125.50",
            maintMarginChange="100.00",
            initMarginAfter="5000.00",
            maintMarginAfter="4000.00",
            equityWithLoanChange="0.0",
        ),
    )
    with _tcp_handshake_server(b"228\x0020261207 09:00:00 EST\x00") as (port, _):
        report_false = run_probe(host="127.0.0.1", port=port, check_orders=True, probe_conid=756733)

    assert report_false.live is not None
    assert report_false.live.read_only is False
    assert not any(c.id == "V1051-OPS-004" for c in report_false.checks)
    assert calls_false["qualifyContracts"][0][0].conId == 756733

    _install_fake_ib_async(
        monkeypatch,
        accounts=["DU1234567"],
        whatif_result=SimpleNamespace(
            whatIfRefused=False,
            whatIfErrorCode=0,
            whatIfErrorString="",
            initMarginChange="",
            maintMarginChange="",
            initMarginAfter="",
            maintMarginAfter="",
            equityWithLoanChange="",
        ),
    )
    with _tcp_handshake_server(b"228\x0020261207 09:00:00 EST\x00") as (port, _):
        report_empty_margin = run_probe(host="127.0.0.1", port=port, check_orders=True)
    assert report_empty_margin.live is not None
    assert report_empty_margin.live.read_only is None

    calls_unqualified = _install_fake_ib_async(
        monkeypatch,
        accounts=["DU1234567"],
        qualified_contracts=[],
    )
    with _tcp_handshake_server(b"228\x0020261207 09:00:00 EST\x00") as (port, _):
        report_unqual = run_probe(host="127.0.0.1", port=port, check_orders=True)
    assert report_unqual.live is not None
    assert report_unqual.live.read_only is None
    assert len(calls_unqualified["whatIfOrder"]) == 0


def test_error_326_confirmed_vs_guess_only_connection_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_fake_ib_async(
        monkeypatch,
        connect_exc=ConnectionError(
            "Peer closed connection after Error 326: "
            "Unable to connect as the client id is already in use."
        ),
    )
    with _tcp_handshake_server(b"228\x0020261207 09:00:00 EST\x00") as (port, _):
        confirmed = run_probe(host="127.0.0.1", port=port, client_id=99)

    assert confirmed.live is not None
    assert confirmed.live.connected is False
    assert confirmed.verdict == Severity.RED
    assert any(c.id == "V1051-RES-001" and c.severity == Severity.RED for c in confirmed.checks)

    _install_fake_ib_async(
        monkeypatch,
        connect_exc=ConnectionError("Peer closed connection. clientId 99 already in use?"),
    )
    with _tcp_handshake_server(b"228\x0020261207 09:00:00 EST\x00") as (port, _):
        guess_only = run_probe(host="127.0.0.1", port=port, client_id=99)

    assert guess_only.live is not None
    assert guess_only.live.connected is False
    assert not any(c.id == "V1051-RES-001" for c in guess_only.checks)
    assert guess_only.live.error and "already in use?" in guess_only.live.error


def test_probe_connection_refused_returns_structured_report() -> None:
    unused_port = _unused_local_port()
    report = run_probe(host="127.0.0.1", port=unused_port, timeout=1.0)
    assert report.live is not None
    assert report.live.connected is False
    assert report.live.market_data_lines is None
    assert report.live.error


def test_probe_falls_back_gracefully_without_ib_async(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setitem(sys.modules, "ib_async", None)
    with _tcp_handshake_server(b"228\x0020261207 09:00:00 EST\x00") as (port, _):
        report = run_probe(host="127.0.0.1", port=port)

    assert report.live is not None
    assert report.live.connected is True
    assert report.live.server_version == 228
    assert report.live.market_data_lines is None
    assert report.live.error and "ibkr-audit[live]" in report.live.error


def test_server_versions_yaml_matches_ib_async_constants_when_live_installed() -> None:
    if os.environ.get("IBKR_AUDIT_REQUIRE_LIVE") == "1":
        sv_mod = importlib.import_module("ib_async._server_versions")
    else:
        sv_mod = pytest.importorskip("ib_async._server_versions")
    rules = load_server_versions()
    versions = rules["server_versions"]
    for version_int, meta in versions.items():
        for const_name in meta.get("constants", []):
            assert getattr(sv_mod, const_name) == int(version_int)

    # Bidirectional coverage: the rule table must follow ib_async when it adds a boundary,
    # not just agree about the boundaries it already knows.
    keys = sorted(int(version_key) for version_key in versions)
    assert keys[0] == sv_mod.MIN_CLIENT_VER, "table starts above ib_async MIN_CLIENT_VER"
    assert keys[-1] == sv_mod.MAX_CLIENT_VER, "table stops below ib_async MAX_CLIENT_VER"

    declared = {name for meta in versions.values() for name in meta.get("constants", [])}
    unified = {
        name
        for name in dir(sv_mod)
        if name.startswith("UNIFIED_VERSION_") and isinstance(getattr(sv_mod, name), int)
    }
    missing = unified - declared
    assert not missing, f"server_versions.yaml does not map {sorted(missing)}"


def test_whatif_none_and_raise_request_errors_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    _install_fake_ib_async(monkeypatch, accounts=["DU1234567"], whatif_result=None)
    with _tcp_handshake_server(b"228\x0020261207 09:00:00 EST\x00") as (port, _):
        none_report = run_probe(host="127.0.0.1", port=port, check_orders=True)
    assert none_report.live is not None
    assert none_report.live.read_only is None

    _install_fake_ib_async(
        monkeypatch,
        accounts=["DU1234567"],
        whatif_exc=RuntimeError("Error 321: The API interface is currently in Read-Only mode."),
    )
    with _tcp_handshake_server(b"228\x0020261207 09:00:00 EST\x00") as (port, _):
        ro_exc_report = run_probe(host="127.0.0.1", port=port, check_orders=True)
    assert ro_exc_report.live is not None
    assert ro_exc_report.live.read_only is True
    assert any(c.id == "V1051-OPS-004" for c in ro_exc_report.checks)

    _install_fake_ib_async(
        monkeypatch,
        accounts=["DU1234567"],
        whatif_exc=RuntimeError("Transient request timeout"),
    )
    with _tcp_handshake_server(b"228\x0020261207 09:00:00 EST\x00") as (port, _):
        other_exc_report = run_probe(host="127.0.0.1", port=port, check_orders=True)
    assert other_exc_report.live is not None
    assert other_exc_report.live.read_only is None
    assert not any(c.id == "V1051-OPS-004" for c in other_exc_report.checks)
