"""Read-only paper gateway probe orchestration (D4)."""

from __future__ import annotations

from typing import Any

from ibkr_audit.live.session import inspect_paper_session
from ibkr_audit.live.socket_probe import probe_socket_handshake
from ibkr_audit.models import (
    AuditReport,
    CheckResult,
    EvidenceItem,
    LiveProbeResult,
    build_report,
)
from ibkr_audit.rules import build_check_from_rule, get_rule_index, load_server_versions


def _resolve_version_thresholds(rules_data: dict[str, Any]) -> tuple[int, int]:
    """Read minimum aligned and 10.53 Early-session serverVersion cutoffs from YAML."""
    min_sv = int(rules_data["min_ib_async_server_version"])
    early_sv = int(rules_data["max_known_server_version"])
    for sv_key, meta in rules_data.get("server_versions", {}).items():
        constants = meta.get("constants", []) if isinstance(meta, dict) else []
        if "UNIFIED_VERSION_EARLY_SESSION" in constants:
            early_sv = int(sv_key)
            break
    return min_sv, early_sv


def run_probe(
    *,
    host: str = "127.0.0.1",
    port: int = 4002,
    client_id: int = 99,
    check_orders: bool = False,
    probe_conid: int = 265598,
    timeout: float = 4.0,
    display_timezone: str = "America/New_York",
) -> AuditReport:
    """Probe a running TWS/IBGW endpoint safely without real order execution."""
    if client_id <= 0:
        raise ValueError("client_id must be >= 1 (clientId=0 binds manual TWS orders).")

    endpoint = f"{host}:{port}"
    sock = probe_socket_handshake(host, port, timeout=timeout)
    if not sock.connected or sock.server_version is None:
        live = LiveProbeResult(
            connected=False,
            market_data_lines=None,
            error=sock.error or f"Failed to connect to {endpoint}.",
        )
        return build_report([], live=live, display_timezone=display_timezone)

    server_versions_data = load_server_versions()
    min_sv, early_sv = _resolve_version_thresholds(server_versions_data)
    rule_index = get_rule_index()
    checks: list[CheckResult] = []
    evidence = [
        EvidenceItem(
            file=endpoint,
            snippet=f"serverVersion={sock.server_version} ({sock.connection_time or 'unknown'})",
        )
    ]

    if sock.server_version < min_sv:
        checks.append(build_check_from_rule("V1051-VER-002", evidence, rule_index=rule_index))
        live = LiveProbeResult(
            connected=True,
            server_version=sock.server_version,
            inferred_gateway_version=sock.inferred_gateway_version,
            version_aligned=False,
            market_data_lines=None,
            error=(
                f"Gateway serverVersion {sock.server_version} is below minimum {min_sv}; "
                "skipping ib_async session connect."
            ),
        )
        return build_report(checks, live=live, display_timezone=display_timezone)

    if sock.server_version < early_sv:
        checks.append(build_check_from_rule("V1051-VER-003", evidence, rule_index=rule_index))

    sess = inspect_paper_session(
        host,
        port,
        client_id,
        check_orders=check_orders,
        probe_conid=probe_conid,
        timeout=timeout,
    )

    if not sess.ib_async_available:
        live = LiveProbeResult(
            connected=True,
            server_version=sock.server_version,
            inferred_gateway_version=sock.inferred_gateway_version,
            version_aligned=sock.version_aligned,
            market_data_lines=None,
            error=sess.error,
        )
        return build_report(checks, live=live, display_timezone=display_timezone)

    if sess.error_326:
        checks.append(
            build_check_from_rule(
                "V1051-RES-001",
                [EvidenceItem(file=endpoint, snippet=f"clientId={client_id}: {sess.error or ''}")],
                rule_index=rule_index,
            )
        )
    if sess.read_only_321:
        checks.append(
            build_check_from_rule(
                "V1051-OPS-004",
                [
                    EvidenceItem(
                        file=endpoint,
                        snippet=f"conId={probe_conid}: {sess.error or 'Read-Only mode'}",
                    )
                ],
                rule_index=rule_index,
            )
        )

    live = LiveProbeResult(
        connected=sess.connected,
        server_version=sock.server_version,
        inferred_gateway_version=sock.inferred_gateway_version,
        client_lib=sess.client_lib,
        version_aligned=sock.version_aligned,
        accounts_verified_paper=sess.accounts_verified_paper,
        read_only=sess.read_only,
        market_data_lines=None,
        error=sess.error,
    )
    return build_report(checks, live=live, display_timezone=display_timezone)
