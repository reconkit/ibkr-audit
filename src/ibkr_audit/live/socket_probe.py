"""Zero-dependency TCP socket handshake probe for IBKR serverVersion (D4)."""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass
from typing import Any

from ibkr_audit.rules import load_server_versions

_API_PREFIX = b"API\x00"
_HANDSHAKE_RANGE = b"v100..300"
_MAX_FRAME_SIZE = 65536


@dataclass(frozen=True, slots=True)
class SocketHandshakeResult:
    """Structured result from the raw TWS/IBGW TCP version handshake."""

    connected: bool
    server_version: int | None = None
    connection_time: str | None = None
    inferred_gateway_version: str | None = None
    version_aligned: bool | None = None
    error: str | None = None


def parse_server_version_field(raw_field: str) -> int:
    """Defensively parse the handshake serverVersion field (e.g. '228', 'v228', 'v100..228')."""
    cleaned = raw_field.strip().lstrip("vV").split("..")[-1]
    if not cleaned:
        raise ValueError(f"Empty serverVersion token in handshake response: {raw_field!r}")
    return int(cleaned)


def infer_gateway_version(
    server_version: int,
    rules_data: dict[str, Any] | None = None,
) -> tuple[str | None, bool]:
    """Map negotiated serverVersion to gateway series and check minimum alignment."""
    data = rules_data if rules_data is not None else load_server_versions()
    min_sv = int(data["min_ib_async_server_version"])
    version_aligned = server_version >= min_sv
    versions_map = data.get("server_versions", {})
    entry = versions_map.get(server_version)
    if isinstance(entry, dict):
        gw = entry.get("inferred_gateway")
        return (str(gw) if gw is not None else None), version_aligned
    return None, version_aligned


def _recv_exact(sock: socket.socket, nbytes: int) -> bytes:
    """Read exactly nbytes from a blocking socket or raise ConnectionError on EOF."""
    chunks: list[bytes] = []
    remaining = nbytes
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise ConnectionError("Peer closed connection during TWS API version handshake.")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def probe_server_version(host: str, port: int, timeout: float = 4.0) -> tuple[int, str]:
    """Perform a zero-dependency v100..300 handshake and return (serverVersion, connectionTime)."""
    request = _API_PREFIX + struct.pack("!I", len(_HANDSHAKE_RANGE)) + _HANDSHAKE_RANGE

    # Read-only version discovery only: close this socket immediately
    # and NEVER reuse it for startApi.
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(request)
        header = _recv_exact(sock, 4)
        (frame_len,) = struct.unpack("!I", header)
        if frame_len <= 0 or frame_len > _MAX_FRAME_SIZE:
            raise ValueError(f"Invalid TWS API handshake frame length: {frame_len}")
        payload = _recv_exact(sock, frame_len)

    fields = payload.decode("ascii", errors="replace").split("\x00")
    if not fields or not fields[0].strip():
        raise ValueError("Missing serverVersion field in TWS API handshake payload.")
    server_version = parse_server_version_field(fields[0])
    connection_time = fields[1].strip() if len(fields) > 1 else ""
    return server_version, connection_time


def probe_socket_handshake(host: str, port: int, timeout: float = 4.0) -> SocketHandshakeResult:
    """Run probe_server_version safely and map network or parse failures cleanly."""
    try:
        server_version, connection_time = probe_server_version(host, port, timeout=timeout)
    except (OSError, TimeoutError, ConnectionError, ValueError, struct.error) as exc:
        return SocketHandshakeResult(
            connected=False,
            error=f"TCP handshake to {host}:{port} failed: {exc}",
        )

    inferred_gw, aligned = infer_gateway_version(server_version)
    return SocketHandshakeResult(
        connected=True,
        server_version=server_version,
        connection_time=connection_time,
        inferred_gateway_version=inferred_gw,
        version_aligned=aligned,
    )
