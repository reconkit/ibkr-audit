"""CLI tests for scan and probe commands."""

from __future__ import annotations

import json
import socket
import struct
import subprocess
import sys
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from click.testing import CliRunner

from ibkr_audit import __version__
from ibkr_audit.cli import main


def _get_unused_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@contextmanager
def _mock_handshake_server(payload: bytes) -> Iterator[int]:
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(4)
    server.settimeout(0.2)
    port = int(server.getsockname()[1])
    stop_event = threading.Event()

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
                    conn.recv(body_len)
                frame = struct.pack("!I", len(payload)) + payload
                conn.sendall(frame)

    thread = threading.Thread(target=_serve, daemon=True)
    thread.start()
    try:
        yield port
    finally:
        stop_event.set()
        server.close()
        thread.join(timeout=2.0)


def test_scan_empty_dir_default_three_line_summary(tmp_path: Path) -> None:
    runner = CliRunner()
    result = runner.invoke(main, ["scan", str(tmp_path)])
    assert result.exit_code == 0
    lines = result.output.strip().splitlines()
    assert len(lines) == 3
    assert "Connectivity:" in lines[0]
    assert "VERDICT=GREEN" in lines[1]
    assert "None detected (scanned 0 files)" in lines[2]


def test_scan_empty_dir_json_format(tmp_path: Path) -> None:
    runner = CliRunner()
    result = runner.invoke(main, ["scan", str(tmp_path), "--format", "json"])
    assert result.exit_code == 0
    payload = json.loads(result.output)
    assert payload["schema_version"] == "1.0"
    assert payload["verdict"] == "GREEN"
    assert payload["target"]["files_scanned"] == 0
    assert payload["summary"] == {"RED": 0, "YELLOW": 0, "GREEN": 0}


def test_scan_empty_dir_markdown_and_file_output(tmp_path: Path) -> None:
    empty_dir = tmp_path / "empty_target"
    empty_dir.mkdir()
    out_file = tmp_path / "out" / "report.md"

    runner = CliRunner()
    result = runner.invoke(
        main,
        ["scan", str(empty_dir), "--format", "md", "-o", str(out_file)],
    )
    assert result.exit_code == 0
    assert out_file.exists()
    md_text = out_file.read_text(encoding="utf-8")
    assert "# IBKR 10.51+ API Audit Report" in md_text
    assert "**GREEN**" in md_text
    assert "Report written to" in result.output


def test_scan_invalid_timezone_fails_cleanly(tmp_path: Path) -> None:
    runner = CliRunner()
    result = runner.invoke(main, ["scan", str(tmp_path), "--tz", "Invalid/Zone"])
    assert result.exit_code != 0
    assert "Unknown IANA timezone" in result.output


def test_probe_connection_refused_json_exits_cleanly() -> None:
    unused_port = _get_unused_port()
    runner = CliRunner()
    result = runner.invoke(
        main,
        ["probe", "--port", str(unused_port), "--timeout", "1.0", "--format", "json"],
    )
    assert result.exit_code == 0
    payload = json.loads(result.output)
    assert payload["live"]["connected"] is False
    assert payload["live"]["market_data_lines"] is None
    assert payload["live"]["error"]


def test_probe_rejects_non_positive_client_id() -> None:
    runner = CliRunner()
    for bad_id in ("0", "-5"):
        result = runner.invoke(main, ["probe", "--client-id", bad_id])
        assert result.exit_code != 0
        assert "client-id" in result.output.lower() or "clientid" in result.output.lower()


def test_probe_help_defaults_and_fail_on_red() -> None:
    runner = CliRunner()
    help_res = runner.invoke(main, ["probe", "--help"])
    assert help_res.exit_code == 0
    assert "4002" in help_res.output
    assert "--probe-conid" in help_res.output
    assert "DU*/DF*" in help_res.output

    with _mock_handshake_server(b"178\x0020261207 09:00:00 EST\x00") as port:
        json_res = runner.invoke(
            main,
            ["probe", "--port", str(port), "--format", "json", "--fail-on-red"],
        )
        assert json_res.exit_code == 1
        payload = json.loads(json_res.output)
        assert payload["verdict"] == "RED"
        assert payload["live"]["server_version"] == 178
        assert payload["live"]["market_data_lines"] is None
        assert any(c["id"] == "V1051-VER-002" for c in payload["checks"])

        md_res = runner.invoke(main, ["probe", "--port", str(port), "--format", "md"])
        assert md_res.exit_code == 0
        assert "## Live Paper Probe" in md_res.output
        assert "Ctrl+Alt+=" in md_res.output


def test_scan_legacy_project_triggers_fail_on_red_and_next_steps(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("ib_async==2.1.0\n", encoding="utf-8")
    (tmp_path / "bot.py").write_text(
        "from ib_async import LimitOrder\no = LimitOrder('BUY', 1, 10.0)\nx = o.lmtPrice * 1.01\n",
        encoding="utf-8",
    )
    runner = CliRunner()
    json_res = runner.invoke(main, ["scan", str(tmp_path), "--format", "json", "--fail-on-red"])
    assert json_res.exit_code == 1
    payload = json.loads(json_res.output)
    assert payload["verdict"] == "RED"
    assert payload["target"]["files_scanned"] == 2
    assert set(payload["target"]["languages"]) == {"python", "requirements"}
    for check in payload["checks"]:
        assert "requires_architecture_work" not in check

    md_res = runner.invoke(main, ["scan", str(tmp_path), "--format", "md"])
    assert md_res.exit_code == 0
    assert "## Next Steps" in md_res.output


def test_exit_code_contract_0_1_2(tmp_path: Path) -> None:
    runner = CliRunner()

    # Exit 0 on YELLOW even when --fail-on-red is enabled.
    yellow_dir = tmp_path / "yellow_only"
    yellow_dir.mkdir()
    (yellow_dir / "runner.py").write_text(
        "from ib_async import IB\n"
        "ACCOUNTS = ['DU1', 'DU2']\n"
        "IB().connect('127.0.0.1', 4002, clientId=1)\n",
        encoding="utf-8",
    )
    yellow_res = runner.invoke(main, ["scan", str(yellow_dir), "--fail-on-red"])
    assert yellow_res.exit_code == 0

    # Exit 2 on missing path or unwritable output path (execution error).
    missing_res = runner.invoke(main, ["scan", str(tmp_path / "does_not_exist")])
    assert missing_res.exit_code == 2

    blocking_file = tmp_path / "not_a_dir"
    blocking_file.write_text("occupied", encoding="utf-8")
    io_err_res = runner.invoke(
        main,
        ["scan", str(yellow_dir), "-o", str(blocking_file / "report.json")],
    )
    assert io_err_res.exit_code == 2


def test_module_entrypoint_ibkr_audit_version() -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "ibkr_audit", "--version"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert __version__ in proc.stdout


def test_module_entrypoint_cli_scan_json(tmp_path: Path) -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "ibkr_audit.cli", "scan", str(tmp_path), "--format", "json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout)["verdict"] == "GREEN"
