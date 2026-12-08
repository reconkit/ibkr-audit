"""BDD-aligned unit tests for Docker Compose / container configuration scanner (D3)."""

from __future__ import annotations

from pathlib import Path

from ibkr_audit.models import Severity
from ibkr_audit.scan.compose import scan_compose


def test_compose_detects_legacy_gateway_tag_and_archived_ibc(tmp_path: Path) -> None:
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        """
services:
  ibgw:
    image: ghcr.io/unusual/ib-gateway:10.48
    environment:
      TWS_MAJOR_VRSN: "10.48"
  ibc-helper:
    image: ghcr.io/ibcalpha/ibc:3.18.0
""".lstrip(),
        encoding="utf-8",
    )

    findings = scan_compose(tmp_path, [compose])
    by_id = {f.id: f for f in findings}

    assert by_id["V1051-VER-001"].severity == Severity.RED
    assert by_id["V1051-VER-001"].since_server_version == 226
    assert by_id["V1051-OPS-003"].severity == Severity.YELLOW


def test_compose_flags_floating_stable_tag_and_gnzsnz_ibcontroller_notice(tmp_path: Path) -> None:
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        """
services:
  ib-gateway:
    image: ghcr.io/gnzsnz/ib-gateway:stable
    environment:
      TRADING_MODE: paper
      AUTO_RESTART_TIME: "08:05 PM"
      TZ: America/New_York
""".lstrip(),
        encoding="utf-8",
    )

    findings = scan_compose(tmp_path, [compose])
    by_id = {f.id: f for f in findings}

    assert by_id["V1051-VER-004"].severity == Severity.YELLOW
    assert by_id["V1051-OPS-003"].severity == Severity.YELLOW
    assert "ibcontroller" in by_id["V1051-OPS-003"].impact.lower()
    assert "V1051-OPS-001" not in by_id
    assert "V1051-OPS-005" not in by_id


def test_compose_detects_container_auto_restart_without_tz_and_active_window(
    tmp_path: Path,
) -> None:
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        """
services:
  ib-gateway:
    image: ghcr.io/gnzsnz/ib-gateway:10.53.1
    environment:
      AUTO_RESTART_TIME: "04:00 AM"
      TWS_COLD_RESTART: "09:00 AM"
""".lstrip(),
        encoding="utf-8",
    )

    findings = scan_compose(tmp_path, [compose])
    by_id = {f.id: f for f in findings}

    assert by_id["V1051-OPS-001"].severity == Severity.YELLOW
    assert by_id["V1051-OPS-001"].since_server_version is None
    assert by_id["V1051-OPS-001"].effective_date == "2026-12-06"
    assert "TZ=America/New_York" in by_id["V1051-OPS-001"].fix_hint

    assert by_id["V1051-OPS-005"].severity == Severity.YELLOW
    assert by_id["V1051-OPS-005"].effective_date == "2026-12-06"


def test_compose_read_only_api_red_with_orders_and_yellow_for_data_only(tmp_path: Path) -> None:
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        """
services:
  ib-gateway:
    image: ghcr.io/gnzsnz/ib-gateway:10.53.1
    environment:
      READ_ONLY_API: "yes"
      TZ: America/New_York
""".lstrip(),
        encoding="utf-8",
    )
    data_only_py = tmp_path / "watcher.py"
    data_only_py.write_text(
        "from ib_async import IB, Stock\nib = IB()\nib.reqMktData(Stock('SPY', 'SMART', 'USD'))\n",
        encoding="utf-8",
    )

    data_findings = scan_compose(tmp_path, [compose, data_only_py])
    ro_data = next(f for f in data_findings if f.id == "V1051-OPS-006")
    assert ro_data.severity == Severity.YELLOW

    trader_py = tmp_path / "trader.py"
    trader_py.write_text(
        "from ib_async import IB, LimitOrder, Stock\n"
        "ib = IB()\n"
        "ib.placeOrder(Stock('SPY', 'SMART', 'USD'), LimitOrder('BUY', 1, 100))\n",
        encoding="utf-8",
    )

    trader_findings = scan_compose(tmp_path, [compose, trader_py])
    ro_trader = next(f for f in trader_findings if f.id == "V1051-OPS-006")
    assert ro_trader.severity == Severity.RED


def test_compose_scans_dockerfile_env_example_and_ibc_ini(tmp_path: Path) -> None:
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text(
        "FROM ghcr.io/ibcalpha/ibc:3.18.0\n"
        "ENV TWS_MAJOR_VRSN=10.48\n"
        'CMD ["/opt/ibc/ibcstart.sh"]\n',
        encoding="utf-8",
    )
    env_sample = tmp_path / ".env.example"
    env_sample.write_text(
        "AUTO_RESTART_TIME=04:00\nREAD_ONLY_API=yes\n",
        encoding="utf-8",
    )
    ini_file = tmp_path / "config.ini"
    ini_file.write_text(
        "[IBC]\nAutoRestartTime=05:00\nReadOnlyApi=yes\n",
        encoding="utf-8",
    )

    findings = scan_compose(tmp_path, [dockerfile, env_sample, ini_file])
    ids = {f.id for f in findings}
    expected = {
        "V1051-VER-001",
        "V1051-OPS-003",
        "V1051-OPS-001",
        "V1051-OPS-005",
        "V1051-OPS-006",
    }
    assert expected.issubset(ids)


def test_dockerfile_and_compose_skip_tws_major_vrsn_variable_placeholders(tmp_path: Path) -> None:
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text(
        "FROM ubuntu:24.04\nARG TWS_MAJOR_VRSN=10.53.1\nENV TWS_MAJOR_VRSN=${TWS_MAJOR_VRSN}\n",
        encoding="utf-8",
    )
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        "services:\n"
        "  gw:\n"
        "    image: myorg/trading-gw:10.53.1\n"
        "    environment:\n"
        '      TWS_MAJOR_VRSN: "${TWS_MAJOR_VRSN}"\n',
        encoding="utf-8",
    )

    findings = scan_compose(tmp_path, [dockerfile, compose])
    assert not any(f.id in {"V1051-VER-001", "V1051-VER-004"} for f in findings)
