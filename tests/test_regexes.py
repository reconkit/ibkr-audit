"""BDD-aligned unit tests for non-Python config regex scanner and deduplication (D3)."""

from __future__ import annotations

from pathlib import Path

from ibkr_audit.models import Severity
from ibkr_audit.scan import run_scan
from ibkr_audit.scan.regexes import scan_regexes


def test_regexes_scans_ibkr_configs_and_skips_python_files(tmp_path: Path) -> None:
    bot_py = tmp_path / "bot.py"
    bot_py.write_text(
        'from ib_async import Order\no = Order(tif="Overnight")\n',
        encoding="utf-8",
    )
    cfg = tmp_path / "config" / "strategy.json"
    cfg.parent.mkdir()
    cfg.write_text(
        '{"broker_port": 7497, "tif": "Overnight", "includeOvernight": true}\n',
        encoding="utf-8",
    )

    findings = scan_regexes(tmp_path, [bot_py, cfg])
    by_id = {f.id: f for f in findings}

    assert set(by_id.keys()) == {"V1051-TIF-001", "V1051-TIF-004"}
    assert by_id["V1051-TIF-001"].severity == Severity.RED
    assert by_id["V1051-TIF-001"].effective_date == "2026-12-06"
    assert by_id["V1051-TIF-001"].since_server_version is None
    assert by_id["V1051-TIF-004"].severity == Severity.YELLOW
    assert all(f.evidence[0].file == "config/strategy.json" for f in findings)


def test_regexes_skips_non_ibkr_repo_zero_false_positives(tmp_path: Path) -> None:
    crypto_cfg = tmp_path / "config.json"
    crypto_cfg.write_text(
        '{"exchange": "binance", "overnight": true, "tif": "Overnight"}\n',
        encoding="utf-8",
    )
    app_py = tmp_path / "main.py"
    app_py.write_text("import ccxt\nprint('ok')\n", encoding="utf-8")

    assert scan_regexes(tmp_path, [crypto_cfg, app_py]) == []
    report = run_scan(tmp_path)
    assert report.verdict == Severity.GREEN
    assert report.checks == []


def test_compose_and_regexes_deduplicate_on_same_compose_file(tmp_path: Path) -> None:
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        """
services:
  ib-gateway:
    image: ghcr.io/unusual/ib-gateway:10.48
    environment:
      DEFAULT_TIF: Overnight
""".lstrip(),
        encoding="utf-8",
    )
    report = run_scan(tmp_path)
    keys = [(c.id, c.evidence[0].file, c.evidence[0].line) for c in report.checks]
    assert len(keys) == len(set(keys))
    ids = [c.id for c in report.checks]
    assert "V1051-VER-001" in ids
    assert "V1051-TIF-001" in ids


def test_regexes_escalates_to_red_for_compose_mounted_file_and_yellow_for_weak_repo_signal(
    tmp_path: Path,
) -> None:
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        "services:\n"
        "  ibgw:\n"
        "    image: ghcr.io/gnzsnz/ib-gateway:10.53.1\n"
        "    volumes:\n"
        "      - ./mounted.json:/app/mounted.json\n",
        encoding="utf-8",
    )
    mounted = tmp_path / "mounted.json"
    mounted.write_text('{"tif": "Overnight"}\n', encoding="utf-8")
    unmounted = tmp_path / "extra.json"
    unmounted.write_text('{"tif": "Overnight"}\n', encoding="utf-8")

    findings = scan_regexes(tmp_path, [compose, mounted, unmounted])
    by_file = {f.evidence[0].file: f for f in findings}
    assert by_file["mounted.json"].severity == Severity.RED
    assert by_file["extra.json"].severity == Severity.YELLOW
