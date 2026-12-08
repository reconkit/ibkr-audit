"""Unit tests for embedded YAML rule files and unified RuleDefinition schema."""

from __future__ import annotations

from ibkr_audit.rules import (
    RuleDefinition,
    get_architecture_work_rule_ids,
    get_rule_index,
    load_all_rules,
    load_ibkr_errors,
    load_ops_rules,
    load_python_rules,
    load_server_versions,
    load_tif_matrix,
)


def test_server_versions_rule_loads_with_sources_and_verification_flags() -> None:
    data = load_server_versions()
    assert data["min_ib_async_server_version"] == 226
    versions = data["server_versions"]
    assert 226 in versions
    assert 227 in versions
    assert 228 in versions
    for server_version, meta in versions.items():
        assert isinstance(meta["constant_verified"], bool), server_version
        assert isinstance(meta["gateway_probed"], bool), server_version
    assert versions[228]["inferred_gateway"] == "10.53"
    for entry in versions.values():
        assert entry.get("source")


def test_tif_matrix_rule_loads_dual_calendars_and_effective_dates() -> None:
    data = load_tif_matrix()
    assert data["canonical_timezone"] == "America/New_York"
    calendars = data["market_calendars"]
    assert "us_equity_23x5" in calendars
    assert "cme_equity_index" in calendars
    assert "+1d" in calendars["us_equity_23x5"]["main_exchange_window_et"]
    assert "+1d" in calendars["cme_equity_index"]["trading_window_et"]

    by_id = {item["id"]: item for item in data["deprecated_parameters"]}
    assert by_id["V1051-TIF-001"]["severity"] == "RED"
    assert by_id["V1051-TIF-001"]["since_server_version"] is None
    assert by_id["V1051-TIF-001"]["effective_date"] == "2026-12-06"
    assert by_id["V1051-TIF-004"]["severity"] == "YELLOW"
    assert by_id["V1051-TIF-004"]["since_server_version"] == 228


def test_all_rules_pass_unified_rule_definition_schema() -> None:
    assert len(load_python_rules()["rules"]) == 13
    assert len(load_ops_rules()["rules"]) == 15
    all_rules = load_all_rules()
    assert len(all_rules) == 33
    assert {
        "V1051-VER-002",
        "V1051-VER-003",
        "V1051-RES-001",
        "V1051-OPS-004",
    }.issubset(all_rules.keys())

    for rule_id, rule in all_rules.items():
        assert isinstance(rule, RuleDefinition)
        assert rule.id == rule_id
        assert rule.source.strip()
        assert rule.since_server_version is not None or rule.effective_date is not None

    index = get_rule_index()
    assert set(index.keys()) == set(all_rules.keys())

    arch_ids = get_architecture_work_rule_ids()
    assert {
        "V1051-NUM-002",
        "V1051-NUM-005",
        "V1051-REC-002",
        "V1051-DAY-001",
        "V1051-RISK-001",
    }.issubset(arch_ids)


def test_ibkr_errors_rule_loads_and_distinguishes_100_and_101() -> None:
    data = load_ibkr_errors()
    errors = data["errors"]
    for code in (100, 101, 321, 326, 2189):
        assert code in errors
        assert errors[code].get("source")
    assert errors[100]["category"] == "pacing"
    assert errors[101]["category"] == "market_data_lines"
