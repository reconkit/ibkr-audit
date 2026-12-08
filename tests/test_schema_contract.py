"""Contract tests for the frozen Report v1 JSON Schema."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import jsonschema
import pytest

import ibkr_audit
from ibkr_audit.live import run_probe
from ibkr_audit.models import (
    REPORT_V1_SCHEMA_ID,
    build_report,
    export_report_v1_schema,
)
from ibkr_audit.scan import run_scan
from ibkr_audit.schemas import load_report_v1_schema

_REPO_ROOT = Path(__file__).resolve().parents[1]
_ROOT_SCHEMA_PATH = _REPO_ROOT / "schemas" / "report-v1.schema.json"
_PKG_SCHEMA_PATH = _REPO_ROOT / "src" / "ibkr_audit" / "schemas" / "report-v1.schema.json"


def _contains_forbidden_additional_properties_false(node: Any) -> bool:
    if isinstance(node, dict):
        if node.get("additionalProperties") is False:
            return True
        return any(_contains_forbidden_additional_properties_false(v) for v in node.values())
    if isinstance(node, list):
        return any(_contains_forbidden_additional_properties_false(item) for item in node)
    return False


def test_report_schema_single_source_and_forward_compat(tmp_path: Path) -> None:
    generated = export_report_v1_schema()
    root_schema = json.loads(_ROOT_SCHEMA_PATH.read_text(encoding="utf-8"))
    pkg_schema = json.loads(_PKG_SCHEMA_PATH.read_text(encoding="utf-8"))
    loaded_resource = load_report_v1_schema()

    assert root_schema == generated
    assert pkg_schema == generated
    assert loaded_resource == generated
    assert generated["$id"] == REPORT_V1_SCHEMA_ID
    assert generated["properties"]["schema_version"]["const"] == "1.0"
    assert not _contains_forbidden_additional_properties_false(generated)

    (tmp_path / "bot.py").write_text(
        "from ib_async import LimitOrder\no = LimitOrder('BUY', 1, 10.0)\nx = o.lmtPrice * 1.01\n",
        encoding="utf-8",
    )
    scan_payload = json.loads(run_scan(tmp_path).model_dump_json())
    probe_payload = json.loads(run_probe(host="127.0.0.1", port=9, timeout=0.2).model_dump_json())

    validator = jsonschema.Draft202012Validator(root_schema)
    validator.validate(scan_payload)
    validator.validate(probe_payload)

    extended_payload = copy.deepcopy(scan_payload)
    extended_payload["future_v1_1_field"] = {"enabled": True}
    extended_payload["checks"][0]["evidence"][0]["future_ev_tag"] = "minor-addition"
    validator.validate(extended_payload)


def test_report_schema_is_invariant_across_version_bumps(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    baseline = export_report_v1_schema()
    assert "default" not in baseline["properties"]["tool_version"]
    assert "default" not in baseline["properties"]["rules_version"]
    assert "tool_version" in baseline["required"]
    assert "rules_version" in baseline["required"]

    monkeypatch.setattr(ibkr_audit, "__version__", "9.9.9")
    monkeypatch.setattr(ibkr_audit, "RULES_VERSION", "2099.12.9")

    assert export_report_v1_schema() == baseline

    report = build_report([])
    assert report.tool_version == "9.9.9"
    assert report.rules_version == "2099.12.9"
    jsonschema.Draft202012Validator(baseline).validate(json.loads(report.model_dump_json()))
