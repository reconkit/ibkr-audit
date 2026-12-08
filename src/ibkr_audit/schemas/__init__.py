"""Bundled Report v1 JSON Schema loader."""

from __future__ import annotations

import json
from importlib.resources import files
from typing import Any


def load_report_v1_schema() -> dict[str, Any]:
    """Load the frozen Report v1 JSON Schema bundled inside ibkr_audit.schemas."""
    resource = files("ibkr_audit.schemas").joinpath("report-v1.schema.json")
    loaded: dict[str, Any] = json.loads(resource.read_text(encoding="utf-8"))
    return loaded
