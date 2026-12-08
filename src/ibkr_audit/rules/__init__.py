"""Embedded YAML rule loaders and unified RuleDefinition validation."""

from __future__ import annotations

from importlib.resources import files
from typing import Any

import yaml
from pydantic import BaseModel, Field, model_validator

from ibkr_audit.models import CheckResult, EvidenceItem, Severity


class RuleDefinition(BaseModel):
    """Canonical schema enforced across all bundled YAML rule definitions."""

    id: str = Field(min_length=1)
    category: str = Field(min_length=1)
    severity: Severity
    since_server_version: int | None = None
    effective_date: str | None = None
    architecture_work: bool = False
    source: str = Field(min_length=1)
    title: str = Field(min_length=1)
    impact: str = Field(min_length=1)
    fix_hint: str = Field(min_length=1)

    @model_validator(mode="after")
    def _require_version_or_effective_date(self) -> RuleDefinition:
        if self.since_server_version is None and self.effective_date is None:
            raise ValueError(
                f"Rule {self.id!r} must define at least one of "
                "since_server_version or effective_date"
            )
        return self


def _load_yaml_rule(filename: str) -> dict[str, Any]:
    """Load and parse a YAML rule file bundled inside ibkr_audit.rules."""
    resource = files("ibkr_audit.rules").joinpath(filename)
    content = resource.read_text(encoding="utf-8")
    loaded = yaml.safe_load(content)
    if not isinstance(loaded, dict):
        raise ValueError(f"Rule file {filename} must contain a top-level mapping")
    return loaded


def load_server_versions() -> dict[str, Any]:
    """Load TWS/IBGW server version and gateway mapping rules."""
    return _load_yaml_rule("server_versions.yaml")


def load_tif_matrix() -> dict[str, Any]:
    """Load 23x5 US equity and Globex futures TIF/session rules."""
    return _load_yaml_rule("tif_matrix.yaml")


def load_ibkr_errors() -> dict[str, Any]:
    """Load known IBKR TWS API error and warning code definitions."""
    return _load_yaml_rule("ibkr_errors.yaml")


def load_python_rules() -> dict[str, Any]:
    """Load static dependency and Python AST rule definitions."""
    return _load_yaml_rule("python_rules.yaml")


def load_ops_rules() -> dict[str, Any]:
    """Load 23x5 calendar, Docker Compose, and operational rule definitions."""
    return _load_yaml_rule("ops_rules.yaml")


def load_all_rules() -> dict[str, RuleDefinition]:
    """Load and validate every rule across all YAML rule tables with uniqueness check."""
    raw_items: list[Any] = []
    raw_items.extend(load_python_rules().get("rules", []))
    raw_items.extend(load_tif_matrix().get("deprecated_parameters", []))
    raw_items.extend(load_ops_rules().get("rules", []))

    validated: dict[str, RuleDefinition] = {}
    for raw in raw_items:
        rule = RuleDefinition.model_validate(raw)
        if rule.id in validated:
            raise ValueError(f"Duplicate rule ID found across rule tables: {rule.id!r}")
        validated[rule.id] = rule
    return validated


def get_rule_index() -> dict[str, dict[str, Any]]:
    """Build a dict mapping rule ID to validated metadata across all YAML rule tables."""
    return {rule_id: rule.model_dump() for rule_id, rule in load_all_rules().items()}


def build_check_from_rule(
    rule_id: str,
    evidence: list[EvidenceItem],
    rule_index: dict[str, dict[str, Any]] | None = None,
    *,
    severity: Severity | None = None,
    title: str | None = None,
    impact: str | None = None,
    fix_hint: str | None = None,
) -> CheckResult:
    """Construct a CheckResult populated from validated YAML rule metadata."""
    if rule_index is not None:
        raw_rule = rule_index[rule_id]
        rule = raw_rule if isinstance(raw_rule, RuleDefinition) else RuleDefinition(**raw_rule)
    else:
        rule = load_all_rules()[rule_id]

    return CheckResult(
        id=rule.id,
        category=rule.category,
        severity=severity if severity is not None else rule.severity,
        since_server_version=rule.since_server_version,
        effective_date=rule.effective_date,
        title=title if title is not None else rule.title,
        evidence=evidence,
        impact=impact if impact is not None else rule.impact,
        fix_hint=fix_hint if fix_hint is not None else rule.fix_hint,
    )


def get_architecture_work_rule_ids() -> frozenset[str]:
    """Return rule IDs flagged in YAML metadata as requiring architectural work."""
    return frozenset(
        rule_id for rule_id, rule in load_all_rules().items() if rule.architecture_work
    )
