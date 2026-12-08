"""Markdown report renderer for Report v1."""

from __future__ import annotations

from ibkr_audit.models import (
    MARKET_DATA_LINES_NOTE,
    AuditReport,
    CheckResult,
    Severity,
    check_sort_key,
)
from ibkr_audit.rules import get_architecture_work_rule_ids


def _render_check_block(check: CheckResult) -> list[str]:
    """Render a single CheckResult item into Markdown bullet lines."""
    lines = [
        f"### [{check.severity.value}] {check.id}: {check.title}",
        "",
        f"- **Category**: `{check.category}`",
    ]
    if check.since_server_version is not None:
        lines.append(f"- **Since serverVersion**: `{check.since_server_version}`")
    if check.effective_date is not None:
        lines.append(f"- **Effective Date**: `{check.effective_date}`")
    lines.append(f"- **Impact**: {check.impact}")
    lines.append(f"- **Fix Hint**: {check.fix_hint}")
    if check.evidence:
        lines.append("- **Evidence**:")
        for ev in check.evidence:
            if ev.line is not None and ev.column is not None:
                loc = f"{ev.file}:{ev.line}:{ev.column}"
            elif ev.line is not None:
                loc = f"{ev.file}:{ev.line}"
            else:
                loc = ev.file
            snippet = f" — `{ev.snippet}`" if ev.snippet else ""
            lines.append(f"  - `{loc}`{snippet}")
    lines.append("")
    return lines


def render_markdown(report: AuditReport) -> str:
    """Render an AuditReport into a clean offline-readable Markdown report."""
    red = report.summary.get(Severity.RED, 0)
    yellow = report.summary.get(Severity.YELLOW, 0)
    green = report.summary.get(Severity.GREEN, 0)

    lines: list[str] = [
        "# IBKR 10.51+ API Audit Report",
        "",
        "| Field | Value |",
        "|---|---|",
        f"| Schema Version | `{report.schema_version}` |",
        f"| Tool Version | `{report.tool_version}` |",
        f"| Rules Version | `{report.rules_version}` |",
        f"| Generated At | `{report.generated_at.isoformat()}` |",
        f"| Display Timezone | `{report.display_timezone}` |",
        f"| Verdict | **{report.verdict.value}** |",
        f"| Summary | RED={red}, YELLOW={yellow}, GREEN={green} |",
    ]

    if report.target is not None:
        langs = ", ".join(report.target.languages) if report.target.languages else "none"
        lines.append(f"| Target Path | `{report.target.path}` |")
        lines.append(f"| Files Scanned | `{report.target.files_scanned}` ({langs}) |")

    lines.extend(["", "## Findings", ""])

    if not report.checks:
        lines.append("No blocking issues or heuristic warnings detected (`VERDICT: GREEN`).")
        lines.append("")
    else:
        for item in sorted(report.checks, key=check_sort_key):
            lines.extend(_render_check_block(item))

    if report.live is not None:
        lines.extend(["## Live Paper Probe", ""])
        lines.append(f"- **Connected**: `{report.live.connected}`")
        if report.live.server_version is not None:
            lines.append(f"- **Server Version**: `{report.live.server_version}`")
        if report.live.inferred_gateway_version is not None:
            lines.append(
                f"- **Inferred Gateway Version**: `{report.live.inferred_gateway_version}`"
            )
        if report.live.client_lib is not None:
            lines.append(f"- **Client Library**: `{report.live.client_lib}`")
        if report.live.version_aligned is not None:
            lines.append(f"- **Version Aligned**: `{report.live.version_aligned}`")
        if report.live.accounts_verified_paper is not None:
            lines.append(f"- **Accounts Verified Paper**: `{report.live.accounts_verified_paper}`")
        if report.live.read_only is not None:
            lines.append(f"- **Read-Only Mode**: `{report.live.read_only}`")
        if report.live.error:
            lines.append(f"- **Note / Error**: {report.live.error}")
        mdl_note = (
            report.live.market_data_lines.note
            if report.live.market_data_lines is not None
            else MARKET_DATA_LINES_NOTE
        )
        lines.append(f"- **Market Data Lines**: {mdl_note}")
        lines.append("")

    arch_ids = get_architecture_work_rule_ids()
    needs_arch_help = any(c.id in arch_ids or c.severity == Severity.RED for c in report.checks)
    if needs_arch_help:
        lines.extend(
            [
                "## Next Steps",
                "",
                "- **Line-level parameter updates** (e.g. replacing `Overnight` TIF or deprecated "
                "flags) can be updated directly per the fix hints above.",
                "- **Architectural changes** (`Decimal | None` propagation, 23x5 trade-date "
                "rollover, or disconnect reconciliation state machines) require coordinated "
                "state-machine and regression validation.",
                "- For findings that need a decision about your own system (ledger schema, "
                "order IDs, restart semantics), open an issue with this report attached: "
                "https://github.com/reconkit/ibkr-audit/issues/new/choose",
                "",
            ]
        )

    return "\n".join(lines)
