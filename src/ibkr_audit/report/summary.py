"""Three-line terminal summary renderer for Report v1."""

from __future__ import annotations

from ibkr_audit.models import AuditReport, Severity


def _format_connectivity_line(report: AuditReport) -> str:
    """Format line 1: connectivity and version alignment status."""
    if report.live is None:
        return "Connectivity: Not probed (static scan only; run 'ibkr-audit probe')"
    if not report.live.connected:
        reason = report.live.error or "connection failed"
        return f"Connectivity: NOT CONNECTED ({reason})"
    gw = report.live.inferred_gateway_version or "unknown"
    sv = report.live.server_version if report.live.server_version is not None else "unknown"
    aligned = "aligned" if report.live.version_aligned else "mismatch"
    return f"Connectivity: CONNECTED (serverVersion={sv}, inferred_gw={gw}, {aligned})"


def _format_risk_line(report: AuditReport) -> str:
    """Format line 2: overall verdict and severity counts."""
    red = report.summary.get(Severity.RED, 0)
    yellow = report.summary.get(Severity.YELLOW, 0)
    green = report.summary.get(Severity.GREEN, 0)
    return (
        f"Order & Runtime Risk: VERDICT={report.verdict.value} "
        f"(RED={red}, YELLOW={yellow}, GREEN={green})"
    )


def _format_deprecated_line(report: AuditReport) -> str:
    """Format line 3: deprecated parameter / breaking change highlights."""
    flagged = [c for c in report.checks if c.severity in (Severity.RED, Severity.YELLOW)]
    if not flagged:
        scanned = report.target.files_scanned if report.target is not None else 0
        return f"Deprecated Params & Rules: None detected (scanned {scanned} files)"
    first = flagged[0]
    return (
        f"Deprecated Params & Rules: {len(flagged)} issue(s) flagged — "
        f"first: [{first.id}] {first.title}"
    )


def render_three_line_summary(report: AuditReport) -> str:
    """Render exactly 3 lines summarizing connectivity, risk verdict, and deprecated rules."""
    lines = [
        _format_connectivity_line(report),
        _format_risk_line(report),
        _format_deprecated_line(report),
    ]
    return "\n".join(lines)
