"""Click CLI entrypoint for ibkr-audit."""

from __future__ import annotations

from pathlib import Path

import click

from ibkr_audit import __version__
from ibkr_audit.live import run_probe
from ibkr_audit.models import AuditReport, Severity, validate_timezone
from ibkr_audit.report import render_markdown, render_three_line_summary
from ibkr_audit.scan import run_scan

_FORMAT_CHOICES = click.Choice(["summary", "md", "json"], case_sensitive=False)


def _validate_tz_option(
    ctx: click.Context,
    param: click.Parameter,
    value: str,
) -> str:
    """Click callback validating IANA timezone strings."""
    del ctx, param
    try:
        validate_timezone(value)
    except ValueError as exc:
        raise click.BadParameter(str(exc)) from exc
    return value


def _validate_client_id_option(
    ctx: click.Context,
    param: click.Parameter,
    value: int,
) -> int:
    """Click callback ensuring clientId >= 1 (0 binds manual TWS orders)."""
    del ctx, param
    if value <= 0:
        raise click.BadParameter(
            "clientId must be >= 1 (recommended 90-99; clientId=0 binds manual TWS orders)."
        )
    return value


def _validate_positive_int_option(
    ctx: click.Context,
    param: click.Parameter,
    value: int,
) -> int:
    """Click callback ensuring positive integer identifiers such as --probe-conid."""
    del ctx, param
    if value <= 0:
        raise click.BadParameter("Value must be a positive integer.")
    return value


def _resolve_output_format(fmt: str | None, output: Path | None) -> str:
    """Resolve output format from explicit flag or output file suffix."""
    if fmt is not None:
        return fmt.lower()
    if output is not None:
        suffix = output.suffix.lower()
        if suffix == ".json":
            return "json"
        if suffix in {".md", ".markdown"}:
            return "md"
    return "summary"


def _render_report_text(report: AuditReport, fmt: str) -> str:
    """Serialize an AuditReport according to the chosen output format."""
    if fmt == "json":
        return report.model_dump_json(indent=2)
    if fmt == "md":
        return render_markdown(report)
    return render_three_line_summary(report)


def _emit_report(report: AuditReport, fmt: str, output: Path | None) -> None:
    """Write report to file if requested, otherwise print cleanly to stdout."""
    rendered = _render_report_text(report, fmt)
    if output is not None:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered + "\n", encoding="utf-8")
        click.echo(render_three_line_summary(report))
        click.echo(f"Report written to {output}")
        return
    click.echo(rendered)


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(version=__version__, prog_name="ibkr-audit")
def main() -> None:
    """Offline static scanner and read-only paper probe for IBKR 10.51+ / ib_async 3.0."""


@main.command()
@click.argument(
    "path",
    default=".",
    type=click.Path(exists=True, file_okay=True, dir_okay=True, path_type=Path),
)
@click.option(
    "--format",
    "fmt",
    type=_FORMAT_CHOICES,
    default=None,
    help="Output format: summary (default), md, or json.",
)
@click.option(
    "-o",
    "--output",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    help="Optional path to write the rendered report.",
)
@click.option(
    "--tz",
    "display_timezone",
    default="America/New_York",
    show_default=True,
    callback=_validate_tz_option,
    help="Display timezone (IANA name). Core 23x5 logic always uses America/New_York.",
)
@click.option(
    "--fail-on-red",
    is_flag=True,
    default=False,
    help="Exit with code 1 if the overall verdict is RED.",
)
def scan(
    path: Path,
    fmt: str | None,
    output: Path | None,
    display_timezone: str,
    fail_on_red: bool,
) -> None:
    """Run offline static audit checks against a local directory or file."""
    resolved_fmt = _resolve_output_format(fmt, output)
    try:
        report = run_scan(path, display_timezone=display_timezone)
        _emit_report(report, resolved_fmt, output)
    except (OSError, ValueError, RuntimeError) as exc:
        click.echo(f"Error: {exc}", err=True)
        raise click.exceptions.Exit(2) from exc
    if fail_on_red and report.verdict == Severity.RED:
        raise click.exceptions.Exit(1)


@main.command()
@click.option("--host", default="127.0.0.1", show_default=True, help="TWS/IBGW host.")
@click.option(
    "--port",
    default=4002,
    show_default=True,
    type=int,
    help=(
        "Gateway port (4002 IB Gateway paper, 7497 TWS paper). "
        "Note: port alone never proves paper vs live; DU*/DF* account prefix is always verified."
    ),
)
@click.option(
    "--client-id",
    default=99,
    show_default=True,
    type=int,
    callback=_validate_client_id_option,
    help="API clientId (>= 1; recommended 90-99; clientId=0 is forbidden).",
)
@click.option(
    "--check-orders",
    is_flag=True,
    default=False,
    help="Enable zero-fill whatIfOrder Read-Only check (paper accounts DU*/DF* only).",
)
@click.option(
    "--probe-conid",
    default=265598,
    show_default=True,
    type=int,
    callback=_validate_positive_int_option,
    help="Contract conId for whatIfOrder Read-Only check (default 265598 = AAPL/SMART/USD).",
)
@click.option(
    "--timeout",
    default=4.0,
    show_default=True,
    type=float,
    help="TCP and API connection timeout in seconds.",
)
@click.option(
    "--format",
    "fmt",
    type=_FORMAT_CHOICES,
    default=None,
    help="Output format: summary (default), md, or json.",
)
@click.option(
    "-o",
    "--output",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    help="Optional path to write the rendered report.",
)
@click.option(
    "--tz",
    "display_timezone",
    default="America/New_York",
    show_default=True,
    callback=_validate_tz_option,
    help="Display timezone (IANA name).",
)
@click.option(
    "--fail-on-red",
    is_flag=True,
    default=False,
    help="Exit with code 1 if the overall verdict is RED.",
)
def probe(
    host: str,
    port: int,
    client_id: int,
    check_orders: bool,
    probe_conid: int,
    timeout: float,
    fmt: str | None,
    output: Path | None,
    display_timezone: str,
    fail_on_red: bool,
) -> None:
    """Run zero-dependency socket handshake and read-only paper gateway probe."""
    resolved_fmt = _resolve_output_format(fmt, output)
    try:
        report = run_probe(
            host=host,
            port=port,
            client_id=client_id,
            check_orders=check_orders,
            probe_conid=probe_conid,
            timeout=timeout,
            display_timezone=display_timezone,
        )
        _emit_report(report, resolved_fmt, output)
    except (OSError, ValueError, RuntimeError) as exc:
        click.echo(f"Error: {exc}", err=True)
        raise click.exceptions.Exit(2) from exc
    if fail_on_red and report.verdict == Severity.RED:
        raise click.exceptions.Exit(1)


if __name__ == "__main__":  # pragma: no cover
    main()
