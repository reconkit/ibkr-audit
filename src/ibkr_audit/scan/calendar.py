"""Canonical America/New_York calendar helpers and 23x5 semantic/scheduler audits (D3)."""

from __future__ import annotations

import ast
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from ibkr_audit.models import CheckResult, EvidenceItem
from ibkr_audit.rules import build_check_from_rule, load_all_rules

NY_TZ = ZoneInfo("America/New_York")

_IBKR_MODULES = frozenset({"ib_async", "ib_insync", "ibapi"})
_EXTENDED_KEYWORDS_RE = re.compile(
    r"(?:pre[-_]?market|after[-_]?hours|overnight|outside\s*rth|early\s*session)",
    re.IGNORECASE,
)
_CRON_LINE_RE = re.compile(r"^\s*(\d+|\*)\s+(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(.+)$")
_CRON_IB_TARGET_RE = re.compile(r"(?:ib[-_]?gateway|ibgateway|ibgw|tws|ibc|restart)", re.IGNORECASE)
_SYSTEMD_ONCALENDAR_RE = re.compile(r"^\s*OnCalendar\s*=\s*(.+)$", re.IGNORECASE)
_SYSTEMD_TIME_RE = re.compile(r"(\d{1,2}):(\d{2})(?::\d{2})?")
_KNOWN_TZ_SUFFIX_RE = re.compile(
    r"(?:\b(?:UTC|GMT|Z)\b|[A-Za-z]+/[A-Za-z_]+(?:/[A-Za-z_]+)?|[+-]\d{2}:?\d{2})\s*$"
)


def to_ny_time(dt: datetime) -> datetime:
    """Convert a datetime to America/New_York; naive datetimes are treated as UTC."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC).astimezone(NY_TZ)
    return dt.astimezone(NY_TZ)


def _relative_display_path(root: Path, file_path: Path) -> str:
    """Return POSIX path relative to root when possible."""
    try:
        return file_path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return file_path.as_posix()


def _line_snippet(lines: list[str], lineno: int) -> str:
    if 1 <= lineno <= len(lines):
        return lines[lineno - 1].strip()
    return ""


def _is_active_us_equity_hour_et(hour_et: int, minute_et: int) -> bool:
    """Return True if ET clock time is outside 20:00..21:00 ET main-exchange pause."""
    total = hour_et * 60 + minute_et
    return total < 20 * 60 or total >= 21 * 60


def _convert_hour_min_to_et(hour: int, minute: int, tz_name: str) -> tuple[int, int] | None:
    try:
        src_tz = ZoneInfo(tz_name)
    except ZoneInfoNotFoundError:
        return None
    et_dt = datetime(2026, 12, 7, hour, minute, tzinfo=src_tz).astimezone(NY_TZ)
    return et_dt.hour, et_dt.minute


def _is_et_tz_name(name: str) -> bool:
    return name.strip() in {"America/New_York", "US/Eastern", "EST5EDT"}


def _has_ibkr_import(tree: ast.Module) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            if any(alias.name.split(".", 1)[0] in _IBKR_MODULES for alias in node.names):
                return True
        elif isinstance(node, ast.ImportFrom):
            mod = (node.module or "").split(".", 1)[0]
            if mod in _IBKR_MODULES:
                return True
    return False


def _scan_python_calendar_semantics(
    rel_file: str,
    source: str,
    rule_index: dict[str, Any],
) -> list[CheckResult]:
    """Scan an IBKR Python file for naive datetimes, fixed offsets, TIF-006, RISK-001, OPS-002."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []
    if not _has_ibkr_import(tree):
        return []

    lines = source.splitlines()
    findings: list[CheckResult] = []
    seen: set[tuple[str, int, int | None]] = set()
    has_extended_hint = bool(_EXTENDED_KEYWORDS_RE.search(source))
    has_multi_account_signal = False
    fixed_client_id_locs: list[tuple[int, int]] = []

    def emit(
        rule_id: str,
        lineno: int,
        col: int | None = None,
        *,
        fix_hint: str | None = None,
    ) -> None:
        key = (rule_id, lineno, col)
        if key in seen:
            return
        seen.add(key)
        ev = EvidenceItem(
            file=rel_file,
            line=lineno,
            column=col,
            snippet=_line_snippet(lines, lineno),
        )
        findings.append(build_check_from_rule(rule_id, [ev], rule_index, fix_hint=fix_hint))

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name):
                    low_name = tgt.id.lower()
                    if (
                        "account" in low_name
                        and isinstance(node.value, (ast.List, ast.Tuple, ast.Set))
                        and len(node.value.elts) >= 2
                    ):
                        has_multi_account_signal = True
                    if ("daily" in low_name or "drawdown" in low_name) and "reset" in low_name:
                        emit("V1051-RISK-001", node.lineno, node.col_offset + 1)

        elif isinstance(node, ast.Compare):
            # Heuristic: `.hour == 0` for local midnight reset
            if (
                isinstance(node.left, ast.Attribute)
                and node.left.attr == "hour"
                and any(
                    isinstance(comp, ast.Constant) and comp.value == 0 for comp in node.comparators
                )
            ):
                emit("V1051-RISK-001", node.lineno, node.col_offset + 1)

        elif isinstance(node, ast.Call):
            func_attr = (
                node.func.attr
                if isinstance(node.func, ast.Attribute)
                else node.func.id
                if isinstance(node.func, ast.Name)
                else None
            )

            # 1. Naive datetime.now() / date.today() / datetime.utcnow()
            if func_attr == "now" and isinstance(node.func, ast.Attribute):
                recv_name = node.func.value.id if isinstance(node.func.value, ast.Name) else ""
                if recv_name == "datetime" and not node.args and not node.keywords:
                    emit("V1051-DAY-001", node.lineno, node.col_offset + 1)
            elif func_attr in {"today", "utcnow"} and isinstance(node.func, ast.Attribute):
                recv_name = node.func.value.id if isinstance(node.func.value, ast.Name) else ""
                if recv_name in {"datetime", "date"}:
                    emit("V1051-DAY-001", node.lineno, node.col_offset + 1)

            # 2. Fixed UTC-5 / UTC-4 timedelta offset
            elif func_attr == "timedelta":
                for kw in node.keywords:
                    if (
                        kw.arg == "hours"
                        and isinstance(kw.value, ast.UnaryOp)
                        and isinstance(kw.value.op, ast.USub)
                        and isinstance(kw.value.operand, ast.Constant)
                        and kw.value.operand.value in {4, 5}
                    ):
                        emit("V1051-DAY-002", node.lineno, node.col_offset + 1)

            # 3. TIF=DAY with outsideRth=False alongside extended-hours logic
            elif func_attr in {"Order", "LimitOrder", "MarketOrder", "StopOrder"}:
                kw_map = {kw.arg: kw.value for kw in node.keywords if kw.arg}
                tif_val = kw_map.get("tif")
                out_rth = kw_map.get("outsideRth") or kw_map.get("outsideRTH")
                if (
                    has_extended_hint
                    and isinstance(tif_val, ast.Constant)
                    and isinstance(tif_val.value, str)
                    and tif_val.value.upper() == "DAY"
                    and isinstance(out_rth, ast.Constant)
                    and out_rth.value is False
                ):
                    emit("V1051-TIF-006", node.lineno, node.col_offset + 1)

            # 4. Multi-account clientId tracking
            elif func_attr in {"managedAccounts", "managedAccountsAsync"}:
                has_multi_account_signal = True
            elif func_attr in {"connect", "connectAsync"}:
                for kw in node.keywords:
                    if (
                        kw.arg == "clientId"
                        and isinstance(kw.value, ast.Constant)
                        and isinstance(kw.value.value, int)
                    ):
                        fixed_client_id_locs.append((node.lineno, node.col_offset + 1))

            # 5. APScheduler timezone check
            elif func_attr in {"CronTrigger", "add_job"}:
                tz_kw = next((kw.value for kw in node.keywords if kw.arg == "timezone"), None)
                if tz_kw is None:
                    emit(
                        "V1051-OPS-001",
                        node.lineno,
                        node.col_offset + 1,
                        fix_hint=(
                            "Pass timezone=ZoneInfo('America/New_York') explicitly to "
                            "APScheduler CronTrigger / add_job."
                        ),
                    )

    if has_multi_account_signal:
        for lineno, col in fixed_client_id_locs:
            emit("V1051-OPS-002", lineno, col)

    return findings


def _scan_crontab_file(
    rel_file: str,
    text: str,
    rule_index: dict[str, Any],
) -> list[CheckResult]:
    """Scan crontab / *.cron files; TZ= does NOT change cron schedule."""
    lines = text.splitlines()
    findings: list[CheckResult] = []
    cron_tz: str | None = None
    has_plain_tz = False

    for idx, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("CRON_TZ="):
            cron_tz = stripped.split("=", 1)[1].strip().strip("\"'")
            continue
        if stripped.startswith("TZ="):
            has_plain_tz = True
            continue

        match = _CRON_LINE_RE.match(stripped)
        if not match:
            continue
        minute_tok, hour_tok, _, _, _, cmd = match.groups()
        if not _CRON_IB_TARGET_RE.search(cmd):
            continue

        if not (cron_tz and _is_et_tz_name(cron_tz)):
            prefix = (
                "TZ= in crontab only sets the child process environment and does not change "
                "cron schedule; "
                if has_plain_tz
                else ""
            )
            fix = (
                f"{prefix}migrate the restart job to a systemd timer using "
                "'OnCalendar=Mon..Fri 20:05:00 America/New_York', or set "
                "CRON_TZ=America/New_York if your daemon supports it (Vixie/cronie/Debian; "
                "not supported by busybox cron or systemd-cron)."
            )
            findings.append(
                build_check_from_rule(
                    "V1051-OPS-001",
                    [EvidenceItem(file=rel_file, line=idx, snippet=stripped)],
                    rule_index,
                    fix_hint=fix,
                )
            )

        if hour_tok.isdigit():
            minute_int = int(minute_tok) if minute_tok.isdigit() else 0
            if cron_tz:
                converted = _convert_hour_min_to_et(int(hour_tok), minute_int, cron_tz)
                is_active = converted is not None and _is_active_us_equity_hour_et(*converted)
            else:
                # Host timezone is unknown; flag OPS-005 only if literal clock time is active in ET.
                is_active = _is_active_us_equity_hour_et(int(hour_tok), minute_int)
            if is_active:
                findings.append(
                    build_check_from_rule(
                        "V1051-OPS-005",
                        [EvidenceItem(file=rel_file, line=idx, snippet=stripped)],
                        rule_index,
                    )
                )
    return findings


def _scan_systemd_timer(
    rel_file: str,
    text: str,
    rule_index: dict[str, Any],
) -> list[CheckResult]:
    """Scan systemd .timer units; timezone MUST be inline at the end of OnCalendar=."""
    lines = text.splitlines()
    findings: list[CheckResult] = []
    in_timer_section = False

    for idx, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith(("#", ";")):
            continue
        if stripped.startswith("["):
            in_timer_section = stripped.lower() == "[timer]"
            continue
        if not in_timer_section:
            continue

        match = _SYSTEMD_ONCALENDAR_RE.match(stripped)
        if not match:
            continue
        expr = match.group(1).strip()
        tz_match = _KNOWN_TZ_SUFFIX_RE.search(expr)
        tz_token = tz_match.group(0).strip() if tz_match else None

        if tz_token is None or not _is_et_tz_name(tz_token):
            fix = (
                "Append the timezone inline at the end of OnCalendar= (e.g. "
                "'OnCalendar=Mon..Fri 20:05:00 America/New_York'); systemd [Timer] "
                "has no standalone timezone directive."
            )
            findings.append(
                build_check_from_rule(
                    "V1051-OPS-001",
                    [EvidenceItem(file=rel_file, line=idx, snippet=stripped)],
                    rule_index,
                    fix_hint=fix,
                )
            )

        time_match = _SYSTEMD_TIME_RE.search(expr)
        if time_match:
            hour = int(time_match.group(1))
            minute = int(time_match.group(2))
            if tz_token:
                converted = _convert_hour_min_to_et(hour, minute, tz_token)
                is_active = converted is not None and _is_active_us_equity_hour_et(*converted)
            else:
                is_active = _is_active_us_equity_hour_et(hour, minute)
            if is_active:
                findings.append(
                    build_check_from_rule(
                        "V1051-OPS-005",
                        [EvidenceItem(file=rel_file, line=idx, snippet=stripped)],
                        rule_index,
                    )
                )
    return findings


def scan_calendar(root: Path, files: list[Path]) -> list[CheckResult]:
    """Evaluate TIF matrix, trade-date rollover, and dialect-aware scheduler heuristics."""
    rule_index = {rid: rule.model_dump() for rid, rule in load_all_rules().items()}
    findings: list[CheckResult] = []

    for file_path in files:
        name = file_path.name.lower()
        rel_file = _relative_display_path(root, file_path)
        try:
            if file_path.suffix.lower() in {".py", ".pyi"}:
                source = file_path.read_text(encoding="utf-8")
                findings.extend(_scan_python_calendar_semantics(rel_file, source, rule_index))
            elif name == "crontab" or name.endswith(".cron"):
                text = file_path.read_text(encoding="utf-8", errors="ignore")
                findings.extend(_scan_crontab_file(rel_file, text, rule_index))
            elif name.endswith(".timer"):
                text = file_path.read_text(encoding="utf-8", errors="ignore")
                findings.extend(_scan_systemd_timer(rel_file, text, rule_index))
        except (OSError, UnicodeDecodeError):
            continue
    return findings
