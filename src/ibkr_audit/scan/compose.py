"""Docker Compose, Dockerfile, .env, and IBC config scanner (D3)."""

from __future__ import annotations

import ast
import configparser
import re
from datetime import datetime
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import yaml

from ibkr_audit.models import CheckResult, EvidenceItem, Severity
from ibkr_audit.rules import build_check_from_rule, load_all_rules

_NY_TZ = ZoneInfo("America/New_York")
_GATEWAY_IMAGE_RE = re.compile(r"(?:ib[-_]?gateway|ibgateway|tws)", re.IGNORECASE)
_IBC_IMAGE_RE = re.compile(r"(?:ibcalpha/ibc|ibc[-_]?alpha|gnzsnz/ib[-_]?gateway)", re.IGNORECASE)
_SEMVER_TAG_RE = re.compile(r"^v?(\d+)\.(\d+)(?:\.\d+)*(?:[-+].*)?$", re.IGNORECASE)
_TIME_12_OR_24_RE = re.compile(r"^\s*(\d{1,2}):(\d{2})(?:\s*(AM|PM))?\s*$", re.IGNORECASE)
_ORDER_CALLS = frozenset(
    {
        "placeOrder",
        "placeOrderAsync",
        "LimitOrder",
        "MarketOrder",
        "StopOrder",
        "StopLimitOrder",
        "bracketOrder",
    }
)


def _relative_display_path(root: Path, file_path: Path) -> str:
    """Return POSIX path relative to root when possible."""
    try:
        return file_path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return file_path.as_posix()


def _find_line(lines: list[str], needles: tuple[str, ...]) -> tuple[int | None, str]:
    """Find first 1-based line containing any needle."""
    low_needles = tuple(n.lower() for n in needles if n)
    for idx, raw in enumerate(lines, start=1):
        low = raw.lower()
        if any(needle in low for needle in low_needles):
            return idx, raw.strip()
    return None, ""


def _parse_env_mapping(env_node: Any) -> dict[str, str]:
    """Normalize Docker Compose environment dict or list into key->value strings."""
    result: dict[str, str] = {}
    if isinstance(env_node, dict):
        for k, v in env_node.items():
            if isinstance(k, str):
                result[k.strip()] = "" if v is None else str(v).strip()
    elif isinstance(env_node, list):
        for item in env_node:
            if isinstance(item, str) and "=" in item:
                key, val = item.split("=", 1)
                result[key.strip()] = val.strip()
    return result


def _repo_places_orders(files: list[Path]) -> bool:
    """Return True if any Python file in files invokes IBKR order placement helpers."""
    for file_path in files:
        if file_path.suffix.lower() not in {".py", ".pyi"}:
            continue
        try:
            source = file_path.read_text(encoding="utf-8")
            tree = ast.parse(source)
        except (OSError, UnicodeDecodeError, SyntaxError):
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                name = (
                    node.func.id
                    if isinstance(node.func, ast.Name)
                    else node.func.attr
                    if isinstance(node.func, ast.Attribute)
                    else None
                )
                if name in _ORDER_CALLS:
                    return True
    return False


def _parse_restart_minutes(raw: str) -> int | None:
    """Parse HH:MM or HH:MM AM/PM into minutes since midnight (0..1439)."""
    match = _TIME_12_OR_24_RE.match(raw)
    if not match:
        return None
    hour = int(match.group(1))
    minute = int(match.group(2))
    ampm = match.group(3)
    if ampm:
        upper = ampm.upper()
        if hour < 1 or hour > 12 or minute > 59:
            return None
        hour = (0 if hour == 12 else hour) if upper == "AM" else (12 if hour == 12 else hour + 12)
    elif hour > 23 or minute > 59:
        return None
    return hour * 60 + minute


def _convert_minutes_to_et(minutes: int, tz_name: str) -> int | None:
    """Convert local clock minutes in tz_name on winter reference date to ET minutes."""
    try:
        src_tz = ZoneInfo(tz_name)
    except ZoneInfoNotFoundError:
        return None
    ref = datetime(2026, 12, 7, minutes // 60, minutes % 60, tzinfo=src_tz)
    et_dt = ref.astimezone(_NY_TZ)
    return et_dt.hour * 60 + et_dt.minute


def _is_active_us_equity_minute(minute_et: int) -> bool:
    """Return True if minute_et falls outside the 20:00..21:00 ET main exchange pause."""
    return minute_et < 20 * 60 or minute_et >= 21 * 60


def _is_et_timezone(tz_value: str) -> bool:
    """Return True if tz_value explicitly anchors US Eastern time."""
    return tz_value.strip() in {"America/New_York", "US/Eastern", "EST5EDT"}


def _evaluate_restart_env(
    env: dict[str, str],
    rel_file: str,
    lines: list[str],
    rule_index: dict[str, Any],
) -> list[CheckResult]:
    """Inspect AUTO_RESTART_TIME / TWS_COLD_RESTART and container TZ settings."""
    findings: list[CheckResult] = []
    restart_keys = [k for k in ("AUTO_RESTART_TIME", "TWS_COLD_RESTART") if env.get(k)]
    if not restart_keys:
        return findings

    tz_val = env.get("TZ", "").strip()
    effective_tz = tz_val if tz_val else "UTC"

    if not _is_et_timezone(tz_val):
        key = restart_keys[0]
        line_no, snippet = _find_line(lines, (key,))
        fix = (
            "Set TZ=America/New_York in the container environment (Docker TZ= works inside "
            "containers, unlike crontab) and align AUTO_RESTART_TIME / TWS_COLD_RESTART "
            "to the 20:05-20:55 ET equity pause (or 17:05-17:55 ET for CME futures)."
        )
        findings.append(
            build_check_from_rule(
                "V1051-OPS-001",
                [EvidenceItem(file=rel_file, line=line_no, snippet=snippet)],
                rule_index,
                fix_hint=fix,
            )
        )

    for key in restart_keys:
        raw_time = env[key]
        mins = _parse_restart_minutes(raw_time)
        if mins is None:
            continue
        et_mins = _convert_minutes_to_et(mins, effective_tz)
        if et_mins is not None and _is_active_us_equity_minute(et_mins):
            line_no, snippet = _find_line(lines, (key,))
            findings.append(
                build_check_from_rule(
                    "V1051-OPS-005",
                    [EvidenceItem(file=rel_file, line=line_no, snippet=snippet)],
                    rule_index,
                )
            )
            break
    return findings


def _evaluate_gateway_version_tag(
    raw_version: str,
    rel_file: str,
    line_no: int | None,
    snippet: str,
    rule_index: dict[str, Any],
) -> CheckResult | None:
    """Check whether an explicit or floating gateway version tag meets >=10.51."""
    match = _SEMVER_TAG_RE.match(raw_version.strip())
    if not match:
        return build_check_from_rule(
            "V1051-VER-004",
            [EvidenceItem(file=rel_file, line=line_no, snippet=snippet)],
            rule_index,
        )
    major = int(match.group(1))
    minor = int(match.group(2))
    if (major, minor) < (10, 51):
        return build_check_from_rule(
            "V1051-VER-001",
            [EvidenceItem(file=rel_file, line=line_no, snippet=snippet)],
            rule_index,
        )
    return None


def _split_image_tag(image: str) -> tuple[str, str | None]:
    """Split Docker image reference into repository and optional tag."""
    without_digest = image.split("@", 1)[0]
    last_slash = without_digest.rfind("/")
    last_colon = without_digest.rfind(":")
    if last_colon > last_slash:
        return without_digest[:last_colon], without_digest[last_colon + 1 :]
    return without_digest, None


def _is_ib_service(service: dict[str, Any]) -> bool:
    """Return True if a compose service looks like IB Gateway / TWS / IBC."""
    image = str(service.get("image", ""))
    if _GATEWAY_IMAGE_RE.search(image) or _IBC_IMAGE_RE.search(image):
        return True
    env = _parse_env_mapping(service.get("environment"))
    ib_keys = {"TWS_MAJOR_VRSN", "IBC_INI", "IBC_SCRIPTS", "AUTO_RESTART_TIME", "READ_ONLY_API"}
    return bool(ib_keys & set(env.keys())) or any(
        k.startswith(("IBC_", "IBCONTROLLER_")) for k in env
    )


def collect_ibkr_mounted_paths(root: Path, files: list[Path]) -> set[str]:
    """Collect relative file paths mounted into IB Gateway / IBC compose services."""
    mounted: set[str] = set()
    for file_path in files:
        name = file_path.name.lower()
        if not (
            (name.startswith("docker-compose") or name.startswith("compose"))
            and name.endswith((".yml", ".yaml"))
        ):
            continue
        try:
            loaded = yaml.safe_load(file_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, yaml.YAMLError):
            continue
        if not isinstance(loaded, dict):
            continue
        services = loaded.get("services")
        if not isinstance(services, dict):
            continue
        for svc in services.values():
            if not isinstance(svc, dict) or not _is_ib_service(svc):
                continue
            volumes = svc.get("volumes")
            if not isinstance(volumes, list):
                continue
            for vol in volumes:
                host_part: str | None = None
                if isinstance(vol, str) and ":" in vol:
                    host_part = vol.split(":", 1)[0].strip()
                elif isinstance(vol, dict) and isinstance(vol.get("source"), str):
                    host_part = vol["source"].strip()
                if host_part and host_part.startswith((".", "/")):
                    candidate = (file_path.parent / host_part).resolve()
                    try:
                        mounted.add(candidate.relative_to(root.resolve()).as_posix())
                    except ValueError:
                        continue
    return mounted


def _scan_compose_file(
    file_path: Path,
    rel_file: str,
    rule_index: dict[str, Any],
    repo_places_orders: bool,
) -> list[CheckResult]:
    """Scan a single docker-compose YAML file."""
    text = file_path.read_text(encoding="utf-8", errors="ignore")
    try:
        loaded = yaml.safe_load(text)
    except yaml.YAMLError:
        return []
    if not isinstance(loaded, dict):
        return []
    services = loaded.get("services")
    if not isinstance(services, dict):
        return []

    lines = text.splitlines()
    findings: list[CheckResult] = []
    for svc in services.values():
        if not isinstance(svc, dict):
            continue
        image = str(svc.get("image", ""))
        env = _parse_env_mapping(svc.get("environment"))
        cmd_text = f"{svc.get('entrypoint', '')} {svc.get('command', '')}"

        # 1. Gateway image tag & TWS_MAJOR_VRSN checks
        version_finding: CheckResult | None = None
        if image and _GATEWAY_IMAGE_RE.search(image):
            _, tag = _split_image_tag(image)
            line_no, snippet = _find_line(lines, (image,))
            version_finding = _evaluate_gateway_version_tag(
                tag or "latest", rel_file, line_no, snippet or image, rule_index
            )
        tws_major = env.get("TWS_MAJOR_VRSN", "").strip()
        if version_finding is None and tws_major and not tws_major.startswith("$"):
            line_no, snippet = _find_line(lines, ("TWS_MAJOR_VRSN",))
            version_finding = _evaluate_gateway_version_tag(
                tws_major, rel_file, line_no, snippet, rule_index
            )
        if version_finding is not None:
            findings.append(version_finding)

        # 2. IBC / gnzsnz ibcontroller migration detection
        ibc_env_keys = [
            k
            for k in env
            if k in {"IBC_INI", "IBC_SCRIPTS", "AUTO_RESTART_TIME", "TWS_COLD_RESTART"}
            or k.startswith(("IBC_", "IBCONTROLLER_"))
        ]
        cmd_lower = cmd_text.lower()
        if (
            _IBC_IMAGE_RE.search(image)
            or "ibcstart.sh" in cmd_lower
            or "ibcontroller" in cmd_lower
            or ibc_env_keys
        ):
            needle = (
                image
                if _IBC_IMAGE_RE.search(image)
                else (
                    ibc_env_keys[0]
                    if ibc_env_keys
                    else ("ibcstart.sh" if "ibcstart.sh" in cmd_lower else "ibcontroller")
                )
            )
            line_no, snippet = _find_line(lines, (needle,))
            findings.append(
                build_check_from_rule(
                    "V1051-OPS-003",
                    [EvidenceItem(file=rel_file, line=line_no, snippet=snippet)],
                    rule_index,
                )
            )

        # 3. Container restart time + TZ check
        findings.extend(_evaluate_restart_env(env, rel_file, lines, rule_index))

        # 4. READ_ONLY_API=yes static guard
        ro_val = env.get("READ_ONLY_API", "").strip().lower()
        if ro_val in {"yes", "true", "1"}:
            line_no, snippet = _find_line(lines, ("READ_ONLY_API",))
            ro_severity = Severity.RED if repo_places_orders else Severity.YELLOW
            findings.append(
                build_check_from_rule(
                    "V1051-OPS-006",
                    [EvidenceItem(file=rel_file, line=line_no, snippet=snippet)],
                    rule_index,
                    severity=ro_severity,
                )
            )
    return findings


def _scan_dockerfile(
    file_path: Path,
    rel_file: str,
    rule_index: dict[str, Any],
) -> list[CheckResult]:
    """Scan Dockerfile for legacy IB Gateway base images, TWS_MAJOR_VRSN, or IBC scripts."""
    text = file_path.read_text(encoding="utf-8", errors="ignore")
    lines = text.splitlines()
    findings: list[CheckResult] = []
    for idx, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        upper = stripped.upper()
        if upper.startswith("FROM "):
            image = stripped[5:].strip().split()[0]
            if _GATEWAY_IMAGE_RE.search(image):
                _, tag = _split_image_tag(image)
                res = _evaluate_gateway_version_tag(
                    tag or "latest", rel_file, idx, stripped, rule_index
                )
                if res is not None:
                    findings.append(res)
            if _IBC_IMAGE_RE.search(image):
                findings.append(
                    build_check_from_rule(
                        "V1051-OPS-003",
                        [EvidenceItem(file=rel_file, line=idx, snippet=stripped)],
                        rule_index,
                    )
                )
        elif "TWS_MAJOR_VRSN" in stripped:
            match = re.search(r"TWS_MAJOR_VRSN[=\s]+[\"']?([^\s\"']+)", stripped)
            if match and not match.group(1).strip().startswith("$"):
                res = _evaluate_gateway_version_tag(
                    match.group(1), rel_file, idx, stripped, rule_index
                )
                if res is not None:
                    findings.append(res)
        elif (
            "ibcstart.sh" in stripped or "IBC_INI" in stripped or "ibcontroller" in stripped.lower()
        ):
            findings.append(
                build_check_from_rule(
                    "V1051-OPS-003",
                    [EvidenceItem(file=rel_file, line=idx, snippet=stripped)],
                    rule_index,
                )
            )
    return findings


def _scan_env_or_ini_file(
    file_path: Path,
    rel_file: str,
    rule_index: dict[str, Any],
    repo_places_orders: bool,
) -> list[CheckResult]:
    """Scan .env.example/.env.sample or IBC config.ini for restart & ReadOnly settings."""
    text = file_path.read_text(encoding="utf-8", errors="ignore")
    lines = text.splitlines()
    env: dict[str, str] = {}
    name = file_path.name.lower()

    if name.endswith(".ini"):
        parser = configparser.ConfigParser()
        try:
            parser.read_string(text)
        except configparser.Error:
            return []
        for section in parser.sections():
            for key, val in parser.items(section):
                low_k = key.lower()
                if low_k in {"autorestarttime", "auto_restart_time"}:
                    env["AUTO_RESTART_TIME"] = val
                elif low_k in {"coldrestarttime", "tws_cold_restart"}:
                    env["TWS_COLD_RESTART"] = val
                elif low_k in {"readonlyapi", "read_only_api"}:
                    env["READ_ONLY_API"] = val
    else:
        for raw in lines:
            stripped = raw.split("#", 1)[0].strip()
            if "=" in stripped:
                k, v = stripped.split("=", 1)
                env[k.strip()] = v.strip().strip("\"'")

    findings = _evaluate_restart_env(env, rel_file, lines, rule_index)
    ro_val = env.get("READ_ONLY_API", "").strip().lower()
    if ro_val in {"yes", "true", "1"}:
        line_no, snippet = _find_line(lines, ("READ_ONLY_API", "ReadOnlyApi"))
        findings.append(
            build_check_from_rule(
                "V1051-OPS-006",
                [EvidenceItem(file=rel_file, line=line_no, snippet=snippet)],
                rule_index,
                severity=Severity.RED if repo_places_orders else Severity.YELLOW,
            )
        )
    return findings


def scan_compose(root: Path, files: list[Path]) -> list[CheckResult]:
    """Inspect Docker Compose, Dockerfiles, .env samples, and IBC config.ini files."""
    rule_index = {rid: rule.model_dump() for rid, rule in load_all_rules().items()}
    repo_orders = _repo_places_orders(files)
    findings: list[CheckResult] = []

    for file_path in files:
        name = file_path.name.lower()
        rel_file = _relative_display_path(root, file_path)
        try:
            if (name.startswith("docker-compose") or name.startswith("compose")) and name.endswith(
                (".yml", ".yaml")
            ):
                findings.extend(_scan_compose_file(file_path, rel_file, rule_index, repo_orders))
            elif name == "dockerfile" or name.startswith("dockerfile."):
                findings.extend(_scan_dockerfile(file_path, rel_file, rule_index))
            elif name in {
                ".env.example",
                ".env.sample",
                "config.ini",
                "ibc.ini",
                "ibcontroller.ini",
            }:
                findings.extend(_scan_env_or_ini_file(file_path, rel_file, rule_index, repo_orders))
        except OSError:
            continue
    return findings
