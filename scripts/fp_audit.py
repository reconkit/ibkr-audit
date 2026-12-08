"""Pure static-scan raw collector for offline QA and false-positive auditing.

This script collects raw scan hits and repository LOC only—it performs NO TP/FP
judgement and contains NO false-positive allowlists.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import tempfile
from pathlib import Path
from typing import Any

import yaml

from ibkr_audit import RULES_VERSION, SCHEMA_VERSION, __version__
from ibkr_audit.models import Severity
from ibkr_audit.scan import run_scan

_IGNORED_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "__pycache__",
        "node_modules",
        "dist",
        "build",
    }
)
_TEXT_LOC_SUFFIXES = frozenset(
    {
        ".py",
        ".pyi",
        ".yml",
        ".yaml",
        ".toml",
        ".json",
        ".ini",
        ".cfg",
        ".cron",
        ".timer",
        ".sh",
        ".js",
        ".ts",
    }
)


def _count_nonempty_loc(root: Path) -> int:
    """Count non-empty lines across code, config, and requirements files inside root."""
    total = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in _IGNORED_DIRS)
        for filename in sorted(filenames):
            file_path = Path(dirpath) / filename
            name_low = file_path.name.lower()
            is_req_txt = name_low.startswith("requirements") and name_low.endswith(".txt")
            if (
                file_path.suffix.lower() not in _TEXT_LOC_SUFFIXES
                and name_low not in {"dockerfile", "pipfile", "crontab"}
                and not is_req_txt
            ):
                continue
            try:
                text = file_path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            total += sum(1 for line in text.splitlines() if line.strip())
    return total


def _shallow_clone_repo(url: str, commit: str, dest: Path) -> str:
    """Clone a repository shallowly and verify the checked-out commit SHA."""
    subprocess.run(
        ["git", "clone", "--depth", "1", url, str(dest)],
        check=True,
        capture_output=True,
        text=True,
    )
    if commit and commit != "HEAD":
        subprocess.run(
            ["git", "-C", str(dest), "fetch", "--depth", "1", "origin", commit],
            check=True,
            capture_output=True,
            text=True,
        )
        subprocess.run(
            ["git", "-C", str(dest), "checkout", commit],
            check=True,
            capture_output=True,
            text=True,
        )
    rev = subprocess.run(
        ["git", "-C", str(dest), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    )
    return rev.stdout.strip()


def _resolve_repo_root(
    entry: dict[str, Any], manifest_dir: Path, tmp_dir: Path
) -> tuple[Path, str]:
    """Resolve either a local directory path or a remote git repository entry."""
    if "path" in entry and entry["path"]:
        raw_path = Path(str(entry["path"]))
        target = raw_path if raw_path.is_absolute() else (manifest_dir / raw_path).resolve()
        return target, str(entry.get("commit", "local"))

    url = str(entry["url"])
    commit = str(entry.get("commit", "HEAD"))
    slug = str(entry.get("name", "repo")).replace("/", "_")
    clone_dir = tmp_dir / slug
    resolved_sha = _shallow_clone_repo(url, commit, clone_dir)
    return clone_dir, resolved_sha


def collect_audit_rows(manifest_path: Path) -> dict[str, Any]:
    """Run ibkr-audit scan across every entry in manifest_path and return raw hits."""
    loaded = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
    entries = loaded.get("repos", []) if isinstance(loaded, dict) else []
    manifest_dir = manifest_path.resolve().parent

    rows: list[dict[str, Any]] = []
    total_loc = 0
    total_red = 0
    total_yellow = 0

    with tempfile.TemporaryDirectory(prefix="ibkr_fp_audit_") as tmp:
        tmp_dir = Path(tmp)
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            name = str(entry.get("name", "unnamed"))
            repo_root, resolved_sha = _resolve_repo_root(entry, manifest_dir, tmp_dir)
            report = run_scan(repo_root)
            loc = _count_nonempty_loc(repo_root)
            red_hits = report.summary.get(Severity.RED, 0)
            yellow_hits = report.summary.get(Severity.YELLOW, 0)

            total_loc += loc
            total_red += red_hits
            total_yellow += yellow_hits

            rows.append(
                {
                    "name": name,
                    "commit": resolved_sha,
                    "loc": loc,
                    "files_scanned": report.target.files_scanned if report.target else 0,
                    "verdict": report.verdict.value,
                    "red_hits": red_hits,
                    "yellow_hits": yellow_hits,
                    "checks": [c.model_dump(mode="json") for c in report.checks],
                }
            )

    return {
        "schema_version": SCHEMA_VERSION,
        "tool_version": __version__,
        "rules_version": RULES_VERSION,
        "totals": {
            "repos": len(rows),
            "loc": total_loc,
            "red_hits": total_red,
            "yellow_hits": total_yellow,
        },
        "repos": rows,
    }


def render_collector_markdown(payload: dict[str, Any]) -> str:
    """Render raw audit summary table with blank manual TP/FP adjudication columns."""
    totals = payload["totals"]
    lines = [
        "# Raw Static Scan Collection",
        "",
        f"- **Tool Version**: `{payload['tool_version']}`",
        f"- **Rules Version**: `{payload['rules_version']}`",
        f"- **Repos Scanned**: `{totals['repos']}`",
        f"- **Total Non-Empty LOC**: `{totals['loc']}`",
        f"- **Raw Totals**: RED={totals['red_hits']}, YELLOW={totals['yellow_hits']}",
        "",
        "| Repo | Commit | LOC | Verdict | RED Hits | RED FP | YELLOW Hits | YELLOW FP |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for row in payload["repos"]:
        lines.append(
            f"| {row['name']} | `{row['commit'][:12]}` | {row['loc']} | {row['verdict']} "
            f"| {row['red_hits']} | _TBD_ | {row['yellow_hits']} | _TBD_ |"
        )
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Collect raw ibkr-audit static scan hits across repositories."
    )
    parser.add_argument(
        "--repos-file",
        required=True,
        type=Path,
        help="Path to YAML manifest defining repositories (name + path or url + commit).",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Optional path to write full raw JSON output.",
    )
    parser.add_argument(
        "--markdown-out",
        type=Path,
        default=None,
        help="Optional path to write Markdown collection table with manual FP placeholders.",
    )
    args = parser.parse_args()

    payload = collect_audit_rows(args.repos_file)
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    if args.markdown_out is not None:
        args.markdown_out.parent.mkdir(parents=True, exist_ok=True)
        args.markdown_out.write_text(render_collector_markdown(payload), encoding="utf-8")
    if args.json_out is None and args.markdown_out is None:
        print(json.dumps(payload, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
