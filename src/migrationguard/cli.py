"""Command-line interface for MigrationGuard."""

from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional

from .scanner import ScanReport, scan_paths


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="migrationguard",
        description="Analyze SQL migration files for destructive changes, locks, and sequence errors.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="Check SQL migration files or directories")
    p_check.add_argument("paths", nargs="+", help="SQL files or directories to scan")
    p_check.add_argument(
        "--dialect",
        choices=["postgres", "mysql", "sqlite", "generic"],
        default="postgres",
        help="SQL dialect for lock/index rules (default: postgres)",
    )
    p_check.add_argument(
        "--fail-on",
        choices=["high", "medium", "low"],
        default="high",
        help="Minimum severity that triggers non-zero exit code (default: high)",
    )
    p_check.add_argument("--json", action="store_true", help="Emit JSON report")
    p_check.add_argument("--markdown", action="store_true", help="Emit Markdown table for PR comments")

    return parser


def _render_markdown(report: ScanReport) -> str:
    counts = report.count_by_severity()
    lines = [
        "### MigrationGuard Report",
        "",
        f"- **Files scanned:** {report.files_scanned}",
        f"- **Findings:** {len(report.findings)} (HIGH: {counts['HIGH']}, MEDIUM: {counts['MEDIUM']}, LOW: {counts['LOW']})",
        "",
    ]
    if not report.findings:
        lines.append("No migration safety issues detected.")
        return "\n".join(lines)

    lines.append("| Severity | Rule | Location | Message |")
    lines.append("| :--- | :--- | :--- | :--- |")
    for f in report.findings:
        lines.append(f"| `{f.severity}` | `{f.rule_id}` | `{f.file}:{f.line}` | {f.message} |")
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "check":
        try:
            report = scan_paths(args.paths, dialect=args.dialect)
        except FileNotFoundError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

        if args.json:
            payload = {
                "files_scanned": report.files_scanned,
                "counts": report.count_by_severity(),
                "findings": [
                    {
                        "file": f.file,
                        "line": f.line,
                        "rule_id": f.rule_id,
                        "severity": f.severity,
                        "message": f.message,
                        "remediation": f.remediation,
                    }
                    for f in report.findings
                ],
            }
            print(json.dumps(payload, indent=2))
        elif args.markdown:
            print(_render_markdown(report))
        else:
            counts = report.count_by_severity()
            print(
                f"Scanned {report.files_scanned} file(s): "
                f"{counts['HIGH']} HIGH, {counts['MEDIUM']} MEDIUM, {counts['LOW']} LOW"
            )
            for f in report.findings:
                print(f"[{f.severity}] {f.rule_id} {f.file}:{f.line} - {f.message}")
                print(f"  Fix: {f.remediation}")

        return 1 if report.should_fail(args.fail_on) else 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
