"""Command-line interface for robotslint."""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Sequence

from . import __version__
from .core import AuditReport, audit_robots


class _Color:
    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    def _c(self, code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.enabled else text

    bold = lambda self, t: self._c("1", t)
    dim = lambda self, t: self._c("2", t)
    red = lambda self, t: self._c("31", t)
    green = lambda self, t: self._c("32", t)
    yellow = lambda self, t: self._c("33", t)
    cyan = lambda self, t: self._c("36", t)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="robotslint",
        description="Audit robots.txt, AI crawler rules (GPTBot, ClaudeBot), and sitemaps.",
    )
    p.add_argument("target", help="URL (e.g. https://example.com) or local path to robots.txt ('-' for stdin).")
    p.add_argument("--test", dest="test_path", default="/", metavar="PATH", help="Path or URL to evaluate (default: /).")
    p.add_argument("--agent", metavar="NAME", help="Evaluate a single User-Agent against --test PATH.")
    p.add_argument("--sitemap", metavar="SOURCE", help="Audit a specific sitemap.xml URL or local file.")
    p.add_argument("--check-sitemaps", action="store_true", help="Fetch and validate all Sitemap URLs in robots.txt.")
    p.add_argument("--json", action="store_true", help="Emit machine-readable JSON output.")
    p.add_argument("--strict", action="store_true", help="Exit with code 2 if any warnings are found.")
    p.add_argument("--timeout", type=float, default=10.0, metavar="SEC", help="HTTP timeout in seconds (default: 10).")
    p.add_argument("--no-color", action="store_true", help="Disable ANSI color output.")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def format_report(report: AuditReport, color: _Color) -> str:
    lines: list[str] = []
    status_part = f" (HTTP {report.status_code})" if report.status_code is not None else ""
    lines.append(f"{color.bold(f'robotslint {__version__}')} — {color.cyan(report.source)}{status_part}")
    lines.append(
        color.dim(
            f"Groups: {len(report.groups)}  |  Sitemaps: {len(report.sitemaps)}  |  "
            f"Errors: {len(report.errors)}  |  Warnings: {len(report.warnings)}"
        )
    )

    if report.issues:
        lines.extend(["", color.bold("Findings")])
        for issue in report.issues:
            tag = color.red("ERROR") if issue.severity == "error" else color.yellow("WARN ")
            loc = f"L{issue.line:<3}" if issue.line is not None else "    "
            lines.append(f"  [{tag}] {color.dim(loc)} {issue.code}: {issue.message}")

    if report.sitemap_results:
        lines.extend(["", color.bold("Sitemaps")])
        for sm in report.sitemap_results:
            badge = color.green("OK   ") if sm.ok else color.red("FAIL ")
            detail = f"{sm.kind} ({sm.url_count} entries)" if sm.ok else (sm.error or "error")
            lines.append(f"  [{badge}] {sm.source} — {detail}")

    if report.test_result is not None:
        tr = report.test_result
        verdict = color.green("ALLOWED") if tr.allowed else color.red("BLOCKED")
        if tr.matched_rule:
            rule_info = f"{tr.matched_rule} (line {tr.matched_line}, group {tr.matched_agent})"
        elif tr.matched_agent:
            rule_info = f"default allow (group {tr.matched_agent})"
        else:
            rule_info = "no matching group (default allow)"
        lines.extend([
            "",
            color.bold("URL Test"),
            f"  Agent : {tr.agent}",
            f"  Path  : {tr.path}",
            f"  Result: {verdict} — {rule_info}",
        ])

    if report.matrix:
        lines.extend([
            "",
            color.bold(f"AI & Search Crawler Matrix (path: {report.test_path})"),
            f"  {'Crawler':<17} {'Category':<13} {'Status':<9} Matched Rule",
            f"  {'-' * 17} {'-' * 13} {'-' * 9} {'-' * 28}",
        ])
        for row in report.matrix:
            status_raw = str(row["status"])
            status_str = color.green(f"{status_raw:<9}") if row["allowed"] else color.red(f"{status_raw:<9}")
            if row["matched_rule"]:
                matched = f"{row['matched_rule']} ({row['matched_agent']}, L{row['matched_line']})"
            elif row["matched_agent"]:
                matched = color.dim(f"default allow ({row['matched_agent']})")
            else:
                matched = color.dim("default allow (no group)")
            lines.append(f"  {str(row['crawler']):<17} {str(row['category']):<13} {status_str} {matched}")

    return "\n".join(lines)


def exit_code_for(report: AuditReport, strict: bool) -> int:
    if report.errors:
        return 1
    if strict and report.warnings:
        return 2
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    stdin_text = sys.stdin.read() if args.target == "-" else None
    report = audit_robots(
        args.target,
        test_path=args.test_path,
        agent=args.agent,
        sitemap_source=args.sitemap,
        check_sitemaps=args.check_sitemaps,
        timeout=args.timeout,
        stdin_text=stdin_text,
    )

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        use_color = not args.no_color and not os.environ.get("NO_COLOR") and sys.stdout.isatty()
        print(format_report(report, _Color(use_color)))

    return exit_code_for(report, strict=args.strict)
