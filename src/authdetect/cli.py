"""Command-line interface.

Examples::

    authdetect analyze --linux datasets/auth.log --windows datasets/windows_security.jsonl --year 2026 --out reports/
    authdetect rules
"""
from __future__ import annotations

import argparse
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import __version__, engine, report
from .models import SEVERITY_ORDER
from .parsers import linux_auth, windows_security

DEFAULT_RULES = Path(__file__).resolve().parents[2] / "rules" / "default_rules.yaml"
FORMATS = ("json", "csv", "md", "html")


def _tz(offset: str) -> timezone:
    """Parse '+01:00' / '-0500' / 'UTC' into a fixed-offset timezone."""
    if offset.upper() in ("UTC", "Z", "0"):
        return timezone.utc
    sign = -1 if offset.startswith("-") else 1
    digits = offset.lstrip("+-").replace(":", "")
    hours, minutes = int(digits[:2]), int(digits[2:4] or 0)
    return timezone(sign * timedelta(hours=hours, minutes=minutes))


def _cmd_analyze(args: argparse.Namespace) -> int:
    if not args.linux and not args.windows:
        print("error: give at least one of --linux or --windows", file=sys.stderr)
        return 1
    events = []
    for path in args.linux or []:
        events += linux_auth.parse_file(path, year=args.year, tz=_tz(args.linux_tz))
    for path in args.windows or []:
        events += windows_security.parse_file(path)
    rules = engine.load_rules(args.rules)
    alerts = engine.run(rules, events)

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    formats = [f.strip() for f in args.format.split(",") if f.strip()]
    for fmt in formats:
        if fmt not in FORMATS:
            print(f"error: unknown format '{fmt}' (choose from {', '.join(FORMATS)})", file=sys.stderr)
            return 1
    if "json" in formats:
        report.write_json(out / "alerts.json", alerts, events)
    if "csv" in formats:
        report.write_csv(out / "alerts.csv", alerts)
    if "md" in formats:
        report.write_markdown(out / "report.md", alerts, events)
    if "html" in formats:
        report.write_html(out / "report.html", alerts, events, chart_path=out / "timeline.png")

    summary = report.summarize(alerts, events)
    print(f"Parsed {summary['events_analyzed']} security events, {len(rules)} rules loaded.")
    print(f"Alerts: {summary['alert_count']}  " + "  ".join(f"{k}={v}" for k, v in summary["alerts_by_severity"].items() if v))
    for a in alerts:
        print(f"  [{a.severity.upper():8}] {a.rule_id} {a.title}  ({a.count} events, first {a.first_seen:%Y-%m-%d %H:%M:%S} UTC)")
    print(f"Reports written to {out}/")

    if args.fail_on:
        floor = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER[a.severity] >= floor for a in alerts):
            return 2
    return 0


def _cmd_rules(args: argparse.Namespace) -> int:
    for rule in engine.load_rules(args.rules):
        state = "" if rule.enabled else " (disabled)"
        print(f"{rule.id}  {rule.severity:8} {rule.type:9} {', '.join(rule.mitre):22} {rule.title}{state}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="authdetect", description="Detect authentication attacks in Linux auth logs and Windows Security events.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    analyze = sub.add_parser("analyze", help="parse logs, run detections, write reports")
    analyze.add_argument("--linux", action="append", metavar="FILE", help="Linux auth.log / secure file (repeatable)")
    analyze.add_argument("--windows", action="append", metavar="FILE", help="Windows Security events as JSON Lines (repeatable)")
    analyze.add_argument("--rules", default=str(DEFAULT_RULES), help="YAML rule file (default: bundled rules)")
    analyze.add_argument("--out", default="reports", help="output directory (default: reports)")
    analyze.add_argument("--format", default="json,csv,md,html", help="comma-separated: json,csv,md,html")
    analyze.add_argument("--year", type=int, default=datetime.now().year, help="year for syslog timestamps that omit it")
    analyze.add_argument("--linux-tz", default="UTC", help="timezone of syslog timestamps, e.g. +01:00 (default UTC)")
    analyze.add_argument("--fail-on", choices=list(SEVERITY_ORDER), help="exit with code 2 if any alert is at or above this severity")
    analyze.set_defaults(func=_cmd_analyze)

    rules = sub.add_parser("rules", help="list detection rules")
    rules.add_argument("--rules", default=str(DEFAULT_RULES))
    rules.set_defaults(func=_cmd_rules)
    return parser


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):  # legacy Windows consoles (cp1252/cp437) can't print every character
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (engine.RuleError, ValueError, FileNotFoundError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
