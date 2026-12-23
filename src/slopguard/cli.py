"""Command-line interface for Slop-Squatting Guard."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__
from .formatters import format_json, format_markdown, format_terminal
from .models import Ecosystem, PackageSpec, RiskLevel
from .parsers import discover_manifests
from .policy import PolicyConfig
from .registry import get_demo_dataset
from .scanner import scan_packages
from .wrapper import safe_install


def _load_policy(args: argparse.Namespace) -> PolicyConfig:
    config_path = Path(args.config) if getattr(args, "config", None) else Path(".slopguard.json")
    policy = PolicyConfig.from_file(config_path) if config_path.is_file() else PolicyConfig()
    if getattr(args, "min_age", None) is not None:
        policy.min_age_days = args.min_age
    if getattr(args, "fail_on", None):
        policy.fail_on = RiskLevel(args.fail_on.upper())
    return policy


def _render(report, fmt: str, no_color: bool) -> str:
    if fmt == "json":
        return format_json(report)
    if fmt == "markdown":
        return format_markdown(report)
    return format_terminal(report, use_color=not no_color)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="slopguard",
        description="Block AI-hallucinated & newly squatted packages before install or merge.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--demo", action="store_true", help="Run an offline demo scan with sample threats.")
    parser.add_argument("--format", choices=["terminal", "json", "markdown"], default="terminal")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI terminal colors.")
    parser.add_argument("--min-age", type=int, default=None, help="Minimum trusted package age in days (default: 30).")
    parser.add_argument("--fail-on", choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"], default=None)
    parser.add_argument("--config", type=str, default=None, help="Path to .slopguard.json policy file.")

    sub = parser.add_subparsers(dest="command")

    p_scan = sub.add_parser("scan", help="Scan a project directory or manifest file.")
    p_scan.add_argument("target", nargs="?", default=".", help="Directory or manifest file (default: .)")

    p_check = sub.add_parser("check", help="Check one or more package names directly.")
    p_check.add_argument("ecosystem", choices=["pypi", "npm", "cargo"])
    p_check.add_argument("packages", nargs="+", help="Package names to inspect.")

    p_install = sub.add_parser("install", help="Safely wrap pip, npm, or cargo install.")
    p_install.add_argument("manager", choices=["pip", "npm", "cargo"])
    p_install.add_argument("packages", nargs="+", help="Packages to install after verification.")
    p_install.add_argument("--force", action="store_true", help="Proceed with install even if blocked.")

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    policy = _load_policy(args)

    if args.demo:
        specs, fixture_map = get_demo_dataset()
        report = scan_packages(
            specs,
            policy=policy,
            fetcher=lambda s: fixture_map[f"{s.ecosystem.value}:{s.name}"],
        )
        print(_render(report, args.format, args.no_color))
        return 0 if report.passed else 1

    if args.command == "scan":
        target = Path(args.target)
        if not target.exists():
            print(f"Error: target not found: {target}", file=sys.stderr)
            return 2
        specs = discover_manifests(target)
        report = scan_packages(specs, policy=policy)
        print(_render(report, args.format, args.no_color))
        return 0 if report.passed else 1

    if args.command == "check":
        eco = Ecosystem(args.ecosystem)
        specs = [PackageSpec(name=p, ecosystem=eco, source="cli") for p in args.packages]
        report = scan_packages(specs, policy=policy)
        print(_render(report, args.format, args.no_color))
        return 0 if report.passed else 1

    if args.command == "install":
        return safe_install(
            manager=args.manager,
            packages=args.packages,
            policy=policy,
            force=args.force,
            no_color=args.no_color,
        )

    parser.print_help()
    return 0
