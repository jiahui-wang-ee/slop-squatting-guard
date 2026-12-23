"""Output formatters for terminal, JSON, and GitHub Markdown PR comments."""

from __future__ import annotations

import json
from typing import Dict

from .models import RiskLevel, ScanReport

_COLORS: Dict[RiskLevel, str] = {
    RiskLevel.SAFE: "\033[32m",      # green
    RiskLevel.LOW: "\033[36m",       # cyan
    RiskLevel.MEDIUM: "\033[33m",    # yellow
    RiskLevel.HIGH: "\033[31m",      # red
    RiskLevel.CRITICAL: "\033[1;31m", # bold red
}
_RESET = "\033[0m"
_BOLD = "\033[1m"


def format_terminal(report: ScanReport, use_color: bool = True) -> str:
    lines = []
    header = "Slop-Squatting Guard Report"
    lines.append(f"{_BOLD}{header}{_RESET}" if use_color else header)
    lines.append("=" * 68)

    if not report.findings:
        lines.append("No dependencies found to inspect.")
        return "\n".join(lines)

    for f in report.findings:
        badge = f"[{f.level.value:<8}]"
        if use_color:
            badge = f"{_COLORS[f.level]}{badge}{_RESET}"
        age = f"{f.age_days}d" if f.age_days is not None else "n/a"
        lines.append(
            f"{badge} {f.package.ecosystem.value}:{f.package.name:<32} "
            f"score={f.score:>3}/100  age={age}"
        )
        for reason in f.reasons:
            lines.append(f"           - {reason}")

    lines.append("-" * 68)
    status = "PASS" if report.passed else f"FAIL ({report.blocked_count} blocked >= {report.fail_on.value})"
    lines.append(f"Checked {len(report.findings)} package(s) | Threshold: {report.fail_on.value} | Result: {status}")
    return "\n".join(lines)


def format_json(report: ScanReport) -> str:
    payload = {
        "passed": report.passed,
        "fail_on": report.fail_on.value,
        "blocked_count": report.blocked_count,
        "total_packages": len(report.findings),
        "findings": [
            {
                "name": f.package.name,
                "ecosystem": f.package.ecosystem.value,
                "source": f.package.source,
                "score": f.score,
                "level": f.level.value,
                "exists": f.exists,
                "age_days": f.age_days,
                "typosquat_target": f.typosquat_target,
                "reasons": f.reasons,
            }
            for f in report.findings
        ],
    }
    return json.dumps(payload, indent=2)


def format_markdown(report: ScanReport) -> str:
    icon = {
        RiskLevel.SAFE: "SAFE",
        RiskLevel.LOW: "LOW",
        RiskLevel.MEDIUM: "MEDIUM",
        RiskLevel.HIGH: "HIGH",
        RiskLevel.CRITICAL: "CRITICAL",
    }
    lines = [
        "### Slop-Squatting Guard Report",
        "",
        "| Level | Ecosystem | Package | Score | Age | Notes |",
        "| :--- | :--- | :--- | ---: | ---: | :--- |",
    ]
    for f in report.findings:
        age = f"{f.age_days}d" if f.age_days is not None else "N/A"
        notes = "; ".join(f.reasons)
        lines.append(
            f"| **{icon[f.level]}** | `{f.package.ecosystem.value}` | `{f.package.name}` "
            f"| {f.score}/100 | {age} | {notes} |"
        )
    lines.append("")
    summary = (
        f"**Status:** {'PASSED' if report.passed else 'BLOCKED'} "
        f"({report.blocked_count}/{len(report.findings)} packages >= `{report.fail_on.value}`)"
    )
    lines.append(summary)
    return "\n".join(lines)
