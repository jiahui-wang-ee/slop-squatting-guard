"""Safe install wrapper that verifies packages before invoking pip, npm, or cargo."""

from __future__ import annotations

import subprocess
import sys
from typing import List

from .formatters import format_terminal
from .models import Ecosystem, PackageSpec
from .policy import PolicyConfig
from .scanner import scan_packages


def safe_install(
    manager: str,
    packages: List[str],
    policy: PolicyConfig,
    force: bool = False,
    no_color: bool = False,
) -> int:
    manager_lower = manager.lower()
    eco_map = {
        "pip": Ecosystem.PYPI,
        "pip3": Ecosystem.PYPI,
        "npm": Ecosystem.NPM,
        "cargo": Ecosystem.CARGO,
    }
    if manager_lower not in eco_map:
        print(f"Unsupported package manager: {manager}", file=sys.stderr)
        return 2

    ecosystem = eco_map[manager_lower]
    specs = [
        PackageSpec(name=pkg.split("==")[0].split(">=")[0].split("@")[0] if not pkg.startswith("@") else pkg,
                    ecosystem=ecosystem,
                    source="install")
        for pkg in packages
        if not pkg.startswith("-")
    ]

    report = scan_packages(specs, policy=policy)
    print(format_terminal(report, use_color=not no_color))

    if not report.passed and not force:
        print(
            f"\n[BLOCKED] {report.blocked_count} package(s) exceeded risk threshold "
            f"({policy.fail_on.value}). Re-run with --force to override."
        )
        return 1

    cmd_map = {
        "pip": [sys.executable, "-m", "pip", "install", *packages],
        "pip3": [sys.executable, "-m", "pip", "install", *packages],
        "npm": ["npm", "install", *packages],
        "cargo": ["cargo", "add", *packages],
    }
    cmd = cmd_map[manager_lower]
    print(f"\n[ALLOW] Running: {' '.join(cmd)}")
    completed = subprocess.run(cmd, check=False)
    return completed.returncode
