"""Concurrent package scanner coordinating registry lookups and policy evaluation."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Iterable, List, Optional

from .models import PackageSpec, RegistryMetadata, RiskFinding, ScanReport
from .policy import PolicyConfig, evaluate_package
from .registry import fetch_metadata


def scan_packages(
    specs: Iterable[PackageSpec],
    policy: Optional[PolicyConfig] = None,
    fetcher: Callable[[PackageSpec], RegistryMetadata] = fetch_metadata,
    max_workers: int = 8,
) -> ScanReport:
    """Inspect all given packages concurrently and return a consolidated ScanReport."""
    policy = policy or PolicyConfig()
    spec_list = list(specs)
    if not spec_list:
        return ScanReport(findings=[], fail_on=policy.fail_on)

    def _check(spec: PackageSpec) -> RiskFinding:
        meta = fetcher(spec)
        return evaluate_package(spec, meta, policy)

    workers = max(1, min(max_workers, len(spec_list)))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        findings: List[RiskFinding] = list(pool.map(_check, spec_list))

    findings.sort(key=lambda f: (-f.score, f.package.name.lower()))
    return ScanReport(findings=findings, fail_on=policy.fail_on)
