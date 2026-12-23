"""Data models for packages, registry metadata, and risk reports."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import List, Optional


class Ecosystem(str, Enum):
    PYPI = "pypi"
    NPM = "npm"
    CARGO = "cargo"


class RiskLevel(str, Enum):
    SAFE = "SAFE"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @property
    def severity(self) -> int:
        return {
            RiskLevel.SAFE: 0,
            RiskLevel.LOW: 1,
            RiskLevel.MEDIUM: 2,
            RiskLevel.HIGH: 3,
            RiskLevel.CRITICAL: 4,
        }[self]


@dataclass(frozen=True)
class PackageSpec:
    name: str
    ecosystem: Ecosystem
    source: str = "cli"
    version_spec: str = ""


@dataclass
class RegistryMetadata:
    name: str
    ecosystem: Ecosystem
    exists: bool
    created_at: Optional[datetime] = None
    release_count: int = 0
    has_repository_url: bool = False
    has_description: bool = False
    maintainer_count: int = 0
    recent_downloads: Optional[int] = None
    error: Optional[str] = None


@dataclass
class RiskFinding:
    package: PackageSpec
    score: int
    level: RiskLevel
    reasons: List[str] = field(default_factory=list)
    age_days: Optional[int] = None
    exists: bool = True
    typosquat_target: Optional[str] = None


@dataclass
class ScanReport:
    findings: List[RiskFinding] = field(default_factory=list)
    fail_on: RiskLevel = RiskLevel.HIGH

    @property
    def blocked_count(self) -> int:
        return sum(1 for f in self.findings if f.level.severity >= self.fail_on.severity)

    @property
    def passed(self) -> bool:
        return self.blocked_count == 0
