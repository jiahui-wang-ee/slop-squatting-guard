"""Risk scoring engine, policy configuration, and typosquatting detection."""

from __future__ import annotations

import difflib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from .models import Ecosystem, PackageSpec, RegistryMetadata, RiskFinding, RiskLevel

# High-value popular packages frequently targeted by typosquatting & LLM hallucinations
POPULAR_PACKAGES: Dict[Ecosystem, Set[str]] = {
    Ecosystem.PYPI: {
        "requests", "numpy", "pandas", "scipy", "matplotlib", "torch", "tensorflow",
        "scikit-learn", "flask", "django", "fastapi", "pydantic", "uvicorn", "aiohttp",
        "boto3", "pillow", "beautifulsoup4", "lxml", "sqlalchemy", "pytest", "httpx",
        "openai", "anthropic", "langchain", "transformers", "huggingface-hub", "cryptography",
        "pyyaml", "click", "rich", "typer", "celery", "redis", "psycopg2", "urllib3",
    },
    Ecosystem.NPM: {
        "react", "react-dom", "next", "vue", "angular", "express", "axios", "lodash",
        "typescript", "webpack", "vite", "eslint", "prettier", "tailwindcss", "zod",
        "chalk", "commander", "dotenv", "jsonwebtoken", "mongoose", "prisma", "jest",
        "vitest", "openai", "langchain", "moment", "dayjs", "uuid", "cors", "rxjs",
    },
    Ecosystem.CARGO: {
        "serde", "serde_json", "tokio", "reqwest", "clap", "anyhow", "thiserror",
        "rand", "regex", "chrono", "tracing", "axum", "actix-web", "sqlx", "hyper",
        "futures", "log", "env_logger", "uuid", "rayon", "itertools", "bytes",
    },
}


@dataclass
class PolicyConfig:
    min_age_days: int = 30
    min_releases: int = 2
    fail_on: RiskLevel = RiskLevel.HIGH
    allowlist: Set[str] = field(default_factory=set)
    denylist: Set[str] = field(default_factory=set)

    @classmethod
    def from_file(cls, path: Path) -> "PolicyConfig":
        data = json.loads(path.read_text(encoding="utf-8"))
        return cls(
            min_age_days=int(data.get("min_age_days", 30)),
            min_releases=int(data.get("min_releases", 2)),
            fail_on=RiskLevel(str(data.get("fail_on", "HIGH")).upper()),
            allowlist={p.lower() for p in data.get("allowlist", [])},
            denylist={p.lower() for p in data.get("denylist", [])},
        )


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def detect_typosquat(name: str, ecosystem: Ecosystem) -> Optional[str]:
    """Return the popular package name if `name` looks like a typosquat."""
    norm = name.lower().replace("_", "-")
    popular = POPULAR_PACKAGES.get(ecosystem, set())
    if norm in popular or name.lower() in popular:
        return None

    for target in popular:
        t_norm = target.lower().replace("_", "-")
        if abs(len(norm) - len(t_norm)) > 2:
            continue
        dist = _levenshtein(norm, t_norm)
        ratio = difflib.SequenceMatcher(None, norm, t_norm).ratio()
        if (len(t_norm) >= 5 and dist <= 2 and ratio >= 0.80) or (len(t_norm) < 5 and dist == 1):
            return target
    return None


def score_to_level(score: int) -> RiskLevel:
    if score >= 80:
        return RiskLevel.CRITICAL
    if score >= 55:
        return RiskLevel.HIGH
    if score >= 30:
        return RiskLevel.MEDIUM
    if score >= 10:
        return RiskLevel.LOW
    return RiskLevel.SAFE


def evaluate_package(
    spec: PackageSpec,
    meta: RegistryMetadata,
    policy: PolicyConfig,
    now: Optional[datetime] = None,
) -> RiskFinding:
    """Evaluate a single package against slop-squatting and supply-chain heuristics."""
    now = now or datetime.now(timezone.utc)
    pkg_lower = spec.name.lower()

    if pkg_lower in policy.allowlist:
        return RiskFinding(
            package=spec,
            score=0,
            level=RiskLevel.SAFE,
            reasons=["Explicitly trusted via policy allowlist"],
            exists=meta.exists,
        )

    if pkg_lower in policy.denylist:
        return RiskFinding(
            package=spec,
            score=100,
            level=RiskLevel.CRITICAL,
            reasons=["Blocked via policy denylist"],
            exists=meta.exists,
        )

    score = 0
    reasons: List[str] = []
    age_days: Optional[int] = None

    if meta.error:
        return RiskFinding(
            package=spec,
            score=40,
            level=RiskLevel.MEDIUM,
            reasons=[f"Registry lookup failed ({meta.error}); unable to verify provenance"],
            exists=True,
        )

    typo_target = detect_typosquat(spec.name, spec.ecosystem)
    if typo_target:
        score += 45
        reasons.append(f"Name closely resembles popular package '{typo_target}' (typosquat risk)")

    if not meta.exists:
        score = max(score + 85, 90)
        reasons.insert(
            0,
            "Package does NOT exist on registry (likely AI hallucination / slop-squatting target)",
        )
        return RiskFinding(
            package=spec,
            score=min(score, 100),
            level=RiskLevel.CRITICAL,
            reasons=reasons,
            exists=False,
            typosquat_target=typo_target,
        )

    if meta.created_at is not None:
        created = meta.created_at
        if created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
        age_days = max(0, (now - created).days)
        if age_days < 7:
            score += 55
            reasons.append(f"Brand-new package registered {age_days}d ago (< 7d high-risk window)")
        elif age_days < policy.min_age_days:
            score += 35
            reasons.append(
                f"Newly registered package ({age_days}d old < {policy.min_age_days}d policy threshold)"
            )

    if meta.release_count < policy.min_releases:
        score += 15
        reasons.append(f"Very few releases published ({meta.release_count})")

    if not meta.has_repository_url:
        score += 15
        reasons.append("Missing source repository URL in registry metadata")

    if not meta.has_description:
        score += 10
        reasons.append("Missing package description/summary")

    if meta.recent_downloads is not None and meta.recent_downloads < 100:
        score += 15
        reasons.append(f"Very low download count ({meta.recent_downloads})")

    score = min(score, 100)
    level = score_to_level(score)
    if not reasons:
        age_str = f"{age_days}d old, " if age_days is not None else ""
        reasons.append(f"Established package ({age_str}{meta.release_count} releases)")

    return RiskFinding(
        package=spec,
        score=score,
        level=level,
        reasons=reasons,
        age_days=age_days,
        exists=True,
        typosquat_target=typo_target,
    )
