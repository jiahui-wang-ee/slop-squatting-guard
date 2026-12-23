"""Unit tests for Slop-Squatting Guard."""

from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from slopguard.cli import main
from slopguard.formatters import format_json, format_markdown, format_terminal
from slopguard.models import Ecosystem, PackageSpec, RegistryMetadata, RiskLevel
from slopguard.parsers import (
    parse_cargo_toml,
    parse_package_json,
    parse_pyproject_toml,
    parse_requirements_txt,
)
from slopguard.policy import PolicyConfig, detect_typosquat, evaluate_package
from slopguard.registry import get_demo_dataset
from slopguard.scanner import scan_packages


class TestParsers(unittest.TestCase):
    def test_parse_requirements_txt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "requirements.txt"
            p.write_text("# comment\nrequests>=2.31.0\nfastapi==0.115.0  # inline\n-r other.txt\n", encoding="utf-8")
            specs = parse_requirements_txt(p)
            self.assertEqual([s.name for s in specs], ["requests", "fastapi"])

    def test_parse_pyproject_toml(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "pyproject.toml"
            p.write_text(
                '[project]\nname = "demo"\ndependencies = [\n  "httpx>=0.27",\n  "pydantic>=2.0",\n]\n',
                encoding="utf-8",
            )
            specs = parse_pyproject_toml(p)
            self.assertEqual([s.name for s in specs], ["httpx", "pydantic"])

    def test_parse_package_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "package.json"
            p.write_text(
                json.dumps({"dependencies": {"express": "^4.19.0", "local-pkg": "file:../local"}}),
                encoding="utf-8",
            )
            specs = parse_package_json(p)
            self.assertEqual([s.name for s in specs], ["express"])

    def test_parse_cargo_toml(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "Cargo.toml"
            p.write_text('[dependencies]\nserde = "1.0"\ntokio = { version = "1", features = ["full"] }\n', encoding="utf-8")
            specs = parse_cargo_toml(p)
            self.assertEqual([s.name for s in specs], ["serde", "tokio"])


class TestPolicyAndScoring(unittest.TestCase):
    def setUp(self) -> None:
        self.now = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)
        self.policy = PolicyConfig()

    def test_hallucinated_package_is_critical(self) -> None:
        spec = PackageSpec("fake-llm-turbo-sdk", Ecosystem.PYPI)
        meta = RegistryMetadata("fake-llm-turbo-sdk", Ecosystem.PYPI, exists=False)
        finding = evaluate_package(spec, meta, self.policy, now=self.now)
        self.assertEqual(finding.level, RiskLevel.CRITICAL)
        self.assertGreaterEqual(finding.score, 85)

    def test_newly_registered_package_is_high_risk(self) -> None:
        spec = PackageSpec("brand-new-ai-helper", Ecosystem.PYPI)
        meta = RegistryMetadata(
            "brand-new-ai-helper",
            Ecosystem.PYPI,
            exists=True,
            created_at=self.now - timedelta(days=2),
            release_count=1,
            has_repository_url=False,
            has_description=True,
        )
        finding = evaluate_package(spec, meta, self.policy, now=self.now)
        self.assertIn(finding.level, (RiskLevel.HIGH, RiskLevel.CRITICAL))

    def test_established_package_is_safe(self) -> None:
        spec = PackageSpec("requests", Ecosystem.PYPI)
        meta = RegistryMetadata(
            "requests",
            Ecosystem.PYPI,
            exists=True,
            created_at=self.now - timedelta(days=3000),
            release_count=100,
            has_repository_url=True,
            has_description=True,
        )
        finding = evaluate_package(spec, meta, self.policy, now=self.now)
        self.assertEqual(finding.level, RiskLevel.SAFE)
        self.assertEqual(finding.score, 0)

    def test_typosquat_detection(self) -> None:
        self.assertEqual(detect_typosquat("reqeusts", Ecosystem.PYPI), "requests")
        self.assertIsNone(detect_typosquat("requests", Ecosystem.PYPI))

    def test_allowlist_and_denylist(self) -> None:
        policy = PolicyConfig(allowlist={"trusted-internal"}, denylist={"evil-pkg"})
        f_allow = evaluate_package(
            PackageSpec("trusted-internal", Ecosystem.PYPI),
            RegistryMetadata("trusted-internal", Ecosystem.PYPI, exists=False),
            policy,
        )
        f_deny = evaluate_package(
            PackageSpec("evil-pkg", Ecosystem.PYPI),
            RegistryMetadata("evil-pkg", Ecosystem.PYPI, exists=True),
            policy,
        )
        self.assertEqual(f_allow.level, RiskLevel.SAFE)
        self.assertEqual(f_deny.level, RiskLevel.CRITICAL)


class TestScannerAndCLI(unittest.TestCase):
    def test_demo_scan_and_formatters(self) -> None:
        specs, fixture_map = get_demo_dataset()
        report = scan_packages(specs, fetcher=lambda s: fixture_map[f"{s.ecosystem.value}:{s.name}"])
        self.assertFalse(report.passed)
        self.assertGreaterEqual(report.blocked_count, 3)

        term_out = format_terminal(report, use_color=False)
        self.assertIn("huggingface-auto-quantizer-pro", term_out)

        json_out = json.loads(format_json(report))
        self.assertEqual(json_out["total_packages"], len(specs))

        md_out = format_markdown(report)
        self.assertIn("| **CRITICAL** |", md_out)

    def test_cli_demo_exit_code(self) -> None:
        code = main(["--demo", "--format", "json", "--no-color"])
        self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()
