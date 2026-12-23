"""Dependency manifest parsers for Python, Node.js, and Rust projects."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import List

from .models import Ecosystem, PackageSpec

_PEP508_NAME_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)")


def parse_requirements_txt(path: Path) -> List[PackageSpec]:
    specs: List[PackageSpec] = []
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "git+", "http://", "https://", ".")):
            continue
        match = _PEP508_NAME_RE.match(line)
        if match:
            name = match.group(1)
            version_spec = line[match.end():].strip()
            specs.append(
                PackageSpec(
                    name=name,
                    ecosystem=Ecosystem.PYPI,
                    source=str(path),
                    version_spec=version_spec,
                )
            )
    return specs


def parse_pyproject_toml(path: Path) -> List[PackageSpec]:
    """Extract PEP 621 `dependencies` without requiring third-party TOML libraries."""
    text = path.read_text(encoding="utf-8")
    specs: List[PackageSpec] = []
    in_deps = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("dependencies") and "[" in stripped:
            in_deps = True
            inline = stripped.split("[", 1)[1]
            if "]" in inline:
                inline = inline.split("]", 1)[0]
                in_deps = False
            for item in re.findall(r'["\']([^"\']+)["\']', inline):
                m = _PEP508_NAME_RE.match(item.strip())
                if m:
                    specs.append(PackageSpec(m.group(1), Ecosystem.PYPI, str(path)))
            continue
        if in_deps:
            if "]" in stripped:
                before = stripped.split("]", 1)[0]
                for item in re.findall(r'["\']([^"\']+)["\']', before):
                    m = _PEP508_NAME_RE.match(item.strip())
                    if m:
                        specs.append(PackageSpec(m.group(1), Ecosystem.PYPI, str(path)))
                in_deps = False
                continue
            for item in re.findall(r'["\']([^"\']+)["\']', stripped):
                m = _PEP508_NAME_RE.match(item.strip())
                if m:
                    specs.append(PackageSpec(m.group(1), Ecosystem.PYPI, str(path)))
    return specs


def parse_package_json(path: Path) -> List[PackageSpec]:
    data = json.loads(path.read_text(encoding="utf-8"))
    specs: List[PackageSpec] = []
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        deps = data.get(section, {})
        if isinstance(deps, dict):
            for name, ver in deps.items():
                if isinstance(ver, str) and ver.startswith(("file:", "link:", "workspace:")):
                    continue
                specs.append(
                    PackageSpec(
                        name=name,
                        ecosystem=Ecosystem.NPM,
                        source=f"{path}:{section}",
                        version_spec=str(ver),
                    )
                )
    return specs


def parse_cargo_toml(path: Path) -> List[PackageSpec]:
    specs: List[PackageSpec] = []
    in_deps = False
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("["):
            section = line.strip("[]").strip()
            in_deps = section in ("dependencies", "dev-dependencies", "build-dependencies")
            continue
        if in_deps and "=" in line:
            name, ver = line.split("=", 1)
            name = name.strip().strip('"').strip("'")
            if name and re.match(r"^[A-Za-z0-9_-]+$", name):
                specs.append(
                    PackageSpec(
                        name=name,
                        ecosystem=Ecosystem.CARGO,
                        source=str(path),
                        version_spec=ver.strip(),
                    )
                )
    return specs


def discover_manifests(target: Path) -> List[PackageSpec]:
    """Parse a single manifest file or scan a directory for supported manifests."""
    if target.is_file():
        return _parse_single_file(target)

    specs: List[PackageSpec] = []
    candidates = [
        target / "requirements.txt",
        target / "pyproject.toml",
        target / "package.json",
        target / "Cargo.toml",
    ]
    for path in candidates:
        if path.is_file():
            specs.extend(_parse_single_file(path))
    return specs


def _parse_single_file(path: Path) -> List[PackageSpec]:
    name = path.name.lower()
    if name.endswith(".txt") and "requirement" in name:
        return parse_requirements_txt(path)
    if name == "pyproject.toml":
        return parse_pyproject_toml(path)
    if name == "package.json":
        return parse_package_json(path)
    if name == "cargo.toml":
        return parse_cargo_toml(path)
    raise ValueError(f"Unsupported manifest file: {path.name}")
