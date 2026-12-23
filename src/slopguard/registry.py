"""Live registry clients (PyPI, npm, crates.io) using only Python stdlib."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from typing import Dict, Optional, Tuple

from .models import Ecosystem, PackageSpec, RegistryMetadata

USER_AGENT = "slopguard/0.1.0 (+https://github.com/slop-squatting-guard)"


def _parse_iso_datetime(value: str) -> Optional[datetime]:
    if not value:
        return None
    cleaned = value.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(cleaned)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _http_get_json(url: str, timeout: float = 8.0) -> Tuple[int, Optional[dict], Optional[str]]:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            return resp.status, json.loads(body), None
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return 404, None, None
        return exc.code, None, f"HTTP {exc.code}"
    except Exception as exc:  # noqa: BLE001
        return 0, None, str(exc)


def fetch_pypi_metadata(name: str, timeout: float = 8.0) -> RegistryMetadata:
    url = f"https://pypi.org/pypi/{urllib.parse.quote(name)}/json"
    status, data, err = _http_get_json(url, timeout=timeout)
    if status == 404:
        return RegistryMetadata(name=name, ecosystem=Ecosystem.PYPI, exists=False)
    if err or not data:
        return RegistryMetadata(name=name, ecosystem=Ecosystem.PYPI, exists=True, error=err or "empty response")

    info = data.get("info", {})
    releases = data.get("releases", {})
    earliest: Optional[datetime] = None
    for files in releases.values():
        for file_info in files:
            ts = file_info.get("upload_time_iso_8601") or file_info.get("upload_time")
            dt = _parse_iso_datetime(ts) if ts else None
            if dt and (earliest is None or dt < earliest):
                earliest = dt

    project_urls = info.get("project_urls") or {}
    has_repo = bool(info.get("home_page") or any(project_urls.values()))
    has_desc = bool((info.get("summary") or "").strip())

    return RegistryMetadata(
        name=name,
        ecosystem=Ecosystem.PYPI,
        exists=True,
        created_at=earliest,
        release_count=len(releases),
        has_repository_url=has_repo,
        has_description=has_desc,
        maintainer_count=1 if (info.get("author") or info.get("maintainer")) else 0,
    )


def fetch_npm_metadata(name: str, timeout: float = 8.0) -> RegistryMetadata:
    encoded = urllib.parse.quote(name, safe="@/")
    url = f"https://registry.npmjs.org/{encoded}"
    status, data, err = _http_get_json(url, timeout=timeout)
    if status == 404:
        return RegistryMetadata(name=name, ecosystem=Ecosystem.NPM, exists=False)
    if err or not data:
        return RegistryMetadata(name=name, ecosystem=Ecosystem.NPM, exists=True, error=err or "empty response")

    times = data.get("time", {})
    created_at = _parse_iso_datetime(times.get("created", ""))
    versions = data.get("versions", {})
    repo = data.get("repository")
    has_repo = bool(repo and (isinstance(repo, str) or repo.get("url")))
    has_desc = bool((data.get("description") or "").strip())
    maintainers = data.get("maintainers") or []

    return RegistryMetadata(
        name=name,
        ecosystem=Ecosystem.NPM,
        exists=True,
        created_at=created_at,
        release_count=len(versions),
        has_repository_url=has_repo,
        has_description=has_desc,
        maintainer_count=len(maintainers),
    )


def fetch_cargo_metadata(name: str, timeout: float = 8.0) -> RegistryMetadata:
    url = f"https://crates.io/api/v1/crates/{urllib.parse.quote(name)}"
    status, data, err = _http_get_json(url, timeout=timeout)
    if status == 404:
        return RegistryMetadata(name=name, ecosystem=Ecosystem.CARGO, exists=False)
    if err or not data:
        return RegistryMetadata(name=name, ecosystem=Ecosystem.CARGO, exists=True, error=err or "empty response")

    crate = data.get("crate", {})
    versions = data.get("versions", [])
    created_at = _parse_iso_datetime(crate.get("created_at", ""))
    has_repo = bool(crate.get("repository") or crate.get("homepage"))
    has_desc = bool((crate.get("description") or "").strip())

    return RegistryMetadata(
        name=name,
        ecosystem=Ecosystem.CARGO,
        exists=True,
        created_at=created_at,
        release_count=len(versions),
        has_repository_url=has_repo,
        has_description=has_desc,
        recent_downloads=crate.get("recent_downloads"),
    )


def fetch_metadata(spec: PackageSpec, timeout: float = 8.0) -> RegistryMetadata:
    if spec.ecosystem == Ecosystem.PYPI:
        return fetch_pypi_metadata(spec.name, timeout=timeout)
    if spec.ecosystem == Ecosystem.NPM:
        return fetch_npm_metadata(spec.name, timeout=timeout)
    if spec.ecosystem == Ecosystem.CARGO:
        return fetch_cargo_metadata(spec.name, timeout=timeout)
    raise ValueError(f"Unsupported ecosystem: {spec.ecosystem}")


def get_demo_dataset() -> Tuple[list[PackageSpec], Dict[str, RegistryMetadata]]:
    """Offline demonstration dataset showcasing safe, typosquat, new, and hallucinated packages."""
    now = datetime.now(timezone.utc)
    specs = [
        PackageSpec("requests", Ecosystem.PYPI, "requirements.txt", ">=2.31.0"),
        PackageSpec("llm-fast-json-helper", Ecosystem.PYPI, "requirements.txt", "==0.1.0"),
        PackageSpec("reqeusts", Ecosystem.PYPI, "requirements.txt", "==2.31.0"),
        PackageSpec("huggingface-auto-quantizer-pro", Ecosystem.PYPI, "requirements.txt", ">=1.0"),
        PackageSpec("express", Ecosystem.NPM, "package.json", "^4.19.2"),
        PackageSpec("react-ai-state-magic", Ecosystem.NPM, "package.json", "^0.0.1"),
    ]
    meta = {
        "pypi:requests": RegistryMetadata(
            name="requests",
            ecosystem=Ecosystem.PYPI,
            exists=True,
            created_at=now - timedelta(days=4800),
            release_count=152,
            has_repository_url=True,
            has_description=True,
            maintainer_count=3,
        ),
        "pypi:llm-fast-json-helper": RegistryMetadata(
            name="llm-fast-json-helper",
            ecosystem=Ecosystem.PYPI,
            exists=True,
            created_at=now - timedelta(days=3),
            release_count=1,
            has_repository_url=False,
            has_description=True,
            maintainer_count=1,
        ),
        "pypi:reqeusts": RegistryMetadata(
            name="reqeusts",
            ecosystem=Ecosystem.PYPI,
            exists=True,
            created_at=now - timedelta(days=12),
            release_count=1,
            has_repository_url=False,
            has_description=False,
            maintainer_count=1,
        ),
        "pypi:huggingface-auto-quantizer-pro": RegistryMetadata(
            name="huggingface-auto-quantizer-pro",
            ecosystem=Ecosystem.PYPI,
            exists=False,
        ),
        "npm:express": RegistryMetadata(
            name="express",
            ecosystem=Ecosystem.NPM,
            exists=True,
            created_at=now - timedelta(days=5200),
            release_count=280,
            has_repository_url=True,
            has_description=True,
            maintainer_count=5,
        ),
        "npm:react-ai-state-magic": RegistryMetadata(
            name="react-ai-state-magic",
            ecosystem=Ecosystem.NPM,
            exists=True,
            created_at=now - timedelta(days=5),
            release_count=1,
            has_repository_url=False,
            has_description=False,
            maintainer_count=1,
        ),
    }
    return specs, meta
