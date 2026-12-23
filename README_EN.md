# Slop-Squatting Guard (`slopguard`)

[![Python 3.9+](https://img.shields.io/badge/python-3.9+-blue.svg)](https://www.python.org/downloads/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen.svg)](#why-slop-squatting-guard)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

> **Block AI-hallucinated & newly squatted packages before they hit your machine or CI pipeline.**

[中文文档](README.md)

---

## What is Slop-Squatting?

Coding LLMs frequently hallucinate plausible-sounding package names that do not exist (e.g., `huggingface-auto-quantizer-pro` or `llm-fast-json-helper`). Attackers monitor these repeated hallucinations and register malicious packages under those exact names on **PyPI**, **npm**, and **crates.io**—a supply-chain attack known as **slop-squatting**.

**Slop-Squatting Guard (`slopguard`)** is a lightweight, **zero-dependency** local install wrapper and CI scanner that inspects package provenance before installation or merge.

## Key Features

- **Zero Runtime Dependencies**: Written in pure Python 3.9+ standard library—easy to audit and drop into any environment.
- **Multi-Ecosystem Support**: Inspects **PyPI (`pip`)**, **npm**, and **crates.io (`Cargo`)** registries.
- **Real-Time Risk Scoring (0–100)**:
  - Flags **non-existent / hallucinated** packages (`CRITICAL`)
  - Flags **newly registered** packages (`< 7 days` or `< 30 days`)
  - Detects **typosquatting** against popular libraries (Levenshtein + similarity matching)
  - Checks missing source repository URLs, missing descriptions, and single-release packages
- **Safe Install Wrapper**: Wrap `pip`, `npm`, or `cargo` installs so risky packages are blocked *before* any install script runs.
- **CI-Ready Outputs**: Terminal (ANSI), JSON, and GitHub Markdown table outputs with non-zero exit codes.

## Quick Start

### 1. Run the Offline Demo (Instant Preview)

No installation or internet required—see how `slopguard` flags hallucinated, typosquatted, and brand-new packages:

```bash
PYTHONPATH=src python3 -m slopguard --demo
```

### 2. Install Locally

```bash
pip install -e .
```

### 3. Scan a Project Directory

Auto-detects `requirements.txt`, `pyproject.toml`, `package.json`, and `Cargo.toml`:

```bash
slopguard scan .
```

### 4. Check Specific Packages Directly

```bash
slopguard check pypi requests llm-fast-json-helper
slopguard check npm express react-ai-state-magic
```

### 5. Safe Install Wrapper

Verify packages *before* running `pip install` or `npm install`:

```bash
slopguard install pip requests fastapi
slopguard install npm express axios
```

## Example Output

```text
Slop-Squatting Guard Report
====================================================================
[CRITICAL] pypi:huggingface-auto-quantizer-pro   score= 90/100  age=n/a
           - Package does NOT exist on registry (likely AI hallucination / slop-squatting target)
[CRITICAL] pypi:reqeusts                         score=100/100  age=12d
           - Name closely resembles popular package 'requests' (typosquat risk)
           - Newly registered package (12d old < 30d policy threshold)
           - Very few releases published (1)
           - Missing source repository URL in registry metadata
[HIGH    ] pypi:llm-fast-json-helper             score= 85/100  age=3d
           - Brand-new package registered 3d ago (< 7d high-risk window)
           - Very few releases published (1)
           - Missing source repository URL in registry metadata
[SAFE    ] pypi:requests                         score=  0/100  age=4800d
           - Established package (4800d old, 152 releases)
--------------------------------------------------------------------
Checked 6 package(s) | Threshold: HIGH | Result: FAIL (4 blocked >= HIGH)
```

## Policy Configuration (`.slopguard.json`)

Copy `.slopguard.example.json` to `.slopguard.json` in your repository root to customize thresholds and allowlists:

```json
{
  "min_age_days": 30,
  "min_releases": 2,
  "fail_on": "HIGH",
  "allowlist": ["my-internal-helper"],
  "denylist": ["known-bad-package"]
}
```

## GitHub Actions CI Integration

```yaml
- name: Run Slop-Squatting Guard
  run: |
    pip install -e .
    slopguard scan . --format markdown
```

## Running Tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## License

MIT License — see [LICENSE](LICENSE) for details.
