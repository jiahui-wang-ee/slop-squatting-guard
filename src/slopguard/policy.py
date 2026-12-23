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
        "setuptools", "pip", "wheel", "virtualenv", "poetry", "black", "flake8", "mypy",
        "ruff", "coverage", "tox", "sphinx", "jinja2", "werkzeug", "gunicorn", "starlette",
        "websockets", "grpcio", "protobuf", "tqdm", "loguru", "python-dotenv", "attrs",
        "dataclasses-json", "marshmallow", "alembic", "psycopg2-binary", "pymongo", "mysqlclient",
        "elasticsearch", "kafka-python", "pika", "paramiko", "fabric", "ansible", "docker",
        "kubernetes", "google-cloud-storage", "azure-storage-blob", "botocore", "s3transfer",
        "opencv-python", "scikit-image", "seaborn", "plotly", "bokeh", "altair", "streamlit",
        "gradio", "dash", "xgboost", "lightgbm", "catboost", "statsmodels", "sympy", "networkx",
        "nltk", "spacy", "gensim", "sentence-transformers", "datasets", "accelerate", "peft",
        "diffusers", "tiktoken", "chromadb", "pinecone-client", "weaviate-client", "qdrant-client",
        "llama-index", "crewai", "autogen", "ollama", "groq", "mistralai", "cohere",
        "selenium", "playwright", "scrapy", "parsel", "cssselect", "html5lib", "soupsieve",
        "openpyxl", "xlrd", "xlsxwriter", "python-docx", "python-pptx", "reportlab", "fpdf2",
        "pypdf", "pdfplumber", "pymupdf", "qrcode", "barcode", "twilio", "sendgrid", "stripe",
        "paypalrestsdk", "passlib", "bcrypt", "pyjwt", "oauthlib", "requests-oauthlib",
        "python-dateutil", "pytz", "arrow", "pendulum", "babel", "regex", "charset-normalizer",
        "certifi", "idna", "six", "packaging", "importlib-metadata", "typing-extensions",
    },
    Ecosystem.NPM: {
        "react", "react-dom", "next", "vue", "angular", "express", "axios", "lodash",
        "typescript", "webpack", "vite", "eslint", "prettier", "tailwindcss", "zod",
        "chalk", "commander", "dotenv", "jsonwebtoken", "mongoose", "prisma", "jest",
        "vitest", "openai", "langchain", "moment", "dayjs", "uuid", "cors", "rxjs",
        "react-router", "react-router-dom", "redux", "react-redux", "@reduxjs/toolkit",
        "zustand", "mobx", "svelte", "nuxt", "gatsby", "astro", "remix", "solid-js",
        "jquery", "underscore", "ramda", "date-fns", "luxon", "numeral", "validator",
        "yup", "ajv", "joi", "class-validator", "reflect-metadata", "typeorm", "sequelize",
        "knex", "pg", "mysql2", "mongodb", "redis", "ioredis", "socket.io", "ws",
        "fastify", "koa", "nest", "@nestjs/core", "hapi", "body-parser", "cookie-parser",
        "express-session", "passport", "bcrypt", "bcryptjs", "helmet", "morgan", "winston",
        "pino", "debug", "nodemon", "ts-node", "tsx", "esbuild", "rollup", "parcel",
        "babel", "@babel/core", "sass", "less", "postcss", "autoprefixer", "styled-components",
        "emotion", "@emotion/react", "framer-motion", "gsap", "three", "babylonjs",
        "chart.js", "d3", "echarts", "leaflet", "mapbox-gl", "turf", "sharp", "jimp",
        "multer", "formidable", "archiver", "fs-extra", "glob", "rimraf", "mkdirp",
        "inquirer", "yargs", "minimist", "semver", "chokidar", "concurrently", "cross-env",
        "puppeteer", "playwright", "cypress", "@playwright/test", "mocha", "chai", "sinon",
        "supertest", "testing-library", "@testing-library/react", "storybook", "tailwind-merge",
        "clsx", "classnames", "react-hook-form", "formik", "react-query", "@tanstack/react-query",
        "swr", "graphql", "apollo-client", "@apollo/client", "urql", "trpc", "@trpc/server",
        "socket.io-client", "pusher-js", "firebase", "supabase", "@supabase/supabase-js",
        "stripe", "twilio", "nodemailer", "sendgrid", "@sendgrid/mail", "aws-sdk",
        "@aws-sdk/client-s3", "googleapis", "openai", "anthropic", "@anthropic-ai/sdk",
    },
    Ecosystem.CARGO: {
        "serde", "serde_json", "tokio", "reqwest", "clap", "anyhow", "thiserror",
        "rand", "regex", "chrono", "tracing", "axum", "actix-web", "sqlx", "hyper",
        "futures", "log", "env_logger", "uuid", "rayon", "itertools", "bytes",
        "syn", "quote", "proc-macro2", "serde_derive", "tokio-util", "tower", "tower-http",
        "warp", "rocket", "poem", "salvo", "actix", "actix-rt", "async-trait", "futures-util",
        "pin-project", "pin-project-lite", "once_cell", "lazy_static", "parking_lot", "dashmap",
        "crossbeam", "crossbeam-channel", "flume", "tokio-stream", "async-stream", "futures-core",
        "url", "percent-encoding", "form_urlencoded", "http", "httparse", "mime", "headers",
        "cookie", "tower-service", "hyper-util", "h2", "http-body", "http-body-util",
        "openssl", "rustls", "webpki-roots", "native-tls", "ring", "sha2", "md5", "hmac",
        "base64", "hex", "data-encoding", "digest", "signature", "ed25519-dalek", "curve25519-dalek",
        "rand_core", "rand_chacha", "getrandom", "libc", "winapi", "windows-sys", "nix",
        "mio", "socket2", "signal-hook", "ctrlc", "dirs", "home", "tempfile", "fs-err",
        "walkdir", "glob", "ignore", "regex-syntax", "aho-corasick", "memchr", "bstr",
        "nom", "pest", "lalrpop", "unicode-ident", "unicode-width", "textwrap", "termcolor",
        "atty", "is-terminal", "anstyle", "colorchoice", "clap_builder", "clap_derive",
        "toml", "toml_edit", "serde_yaml", "serde_urlencoded", "bincode", "rmp-serde",
        "csv", "quick-xml", "roxmltree", "json5", "config", "dotenvy", "figment",
        "diesel", "sea-orm", "rusqlite", "sled", "rocksdb", "redis", "mongodb", "postgres",
        "tokio-postgres", "deadpool", "bb8", "r2d2", "mysql", "sqlx-core", "sea-query",
        "image", "imageproc", "resvg", "tiny-skia", "fontdue", "ab_glyph", "raqote",
        "wgpu", "winit", "egui", "eframe", "bevy", "ggez", "macroquad", "sdl2",
        "nalgebra", "ndarray", "statrs", "rustfft", "num-traits", "num-complex", "ordered-float",
        "criterion", "proptest", "quickcheck", "mockall", "assert_cmd", "predicates", "insta",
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
