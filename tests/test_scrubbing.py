"""Repo-level checks: the package imports clean and carries no private strings.

The banned terms and secret prefixes are assembled from fragments so that this
test file does not itself contain the literals it is looking for.
"""

from __future__ import annotations

import re
from pathlib import Path

import evidence_web

REPO_ROOT = Path(__file__).resolve().parent.parent
SKIP_DIRS = {".git", ".venv", "__pycache__", ".pytest_cache", ".ruff_cache", "node_modules"}

# Distinctive names that must never appear in a public artifact.
_BANNED_WORDS = [
    "full" + "bay",
    "rent" + "vine",
    "service" + "core",
    "breeze" + "way",
    "safety" + "chain",
    "inn" + "flow",
    "boost" + "lingo",
    "floor" + "zap",
    "pro" + "shop",
    "smart" + "moving",
    "field" + "flo",
    "inner" + "gy",
    "ati" + "co",
    "re" + "bar",
    "ver" + "se",
]
_BANNED_SUBSTRINGS = [
    "re" + "barhq",
    "re" + "bar-prospect-capsules",
    "mute" + "-breeze",
    "mlerner@" + "re" + "barhq",
    "mlerner@" + "get" + "ati" + "co",
]

# Secret shapes that must never be committed.
_SECRET_PATTERNS = [
    re.compile(r"sk" + r"-or-v1-[A-Za-z0-9]{16,}"),
    re.compile(r"sk" + r"-(?:proj|ant)-[A-Za-z0-9_-]{16,}"),
    re.compile(r"\b(?:AK" + r"IA|AS" + r"IA)[0-9A-Z]{16}\b"),
    re.compile(r"\bghp" + r"_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bvf" + r"_[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"re" + r"bar_ddg_[A-Za-z0-9_]+"),
    re.compile("postgres" + r"ql://[^\s\"']+:[^\s\"']+@"),
]


def _iter_text_files() -> list[Path]:
    files: list[Path] = []
    for path in REPO_ROOT.rglob("*"):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.suffix.lower() in {".pyc", ".png", ".jpg", ".jpeg", ".gif", ".webp"}:
            continue
        files.append(path)
    return files


def test_package_imports() -> None:
    assert evidence_web.__version__ == "0.1.0"
    assert callable(evidence_web.assess_transport)
    assert callable(evidence_web.validate_and_resolve)


def test_no_banned_terms_anywhere() -> None:
    offenders: list[str] = []
    for path in _iter_text_files():
        text = path.read_text(encoding="utf-8", errors="ignore").lower()
        for term in _BANNED_WORDS:
            if re.search(r"\b" + re.escape(term) + r"\b", text):
                offenders.append(f"{path.relative_to(REPO_ROOT)}: {term}")
        for fragment in _BANNED_SUBSTRINGS:
            if fragment in text:
                offenders.append(f"{path.relative_to(REPO_ROOT)}: {fragment}")
    assert offenders == [], f"banned terms found: {offenders}"


def test_no_secret_shapes_anywhere() -> None:
    offenders: list[str] = []
    for path in _iter_text_files():
        text = path.read_text(encoding="utf-8", errors="ignore")
        for pattern in _SECRET_PATTERNS:
            if pattern.search(text):
                offenders.append(f"{path.relative_to(REPO_ROOT)}: {pattern.pattern}")
    assert offenders == [], f"secret shapes found: {offenders}"


def test_required_repo_files_exist() -> None:
    for name in ("README.md", "LICENSE", ".gitignore", "pyproject.toml"):
        assert (REPO_ROOT / name).exists(), f"missing {name}"
    assert (REPO_ROOT / "docs" / "architecture.md").exists()
    assert (REPO_ROOT / "examples" / "demo.py").exists()
    assert (REPO_ROOT / "src" / "evidence_web").is_dir()
