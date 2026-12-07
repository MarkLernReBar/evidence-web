# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2025-12-03

Initial release: a small, dependency-light toolkit that makes the difference
between *"the page said no"* and *"I never actually read the page"* explicit.

### Added

- **`url_safety`** — SSRF-safe URL handling: scheme, credential, and
  local-hostname validation; public-only DNS resolution; socket-level DNS
  pinning that preserves the `Host` header and TLS SNI; and per-hop redirect
  re-validation.
- **`tls_pool`** — a subprocess-isolated pool of TLS-impersonating
  (`curl_cffi`) fetch workers speaking JSON lines, with a clean `httpx`
  fallback that reports which handshake served every request.
- **`serp_guard`** — a typed transport verdict that separates a 200 CAPTCHA
  (`challenge`), an HTTP error, an unregistered empty state
  (`unverified_empty`), engine shedding, and a genuinely verified empty result.
- **`ax_observe`** — `Accessibility.getFullAXTree` and
  `DOMSnapshot.captureSnapshot` parsed into one typed observation, with
  `renderComplete` / `negativeEvidenceAllowed` gating on completeness.
- **`passage_select`** — structure-aware splitting of HTML, JSON, XML, and text
  into verbatim blocks with BM25 scoring and a token-budgeted selection.
- **`recipe_runner`** — declarative Pydantic recipes with a zero-`eval` path
  grammar, homonym guards, value grounding, and canary verification.
- **`cdx_fallback`** — SSRF-safe Common Crawl CDX lookup and bounded WARC HTML
  recovery for pages that no longer answer.
- **`budget_governor`** — a protected evidence floor, gated enrichment
  rollover, and a discovery stall exit.
- A `evidence-web` command line (`check-url`, `parse-blocks`, `run-recipe`) and
  an offline end-to-end proof at `examples/demo.py`.

### Security

- SSRF validation is fail-closed: an address that cannot be classified as
  globally routable is refused, not allowed.
- DNS pinning closes the rebinding window between validation and connection.
- Recipes are data, never code: the runner walks its own AST to prove it never
  calls `eval` or `exec` on a recipe.
- A partial render never permits a negative conclusion.

### Packaging

- Ships `py.typed` (PEP 561) with inline type annotations; `mypy src
  --ignore-missing-imports` is clean.

[0.1.0]: https://github.com/MarkLernReBar/evidence-web/releases/tag/v0.1.0
