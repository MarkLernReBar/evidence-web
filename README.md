# evidence-web

**Separate "the page said no" from "I never read the page" across the four ways HTTP 200 lies to web agents.**
`evidence-web` guards public-web acquisition with SSRF DNS-pinned fetching, subprocess TLS pooling, fail-closed CAPTCHA and engine-shedding verdicts, CDP render-completeness flags, zero-`eval` recipes, and two-phase fetch budgets on Python 3.11+ with `pydantic`, `beautifulsoup4`, and `httpx`.

[![CI](https://github.com/MarkLernReBar/evidence-web/actions/workflows/ci.yml/badge.svg)](https://github.com/MarkLernReBar/evidence-web/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
![Tests: 208 passed](https://img.shields.io/badge/tests-208%20passed-brightgreen)
![Deps: pydantic | beautifulsoup4 | httpx](https://img.shields.io/badge/deps-pydantic%20%7C%20beautifulsoup4%20%7C%20httpx-informational)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

![evidence-web demo](assets/demo.gif)

[Watch full-resolution MP4](assets/demo.mp4)

## Why standard approaches break

An agent that fetches URLs and trusts HTTP 200 turns transport failures into confident wrong facts. None of these failures raise an HTTP exception.

| Failure mode | What naive setups do | What evidence-web guarantees mechanically |
| --- | --- | --- |
| HTTP 200 CAPTCHAs | Parse zero results from a bot-wall challenge page served with status 200 and report that a real company does not exist. | `assess_transport` in `serp_guard` detects challenge assets, containers, and titles and returns `verdict="challenge"`. |
| Silent engine shedding | Treat an empty shell from a quietly dropped upstream engine as a verified empty page. | `assess_transport` fails closed as `verdict="unverified_empty"` unless the HTML contains a registered empty-state marker. |
| HTTP 302 SSRF redirects | Validate the initial URL once, then follow a 302 redirect to `http://169.254.169.254/` or a private address. | `validate_and_resolve` and `pin_target` enforce public-only DNS, socket-level IP pinning with original `Host` and TLS SNI, and per-hop redirect checks. |
| Blank JavaScript skeletons | Fetch an unhydrated `<div id="app"></div>` shell with HTTP 200 and conclude the site has zero inventory. | `ax_observe` combines `Accessibility.getFullAXTree` and `DOMSnapshot` into explicit `renderComplete` and `negativeEvidenceAllowed` flags. |
| Fetch budget cannibalization | Share one `max_total_fetches` limit across cheap evidence and expensive enrichment so enrichment drains the budget first. | `budget_governor` protects a phase-1 evidence floor, gates non-hot phase-2 enrichment, and halts after repeated flat discovery batches. |

## Verify in 30 seconds

Install the package, run all 208 tests, and execute the offline proof against a local `http.server` with zero API keys and zero external network calls:

```sh
pip install -e ".[dev]"
pytest -q
PYTHONPATH=src python3 examples/demo.py
```

Or install from GitHub with optional TLS (`curl_cffi`) and browser (`playwright`) extras:

```sh
pip install "git+https://github.com/MarkLernReBar/evidence-web.git"
pip install "evidence-web[tls] @ git+https://github.com/MarkLernReBar/evidence-web.git"
pip install "evidence-web[browser] @ git+https://github.com/MarkLernReBar/evidence-web.git"
```

Excerpt from running `PYTHONPATH=src python3 examples/demo.py`:

```text
1. SSRF validation and DNS pinning
  refused http://localhost/admin: local hostname is not allowed: localhost
  refused http://169.254.169.254/latest/meta-data/: target resolved to a known metadata endpoint: 169.254.169.254
  refused http://10.0.0.5/internal: target resolved to a non-public address: 10.0.0.5
  pinned request connects to https://93.184.216.34/providers with Host=example.org

2. Transport guard: CAPTCHA vs genuine empty vs shedding
  200 CAPTCHA   -> verdict=challenge signals=('challenge_asset', 'challenge_container', 'challenge_title')
  zero items    -> verdict=unverified_empty (zero parsed items without an empty-state marker (possible engine shedding))
  marked empty  -> verdict=ok empty_verified=True

4. Declarative recipe with a homonym guard
  TX account -> status=ok fields={'company': 'Sunrise Dental Inc', 'state': 'TX', 'phone': '(214) 555-1212', 'license': 'TX-DEN-4471'}
  canary -> ok=True passed=1/1

5. Two-phase fetch budget governance
  enrichment request 50 before evidence is done -> False (phase1_floor_protected_against_cannibalization)
  discovery stall exit -> (True, 'stall_exit:3_consecutive_flat_batches')

6. Subprocess TLS pool against a local http.server
  fetch http://127.0.0.1:51205/index.html -> ok=True status=200 backend=curl_cffi
  require_public pool refusing localhost -> ok=False error=target resolved to a non-public address: 127.0.0.1

demo complete: every step passed
```

## Architecture and core mechanics

Every fetch follows one guarded path. The pipeline validates and pins the target IP first, fetches or renders through an isolated transport, checks whether the response is usable evidence, and only then extracts verbatim blocks or recipe fields. Each stage refuses bad inputs instead of passing silent empty data downstream.

```mermaid
flowchart LR
    URL(["URL"]) --> SAFETY["url_safety<br/>SSRF + DNS pin"]
    SAFETY --> TRANSPORT{"transport"}
    TRANSPORT --> TLS["tls_pool<br/>curl_cffi / httpx"]
    TRANSPORT --> AX["ax_observe<br/>CDP a11y + DOM"]
    TLS --> GUARD["serp_guard<br/>challenge vs empty"]
    AX --> GUARD
    GUARD --> EVIDENCE{"evidence"}
    EVIDENCE --> PASSAGES["passage_select"]
    EVIDENCE --> RECIPES["recipe_runner"]
    EVIDENCE --> CDX["cdx_fallback"]
```

### Module guide

| Module | Failure mode prevented | Mechanism |
| --- | --- | --- |
| `url_safety` | SSRF and DNS rebinding | Validates schemes, credentials, and hostnames, resolves public-only DNS, pins target sockets, and re-validates every redirect hop. |
| `tls_pool` | TLS fingerprint blocks and worker crashes | Runs a subprocess-isolated `curl_cffi` worker pool over JSON lines, falling back to `httpx` while reporting which handshake ran. |
| `serp_guard` | 200 CAPTCHAs and engine shedding | Emits a typed transport verdict distinguishing `challenge`, `http_error`, `unverified_empty`, and verified `ok` empty states. |
| `ax_observe` | Unhydrated JavaScript shells | Combines `Accessibility.getFullAXTree` and `DOMSnapshot` into one typed observation with `renderComplete` and `negativeEvidenceAllowed` flags. |
| `passage_select` | Prompt truncation and context bloat | Splits HTML, JSON, XML, and text into verbatim structural blocks, scores them with BM25, and applies token-budgeted windowed selection. |
| `recipe_runner` | Arbitrary code execution in scrapers | Runs declarative Pydantic recipes with a zero-`eval` path grammar, homonym guards, value grounding, and canary checks. |
| `cdx_fallback` | Dead or delisted pages | Performs SSRF-safe Common Crawl CDX lookups and bounded WARC HTML recovery. |
| `budget_governor` | Budget cannibalization | Reserves a protected evidence floor, gates phase-2 enrichment by tier, rolls over unused budget, and exits stalled discovery. |

### Python API example

```python
from evidence_web import (
    assess_transport,            # 200-CAPTCHA vs genuine empty vs shedding
    parse_structured_blocks,     # verbatim structural blocks
    select_passages,
    validate_and_resolve,        # SSRF validation + DNS pinning
    pin_target,
)

# 1. Validate a target before you fetch it, and pin the validated address.
target = validate_and_resolve("https://example.org/providers")
pinned = pin_target(target)      # connects to the IP, keeps Host + TLS SNI
print(pinned.url, pinned.headers)  # https://93.184.216.34/providers {'Host': 'example.org'}

# 2. Never treat a zero-result 200 as an empty page unless it proved itself.
body = '<html><body><div id="empty-state">No records</div></body></html>'
assessment = assess_transport("registry", 200, body, parsed_items=0)
# Unknown engine with 0 parsed items fails closed as "unverified_empty"
assert assessment.verdict == "unverified_empty"

# 3. Split a page into verbatim blocks and answer a question from them.
html = "<html><body><h1>Acme Co</h1><p>Phone: (214) 555-1212</p></body></html>"
document = parse_structured_blocks(html, "html")
selection = select_passages(document.blocks, "phone number", max_tokens=800)
print(selection.text())
```

### Command line

```sh
evidence-web check-url https://example.org/providers
evidence-web parse-blocks page.html --query "phone number" --max-tokens 800
evidence-web run-recipe recipe.json --account account.json --fixture response.json
```

## Design principles

- **Fail closed.** An unclassifiable address is refused, an unregistered empty state is never marked clean empty, and an incomplete render blocks negative conclusions.
- **No hidden success.** Every refusal returns a typed error or explicit status instead of a silent empty result.
- **Data instead of code.** Recipes are declarative schemas. The runner never calls `eval` or `exec`, and its test suite proves that invariant by inspecting its own AST.
- **Verbatim or nothing.** Every selected passage is an exact slice of the source document, verifiable with `verify_verbatim`.

## Development

```sh
ruff check src tests examples
mypy src --ignore-missing-imports
pytest -v
PYTHONPATH=src python3 examples/demo.py
```

See [Architecture overview](docs/architecture.md) for the design rationale behind every module.

<!-- PORTFOLIO_STACK_START -->
## Part of the Proof-Carrying Agents stack

This repository belongs to **Layer 1. Honest perception, prospect intelligence, and grounded decisions** in Mark Lerner's open-source [Proof-Carrying Agents portfolio](https://github.com/MarkLernReBar). Every repository replaces prompt guesswork with a mechanical check you can verify offline.

| Repository | Mechanical guarantee |
| --- | --- |
| [openprospect](https://github.com/MarkLernReBar/openprospect) | Open-source, provider-agnostic B2B prospect research and enrichment plugin for Claude Code, Codex, Cursor, and Antigravity (8 skills, 10 MCP tools) |
| [domain-footprint-probe](https://github.com/MarkLernReBar/domain-footprint-probe) | Zero-LLM operational software fingerprinter, static-plus-XHR inventory counter, zero-eval recipe compiler, and public registry clients |
| [localcrawl](https://github.com/MarkLernReBar/localcrawl) | Self-hosted, SSRF-hardened Firecrawl-compatible API, CLI, Python SDK, and MCP server |
| [conformal-discovery-bandit](https://github.com/MarkLernReBar/conformal-discovery-bandit) | Cold-start conformal threshold calibrator, 4-channel SPRT discovery bandit, and ground-truth-free decision-drift ledger |
| [decision-spec](https://github.com/MarkLernReBar/decision-spec) | YAML decision compiler with selection over generation and conformal calibration |
| **evidence-web** (this repo) | SSRF DNS-pinned web fetch, HTTP 200 CAPTCHA guards, and CDP render checks |
| [quotebank](https://github.com/MarkLernReBar/quotebank) | Zero-AWS TypeScript HMAC search relays, R2 Page Bank, DO pacer, and 0ms quote verification |
| [fact-truth-spine](https://github.com/MarkLernReBar/fact-truth-spine) | Prompt-injection HTML sanitizer, exact-offset UUIDv5 fact spine, 6-stage eligibility DAG, and 9-dim supply safety |
| [mail-oracle](https://github.com/MarkLernReBar/mail-oracle) | Pure-Python RFC 1035 DNS topology, 4-tier email lattice, and zero-false-verified QA |
| [measured-osint-skills](https://github.com/MarkLernReBar/measured-osint-skills) | Holdout-measured OSINT agent skills with explicit refusal contracts |
| [mobile-intel-waterfall](https://github.com/MarkLernReBar/mobile-intel-waterfall) | 4-tier early-stop mobile discovery waterfall with cached Twilio Lookup validation |

Explore all 6 layers and the complete 50-repository architecture map on the [MarkLernReBar profile](https://github.com/MarkLernReBar).
<!-- PORTFOLIO_STACK_END -->

## License

MIT License. Copyright (c) 2026 Mark Lerner. See [LICENSE](LICENSE).
