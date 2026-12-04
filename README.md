# evidence-web

Make web evidence honest.

`evidence-web` is a small, dependency-light toolkit for agents that read the
public web and need to tell the difference between *"the page said no"* and
*"I never actually read the page"*. It has no LLM in it and no opinion about what
you do with the content: it validates targets, guards transports, observes
rendered pages, selects verbatim passages, and runs declarative source recipes.


## Demo Video

[![Watch evidence-web demo](assets/demo-poster.png)](assets/demo.mp4)

*[Watch the 15-second interactive product demo (MP4)](assets/demo.mp4)*

## The problem: four ways a 200 lies to you

An agent that fetches pages and trusts the result will, sooner or later, present
a confident wrong answer. Each of these failures produces **HTTP 200** and no
error, so nothing in the pipeline raises:

1. **A 200 CAPTCHA.** A bot wall serves a challenge page with a success status.
   The HTML parses to zero results, and the agent reports "no results" for a
   company that exists. The same is true for a provider that quietly drops a
   request ("engine shedding") and returns an empty shell.
2. **An SSRF redirect.** The URL was checked before the request, but the server
   answers `302` to `http://169.254.169.254/…` or a hostname that resolves to a
   private address. One unchecked hop reaches the cloud metadata endpoint.
3. **An unhydrated shell.** The page is a JavaScript app. The server HTML is a
   `<div id="app"></div>` skeleton; the inventory exists only after hydration.
   The agent concludes the inventory is empty.
4. **Context cannibalization.** One `max_total_fetches` budget is shared by the
   cheap evidence stage and the expensive enrichment stage. Enrichment spends it
   first, and the run ends with contacts for accounts it never qualified.

`evidence-web` addresses each failure with a small, testable module, and makes
the *completeness* of every observation explicit so a consumer can tell a
verified fact from a guess.

## Install

```sh
pip install "git+https://github.com/MarkLernReBar/evidence-web.git"
pip install "evidence-web[tls] @ git+https://github.com/MarkLernReBar/evidence-web.git"
pip install "evidence-web[browser] @ git+https://github.com/MarkLernReBar/evidence-web.git"
```

Python 3.11 or newer.

## Quickstart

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

Run the offline end-to-end proof:

```sh
PYTHONPATH=src python3 examples/demo.py
```

It runs an SSRF block, a CAPTCHA guard decision, an HTML-to-verbatim parse, a
declarative recipe with a homonym rejection, a budget reservation, and a real
subprocess TLS-pool fetch against a local `http.server` — all with no external
network.

## Architecture

Every fetch travels the same path: validate and pin the target first, observe
or fetch it through a guarded transport, decide whether the response is even
usable, and only then extract evidence. Each stage refuses rather than passing a
bad result downstream.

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

## Module guide

| Module | What it makes honest |
| --- | --- |
| `url_safety` | SSRF: scheme/credential/hostname validation, public-only DNS resolution, socket-level DNS pinning, and per-hop redirect re-validation. |
| `tls_pool` | TLS fingerprinting: a subprocess-isolated `curl_cffi` worker pool speaking JSON lines, with a clean `httpx` fallback that reports which handshake it used. |
| `serp_guard` | 200-CAPTCHA and engine shedding: a typed transport verdict that separates *challenge*, *http_error*, *unverified_empty*, and a genuinely *ok* empty state. |
| `ax_observe` | Unhydrated shells: `Accessibility.getFullAXTree` + `DOMSnapshot` parsed into one typed observation, with `renderComplete` / `negativeEvidenceAllowed` flags. |
| `passage_select` | Context waste: structure-aware splitting of HTML/JSON/XML/text into verbatim blocks, BM25 scoring, and token-budgeted windowed selection. |
| `recipe_runner` | Arbitrary-code risk: declarative Pydantic recipes with a zero-`eval` path grammar, homonym guards, value grounding, and canary verification. |
| `cdx_fallback` | Dead pages: SSRF-safe Common Crawl CDX lookup and bounded WARC HTML recovery. |
| `budget_governor` | Cannibalization: a protected evidence floor, gated enrichment, rollover, and a discovery stall exit. |

## Command line

```sh
evidence-web check-url https://example.org/providers
evidence-web parse-blocks page.html --query "phone number" --max-tokens 800
evidence-web run-recipe recipe.json --account account.json --fixture response.json
```

## Design principles

- **Fail closed.** An unclassifiable address is refused, an unregistered empty
  state is not a clean empty, and an incomplete render permits no negative
  conclusion.
- **No hidden success.** A refusal is a typed error or an explicit status, never
  a silent empty result.
- **Data, not code.** Recipes are declarative; the runner never evaluates them,
  and it proves that by walking its own AST.
- **Verbatim or nothing.** A selected passage is always an exact slice of the
  source document, checkable with `verify_verbatim`.

See [`docs/architecture.md`](docs/architecture.md) for the reasoning behind each
design.

## License

MIT. See [`LICENSE`](LICENSE).
