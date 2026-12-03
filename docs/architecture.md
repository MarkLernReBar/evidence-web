# Architecture

`evidence-web` is a set of small, independently testable modules. This document
explains the five design decisions that carry the most weight, the failure each
one removes, and the trade-off it accepts.

The modules share one stance: **a silent success is worse than a loud failure.**
Every module either produces evidence that can be checked or refuses with a
typed reason. None of them converts an uncertain outcome into an empty result.

---

## 1. SSRF: validate, then pin, then re-validate every hop

### The failure

Server-side request forgery is usually described as "the URL points somewhere
private". In practice there are three distinct holes:

- **The target is private.** `http://169.254.169.254/…`, `http://10.0.0.5/…`,
  `http://localhost/…`, or a public-looking hostname whose A record is RFC1918.
- **The target becomes private after the check.** A name resolves to a public
  address during validation and to `127.0.0.1` a millisecond later, when the
  HTTP client resolves it again. This is DNS rebinding.
- **The first hop is public and the second is not.** A `302` to a private host
  defeats any check performed only on the original URL.

### The model

```
validate_url_syntax(url)
  ├─ scheme must be http/https
  ├─ no embedded credentials
  ├─ hostname must not be localhost/.local/.internal/.home.arpa/…
  └─ an IP literal must already be global

resolve_public_addresses(hostname, port)
  └─ EVERY answer must be globally routable, or the whole hostname is refused

pin_target(target)
  └─ rewrite the URL to the numeric address, keep Host header and TLS SNI
```

Validation and use are separated on purpose. `validate_and_resolve` returns a
`ValidatedTarget` carrying the addresses it approved; `pin_target` rewrites the
request so the socket connects to one of those addresses. The HTTP client never
performs its own lookup, so there is no window between the check and the
connection. `safe_get` applies the same sequence to every redirect hop: it does
not hand `follow_redirects` to the client, because that would let the client
follow a `Location` that was never validated.

The TLS SNI value is preserved so pinning does not break virtual hosting, and
the `Host` header is set explicitly for the same reason. An IPv6 literal is
bracketed; a non-default port is carried into both the connect address and the
`Host` header.

### Trade-off

Pinning means a hostname that load-balances across several public addresses will
be pinned to one of them for the life of the request. That is the correct
behavior here: re-resolving is exactly the hazard being removed. `_require_global_address`
is strict by construction — it refuses multicast, reserved, and unspecified
addresses as well as private ones — so a validator bug fails toward refusal.

---

## 2. Negative-evidence-aware scoped rendering

### The failure

A JavaScript application returns a shell. The visible inventory exists only
after the app hydrates. An agent that reads the static HTML sees an empty
container and reports that the inventory is empty — a *negative* conclusion
drawn from content that was never present.

The mirror-image failure is subtler. When a render is *partial* (an XHR was
blocked, a widget failed), the DOM still contains real facts. Refusing to use
any of it throws away evidence; using all of it invites the same negative
conclusion from a page that never finished loading.

### The model

`ax_observe` collects the browser's own accessibility tree
(`Accessibility.getFullAXTree`) and a DOM snapshot
(`DOMSnapshot.captureSnapshot`), and parses both into one `AxPageObservation`.
Alongside the nodes it carries a `RenderState`:

```json
{
  "renderComplete": false,
  "negativeEvidenceAllowed": false,
  "blockedResourceTypes": ["XHR"],
  "warnings": ["incomplete_browser_render"]
}
```

The rule is one sentence: **a consumer may validate facts that are present in
the DOM, but may not infer an absence from anything missing.**

- `renderComplete` is `false` when any needed resource was blocked or any render
  warning was raised.
- `negativeEvidenceAllowed` follows from `renderComplete`. It is the flag a
  consumer must check before writing "no results found".
- Positive facts in a partial DOM remain usable. The observation is not thrown
  away; it is *labeled*.

The observer is deliberately split into a pure core (`parse_ax_tree`,
`parse_dom_snapshot`, `build_ax_observation`, `find_search_controls`) and a thin
async wrapper (`collect_observation`, `observe_page`). The core takes CDP JSON
and is testable without a browser; the wrapper takes any object with an async
`send(method, params)`, which is what Playwright's `CDPSession` provides. There
is no import of Playwright in the module, so the package works without the
`browser` extra.

### Trade-off

The control-finding heuristics (`find_search_controls`) are conservative and
report a `confidence` of `high`/`medium`/`low`/`none` rather than a boolean. A
control is only selected when its accessible name looks like the thing it is.
`validate_safe_control_ref` refuses a control that is hidden, transparent,
off-screen, zero-area, or unnamed — clicking the wrong element is a silent
action, so the default is refusal.

---

## 3. Subprocess TLS isolation

### The failure

Anti-bot systems fingerprint the TLS ClientHello (JA3/JA4) before reading a
header. A request from a Python HTTP client presents a Python fingerprint and is
refused while a real Chrome handshake succeeds. The fix is to reuse Chrome's
handshake via `curl_cffi`. The hazard is that `curl_cffi` links its own TLS
stack and native code: a crash or memory fault takes down the process, and a
hostile response is parsed in the same address space as the agent.

### The model

```
parent process                         worker process (one per slot)
  TlsPool.fetch(url)  ── JSON line ──▶  read request
    validate + resolve (if public)        curl_cffi (or httpx fallback)
    pass addresses for pinning            pin the socket via CurlOpt.RESOLVE
  ◀────────────── JSON line ───────────  write {status, headers, text, …}
```

- **One line in, one line out.** The protocol is JSON lines on
  stdin/stdout, so the parent and child share no memory.
- **A fetch failure is data.** The worker reports
  `{"ok": false, "error": …}` rather than crashing, so one bad URL cannot
  desynchronize the stream.
- **A crash is survivable.** A reader thread pumps responses into a queue. If
  the worker exits before answering, the parent raises `WorkerCrashedError`,
  restarts the worker (bounded by `max_restarts`), and reports the failed
  request. A timeout raises `WorkerTimeoutError` and restarts the worker.
- **Pinning happens in the child.** The parent validates and resolves the URL
  and passes the addresses; the child pins them onto the socket, so the child's
  connection cannot be re-pointed.
- **The fallback is visible.** When `curl_cffi` is absent the worker answers
  with `httpx` and reports `backend: "httpx"`. The protocol is identical, so no
  caller branches — but every result states which handshake it actually got.

The `--worker` mode is a public entry point (`python -m evidence_web.tls_pool
--worker`), which is what makes the pool testable against a local server without
any mocking.

### Trade-off

A subprocess per slot costs more memory than a thread and adds a serialization
hop. That is the price of not sharing an address space with native code and of
being able to restart a worker that dies. `require_public` defaults to `True`;
a pool that fetches private addresses must say so explicitly, which keeps the
unsafe case greppable.

---

## 4. Zero-eval declarative recipes

### The failure

The easiest way to read a JSON endpoint is a script: build the URL, walk the
response, pick the field. A script is code, so a recipe supplied by a model or a
config file becomes arbitrary code execution with extra steps. Even without
malice, a hand-written parser silently attaches the wrong record: "Sunrise
Dental" in Texas picks up "Sunrise Dental" in Florida.

### The model

A `PublicRecipe` is *data*, and the runner is bounded by construction:

- **Paths are a tiny grammar.** `$`, `$.a.b`, `$.items[0].name`. `parse_safe_path`
  accepts dotted keys and integer indices and nothing else — no attribute
  access, no calls, no operators. Anything else raises `RecipeError`.
- **Templates are placeholders.** `render_template` substitutes `{name}` from a
  variables mapping. There is no format spec, no attribute access, no
  expression evaluation. URL substitution percent-encodes the value.
- **Headers are allowlisted.** `authorization` and `cookie` are refused, so a
  recipe cannot smuggle credentials.
- **Homonym guards.** A record matches an account only when the distinctive
  name tokens overlap *and* the geographic guard agrees. The guard requires a
  matching state by default, which is what rejects the same-name company in
  another state. Legal suffixes and generic words (`inc`, `llc`, `group`,
  `holdings`) are stripped before comparison.
- **Grounding.** Every extracted value is re-checked against the record it came
  from. A value the record does not contain is marked `grounded: false` rather
  than presented as fact.
- **Canaries.** `run_recipe_canary` runs the recipe against known inputs and
  fails when expected fields stop appearing, so a source that changes shape is
  caught before it is trusted.

The zero-eval claim is not a comment; it is checked.
`assert_no_dynamic_execution()` parses this module's own source with `ast` and
returns any `eval`/`exec`/`compile`/`__import__` or process-spawning call site.
The test suite asserts the list is empty.

The transport is injected (`fetch`), so the runner is offline-testable and a
caller can supply its own transport, its own pinning, or a recorded fixture.

### Trade-off

A declarative recipe cannot express arbitrary transformation. Normalization is
limited to a fixed set (`state`, `country`, `zip5`, `naics`, `lower`, `strip`).
When a source needs more than that, the answer is a new named normalizer — code
reviewed once — rather than an expression evaluated per record.

---

## 5. Structure-aware verbatim passage selection

### The failure

Feeding a whole page to a model wastes context on navigation chrome and buries
the answering sentence. Fixed-width chunking is worse: it cuts a table row in
half and presents the halves as separate facts. And once a passage is
paraphrased or summarized, the model cannot quote it as evidence.

### The model

Two steps, in order.

**Split structurally.** HTML is split on block elements (headings, prose, list
items, table cells, code, quotes); JSON on its real object/array structure; XML
on its element tree; plain text on paragraphs and headings. A container that
holds block-level children is dropped in favour of its innermost units, so no
text is duplicated and no text is lost.

**Keep it verbatim.** The splitter first builds a normalized copy of the
document (whitespace collapsed, and tags stripped for HTML) together with an
*offset map* from each normalized character back to its position in the raw
source. Every structural span is translated through that map, so
`block.text == normalized[block.source_start:block.source_end]` holds by
construction. `verify_verbatim` and `verify_document` re-check the invariant,
and the test suite asserts it for every content type.

**Select under a budget.** Blocks are scored with Okapi BM25 against the query;
the highest-scoring blocks are taken until the token budget is spent; the
survivors are re-sorted into document order and grouped into adjacent windows so
the model reads contiguous prose rather than isolated fragments. With no query,
blocks are taken in document order.

JSON and XML blocks carry a structural path (`$.results[0].name`,
`/results[0]/item[0]/name[0]`) so a selected fact can be traced back to the
record it came from.

### Trade-off

Normalization does not decode HTML entities, because decoding would break the
character-for-character offset map that makes verbatim checkable. A block may
therefore contain `&amp;` literally. That is a deliberate trade: exact
provenance is worth more than pretty text, and the consumer can decode a value
it has already verified.

---

## How the modules fit together

```
url_safety ──┬── tls_pool ──────────── transport (pinned, impersonated)
             └── cdx_fallback ──────── historical recovery (SSRF-safe)

serp_guard ────── did the transport actually answer?
ax_observe ────── did the page actually render?
passage_select ── what does the document actually say?
recipe_runner ─── what does the structured source actually contain?
budget_governor ─ who is allowed to spend the fetch budget?
```

Each module is independent and can be used alone. Used together, they answer the
only question that matters for evidence: *is this fact present in something I
actually read, and can I show where?*
