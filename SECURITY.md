# Security Policy

`evidence-web` exists so that an agent reading the public web can tell a refusal
apart from a fact. That makes its own boundaries part of the product, so each
guarantee below is a claim you can test against the source.

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |

## Reporting a vulnerability

Report suspected vulnerabilities through GitHub's private
[Security Advisories](https://github.com/MarkLernReBar/evidence-web/security/advisories/new)
for this repository. Please include a minimal reproduction — a URL payload, an
SSRF target, or a recipe — and the observed versus expected behavior. Do not open
a public issue for an unfixed vulnerability.

## SSRF: untrusted URLs are validated before any request

A model that can choose a URL can be talked into choosing
`http://169.254.169.254/latest/meta-data/` or a hostname that resolves to a
private address. `evidence_web.url_safety` refuses both, and it fails closed:

- **Syntax.** Only `http` and `https` are accepted. Embedded credentials are
  rejected. Local and internal hostnames (`localhost`, `*.local`, `*.internal`,
  `*.corp`, `*.lan`, `metadata.google.internal`, and others) are refused by
  suffix, before DNS, so a hostile resolver cannot answer around the check.
- **Resolution.** Every address a hostname resolves to must be globally
  routable. If any answer is private, loopback, link-local, multicast, reserved,
  or a known cloud-metadata endpoint, the *whole hostname* is refused, not just
  the offending address.
- **Unclassifiable is refused.** An address the validator cannot classify as
  public is rejected rather than allowed.
- **Redirects.** `safe_get` follows redirects one hop at a time, re-validating
  every `Location`, instead of trusting the HTTP client to do it. One unchecked
  hop is the entire attack.

## DNS pinning: the connection goes to the validated address

Validating a hostname and then letting the HTTP client resolve it again leaves a
DNS-rebinding window: the attacker's second lookup returns a private address. To
close it:

- `validate_and_resolve` returns the resolved addresses, and
  `pin_target` / `prepare_pinned_kwargs` rewrite the request to connect to one of
  them while preserving the original `Host` header and the TLS SNI hostname, so
  certificate validation and virtual hosting still work.
- The `tls_pool` worker receives the resolved addresses and pins them at the
  socket level through libcurl's `CURLOPT_RESOLVE`; the child process never
  re-resolves the name.
- Pinning is opt-out, never silent: `TlsPoolConfig.require_public` defaults to
  `True`, and a pool that fetches private addresses must set it to `False`
  explicitly (which makes the unsafe case greppable). That switch exists for
  tests and local servers.

## Recipes are data, never code

A declarative recipe read from a model or a config file is arbitrary code
execution waiting to happen if it is ever evaluated. `evidence_web.recipe_runner`
does not evaluate recipes:

- Field paths are a small dotted/indexed grammar
  (`$.results[0].phone`). There is no expression language, no attribute access,
  and no format-spec evaluation.
- `assert_no_dynamic_execution()` walks the runner's own AST and returns any
  `eval`, `exec`, `compile`, `__import__`, or process-spawning call site. The
  contract is an empty list; it is exercised as a test, not asserted in prose.
- Recipe values are grounded against the source document, and a homonym guard
  rejects a same-name record from the wrong state or region rather than
  attaching the wrong evidence.

## Other boundaries

- **Subprocess isolation.** `tls_pool` runs its TLS-impersonating client in a
  child process. A native crash takes down the worker, which the pool detects
  and restarts; it does not take down the caller.
- **Bounded decompression.** WARC recovery caps decompressed size and decodes
  chunked bodies with a ceiling, so a third-party gzip bomb cannot exhaust
  memory.
- **No negative conclusion from a partial page.** A blocked resource or render
  warning sets `renderComplete`/`negativeEvidenceAllowed` to `False`; a consumer
  may quote what is present but may not conclude that something is absent.
