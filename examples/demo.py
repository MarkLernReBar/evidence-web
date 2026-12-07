#!/usr/bin/env python3
"""End-to-end offline proof for evidence-web.

Every step runs against local data or a local server — no external network. The
demo shows the six behaviors that make the difference between an agent that
*knows* something and one that merely failed to see it:

1. an SSRF validator refusing loopback, private, and internal targets;
2. a transport guard telling a 200 CAPTCHA apart from a genuine empty result;
3. an HTML page split into verbatim structural blocks and a query answered by
   selected passages;
4. a declarative JSON recipe that rejects a same-name company in another state;
5. a two-phase budget governor stopping enrichment from starving evidence; and
6. the subprocess TLS pool answering a ping and a real fetch against a local
   ``http.server``.

Run it with::

    PYTHONPATH=src python3 examples/demo.py
"""

from __future__ import annotations

import http.server
import json
import socketserver
import sys
import tempfile
import threading
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE.parent / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from evidence_web.budget_governor import StallDetector, TwoPhaseBudgetGovernor  # noqa: E402
from evidence_web.passage_select import (  # noqa: E402
    parse_structured_blocks,
    select_passages,
    verify_document,
)
from evidence_web.recipe_runner import (  # noqa: E402
    PublicRecipe,
    RecipeFetchResponse,
    execute_recipe,
    run_recipe_canary,
)
from evidence_web.serp_guard import (  # noqa: E402
    assess_transport,
    detect_challenge_signals,
    register_empty_marker,
)
from evidence_web.tls_pool import TlsPool, TlsPoolConfig  # noqa: E402
from evidence_web.url_safety import (  # noqa: E402
    UnsafeUrlError,
    pin_target,
    validate_and_resolve,
    validate_url_syntax,
)

CAPTCHA_HTML = """<html><head><title>Captcha</title></head><body>
<div class="captcha-wrap"><script src="/altcha.js"></script></div>
</body></html>"""

EMPTY_HTML = """<html><body><div class="empty-state">no records matched</div></body></html>"""

PAGE_HTML = """<html><body>
<nav>Home About Contact</nav>
<h1>Sunrise Dental</h1>
<p>Sunrise Dental is a family practice at 1200 Main Street, Dallas, TX 75201.</p>
<table><tr><th>Field</th><th>Value</th></tr>
<tr><td>Phone</td><td>(214) 555-1212</td></tr>
<tr><td>License</td><td>TX-DEN-4471</td></tr></table>
<ul><li>Open Monday through Friday</li><li>Accepting new patients</li></ul>
</body></html>"""

RECIPE = {
    "id": "dental_registry",
    "source": "State dental board public registry",
    "endpoint": "https://registry.example.org/api/v1/providers?name={name}&state={state}",
    "records_path": "$.results",
    "fields": [
        {"name": "company", "path": "$.name", "required": True},
        {"name": "state", "path": "$.state", "normalize": "state"},
        {"name": "phone", "path": "$.phone", "normalize": "strip"},
        {"name": "license", "path": "$.license", "required": True},
    ],
    "homonym": {"require_state": True, "min_token_overlap": 1},
}

REGISTRY_BODY = {
    "results": [
        {"name": "Sunrise Dental", "state": "FL", "phone": "(305) 555-0000", "license": "FL-1"},
        {
            "name": "Sunrise Dental Inc",
            "state": "TX",
            "phone": "(214) 555-1212",
            "license": "TX-DEN-4471",
        },
    ]
}


def _rule(title: str) -> None:
    print()
    print(title)
    print("-" * len(title))


def step_ssrf() -> None:
    _rule("1. SSRF validation and DNS pinning")
    for candidate in ("http://localhost/admin", "http://169.254.169.254/latest/meta-data/",
                      "http://10.0.0.5/internal"):
        try:
            validate_url_syntax(candidate)
        except UnsafeUrlError as exc:
            print(f"  refused {candidate}: {exc}")
        else:
            raise AssertionError(f"{candidate} should have been refused")

    target = validate_and_resolve(
        "https://example.org/providers",
        resolver=lambda host, port: ["93.184.216.34"],
    )
    pinned = pin_target(target)
    print(f"  allowed {target.url} -> {target.addresses}")
    print(f"  pinned request connects to {pinned.url} with Host={pinned.headers['Host']}")
    assert pinned.url.startswith("https://93.184.216.34/")
    assert pinned.extensions == {"sni_hostname": "example.org"}


def step_serp_guard() -> None:
    _rule("2. Transport guard: CAPTCHA vs genuine empty vs shedding")
    challenge = assess_transport("demo", 200, CAPTCHA_HTML, parsed_items=0)
    print(f"  200 CAPTCHA   -> verdict={challenge.verdict} signals={challenge.signals}")
    assert challenge.verdict == "challenge"

    shed = assess_transport("demo", 200, "<html><body><div>results</div></body></html>", parsed_items=0)
    print(f"  zero items    -> verdict={shed.verdict} ({shed.reason})")
    assert shed.verdict == "unverified_empty"

    register_empty_marker("demo", lambda body: "empty-state" in body)
    genuine = assess_transport("demo", 200, EMPTY_HTML, parsed_items=0)
    print(f"  marked empty  -> verdict={genuine.verdict} empty_verified={genuine.empty_verified}")
    assert genuine.verdict == "ok" and genuine.empty_verified

    prose = "<p>The guide explains the captcha-wrap attribute in browser diagnostics.</p>"
    print(f"  prose mention -> signals={detect_challenge_signals(prose)}")
    assert detect_challenge_signals(prose) == ()


def step_passages() -> None:
    _rule("3. Verbatim structural blocks and query selection")
    document = parse_structured_blocks(PAGE_HTML, "html")
    print(f"  {len(document.blocks)} blocks, verbatim={verify_document(document)}")
    for block in document.blocks:
        print(f"    [{block.id}] {block.kind:<7} {block.text[:64]}")
    assert verify_document(document)

    selection = select_passages(document.blocks, "phone 555 1212", max_tokens=20)
    print(
        f"  query 'phone 555 1212' -> {len(selection.blocks)}/{len(document.blocks)} blocks, "
        f"{selection.total_tokens} tokens (truncated={selection.truncated})"
    )
    for block in selection.blocks:
        print(f"    {block.text}")
    assert any("555-1212" in block.text for block in selection.blocks)
    assert selection.truncated
    assert selection.blocks[0].source_start <= selection.blocks[-1].source_start


def step_recipe() -> None:
    _rule("4. Declarative recipe with a homonym guard")
    recipe = PublicRecipe.model_validate(RECIPE)
    print(f"  endpoint: {recipe.endpoint_for({'name': 'Sunrise Dental', 'state': 'TX'})}")

    body = json.dumps(REGISTRY_BODY)

    def fetch(url: str, **kwargs: object) -> RecipeFetchResponse:
        return RecipeFetchResponse(status_code=200, text=body)

    account = {"name": "Sunrise Dental", "state": "TX"}
    result = execute_recipe(recipe, account, fetch)
    print(f"  TX account -> status={result.status} fields={result.fields}")
    print(f"    matched record index {result.matched_record_index} "
          f"(the FL record was rejected: {result.match.reasons if result.match else None})")
    assert result.status == "ok"
    assert result.fields["license"] == "TX-DEN-4471"
    assert result.matched_record_index == 1
    assert all(item.grounded for item in result.evidence)

    missing = execute_recipe(recipe, {"name": "Nonexistent Clinic", "state": "TX"}, fetch)
    print(f"  unknown account -> status={missing.status}")
    assert missing.status == "no_match"

    canary = run_recipe_canary(
        recipe,
        [{"account": account, "expect": {"license": "TX-DEN-4471", "state": "TX"}}],
        fetch,
    )
    print(f"  canary -> ok={canary.ok} passed={canary.passed}/{canary.total}")
    assert canary.ok


def step_budget() -> None:
    _rule("5. Two-phase fetch budget governance")
    governor = TwoPhaseBudgetGovernor(max_total_fetches=100)
    print(f"  ceiling=100 evidence_floor={governor.phase1_floor} enrichment_cap={governor.phase2_cap}")

    granted, reason = governor.acquire_phase2(50)
    print(f"  enrichment request 50 before evidence is done -> {granted} ({reason})")
    assert not granted and reason == "phase1_floor_protected_against_cannibalization"

    for _ in range(60):
        assert governor.acquire_phase1()
    rollover = governor.complete_phase1()
    print(f"  evidence spent {governor.phase1_used}; rollover into enrichment={rollover}")

    granted, reason = governor.acquire_phase2(30, admitted=True, tier="A")
    print(f"  enrichment request 30 after evidence -> {granted} ({reason})")
    assert granted

    blocked, reason = governor.acquire_phase2(5, admitted=True, tier="C")
    print(f"  cold-tier enrichment -> {blocked} ({reason})")
    assert not blocked

    stall = StallDetector()
    outcomes = [stall.record_batch(0), stall.record_batch(0), stall.record_batch(0)]
    print(f"  discovery stall exit -> {outcomes[-1]}")
    assert outcomes[-1][0]


def _start_local_server() -> tuple[socketserver.ThreadingTCPServer, int]:
    directory = tempfile.mkdtemp(prefix="evidence-web-demo-")
    Path(directory, "index.html").write_text(
        "<html><head><title>Local</title></head><body>EVIDENCE-WEB-LOCAL-OK</body></html>",
        encoding="utf-8",
    )

    class Handler(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *args: object, **kwargs: object) -> None:
            super().__init__(*args, directory=directory, **kwargs)

        def log_message(self, *args: object) -> None:  # keep the demo output clean
            return

    httpd = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
    httpd.daemon_threads = True
    port = int(httpd.server_address[1])
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, port


def step_tls_pool() -> None:
    _rule("6. Subprocess TLS pool against a local http.server")
    httpd, port = _start_local_server()
    try:
        config = TlsPoolConfig(workers=2, timeout=10.0, require_public=False)
        with TlsPool(config) as pool:
            pings = pool.ping()
            print(f"  ping -> {[(p.index, p.backend, p.pid) for p in pings]}")
            assert pings and all(p.pid > 0 for p in pings)

            url = f"http://127.0.0.1:{port}/index.html"
            result = pool.fetch(url)
            print(f"  fetch {url} -> ok={result.ok} status={result.status} backend={result.backend}")
            assert result.ok and result.status == 200
            assert "EVIDENCE-WEB-LOCAL-OK" in result.text

            many = pool.fetch_many([url, url, url])
            print(f"  fetch_many -> {[item.status for item in many]}")
            assert all(item.ok for item in many)

            refused = TlsPool(TlsPoolConfig(workers=1, timeout=5.0, require_public=True))
            try:
                blocked = refused.fetch(url)
                print(f"  require_public pool refusing localhost -> ok={blocked.ok} "
                      f"error={blocked.error}")
                assert not blocked.ok
            finally:
                refused.close()
    finally:
        httpd.shutdown()


def main() -> int:
    print("evidence-web demo: making web evidence honest")
    step_ssrf()
    step_serp_guard()
    step_passages()
    step_recipe()
    step_budget()
    step_tls_pool()
    print()
    print("demo complete: every step passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
