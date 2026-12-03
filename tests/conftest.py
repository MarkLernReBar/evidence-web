"""Shared fixtures for the evidence-web test suite."""

from __future__ import annotations

import http.server
import json
import socketserver
import threading
from collections.abc import Iterator
from pathlib import Path

import pytest

CAPTCHA_HTML = """<html><head><title>Captcha</title></head><body>
<div class="captcha-wrap"><script src="/altcha.js"></script></div>
</body></html>"""

CLOUDFLARE_HTML = """<html><head><title>Just a moment...</title></head><body>
<script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script>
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

RECIPE_JSON = {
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


class _QuietHandler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args: object, directory: str | None = None, **kwargs: object) -> None:
        super().__init__(*args, directory=directory, **kwargs)

    def log_message(self, *args: object) -> None:  # pragma: no cover - noise control
        return


@pytest.fixture(scope="session")
def local_http_server(tmp_path_factory: pytest.TempPathFactory) -> Iterator[str]:
    """A local ``http.server`` serving a small HTML page, returning its base URL."""
    directory = tmp_path_factory.mktemp("evidence-web-www")
    (directory / "index.html").write_text(
        "<html><head><title>Local</title></head><body>EVIDENCE-WEB-LOCAL-OK</body></html>",
        encoding="utf-8",
    )
    (directory / "data.json").write_text(
        json.dumps({"hello": "world"}), encoding="utf-8"
    )

    def handler(*args: object, **kwargs: object) -> _QuietHandler:
        return _QuietHandler(*args, directory=str(directory), **kwargs)

    httpd = socketserver.ThreadingTCPServer(("127.0.0.1", 0), handler)
    httpd.daemon_threads = True
    port = int(httpd.server_address[1])
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        httpd.shutdown()
        httpd.server_close()


@pytest.fixture
def recipe_dict() -> dict:
    return json.loads(json.dumps(RECIPE_JSON))


@pytest.fixture
def registry_body() -> dict:
    return json.loads(json.dumps(REGISTRY_BODY))


@pytest.fixture
def page_html() -> str:
    return PAGE_HTML


@pytest.fixture
def example_org_resolver():
    def resolver(hostname: str, port: int) -> list[str]:
        return ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"]

    return resolver


@pytest.fixture
def html_path(tmp_path: Path) -> Path:
    path = tmp_path / "page.html"
    path.write_text(PAGE_HTML, encoding="utf-8")
    return path
