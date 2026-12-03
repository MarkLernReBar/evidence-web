"""Shared fixtures for the evidence-web test suite."""

from __future__ import annotations

import http.server
import json
import os
import re
import socketserver
import sys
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

SEARCH_HTML = """<!doctype html>
<html>
<head><title>Registry Search</title></head>
<body>
<h1>Provider Search</h1>
<label for="q">Search by name</label>
<input id="q" type="search" name="q" aria-label="Search by name">
<button type="submit">Search</button>
<label for="st">State</label>
<select id="st" aria-label="State"><option>TX</option><option>FL</option></select>
</body>
</html>"""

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
    (directory / "search.html").write_text(SEARCH_HTML, encoding="utf-8")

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


# ---------------------------------------------------------------------------
# Local Chromium discovery for the real-browser integration test
# ---------------------------------------------------------------------------
# The bundled Playwright browser and the installed ``playwright`` wheel can
# drift apart (the wheel pins a build revision the cache does not contain), so
# the integration test finds any Chromium on this host and launches it by
# explicit path. Discovery prefers Playwright's own headless shell, then its
# full Chromium, then a system Chrome. A host with no browser at all skips; a
# host that has one never silently skips.
_EVIDENCE_WEB_CHROMIUM_ENV = "EVIDENCE_WEB_CHROMIUM"
_PLAYWRIGHT_BROWSERS_ENV = "PLAYWRIGHT_BROWSERS_PATH"

_PLAYWRIGHT_CHROMIUM_GLOBS = (
    "chromium_headless_shell-*/chrome-headless-shell-*/chrome-headless-shell",
    "chromium_headless_shell-*/chrome-headless-shell-*/chrome-headless-shell.exe",
    "chromium-*/chrome-linux*/chrome",
    "chromium-*/chrome-mac*/Google Chrome for Testing.app/Contents/MacOS/"
    "Google Chrome for Testing",
    "chromium-*/chrome-mac*/Chromium.app/Contents/MacOS/Chromium",
    "chromium-*/chrome-win*/chrome.exe",
)

_SYSTEM_CHROMIUM_PATHS = (
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    "/usr/bin/google-chrome",
    "/usr/bin/google-chrome-stable",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    "/snap/bin/chromium",
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
)


def _playwright_browsers_root() -> Path:
    override = os.environ.get(_PLAYWRIGHT_BROWSERS_ENV)
    if override and override != "0":
        return Path(override)
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Caches" / "ms-playwright"
    if os.name == "nt":
        return Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "ms-playwright"
    return Path(os.environ.get("XDG_CACHE_HOME", str(Path.home() / ".cache"))) / "ms-playwright"


def _chromium_revision(path: Path) -> int:
    for part in path.parts:
        match = re.fullmatch(r"chromium(?:_headless_shell)?-(\d+)", part)
        if match:
            return int(match.group(1))
    return 0


def find_local_chromium() -> str | None:
    """Return a launchable Chromium path, or ``None`` when the host has none."""
    override = os.environ.get(_EVIDENCE_WEB_CHROMIUM_ENV)
    if override and Path(override).is_file():
        return override
    root = _playwright_browsers_root()
    if root.is_dir():
        discovered: list[tuple[int, str]] = []
        for pattern in _PLAYWRIGHT_CHROMIUM_GLOBS:
            for candidate in root.glob(pattern):
                if candidate.is_file():
                    discovered.append((_chromium_revision(candidate), str(candidate)))
        if discovered:
            discovered.sort(key=lambda item: item[0], reverse=True)
            return discovered[0][1]
    for candidate in _SYSTEM_CHROMIUM_PATHS:
        if Path(candidate).is_file():
            return candidate
    return None


@pytest.fixture(scope="session")
def chromium_executable() -> str:
    """Path to a local Chromium, or skip when this host has no browser binary."""
    path = find_local_chromium()
    if path is None:
        pytest.skip(
            "no local Chromium executable found; install one with "
            "`playwright install chromium` to run the real-browser test"
        )
    return path
