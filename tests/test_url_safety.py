"""Tests for SSRF validation, DNS pinning, and redirect-safe fetching."""

from __future__ import annotations

import httpx
import pytest

from evidence_web.url_safety import (
    UnsafeUrlError,
    dedupe_hosts,
    is_public_url,
    pin_target,
    prepare_pinned_kwargs,
    resolve_public_addresses,
    safe_get,
    validate_and_resolve,
    validate_url_syntax,
)

PRIVATE_LITERALS = [
    "http://127.0.0.1/",
    "http://127.0.0.1:8080/admin",
    "http://10.0.0.5/internal",
    "http://192.168.1.1/",
    "http://172.16.0.1/",
    "http://169.254.169.254/latest/meta-data/",
    "http://100.64.0.1/",
    "http://0.0.0.0/",
    "http://[::1]/",
    "http://[fe80::1]/",
    "http://[fd00::1]/",
    "http://[::ffff:127.0.0.1]/",
]


@pytest.mark.parametrize("url", PRIVATE_LITERALS)
def test_private_ip_literals_are_refused(url: str) -> None:
    with pytest.raises(UnsafeUrlError):
        validate_url_syntax(url)


@pytest.mark.parametrize(
    "url",
    [
        "http://localhost/",
        "http://LOCALHOST/",
        "http://api.localhost/",
        "http://printer.local/",
        "http://db.internal/",
        "http://thing.home.arpa/",
        "http://svc.corp/",
    ],
)
def test_internal_hostnames_are_refused(url: str) -> None:
    with pytest.raises(UnsafeUrlError):
        validate_url_syntax(url)


@pytest.mark.parametrize(
    "url",
    [
        "ftp://example.com/",
        "file:///etc/passwd",
        "gopher://example.com/",
        "javascript:alert(1)",
        "https://user:pass@example.com/",
        "https://example.com:not-a-port/",
        "https:///no-host",
        "",
    ],
)
def test_malformed_urls_are_refused(url: str) -> None:
    with pytest.raises(UnsafeUrlError):
        validate_url_syntax(url)


def test_public_url_syntax_passes() -> None:
    hostname, port, scheme = validate_url_syntax("https://Example.COM:8443/path?q=1")
    assert hostname == "example.com"
    assert port == 8443
    assert scheme == "https"


def test_default_port_follows_scheme() -> None:
    assert validate_url_syntax("http://example.com/")[1] == 80
    assert validate_url_syntax("https://example.com/")[1] == 443


def test_private_resolution_is_refused() -> None:
    with pytest.raises(UnsafeUrlError):
        resolve_public_addresses("evil.example.com", 443, resolver=lambda h, p: ["127.0.0.1"])


def test_mixed_resolution_is_refused_entirely() -> None:
    def resolver(hostname: str, port: int) -> list[str]:
        return ["93.184.216.34", "10.0.0.1"]

    with pytest.raises(UnsafeUrlError):
        resolve_public_addresses("split.example.com", 443, resolver=resolver)


def test_empty_resolution_is_an_oserror() -> None:
    with pytest.raises(OSError):
        resolve_public_addresses("nothing.example.com", 443, resolver=lambda h, p: [])


def test_validate_and_resolve_returns_validated_target(example_org_resolver) -> None:
    target = validate_and_resolve("https://example.org/a?b=c", resolver=example_org_resolver)
    assert target.hostname == "example.org"
    assert target.port == 443
    assert target.addresses[0] == "93.184.216.34"
    assert target.host_header == "example.org"


def test_ip_literal_target_is_not_resolved() -> None:
    def exploding_resolver(hostname: str, port: int) -> list[str]:
        raise AssertionError("a literal address must not be resolved")

    target = validate_and_resolve("https://93.184.216.34/x", resolver=exploding_resolver)
    assert target.addresses == ("93.184.216.34",)


def test_pin_target_rewrites_authority_and_keeps_sni(example_org_resolver) -> None:
    target = validate_and_resolve("https://example.org/path?q=1", resolver=example_org_resolver)
    pinned = pin_target(target)
    assert pinned.url == "https://93.184.216.34/path?q=1"
    assert pinned.headers == {"Host": "example.org"}
    assert pinned.extensions == {"sni_hostname": "example.org"}


def test_pin_target_ipv6_is_bracketed(example_org_resolver) -> None:
    target = validate_and_resolve("https://example.org/", resolver=example_org_resolver)
    pinned = pin_target(target, address="2606:2800:220:1:248:1893:25c8:1946")
    assert pinned.url == "https://[2606:2800:220:1:248:1893:25c8:1946]/"


def test_pin_target_carries_non_default_port(example_org_resolver) -> None:
    target = validate_and_resolve("https://example.org:8443/", resolver=example_org_resolver)
    pinned = pin_target(target)
    assert pinned.url == "https://93.184.216.34:8443/"
    assert pinned.headers == {"Host": "example.org:8443"}


def test_prepare_pinned_kwargs_sets_host_and_extensions(example_org_resolver) -> None:
    target = validate_and_resolve("https://example.org/x", resolver=example_org_resolver)
    url, kwargs = prepare_pinned_kwargs(target, timeout=5.0)
    assert url == "https://93.184.216.34/x"
    assert kwargs["timeout"] == 5.0
    assert kwargs["headers"] == {"Host": "example.org"}
    assert kwargs["extensions"] == {"sni_hostname": "example.org"}


def test_safe_get_follows_redirects_only_to_public_hosts() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/start":
            return httpx.Response(302, headers={"location": "https://example.org/final"})
        return httpx.Response(200, text="final body")

    transport = httpx.MockTransport(handler)
    client = httpx.Client(transport=transport)
    resolver = lambda host, port: ["93.184.216.34"]  # noqa: E731

    outcome = safe_get("https://example.org/start", client=client, resolver=resolver)
    assert outcome.ok
    assert outcome.response is not None
    assert outcome.response.text == "final body"
    assert len(outcome.hops) == 2
    client.close()


def test_safe_get_refuses_a_private_redirect() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": "http://169.254.169.254/meta"})

    transport = httpx.MockTransport(handler)
    client = httpx.Client(transport=transport)
    resolver = lambda host, port: ["93.184.216.34"]  # noqa: E731

    outcome = safe_get("https://example.org/start", client=client, resolver=resolver)
    assert not outcome.ok
    assert outcome.error is not None
    assert "metadata" in outcome.error or "non-public" in outcome.error or "not allowed" in outcome.error
    client.close()


def test_safe_get_stops_after_max_redirects() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": "https://example.org/again"})

    transport = httpx.MockTransport(handler)
    client = httpx.Client(transport=transport)
    resolver = lambda host, port: ["93.184.216.34"]  # noqa: E731

    outcome = safe_get(
        "https://example.org/start", client=client, resolver=resolver, max_redirects=2
    )
    assert not outcome.ok
    assert outcome.error == "too many redirects"
    client.close()


def test_is_public_url(example_org_resolver) -> None:
    assert is_public_url("https://example.org/", resolver=example_org_resolver)
    assert not is_public_url("http://localhost/")
    assert not is_public_url("http://example.org/", resolver=lambda h, p: ["10.0.0.1"])


def test_dedupe_hosts_normalizes_and_preserves_order() -> None:
    assert dedupe_hosts(["Example.COM.", "example.com", "other.org"]) == [
        "example.com",
        "other.org",
    ]
