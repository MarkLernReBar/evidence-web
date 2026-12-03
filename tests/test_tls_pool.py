"""Tests for the subprocess TLS pool, including a real local-server round trip."""

from __future__ import annotations

import json
import os

import pytest

from evidence_web.tls_pool import (
    PoolClosedError,
    TlsPool,
    TlsPoolConfig,
    _detect_backend,
    _pin_httpx_request,
    _truncate_text,
)


def test_config_clamps_values() -> None:
    config = TlsPoolConfig(workers=0, timeout=0.0, max_response_bytes=1, impersonate="")
    assert config.workers == 1
    assert config.timeout == 0.1
    assert config.max_response_bytes == 1024
    assert config.impersonate == "chrome"
    big = TlsPoolConfig(workers=10_000, timeout=10_000.0)
    assert big.workers == 64
    assert big.timeout == 300.0


def test_config_defaults_require_public() -> None:
    assert TlsPoolConfig().require_public is True


def test_detect_backend_returns_a_known_value() -> None:
    assert _detect_backend() in {"curl_cffi", "httpx"}


def test_truncate_text_reports_truncation() -> None:
    assert _truncate_text("abc", 10) == ("abc", False)
    text, truncated = _truncate_text("abcdef", 3)
    assert text == "abc"
    assert truncated


def test_pin_httpx_request_rewrites_host_and_sni() -> None:
    url, headers, extensions = _pin_httpx_request(
        "https://example.org/x?y=1",
        {},
        hostname="example.org",
        port=443,
        addresses=["93.184.216.34"],
    )
    assert url == "https://93.184.216.34/x?y=1"
    assert headers["Host"] == "example.org"
    assert extensions == {"sni_hostname": "example.org"}


def test_pin_httpx_request_is_a_noop_without_addresses() -> None:
    url, headers, extensions = _pin_httpx_request(
        "https://example.org/", {}, hostname=None, port=None, addresses=None
    )
    assert url == "https://example.org/"
    assert headers == {}
    assert extensions is None


def test_pool_ping_and_fetch_against_a_local_server(local_http_server: str) -> None:
    config = TlsPoolConfig(workers=2, timeout=10.0, require_public=False)
    with TlsPool(config) as pool:
        pings = pool.ping()
        assert len(pings) == 2
        assert all(ping.pid > 0 for ping in pings)
        assert all(ping.backend in {"curl_cffi", "httpx"} for ping in pings)

        result = pool.fetch(f"{local_http_server}/index.html")
        assert result.ok
        assert result.status == 200
        assert "EVIDENCE-WEB-LOCAL-OK" in result.text
        assert result.backend in {"curl_cffi", "httpx"}
        assert result.elapsed_ms is not None


def test_pool_fetch_many_uses_every_worker(local_http_server: str) -> None:
    with TlsPool(TlsPoolConfig(workers=2, timeout=10.0, require_public=False)) as pool:
        results = pool.fetch_many([f"{local_http_server}/index.html"] * 4)
        assert len(results) == 4
        assert all(item.ok for item in results)
        assert {item.worker_index for item in results} == {0, 1}


def test_pool_fetch_many_with_no_urls_returns_empty() -> None:
    with TlsPool(TlsPoolConfig(workers=1, require_public=False)) as pool:
        assert pool.fetch_many([]) == []


def test_pool_require_public_refuses_a_private_target(local_http_server: str) -> None:
    with TlsPool(TlsPoolConfig(workers=1, timeout=5.0, require_public=True)) as pool:
        result = pool.fetch(f"{local_http_server}/index.html")
        assert not result.ok
        assert result.error_type == "UnsafeUrlError"


def test_pool_fetch_returns_an_error_for_a_bad_path(local_http_server: str) -> None:
    with TlsPool(TlsPoolConfig(workers=1, timeout=5.0, require_public=False)) as pool:
        result = pool.fetch(f"{local_http_server}/does-not-exist")
        assert result.ok
        assert result.status == 404


def test_pool_fetch_reports_transport_failure() -> None:
    with TlsPool(TlsPoolConfig(workers=1, timeout=2.0, require_public=False)) as pool:
        result = pool.fetch("http://127.0.0.1:1/nothing")
        assert not result.ok
        assert result.error


def test_pool_rejects_use_after_close(local_http_server: str) -> None:
    pool = TlsPool(TlsPoolConfig(workers=1, require_public=False))
    pool.close()
    with pytest.raises(PoolClosedError):
        pool.fetch(f"{local_http_server}/index.html")
    with pytest.raises(PoolClosedError):
        pool.ping()


def test_pool_small_response_is_not_truncated(local_http_server: str) -> None:
    config = TlsPoolConfig(workers=1, timeout=10.0, require_public=False, max_response_bytes=1024)
    with TlsPool(config) as pool:
        result = pool.fetch(f"{local_http_server}/index.html")
        assert result.ok
        assert not result.truncated


def test_pool_worker_is_a_real_subprocess(local_http_server: str) -> None:
    with TlsPool(TlsPoolConfig(workers=1, require_public=False)) as pool:
        ping = pool.ping()[0]
        assert ping.pid != os.getpid()


def test_fetch_result_to_dict_is_serializable(local_http_server: str) -> None:
    with TlsPool(TlsPoolConfig(workers=1, require_public=False)) as pool:
        payload = pool.fetch(f"{local_http_server}/data.json").to_dict()
        assert json.loads(json.dumps(payload))["status"] == 200
