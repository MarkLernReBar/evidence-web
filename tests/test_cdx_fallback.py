"""Tests for the SSRF-safe Common Crawl CDX fallback."""

from __future__ import annotations

import gzip
import json

import pytest

from evidence_web.cdx_fallback import (
    CdxError,
    CdxHttpResponse,
    build_cdx_query_url,
    build_warc_url,
    decompress_warc_bounded,
    detect_html_encoding,
    extract_html_from_warc_payload,
    fetch_cdx_fallback_sync,
    parse_cdx_ndjson,
    path_priority_score,
    should_trigger_cdx_fallback,
    validate_cdx_domain,
    validate_warc_filename,
)

WARC_FILENAME = "crawl-data/CC-MAIN-2024-51/segments/1.warc.gz"
HTML = b"<html><head><title>Sunrise Dental</title></head><body>Dallas TX</body></html>"


def _warc_payload(body: bytes, *, chunked: bool = False, gzipped: bool = False) -> bytes:
    content = body
    headers = "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n"
    if gzipped:
        content = gzip.compress(content)
        headers += "Content-Encoding: gzip\r\n"
    if chunked:
        chunked_body = b""
        for index in range(0, len(content), 16):
            piece = content[index : index + 16]
            chunked_body += f"{len(piece):x}\r\n".encode() + piece + b"\r\n"
        chunked_body += b"0\r\n\r\n"
        content = chunked_body
        headers += "Transfer-Encoding: chunked\r\n"
    return b"WARC/1.0\r\nWARC-Type: response\r\n\r\n" + headers.encode() + b"\r\n" + content


def _index_line(url: str = "https://example.org/dental", status: str = "200") -> str:
    return json.dumps(
        {
            "urlkey": "org,example)/dental",
            "timestamp": "20240102030405",
            "url": url,
            "mime": "text/html",
            "status": status,
            "digest": "ABC",
            "length": 4096,
            "offset": 128,
            "filename": WARC_FILENAME,
        }
    )


def test_validate_cdx_domain_normalizes_and_rejects() -> None:
    assert validate_cdx_domain("WWW.Example.ORG") == "example.org"
    assert validate_cdx_domain("https://example.org/about") == "example.org"
    with pytest.raises(CdxError):
        validate_cdx_domain("")
    with pytest.raises(CdxError):
        validate_cdx_domain("not a domain")
    with pytest.raises(CdxError):
        validate_cdx_domain("printer.local")


@pytest.mark.parametrize(
    "filename",
    ["../etc/passwd", "/absolute/path.warc.gz", "http://evil.test/x.warc.gz", "", "a b.warc.gz"],
)
def test_validate_warc_filename_rejects_traversal(filename: str) -> None:
    with pytest.raises(CdxError):
        validate_warc_filename(filename)


def test_validate_warc_filename_accepts_a_normal_path() -> None:
    assert validate_warc_filename(WARC_FILENAME) == WARC_FILENAME


def test_parse_cdx_ndjson_skips_bad_lines() -> None:
    text = "\n".join([_index_line(), "not json", "", '{"no_url": true}', _index_line("https://x.test/a")])
    records = parse_cdx_ndjson(text)
    assert len(records) == 2
    assert records[0].captured_at_iso == "2024-01-02T03:04:05Z"
    assert records[0].is_html
    assert records[0].is_ok


def test_build_cdx_query_url_includes_filters() -> None:
    url = build_cdx_query_url("https://index.test/CC", "example.org", as_of="20240102", limit=5)
    assert "url=example.org" in url
    assert "limit=5" in url
    assert "from=20240102000000" in url
    assert "to=20240102235959" in url


def test_build_warc_url_uses_the_validated_filename() -> None:
    record = parse_cdx_ndjson(_index_line())[0]
    assert build_warc_url("https://data.test", record) == f"https://data.test/{WARC_FILENAME}"


def test_decompress_warc_bounded_round_trips() -> None:
    assert decompress_warc_bounded(gzip.compress(b"hello")) == b"hello"


def test_decompress_warc_bounded_refuses_a_bomb() -> None:
    payload = gzip.compress(b"x" * 100_000)
    with pytest.raises(CdxError):
        decompress_warc_bounded(payload, max_bytes=1024)


def test_decompress_warc_bounded_rejects_garbage() -> None:
    with pytest.raises(CdxError):
        decompress_warc_bounded(b"not compressed")


def test_extract_html_from_warc_payload_plain() -> None:
    body, status, headers = extract_html_from_warc_payload(_warc_payload(HTML))
    assert body == HTML
    assert status == 200
    assert headers["content-type"].startswith("text/html")


def test_extract_html_from_warc_payload_gzip() -> None:
    body, _status, _headers = extract_html_from_warc_payload(_warc_payload(HTML, gzipped=True))
    assert body == HTML


def test_extract_html_from_warc_payload_chunked() -> None:
    body, _status, _headers = extract_html_from_warc_payload(_warc_payload(HTML, chunked=True))
    assert body == HTML


def test_extract_html_from_warc_payload_rejects_a_truncated_record() -> None:
    with pytest.raises(CdxError):
        extract_html_from_warc_payload(b"WARC/1.0\r\nno body")


def test_detect_html_encoding() -> None:
    assert detect_html_encoding(b"", {"content-type": "text/html; charset=iso-8859-1"}) == "iso-8859-1"
    assert detect_html_encoding(b'<meta charset="utf-8">', {}) == "utf-8"
    assert detect_html_encoding(b"<html></html>", {}) == "utf-8"


def test_path_priority_prefers_root_over_low_value_paths() -> None:
    assert path_priority_score("https://x.test/") > path_priority_score("https://x.test/login")
    assert path_priority_score("https://x.test/about") > path_priority_score("https://x.test/a/b/c/d")


def test_should_trigger_cdx_fallback() -> None:
    assert should_trigger_cdx_fallback(status_code=None, body="")
    assert should_trigger_cdx_fallback(status_code=404, body="not found")
    assert should_trigger_cdx_fallback(status_code=200, body="<html>tiny</html>")
    assert not should_trigger_cdx_fallback(status_code=200, body="x" * 2000)
    assert not should_trigger_cdx_fallback(status_code=200, body="tiny", parsed_items=3)


def test_fetch_cdx_fallback_recovers_a_page() -> None:
    def fetch(url: str, *, headers=None, byte_range=None) -> CdxHttpResponse:
        if "index" in url:
            return CdxHttpResponse(status_code=200, content=_index_line().encode())
        return CdxHttpResponse(status_code=206, content=_warc_payload(HTML))

    result = fetch_cdx_fallback_sync("example.org", fetch=fetch, require_public=False)
    assert result.recovered
    assert result.reason == "recovered"
    assert result.page is not None
    assert result.page.title() == "Sunrise Dental"
    assert result.page.captured_at == "2024-01-02T03:04:05Z"


def test_fetch_cdx_fallback_prefers_recent_useful_captures() -> None:
    lines = [
        _index_line("https://example.org/login"),
        _index_line("https://example.org/about"),
    ]

    def fetch(url: str, *, headers=None, byte_range=None) -> CdxHttpResponse:
        if "index" in url:
            return CdxHttpResponse(status_code=200, content="\n".join(lines).encode())
        return CdxHttpResponse(status_code=206, content=_warc_payload(HTML))

    result = fetch_cdx_fallback_sync("example.org", fetch=fetch, require_public=False)
    assert result.page is not None
    assert result.page.url == "https://example.org/about"


def test_fetch_cdx_fallback_handles_no_captures() -> None:
    def fetch(url: str, *, headers=None, byte_range=None) -> CdxHttpResponse:
        return CdxHttpResponse(status_code=200, content=b"")

    result = fetch_cdx_fallback_sync("example.org", fetch=fetch, require_public=False)
    assert result.attempted
    assert result.reason == "no_usable_captures"


def test_fetch_cdx_fallback_rejects_an_invalid_domain() -> None:
    result = fetch_cdx_fallback_sync("not a domain", fetch=lambda *a, **k: None)
    assert not result.attempted
    assert result.reason == "invalid_domain"


def test_fetch_cdx_fallback_rejects_an_unsafe_service_url() -> None:
    result = fetch_cdx_fallback_sync(
        "example.org",
        fetch=lambda *a, **k: CdxHttpResponse(status_code=200),
        index_url="http://127.0.0.1/index",
        require_public=True,
    )
    assert not result.attempted
    assert result.reason == "unsafe_service_url"


def test_fetch_cdx_fallback_survives_an_index_error() -> None:
    def fetch(url: str, *, headers=None, byte_range=None) -> CdxHttpResponse:
        return CdxHttpResponse(status_code=503)

    result = fetch_cdx_fallback_sync("example.org", fetch=fetch, require_public=False)
    assert result.reason == "index_http_error"
