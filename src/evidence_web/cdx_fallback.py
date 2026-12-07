"""Common Crawl CDX fallback: recover a page that no longer answers.

Live sites go away. A page that answered yesterday 404s today, a host moves
behind a bot wall, or a company site is replaced by a parking page. For an agent
that treats a failed fetch as "no such fact", that is a silent loss of evidence.

Common Crawl keeps historical captures. The CDX index tells you *what* was
captured and the WARC files hold the bytes. This module performs the lookup and
recovery with two hard constraints:

* **SSRF safety.** The target domain and both service URLs are validated with
  :mod:`evidence_web.url_safety` before any request, so a hostile domain cannot
  redirect the lookup at a private host, and a WARC filename cannot escape its
  service root.
* **Bounded decompression.** A WARC range request returns gzip-compressed data
  chosen by a third party, so decompression is capped (gzip-bomb guard) and a
  chunked body is decoded with a ceiling rather than trusted.

The network call is injected as a ``fetch`` callable, which keeps the parsing
and selection logic offline-testable and lets a caller supply its own transport.
"""

from __future__ import annotations

import gzip
import io
import json
import re
import zlib
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote, urlsplit

from .url_safety import (
    UnsafeUrlError,
    safe_get,
    validate_and_resolve,
    validate_url_syntax,
)

DEFAULT_CDX_INDEX_URL = "https://index.commoncrawl.org/CC-MAIN-2024-51-index"
DEFAULT_ARCHIVE_BASE_URL = "https://data.commoncrawl.org"
DEFAULT_CDX_TIMEOUT = 12.0
DEFAULT_MAX_RECORDS = 6
MAX_WARC_BYTES = 2 * 1024 * 1024
MAX_HTML_BYTES = 2 * 1024 * 1024
MIN_USEFUL_HTML_BYTES = 512

_BINARY_EXT_RE = re.compile(
    r"\.(?:pdf|zip|gz|tgz|bz2|xz|7z|rar|exe|dmg|pkg|deb|rpm|iso|img|"
    r"png|jpe?g|gif|webp|bmp|ico|svg|tiff?|mp3|mp4|mov|avi|mkv|wav|ogg|"
    r"css|js|mjs|woff2?|ttf|eot|otf|map|json|xml|rss|atom|csv|xlsx?|docx?|pptx?)"
    r"(?:$|\?)",
    re.IGNORECASE,
)
_LOW_VALUE_PATH_RE = re.compile(
    r"/(?:login|signin|sign-in|register|signup|sign-up|cart|checkout|account|"
    r"privacy|terms|cookie|legal|sitemap|robots\.txt|wp-admin|wp-login|feed|"
    r"tag|category|author|page/\d+)(?:/|$|\?)",
    re.IGNORECASE,
)
_WARC_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/\-]{0,511}$")
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_CHARSET_HEADER_RE = re.compile(r"charset=[\"']?([A-Za-z0-9._\-]+)", re.IGNORECASE)
_META_CHARSET_RE = re.compile(rb"<meta[^>]+charset=[\"']?([A-Za-z0-9._\-]+)", re.IGNORECASE)


class CdxError(RuntimeError):
    """Raised for a malformed CDX/WARC payload or an invalid target."""


@dataclass(frozen=True, slots=True)
class CdxRecord:
    """One line of a CDX index response."""

    urlkey: str
    timestamp: str
    original: str
    mimetype: str
    status: str
    digest: str = ""
    length: int = 0
    offset: int = 0
    filename: str = ""
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def captured_at_iso(self) -> str:
        """``YYYY-MM-DDTHH:MM:SSZ`` for the capture timestamp, when parseable."""
        stamp = self.timestamp.strip()
        if len(stamp) >= 14 and stamp[:14].isdigit():
            return (
                f"{stamp[0:4]}-{stamp[4:6]}-{stamp[6:8]}T"
                f"{stamp[8:10]}:{stamp[10:12]}:{stamp[12:14]}Z"
            )
        return ""

    @property
    def is_html(self) -> bool:
        mimetype = (self.mimetype or "").lower()
        if "html" in mimetype or "xhtml" in mimetype:
            return True
        return bool(self.original) and not _BINARY_EXT_RE.search(self.original)

    @property
    def is_ok(self) -> bool:
        return str(self.status).strip() in {"200", "OK"}


@dataclass(frozen=True, slots=True)
class ArchivedPage:
    """A recovered historical capture of a page."""

    url: str
    captured_at: str
    html: bytes
    headers: dict[str, str]
    warc_filename: str
    status_code: int | None
    encoding: str = "utf-8"

    def text(self) -> str:
        """Decode the recovered HTML using the detected charset."""
        return self.html.decode(self.encoding, errors="replace")

    def title(self) -> str:
        match = re.search(rb"<title[^>]*>(.*?)</title>", self.html, re.DOTALL | re.IGNORECASE)
        if not match:
            return ""
        return re.sub(r"\s+", " ", match.group(1).decode(self.encoding, errors="replace")).strip()


@dataclass(frozen=True, slots=True)
class CdxRecoveryResult:
    """Outcome of a fallback attempt.

    ``attempted`` is ``False`` when the guard decided the live page did not need
    a fallback; ``reason`` explains why in either case.
    """

    domain: str
    attempted: bool
    reason: str
    records: tuple[CdxRecord, ...] = ()
    page: ArchivedPage | None = None
    error: str | None = None

    @property
    def recovered(self) -> bool:
        return self.page is not None

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "attempted": self.attempted,
            "reason": self.reason,
            "recovered": self.recovered,
            "error": self.error,
            "record_count": len(self.records),
            "captured_at": self.page.captured_at if self.page else None,
            "warc_filename": self.page.warc_filename if self.page else None,
        }


@dataclass(frozen=True, slots=True)
class CdxHttpResponse:
    """A minimal HTTP response for the injected ``fetch`` callable."""

    status_code: int
    content: bytes = b""
    headers: dict[str, str] = field(default_factory=dict)
    final_url: str = ""

    def text(self, encoding: str = "utf-8") -> str:
        return self.content.decode(encoding, errors="replace")


def validate_cdx_domain(domain: str) -> str:
    """Normalize and validate a bare domain for a CDX lookup.

    Accepts a hostname or a full URL and returns the bare hostname. Rejects
    anything that is not a plausible public DNS name.
    """
    candidate = (domain or "").strip().lower()
    if not candidate:
        raise CdxError("domain must be non-empty")
    if "://" in candidate:
        hostname, _port, _scheme = validate_url_syntax(candidate)
        candidate = hostname
    candidate = candidate.rstrip(".")
    if candidate.startswith("www."):
        candidate = candidate[4:]
    if not _DOMAIN_RE.match(candidate):
        raise CdxError(f"not a valid public domain: {domain!r}")
    if candidate.endswith((".local", ".internal", ".localhost", ".home.arpa", ".test")):
        raise CdxError(f"internal domains are not eligible: {candidate}")
    return candidate


def validate_warc_filename(filename: str) -> str:
    """Validate a WARC path returned by the index before building a URL.

    Rejects traversal, absolute paths, and schemes so a hostile index entry
    cannot point the fetch at another host.
    """
    candidate = (filename or "").strip()
    if not candidate:
        raise CdxError("WARC filename must be non-empty")
    if "://" in candidate or candidate.startswith("/") or ".." in candidate:
        raise CdxError(f"unsafe WARC filename: {filename!r}")
    if not _WARC_FILENAME_RE.match(candidate):
        raise CdxError(f"malformed WARC filename: {filename!r}")
    return candidate


def parse_cdx_ndjson(text: str) -> list[CdxRecord]:
    """Parse a CDX index NDJSON response into records, skipping bad lines."""
    records: list[CdxRecord] = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(payload, dict):
            continue
        original = str(payload.get("url", "")).strip()
        if not original:
            continue
        try:
            offset = int(payload.get("offset", 0) or 0)
        except (TypeError, ValueError):
            offset = 0
        try:
            length = int(payload.get("length", 0) or 0)
        except (TypeError, ValueError):
            length = 0
        records.append(
            CdxRecord(
                urlkey=str(payload.get("urlkey", "")),
                timestamp=str(payload.get("timestamp", "")),
                original=original,
                mimetype=str(payload.get("mime", payload.get("mimetype", ""))),
                status=str(payload.get("status", "")),
                digest=str(payload.get("digest", "")),
                length=length,
                offset=offset,
                filename=str(payload.get("filename", "")),
                raw=payload,
            )
        )
    return records


def build_cdx_query_url(
    index_url: str,
    domain: str,
    *,
    as_of: str | None = None,
    limit: int = DEFAULT_MAX_RECORDS,
    match_type: str = "domain",
) -> str:
    """Build a CDX index query URL for ``domain``.

    ``as_of`` is a ``YYYYMMDD`` prefix that asks the index for the capture
    nearest that date (``&from=``/``&to=`` around the day).
    """
    base = (index_url or DEFAULT_CDX_INDEX_URL).rstrip("?")
    query = f"?url={quote(domain, safe='')}&output=json&matchType={quote(match_type)}"
    query += f"&limit={max(1, int(limit))}"
    if as_of:
        stamp = re.sub(r"[^0-9]", "", as_of)
        if len(stamp) >= 8:
            day = stamp[:8]
            query += f"&from={day}000000&to={day}235959"
    return base + query


def build_warc_url(archive_base_url: str, record: CdxRecord) -> str:
    """Build the byte-range URL for one CDX record's WARC payload."""
    base = (archive_base_url or DEFAULT_ARCHIVE_BASE_URL).rstrip("/")
    filename = validate_warc_filename(record.filename)
    return f"{base}/{filename}"


def decompress_warc_bounded(blob: bytes, *, max_bytes: int = MAX_HTML_BYTES) -> bytes:
    """Decompress a gzip/zlib payload, refusing anything over ``max_bytes``.

    Raises :class:`CdxError` for an unrecognized stream or a payload that would
    expand past the cap (gzip-bomb guard).
    """
    if not blob:
        raise CdxError("empty payload")
    for wbits in (16 + zlib.MAX_WBITS, zlib.MAX_WBITS, -zlib.MAX_WBITS):
        try:
            decompressor = zlib.decompressobj(wbits)
            out = decompressor.decompress(blob, max_bytes + 1)
        except zlib.error:
            continue
        if len(out) > max_bytes or decompressor.unconsumed_tail:
            raise CdxError(f"decompressed payload exceeds {max_bytes} bytes")
        tail = decompressor.flush()
        if len(out) + len(tail) > max_bytes:
            raise CdxError(f"decompressed payload exceeds {max_bytes} bytes")
        return out + tail
    raise CdxError("payload is not a recognized compressed stream")


def _decode_chunked(body: bytes, *, max_bytes: int) -> bytes:
    out = bytearray()
    index = 0
    length = len(body)
    while index < length:
        line_end = body.find(b"\r\n", index)
        if line_end == -1:
            break
        size_field = body[index:line_end].split(b";", 1)[0].strip()
        try:
            size = int(size_field, 16)
        except ValueError:
            raise CdxError("malformed chunked encoding") from None
        index = line_end + 2
        if size == 0:
            break
        if len(out) + size > max_bytes:
            raise CdxError(f"chunked body exceeds {max_bytes} bytes")
        out.extend(body[index : index + size])
        index += size + 2
    return bytes(out)


def _parse_http_headers(header_blob: bytes) -> tuple[int | None, dict[str, str]]:
    text = header_blob.decode("iso-8859-1", errors="replace")
    lines = text.split("\r\n")
    status_code: int | None = None
    if lines and lines[0].upper().startswith("HTTP/"):
        parts = lines[0].split()
        if len(parts) >= 2 and parts[1].isdigit():
            status_code = int(parts[1])
        lines = lines[1:]
    headers: dict[str, str] = {}
    for line in lines:
        if ":" not in line:
            continue
        name, value = line.split(":", 1)
        headers[name.strip().lower()] = value.strip()
    return status_code, headers


def extract_html_from_warc_payload(
    blob: bytes,
    *,
    max_bytes: int = MAX_HTML_BYTES,
) -> tuple[bytes, int | None, dict[str, str]]:
    """Extract the HTTP response body from a WARC record payload.

    Handles the WARC header block, the embedded HTTP headers, chunked transfer
    encoding, and gzip/deflate content encoding. Returns
    ``(body, status_code, headers)``.
    """
    if not blob:
        raise CdxError("empty WARC payload")
    warc_separator = blob.find(b"\r\n\r\n")
    if warc_separator == -1:
        raise CdxError("WARC payload is missing its header block")
    remainder = blob[warc_separator + 4 :]
    http_separator = remainder.find(b"\r\n\r\n")
    if http_separator == -1:
        raise CdxError("WARC payload is missing its HTTP header block")
    status_code, headers = _parse_http_headers(remainder[:http_separator])
    body = remainder[http_separator + 4 :]
    if headers.get("transfer-encoding", "").lower().startswith("chunked"):
        body = _decode_chunked(body, max_bytes=max_bytes)
    encoding = headers.get("content-encoding", "").lower()
    if encoding in {"gzip", "x-gzip"}:
        body = decompress_warc_bounded(body, max_bytes=max_bytes)
    elif encoding == "deflate":
        try:
            body = zlib.decompress(body)
        except zlib.error as exc:
            raise CdxError(f"invalid deflate payload: {exc}") from exc
        if len(body) > max_bytes:
            raise CdxError(f"decompressed payload exceeds {max_bytes} bytes")
    if len(body) > max_bytes:
        raise CdxError(f"response body exceeds {max_bytes} bytes")
    return body, status_code, headers


def detect_html_encoding(body: bytes, headers: dict[str, str]) -> str:
    """Pick a charset from the Content-Type header or a ``<meta>`` tag."""
    header_value = headers.get("content-type", "")
    header_match = _CHARSET_HEADER_RE.search(header_value)
    if header_match:
        return header_match.group(1).lower()
    body_match = _META_CHARSET_RE.search(body[:4096])
    if body_match:
        return body_match.group(1).decode("ascii", errors="replace").lower()
    return "utf-8"


def path_priority_score(url: str) -> int:
    """Score a URL's usefulness as a recovered landing page (higher is better)."""
    parsed = urlsplit(url)
    path = parsed.path or "/"
    score = 0
    if path in {"", "/"}:
        score += 50
    else:
        score += max(0, 20 - path.count("/") * 4)
    if _LOW_VALUE_PATH_RE.search(path):
        score -= 40
    if parsed.query:
        score -= 15
    if len(path) > 120:
        score -= 10
    return score


def should_trigger_cdx_fallback(
    *,
    status_code: int | None,
    body: str,
    parsed_items: int = 0,
    content_type: str = "text/html",
) -> bool:
    """Whether a live fetch should be backed by a historical capture.

    True when the live page failed (no status, or a non-2xx), or answered with a
    body too thin to be a real page. A 200 with parsed items never triggers.
    """
    if max(0, int(parsed_items)) > 0:
        return False
    if status_code is None:
        return True
    if status_code >= 400 or status_code < 200:
        return True
    if "html" not in (content_type or "").lower():
        return False
    return len(body or "") < MIN_USEFUL_HTML_BYTES


CdxFetch = Callable[..., CdxHttpResponse]


class HttpxCdxFetcher:
    """Default :data:`CdxFetch` implementation built on :func:`url_safety.safe_get`."""

    def __init__(self, *, timeout: float = DEFAULT_CDX_TIMEOUT) -> None:
        self.timeout = timeout

    def __call__(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        byte_range: tuple[int, int] | None = None,
    ) -> CdxHttpResponse:
        request_headers = dict(headers or {})
        if byte_range is not None:
            start, end = byte_range
            request_headers["Range"] = f"bytes={int(start)}-{int(end)}"
        outcome = safe_get(url, timeout=self.timeout, headers=request_headers)
        if outcome.response is None:
            return CdxHttpResponse(status_code=0, headers={}, final_url=url)
        response = outcome.response
        return CdxHttpResponse(
            status_code=response.status_code,
            content=response.content,
            headers={str(k).lower(): str(v) for k, v in response.headers.items()},
            final_url=str(response.url),
        )


def _timestamp_key(record: CdxRecord) -> int:
    digits = re.sub(r"[^0-9]", "", record.timestamp)
    return int(digits) if digits else 0


def _select_records(records: Sequence[CdxRecord], *, limit: int) -> list[CdxRecord]:
    """Prefer useful landing pages, then the most recent capture."""
    html_records = [record for record in records if record.is_html and record.is_ok]
    html_records.sort(key=lambda record: (-path_priority_score(record.original), -_timestamp_key(record)))
    return html_records[: max(1, int(limit))]


def fetch_cdx_fallback_sync(
    domain: str,
    *,
    fetch: CdxFetch | None = None,
    index_url: str = DEFAULT_CDX_INDEX_URL,
    archive_base_url: str = DEFAULT_ARCHIVE_BASE_URL,
    as_of: str | None = None,
    max_records: int = DEFAULT_MAX_RECORDS,
    require_public: bool = True,
    max_html_bytes: int = MAX_HTML_BYTES,
) -> CdxRecoveryResult:
    """Look up a domain's captures and return the best recovered page.

    The target domain and both service URLs are validated before any request.
    ``fetch`` defaults to :class:`HttpxCdxFetcher`; pass a stub to test offline.
    """
    try:
        normalized = validate_cdx_domain(domain)
    except (CdxError, UnsafeUrlError) as exc:
        return CdxRecoveryResult(domain=domain, attempted=False, reason="invalid_domain", error=str(exc))

    for service_url in (index_url, archive_base_url):
        try:
            if require_public:
                validate_and_resolve(service_url)
            else:
                validate_url_syntax(service_url)
        except (UnsafeUrlError, OSError) as exc:
            return CdxRecoveryResult(
                domain=normalized,
                attempted=False,
                reason="unsafe_service_url",
                error=f"{service_url}: {exc}",
            )

    fetcher = fetch or HttpxCdxFetcher()
    query_url = build_cdx_query_url(index_url, normalized, as_of=as_of, limit=max_records)
    try:
        index_response = fetcher(query_url, headers={"Accept": "application/json"}, byte_range=None)
    except Exception as exc:  # noqa: BLE001 - surfaced as an error result
        return CdxRecoveryResult(
            domain=normalized, attempted=True, reason="index_fetch_failed", error=str(exc)
        )
    if index_response.status_code != 200:
        return CdxRecoveryResult(
            domain=normalized,
            attempted=True,
            reason="index_http_error",
            error=f"CDX index returned HTTP {index_response.status_code}",
        )

    records = parse_cdx_ndjson(index_response.text())
    selected = _select_records(records, limit=max_records)
    if not selected:
        return CdxRecoveryResult(
            domain=normalized,
            attempted=True,
            reason="no_usable_captures",
            records=tuple(records),
        )

    last_error: str | None = None
    for record in selected:
        try:
            warc_url = build_warc_url(archive_base_url, record)
        except CdxError as exc:
            last_error = str(exc)
            continue
        start = max(0, int(record.offset))
        end = start + max(1, min(int(record.length or MAX_WARC_BYTES), MAX_WARC_BYTES)) - 1
        try:
            warc_response = fetcher(warc_url, headers={"Accept": "*/*"}, byte_range=(start, end))
        except Exception as exc:  # noqa: BLE001 - surfaced as an error result
            last_error = str(exc)
            continue
        if warc_response.status_code not in {200, 206}:
            last_error = f"WARC fetch returned HTTP {warc_response.status_code}"
            continue
        try:
            body, status_code, headers = extract_html_from_warc_payload(
                warc_response.content, max_bytes=max_html_bytes
            )
        except CdxError as exc:
            last_error = str(exc)
            continue
        page = ArchivedPage(
            url=record.original,
            captured_at=record.captured_at_iso,
            html=body,
            headers=headers,
            warc_filename=record.filename,
            status_code=status_code,
            encoding=detect_html_encoding(body, headers),
        )
        return CdxRecoveryResult(
            domain=normalized,
            attempted=True,
            reason="recovered",
            records=tuple(records),
            page=page,
        )

    return CdxRecoveryResult(
        domain=normalized,
        attempted=True,
        reason="all_captures_unreadable",
        records=tuple(records),
        error=last_error,
    )


def gunzip(blob: bytes) -> bytes:
    """Decompress a plain gzip blob (no cap) — convenience for fixtures."""
    with gzip.GzipFile(fileobj=io.BytesIO(blob)) as handle:
        return handle.read()


__all__ = [
    "DEFAULT_ARCHIVE_BASE_URL",
    "DEFAULT_CDX_INDEX_URL",
    "DEFAULT_CDX_TIMEOUT",
    "DEFAULT_MAX_RECORDS",
    "MAX_HTML_BYTES",
    "MAX_WARC_BYTES",
    "ArchivedPage",
    "CdxError",
    "CdxFetch",
    "CdxHttpResponse",
    "CdxRecord",
    "CdxRecoveryResult",
    "HttpxCdxFetcher",
    "build_cdx_query_url",
    "build_warc_url",
    "decompress_warc_bounded",
    "detect_html_encoding",
    "extract_html_from_warc_payload",
    "fetch_cdx_fallback_sync",
    "gunzip",
    "parse_cdx_ndjson",
    "path_priority_score",
    "should_trigger_cdx_fallback",
    "validate_cdx_domain",
    "validate_warc_filename",
]
