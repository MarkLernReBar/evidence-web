"""SSRF-safe URL validation, DNS pinning, and redirect-safe fetching.

Every URL an agent decides to fetch is untrusted input. A model that can choose
a URL can be talked into choosing ``http://169.254.169.254/latest/meta-data/``
or a hostname that resolves to a private address, and a single unchecked
redirect hop defeats any check performed before the request. This module makes
the safety contract explicit and enforceable:

* **Syntax** validation rejects non-HTTP schemes, embedded credentials, and
  local/internal hostnames before any network work happens.
* **Resolution** rejects any DNS answer that is not globally routable, so a
  hostname whose A record points at RFC1918 space is refused.
* **Pinning** rewrites the request to connect to the validated address while
  preserving the ``Host`` header and TLS SNI, closing the DNS-rebinding window
  between validation and connection.
* **Redirects** are followed one hop at a time, re-validating every ``Location``
  rather than trusting the client to do it.

The validator is deliberately fail-closed: an address it cannot classify is
refused, not allowed.
"""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx

DEFAULT_PORTS: dict[str, int] = {"http": 80, "https": 443}
ALLOWED_SCHEMES = frozenset({"http", "https"})

# Hostnames that name the local machine or a private namespace. These are
# refused by suffix, not by resolution, so they are rejected even if a hostile
# resolver would answer with a public address.
_BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata",
        "metadata.google.internal",
        "instance-data",
    }
)
_BLOCKED_HOST_SUFFIXES = (
    ".localhost",
    ".local",
    ".localdomain",
    ".internal",
    ".intranet",
    ".corp",
    ".home.arpa",
    ".lan",
    ".private",
    ".test",
    ".invalid",
    ".example",
)

# Well-known link-local metadata endpoints. They are already non-global, but
# naming them makes the refusal legible in logs.
_BLOCKED_ADDRESSES = frozenset(
    {
        "169.254.169.254",
        "169.254.170.2",
        "100.100.100.200",
        "fd00:ec2::254",
    }
)

Resolver = Callable[[str, int], Sequence[str]]


class UnsafeUrlError(ValueError):
    """Raised when a URL can reach a non-public network or is malformed."""


def _system_resolver(hostname: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(hostname, port, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM)
    addresses: list[str] = []
    for info in infos:
        address = str(info[4][0]).split("%", 1)[0]
        if address not in addresses:
            addresses.append(address)
    return addresses


def _normalize_host(hostname: str) -> str:
    return hostname.rstrip(".").strip().lower()


def _parse_literal(hostname: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    candidate = hostname
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    candidate = candidate.split("%", 1)[0]
    try:
        return ipaddress.ip_address(candidate)
    except ValueError:
        return None


def _require_global_address(value: str) -> str:
    address = _parse_literal(value)
    if address is None:
        raise UnsafeUrlError(f"target resolved to an invalid address: {value!r}")
    normalized = str(address)
    if normalized in _BLOCKED_ADDRESSES:
        raise UnsafeUrlError(f"target resolved to a known metadata endpoint: {normalized}")
    if not address.is_global:
        raise UnsafeUrlError(f"target resolved to a non-public address: {normalized}")
    if address.is_multicast or address.is_reserved or address.is_unspecified:
        raise UnsafeUrlError(f"target resolved to an unusable address: {normalized}")
    return normalized


def validate_url_syntax(url: str) -> tuple[str, int, str]:
    """Validate URL shape and return ``(hostname, port, scheme)``.

    Raises :class:`UnsafeUrlError` for a non-HTTP scheme, embedded credentials,
    a missing hostname, an invalid port, or a local/internal hostname. An IP
    literal in the host position is also range-checked here so a private
    literal never reaches DNS.
    """
    if not isinstance(url, str) or not url.strip():
        raise UnsafeUrlError("URL must be a non-empty string")
    parsed = urlsplit(url.strip())
    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise UnsafeUrlError(f"only http and https URLs are supported, not {scheme or 'none'!r}")
    if not parsed.hostname:
        raise UnsafeUrlError("URL must include a hostname")
    if parsed.username is not None or parsed.password is not None:
        raise UnsafeUrlError("credentials in target URLs are not allowed")
    try:
        port = parsed.port
    except ValueError as exc:
        raise UnsafeUrlError("URL contains an invalid port") from exc
    if port is None:
        port = DEFAULT_PORTS[scheme]
    hostname = _normalize_host(parsed.hostname)
    if hostname in _BLOCKED_HOSTNAMES:
        raise UnsafeUrlError(f"local hostname is not allowed: {hostname}")
    if any(hostname.endswith(suffix) for suffix in _BLOCKED_HOST_SUFFIXES):
        raise UnsafeUrlError(f"internal hostname is not allowed: {hostname}")
    literal = _parse_literal(hostname)
    if literal is not None:
        _require_global_address(str(literal))
    return hostname, port, scheme


@dataclass(frozen=True, slots=True)
class ValidatedTarget:
    """A URL that has passed syntax and resolution checks.

    ``addresses`` are the globally routable addresses the hostname resolved to.
    A caller must pin the request to one of them; resolving again inside the
    HTTP client would reopen the rebinding window.
    """

    url: str
    hostname: str
    port: int
    scheme: str
    addresses: tuple[str, ...]

    @property
    def primary_address(self) -> str:
        return self.addresses[0]

    @property
    def host_header(self) -> str:
        if self.port == DEFAULT_PORTS[self.scheme]:
            return self.hostname
        return f"{self.hostname}:{self.port}"


def resolve_public_addresses(
    hostname: str,
    port: int,
    *,
    resolver: Resolver | None = None,
) -> tuple[str, ...]:
    """Resolve ``hostname`` and require every answer to be globally routable.

    Raises :class:`UnsafeUrlError` when any answer is non-public (the whole
    hostname is refused, not just the offending address) and :class:`OSError`
    when resolution fails or returns nothing.
    """
    lookup = resolver or _system_resolver
    try:
        answers = lookup(hostname, port)
    except socket.gaierror as exc:
        raise OSError(f"DNS lookup failed for {hostname}") from exc
    if not answers:
        raise OSError(f"DNS lookup returned no addresses for {hostname}")
    addresses: list[str] = []
    for answer in answers:
        normalized = _require_global_address(str(answer))
        if normalized not in addresses:
            addresses.append(normalized)
    return tuple(addresses)


def validate_and_resolve(
    url: str,
    *,
    resolver: Resolver | None = None,
) -> ValidatedTarget:
    """Validate syntax, resolve the hostname, and return a pinned-ready target."""
    hostname, port, scheme = validate_url_syntax(url)
    literal = _parse_literal(hostname)
    addresses: tuple[str, ...]
    if literal is not None:
        addresses = (_require_global_address(str(literal)),)
    else:
        addresses = resolve_public_addresses(hostname, port, resolver=resolver)
    return ValidatedTarget(
        url=url,
        hostname=hostname,
        port=port,
        scheme=scheme,
        addresses=addresses,
    )


@dataclass(frozen=True, slots=True)
class PinnedRequest:
    """A request rewritten to connect to a validated address.

    ``url`` points at the numeric address, ``headers`` carries the original
    ``Host``, and ``extensions`` carries the TLS SNI hostname for HTTPS.
    """

    url: str
    headers: dict[str, str] = field(default_factory=dict)
    extensions: dict[str, str] | None = None


def pin_target(target: ValidatedTarget, *, address: str | None = None) -> PinnedRequest:
    """Rewrite ``target.url`` to connect to one validated address.

    The path, query, and fragment are preserved; only the authority changes.
    The original hostname is kept as the ``Host`` header and the TLS SNI value.
    """
    chosen = address or target.primary_address
    parsed = urlsplit(target.url)
    literal = _parse_literal(chosen)
    if literal is None:
        raise UnsafeUrlError(f"cannot pin to a non-address: {chosen!r}")
    connect_host = f"[{literal}]" if literal.version == 6 else str(literal)
    default_port = DEFAULT_PORTS[target.scheme]
    netloc = connect_host if target.port == default_port else f"{connect_host}:{target.port}"
    pinned_url = urlunsplit((target.scheme, netloc, parsed.path or "/", parsed.query, ""))
    headers = {"Host": target.host_header}
    extensions = {"sni_hostname": target.hostname} if target.scheme == "https" else None
    return PinnedRequest(url=pinned_url, headers=headers, extensions=extensions)


def _client_supports_extensions(fn: Callable[..., Any]) -> bool:
    import inspect

    try:
        parameters = inspect.signature(fn).parameters.values()
    except (TypeError, ValueError):
        return False
    return any(
        parameter.name == "extensions" or parameter.kind == inspect.Parameter.VAR_KEYWORD
        for parameter in parameters
    )


def prepare_pinned_kwargs(
    target: ValidatedTarget,
    *,
    headers: dict[str, str] | None = None,
    timeout: float | None = None,
    follow_redirects: bool = False,
    client_fn: Callable[..., Any] | None = None,
) -> tuple[str, dict[str, Any]]:
    """Build the URL and keyword arguments for a pinned ``httpx`` request.

    ``httpx`` gained ``extensions`` support for TLS SNI at different versions,
    so an HTTPS pin is applied only when the target callable accepts the
    keyword; otherwise the caller falls back to the unpinned URL and the
    original hostname is still validated.
    """
    pinned = pin_target(target)
    request_headers = dict(headers or {})
    for name, value in pinned.headers.items():
        if not any(existing.lower() == name.lower() for existing in request_headers):
            request_headers[name] = value
    kwargs: dict[str, Any] = {"follow_redirects": bool(follow_redirects)}
    if timeout is not None:
        kwargs["timeout"] = float(timeout)
    if request_headers:
        kwargs["headers"] = request_headers
    if pinned.extensions and (client_fn is None or _client_supports_extensions(client_fn)):
        kwargs["extensions"] = pinned.extensions
    return pinned.url, kwargs


@dataclass(frozen=True, slots=True)
class FetchOutcome:
    """Result of a redirect-safe fetch.

    ``response`` is the final :class:`httpx.Response` or ``None`` when the fetch
    was refused or failed. ``error`` is a short reason string in that case.
    ``hops`` lists every validated URL in the redirect chain.
    """

    url: str
    response: httpx.Response | None
    error: str | None
    hops: tuple[str, ...]

    @property
    def ok(self) -> bool:
        return self.response is not None


def safe_get(
    url: str,
    *,
    client: httpx.Client | None = None,
    timeout: float = 12.0,
    max_redirects: int = 5,
    resolver: Resolver | None = None,
    headers: dict[str, str] | None = None,
) -> FetchOutcome:
    """Fetch ``url``, validating and pinning every redirect hop.

    Redirects are handled here rather than by the client: each ``Location`` is
    resolved to a fresh :class:`ValidatedTarget` and the hop is refused if it
    leaves public address space. A non-2xx final response is still returned to
    the caller; only a refused or failed hop produces ``error``.
    """
    owned_client = client is None
    http_client = client or httpx.Client(timeout=timeout)
    current = url
    hops: list[str] = []
    try:
        for _ in range(max(1, max_redirects) + 1):
            try:
                target = validate_and_resolve(current, resolver=resolver)
            except (UnsafeUrlError, OSError) as exc:
                return FetchOutcome(url=current, response=None, error=str(exc), hops=tuple(hops))
            hops.append(current)
            pinned_url, kwargs = prepare_pinned_kwargs(
                target,
                headers=headers,
                timeout=timeout,
                follow_redirects=False,
                client_fn=http_client.get,
            )
            try:
                response = http_client.get(pinned_url, **kwargs)
            except httpx.HTTPError as exc:
                return FetchOutcome(
                    url=current,
                    response=None,
                    error=f"{type(exc).__name__}: {exc}",
                    hops=tuple(hops),
                )
            if response.status_code in {301, 302, 303, 307, 308}:
                location = response.headers.get("location")
                if location:
                    current = urljoin(current, location)
                    continue
            return FetchOutcome(url=current, response=response, error=None, hops=tuple(hops))
        return FetchOutcome(
            url=current,
            response=None,
            error="too many redirects",
            hops=tuple(hops),
        )
    finally:
        if owned_client:
            http_client.close()


def is_public_url(url: str, *, resolver: Resolver | None = None) -> bool:
    """Boolean convenience wrapper: ``True`` only for a fully validated URL."""
    try:
        validate_and_resolve(url, resolver=resolver)
    except (UnsafeUrlError, OSError):
        return False
    return True


def dedupe_hosts(hosts: Iterable[str]) -> list[str]:
    """Return the normalized, order-preserving unique hostnames in ``hosts``."""
    seen: list[str] = []
    for host in hosts:
        normalized = _normalize_host(str(host))
        if normalized and normalized not in seen:
            seen.append(normalized)
    return seen


__all__ = [
    "ALLOWED_SCHEMES",
    "DEFAULT_PORTS",
    "FetchOutcome",
    "PinnedRequest",
    "Resolver",
    "UnsafeUrlError",
    "ValidatedTarget",
    "dedupe_hosts",
    "is_public_url",
    "pin_target",
    "prepare_pinned_kwargs",
    "resolve_public_addresses",
    "safe_get",
    "validate_and_resolve",
    "validate_url_syntax",
]
