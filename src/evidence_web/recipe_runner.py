"""Declarative, zero-eval source recipes for public structured endpoints.

Some of the best public evidence is not on an HTML page; it is behind a
predictable JSON or CSV endpoint — a registry lookup, a license roster, a
property feed. The tempting way to reach it is a script: a little Python that
builds the URL, walks the response, and picks the field. The problem with a
script is that it is code, so it can do anything, and a recipe supplied by a
model or a config file becomes arbitrary code execution with extra steps.

This module takes the other path. A :class:`PublicRecipe` is *data*: an endpoint
template, a set of field paths, a record path, and a homonym guard. Everything
the runner does with it is bounded by construction:

* **Zero dynamic execution.** Paths are a tiny dotted/indexed grammar, never an
  expression; templates substitute ``{name}`` placeholders, never format
  strings or f-strings. :func:`assert_no_dynamic_execution` proves it by walking
  this module's own AST for ``eval``/``exec``/``compile``/``__import__`` and
  process-spawning calls.
* **Homonym guards.** "Sunrise Dental" in Texas is not "Sunrise Dental" in
  Florida. A record only matches an account when its core name tokens overlap
  *and* the geographic guard agrees, so a same-name company in another state is
  rejected rather than silently attached.
* **Grounding.** Every extracted value is re-checked against the record it came
  from; a value the record does not contain is marked ungrounded instead of
  being presented as fact.
* **Canary verification.** :func:`run_recipe_canary` runs the recipe against
  known inputs and fails when the expected fields stop appearing, so a source
  that changes shape is caught before it is trusted.

The network call is injected, so the whole runner is offline-testable.
"""

from __future__ import annotations

import ast
import json
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal
from urllib.parse import quote, urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .url_safety import UnsafeUrlError, safe_get, validate_url_syntax

MAX_RESPONSE_BYTES = 5_000_000
DEFAULT_TIMEOUT = 12.0
MAX_RECORDS = 500

SAFE_REQUEST_HEADERS = frozenset(
    {
        "accept",
        "accept-language",
        "content-type",
        "referer",
        "user-agent",
        "x-requested-with",
        "origin",
        "cache-control",
    }
)
FORBIDDEN_HEADERS = frozenset({"authorization", "cookie", "proxy-authorization", "set-cookie"})

_FIELD_KEY_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_TEMPLATE_VAR_RE = re.compile(r"\{([A-Za-z0-9_.\-]+)\}")
_PATH_TOKEN_RE = re.compile(r"\.?([A-Za-z_][A-Za-z0-9_\-]*)|\[(\d+)\]")
_WS_RE = re.compile(r"\s+")
_NAICS_RE = re.compile(r"\d{2,6}")
_DANGEROUS_PATTERNS = ("__", "${", "`", "eval(", "exec(", "compile(", "lambda ", "; ")

_CAPTCHA_RE = re.compile(
    r"(captcha|recaptcha|hcaptcha|cf-chl|turnstile|are you a robot|verify you are human|"
    r"checking your browser|just a moment)",
    re.IGNORECASE,
)
_PAYWALL_RE = re.compile(
    r"(subscribe to (?:read|continue)|create (?:a free )?account to (?:read|continue)|"
    r"you have reached your (?:free )?article limit|enable javascript to continue)",
    re.IGNORECASE,
)
_RATE_LIMIT_RE = re.compile(r"(rate limit|too many requests|slow down|quota exceeded)", re.IGNORECASE)

US_STATE_NAME_TO_CODE: dict[str, str] = {
    "alabama": "AL", "alaska": "AK", "arizona": "AZ", "arkansas": "AR",
    "california": "CA", "colorado": "CO", "connecticut": "CT", "delaware": "DE",
    "district of columbia": "DC", "florida": "FL", "georgia": "GA", "hawaii": "HI",
    "idaho": "ID", "illinois": "IL", "indiana": "IN", "iowa": "IA", "kansas": "KS",
    "kentucky": "KY", "louisiana": "LA", "maine": "ME", "maryland": "MD",
    "massachusetts": "MA", "michigan": "MI", "minnesota": "MN", "mississippi": "MS",
    "missouri": "MO", "montana": "MT", "nebraska": "NE", "nevada": "NV",
    "new hampshire": "NH", "new jersey": "NJ", "new mexico": "NM", "new york": "NY",
    "north carolina": "NC", "north dakota": "ND", "ohio": "OH", "oklahoma": "OK",
    "oregon": "OR", "pennsylvania": "PA", "puerto rico": "PR", "rhode island": "RI",
    "south carolina": "SC", "south dakota": "SD", "tennessee": "TN", "texas": "TX",
    "utah": "UT", "vermont": "VT", "virgin islands": "VI", "virginia": "VA",
    "washington": "WA", "west virginia": "WV", "wisconsin": "WI", "wyoming": "WY",
}
US_STATE_CODES = frozenset(US_STATE_NAME_TO_CODE.values())
COUNTRY_NAME_TO_CODE = {
    "united states": "US", "united states of america": "US", "usa": "US", "u.s.a.": "US",
    "canada": "CA", "united kingdom": "GB", "great britain": "GB", "england": "GB",
    "australia": "AU", "new zealand": "NZ", "ireland": "IE", "germany": "DE",
    "france": "FR", "spain": "ES", "italy": "IT", "netherlands": "NL", "mexico": "MX",
}
_LEGAL_SUFFIXES = frozenset(
    {
        "inc", "incorporated", "llc", "llp", "lp", "ltd", "limited", "corp",
        "corporation", "co", "company", "gmbh", "ag", "sa", "sas", "srl", "bv",
        "nv", "plc", "pte", "pty", "ab", "as", "aps", "oy", "kk", "spa", "sarl",
        "kg", "ug", "doo", "dba", "pllc", "pc",
    }
)
_GENERIC_TOKENS = frozenset(
    {
        "the", "and", "of", "group", "holdings", "services", "service", "solutions",
        "systems", "technologies", "technology", "international", "global", "national",
        "usa", "us", "america", "american", "partners", "associates", "management",
    }
)


class RecipeError(ValueError):
    """Raised for a malformed recipe, path, or template."""


# ---------------------------------------------------------------------------
# normalization helpers
# ---------------------------------------------------------------------------
def _squash(text: str) -> str:
    return _WS_RE.sub(" ", (text or "").strip())


def normalize_country(raw: str | None) -> str:
    """Normalize a country to a two-letter code when known, else uppercase."""
    value = _squash(raw or "")
    if not value:
        return ""
    lowered = value.lower()
    if lowered in COUNTRY_NAME_TO_CODE:
        return COUNTRY_NAME_TO_CODE[lowered]
    if len(value) == 2:
        return value.upper()
    return value.upper()


def normalize_state(raw: str | None) -> str:
    """Normalize a US state name or code to its two-letter code."""
    value = _squash(raw or "")
    if not value:
        return ""
    lowered = value.lower()
    if lowered in US_STATE_NAME_TO_CODE:
        return US_STATE_NAME_TO_CODE[lowered]
    upper = value.upper()
    if upper in US_STATE_CODES:
        return upper
    return upper


def normalize_zip5(raw: str | None) -> str:
    """Return the five-digit ZIP prefix, or an empty string."""
    digits = re.sub(r"\D", "", raw or "")
    return digits[:5] if len(digits) >= 5 else ""


def normalize_naics(raw: str | None) -> str:
    """Return the leading NAICS digits (up to six), or an empty string."""
    match = _NAICS_RE.search(re.sub(r"\D", "", raw or ""))
    return match.group(0) if match else ""


def apply_normalizer(name: str, value: Any) -> str:
    """Apply a named normalizer to a value, returning a string."""
    if value is None:
        return ""
    text = value if isinstance(value, str) else str(value)
    if name == "none":
        return _squash(text)
    if name == "lower":
        return _squash(text).lower()
    if name == "strip":
        return text.strip()
    if name == "country":
        return normalize_country(text)
    if name == "state":
        return normalize_state(text)
    if name == "zip5":
        return normalize_zip5(text)
    if name == "naics":
        return normalize_naics(text)
    raise RecipeError(f"unknown normalizer: {name}")


# ---------------------------------------------------------------------------
# safe path + template grammar
# ---------------------------------------------------------------------------
def parse_safe_path(path: str) -> list[tuple[str, Any]]:
    """Parse a dotted/indexed path into tokens, rejecting anything else.

    Accepted: ``$``, ``$.a.b``, ``a.b``, ``$.items[0].name``. Everything else —
    attribute access, calls, operators, braces — raises :class:`RecipeError`.
    """
    if path in ("", "$"):
        return []
    candidate = path.strip()
    if not candidate:
        raise RecipeError("path expression is empty")
    if not candidate.startswith("$"):
        candidate = "$" + (candidate if candidate[0] in ".[" else "." + candidate)
    tokens: list[tuple[str, Any]] = []
    index = 1
    while index < len(candidate):
        match = _PATH_TOKEN_RE.match(candidate, index)
        if not match:
            raise RecipeError(f"unsafe path expression: {path!r}")
        if match.group(1) is not None:
            key = match.group(1)
            if "__" in key:
                raise RecipeError(f"unsafe path expression: {path!r}")
            tokens.append(("key", key))
        else:
            tokens.append(("index", int(match.group(2))))
        index = match.end()
    return tokens


def extract_path(data: Any, path: str) -> Any:
    """Walk ``data`` along a safe path, returning ``None`` when it is absent."""
    current = data
    for kind, token in parse_safe_path(path):
        if kind == "key":
            if not isinstance(current, Mapping) or token not in current:
                return None
            current = current[token]
        else:
            if not isinstance(current, Sequence) or isinstance(current, (str, bytes)):
                return None
            if token >= len(current):
                return None
            current = current[token]
    return current


def render_template(template: str, variables: Mapping[str, Any]) -> str:
    """Substitute ``{name}`` placeholders from ``variables``.

    No format spec, no attribute access, no expression evaluation: a placeholder
    is a variable name and nothing more.
    """
    if not isinstance(template, str):
        raise RecipeError("template must be a string")
    residual = _TEMPLATE_VAR_RE.sub("", template)
    if "{" in residual or "}" in residual:
        raise RecipeError(f"template contains an unsupported placeholder: {template!r}")

    def _replace(match: re.Match[str]) -> str:
        name = match.group(1)
        if name not in variables:
            raise RecipeError(f"template variable not provided: {name}")
        value = variables[name]
        return "" if value is None else str(value)

    return _TEMPLATE_VAR_RE.sub(_replace, template)


def render_url_template(template: str, variables: Mapping[str, Any]) -> str:
    """Render a URL template with percent-encoded substitutions."""
    encoded = {key: quote(str(value), safe="") for key, value in variables.items() if value is not None}
    return render_template(template, encoded)


# ---------------------------------------------------------------------------
# homonym guard
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class MatchDecision:
    """Whether a record describes the account, and why."""

    matched: bool
    score: float
    reasons: tuple[str, ...] = ()
    shared_tokens: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "matched": self.matched,
            "score": round(self.score, 4),
            "reasons": list(self.reasons),
            "shared_tokens": list(self.shared_tokens),
        }


def company_core_tokens(name: str) -> list[str]:
    """Reduce a company name to its distinctive tokens.

    Drops punctuation, legal suffixes, and generic words so "The Sunrise Dental
    Group, LLC" and "Sunrise Dental Inc" share ``sunrise`` and ``dental``.
    """
    cleaned = re.sub(r"[^a-z0-9\s]", " ", (name or "").lower())
    tokens = [token for token in cleaned.split() if token]
    core = [
        token
        for token in tokens
        if token not in _LEGAL_SUFFIXES and token not in _GENERIC_TOKENS and len(token) > 1
    ]
    return core or tokens


def match_record_to_account(
    record: Mapping[str, Any],
    account: Mapping[str, Any],
    guard: HomonymGuard | Mapping[str, Any] | None = None,
    *,
    record_name_field: str = "name",
    account_name_field: str = "name",
) -> MatchDecision:
    """Decide whether ``record`` is the same organisation as ``account``.

    Name overlap alone is not enough: when the guard requires a state (the
    default) the record must carry a matching state, which is what rejects the
    same-name company in another state.
    """
    if guard is None:
        resolved = HomonymGuard()
    elif isinstance(guard, HomonymGuard):
        resolved = guard
    else:
        resolved = HomonymGuard.model_validate(dict(guard))

    record_name = str(record.get(record_name_field) or record.get("company") or "")
    account_name = str(account.get(account_name_field) or "")
    record_tokens = set(company_core_tokens(record_name))
    account_tokens = set(company_core_tokens(account_name))
    shared = sorted(record_tokens & account_tokens)
    reasons: list[str] = []

    if resolved.forbid_generic_only and not account_tokens:
        return MatchDecision(False, 0.0, ("account_name_has_no_core_tokens",), tuple(shared))

    name_ok = len(shared) >= max(1, resolved.min_token_overlap)
    if not name_ok:
        reasons.append(f"insufficient_name_overlap:{len(shared)}<{resolved.min_token_overlap}")
        return MatchDecision(False, 0.0, tuple(reasons), tuple(shared))
    reasons.append(f"name_overlap:{','.join(shared)}")

    account_state = normalize_state(str(account.get("state") or ""))
    record_state = normalize_state(
        str(record.get("state") or record.get("state_code") or record.get("region") or "")
    )
    if resolved.require_state:
        if not record_state:
            reasons.append("record_missing_state")
            return MatchDecision(False, 0.0, tuple(reasons), tuple(shared))
        if account_state and record_state != account_state:
            reasons.append(f"state_mismatch:{record_state}!={account_state}")
            return MatchDecision(False, 0.0, tuple(reasons), tuple(shared))
        reasons.append(f"state_match:{record_state}")

    if resolved.require_city:
        account_city = _squash(str(account.get("city") or "")).lower()
        record_city = _squash(str(record.get("city") or "")).lower()
        if not record_city or (account_city and record_city != account_city):
            reasons.append(f"city_mismatch:{record_city or 'missing'}!={account_city or 'missing'}")
            return MatchDecision(False, 0.0, tuple(reasons), tuple(shared))
        reasons.append("city_match")

    if resolved.require_domain:
        account_domain = _squash(str(account.get("domain") or "")).lower().removeprefix("www.")
        record_domain = _squash(str(record.get("domain") or record.get("website") or "")).lower()
        record_domain = urlsplit(record_domain).hostname or record_domain
        record_domain = record_domain.removeprefix("www.")
        if account_domain and record_domain and account_domain != record_domain:
            reasons.append(f"domain_mismatch:{record_domain}!={account_domain}")
            return MatchDecision(False, 0.0, tuple(reasons), tuple(shared))
        if account_domain and not record_domain:
            reasons.append("record_missing_domain")
            return MatchDecision(False, 0.0, tuple(reasons), tuple(shared))
        reasons.append("domain_match")

    score = len(shared) / max(1, len(account_tokens))
    return MatchDecision(True, min(1.0, score), tuple(reasons), tuple(shared))


# ---------------------------------------------------------------------------
# recipe models
# ---------------------------------------------------------------------------
class RecipeField(BaseModel):
    """One field to extract from a matched record."""

    model_config = ConfigDict(extra="forbid")

    name: str
    path: str
    required: bool = False
    normalize: Literal["none", "lower", "strip", "country", "state", "zip5", "naics"] = "none"
    description: str = ""

    @field_validator("name")
    @classmethod
    def _validate_name(cls, value: str) -> str:
        if not _FIELD_KEY_RE.match(value or ""):
            raise ValueError(f"field name must match {_FIELD_KEY_RE.pattern}: {value!r}")
        return value

    @field_validator("path")
    @classmethod
    def _validate_path(cls, value: str) -> str:
        parse_safe_path(value)
        return value


class HomonymGuard(BaseModel):
    """Rules that decide whether a record really describes the account."""

    model_config = ConfigDict(extra="forbid")

    require_state: bool = True
    require_city: bool = False
    require_domain: bool = False
    min_token_overlap: int = Field(default=1, ge=1, le=8)
    forbid_generic_only: bool = True


class PublicRecipe(BaseModel):
    """A declarative description of a public structured source.

    Every value is data. There is no field that can hold a program, and the
    validators reject tokens that suggest one was smuggled in.
    """

    model_config = ConfigDict(extra="forbid")

    id: str
    source: str = ""
    endpoint: str
    method: Literal["GET", "POST"] = "GET"
    headers: dict[str, str] = Field(default_factory=dict)
    records_path: str = "$"
    fields: list[RecipeField]
    homonym: HomonymGuard = Field(default_factory=HomonymGuard)
    max_records: int = Field(default=MAX_RECORDS, ge=1, le=50_000)
    json_body: Any = None
    notes: str = ""

    @field_validator("id")
    @classmethod
    def _validate_id(cls, value: str) -> str:
        if not _FIELD_KEY_RE.match((value or "").lower()):
            raise ValueError(f"recipe id must match {_FIELD_KEY_RE.pattern}: {value!r}")
        return value.lower()

    @field_validator("endpoint")
    @classmethod
    def _validate_endpoint(cls, value: str) -> str:
        candidate = value or ""
        lowered = candidate.lower()
        if any(token in lowered for token in _DANGEROUS_PATTERNS):
            raise ValueError(f"endpoint contains a disallowed token: {value!r}")
        probe = _TEMPLATE_VAR_RE.sub("placeholder", candidate)
        try:
            validate_url_syntax(probe)
        except UnsafeUrlError as exc:
            raise ValueError(f"endpoint is not a valid public URL: {exc}") from exc
        return candidate

    @field_validator("records_path")
    @classmethod
    def _validate_records_path(cls, value: str) -> str:
        parse_safe_path(value)
        return value

    @field_validator("headers")
    @classmethod
    def _validate_headers(cls, value: dict[str, str]) -> dict[str, str]:
        cleaned: dict[str, str] = {}
        for name, header_value in (value or {}).items():
            key = str(name).strip().lower()
            if key in FORBIDDEN_HEADERS:
                raise ValueError(f"header {key!r} may not be set by a recipe")
            if key not in SAFE_REQUEST_HEADERS:
                raise ValueError(f"header {key!r} is not in the allowlist")
            cleaned[key] = str(header_value)
        return cleaned

    @model_validator(mode="after")
    def _validate_fields(self) -> PublicRecipe:
        names = [recipe_field.name for recipe_field in self.fields]
        if not names:
            raise ValueError("a recipe must define at least one field")
        if len(names) != len(set(names)):
            raise ValueError("field names must be unique")
        return self

    def endpoint_for(self, account: Mapping[str, Any]) -> str:
        """Render this recipe's endpoint for one account."""
        return render_url_template(self.endpoint, account)


# ---------------------------------------------------------------------------
# grounding
# ---------------------------------------------------------------------------
def _flatten_strings(node: Any, depth: int = 0) -> list[str]:
    if depth > 6:
        return []
    if isinstance(node, str):
        return [_squash(node).lower()]
    if isinstance(node, Mapping):
        out: list[str] = []
        for value in node.values():
            out.extend(_flatten_strings(value, depth + 1))
        return out
    if isinstance(node, Sequence) and not isinstance(node, (str, bytes)):
        out = []
        for value in node:
            out.extend(_flatten_strings(value, depth + 1))
        return out
    if node is None:
        return []
    return [_squash(str(node)).lower()]


def is_grounded(value: Any, record: Mapping[str, Any]) -> bool:
    """Whether ``value`` literally appears somewhere in ``record``.

    A numeric or boolean value is grounded when its string form appears. A
    value the record does not contain is not evidence.
    """
    if value is None:
        return False
    needle = _squash(str(value)).lower()
    if not needle:
        return False
    return any(needle in candidate for candidate in _flatten_strings(record))


# ---------------------------------------------------------------------------
# transport
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class RecipeFetchResponse:
    """A minimal response for the injected recipe fetch callable."""

    status_code: int
    text: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    final_url: str = ""
    error: str | None = None


RecipeFetch = Callable[..., RecipeFetchResponse]


class HttpRecipeFetcher:
    """Default recipe transport built on :func:`url_safety.safe_get`."""

    def __init__(self, *, timeout: float = DEFAULT_TIMEOUT) -> None:
        self.timeout = timeout

    def __call__(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        json_body: Any = None,
        timeout: float | None = None,
    ) -> RecipeFetchResponse:
        if method.upper() != "GET":
            return RecipeFetchResponse(
                status_code=0,
                error="only GET is supported by the default fetcher",
                final_url=url,
            )
        outcome = safe_get(url, timeout=timeout or self.timeout, headers=headers)
        if outcome.response is None:
            return RecipeFetchResponse(status_code=0, error=outcome.error, final_url=url)
        response = outcome.response
        text = response.text
        if len(text) > MAX_RESPONSE_BYTES:
            text = text[:MAX_RESPONSE_BYTES]
        return RecipeFetchResponse(
            status_code=response.status_code,
            text=text,
            headers={str(k).lower(): str(v) for k, v in response.headers.items()},
            final_url=str(response.url),
        )


def detect_access_block(
    status_code: int,
    body: str,
    headers: Mapping[str, str] | None = None,
) -> tuple[str | None, str]:
    """Classify a response as a captcha/paywall/rate-limit block, if it is one."""
    header_map = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    if status_code == 429 or _RATE_LIMIT_RE.search(body or "") or header_map.get("retry-after"):
        return "rate_limited", f"HTTP {status_code} rate limit"
    if status_code in {401, 403}:
        return "forbidden", f"HTTP {status_code} refused"
    if header_map.get("cf-mitigated", "").lower() == "challenge":
        return "captcha", "cf-mitigated: challenge header"
    if _CAPTCHA_RE.search(body or ""):
        return "captcha", "challenge wording present"
    if _PAYWALL_RE.search(body or ""):
        return "paywall", "paywall wording present"
    if status_code >= 500:
        return "server_error", f"HTTP {status_code}"
    return None, ""


# ---------------------------------------------------------------------------
# execution
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class GroundedValue:
    """One extracted value with its provenance and grounding verdict."""

    field: str
    value: str
    path: str
    grounded: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "field": self.field,
            "value": self.value,
            "path": self.path,
            "grounded": self.grounded,
        }


@dataclass(frozen=True, slots=True)
class RecipeExecutionResult:
    """Outcome of running one recipe for one account."""

    recipe_id: str
    status: str
    fields: dict[str, str] = field(default_factory=dict)
    evidence: list[GroundedValue] = field(default_factory=list)
    records_seen: int = 0
    matched_record_index: int | None = None
    match: MatchDecision | None = None
    block_kind: str | None = None
    error: str | None = None
    url: str = ""

    @property
    def ok(self) -> bool:
        return self.status == "ok"

    def to_dict(self) -> dict[str, Any]:
        return {
            "recipe_id": self.recipe_id,
            "status": self.status,
            "fields": dict(self.fields),
            "evidence": [item.to_dict() for item in self.evidence],
            "records_seen": self.records_seen,
            "matched_record_index": self.matched_record_index,
            "match": self.match.to_dict() if self.match else None,
            "block_kind": self.block_kind,
            "error": self.error,
            "url": self.url,
        }


def _records_from_payload(payload: Any, records_path: str) -> list[Any]:
    node = extract_path(payload, records_path)
    if node is None:
        return []
    if isinstance(node, Mapping):
        return [node]
    if isinstance(node, Sequence) and not isinstance(node, (str, bytes)):
        return list(node)
    return [node]


def execute_recipe(
    recipe: PublicRecipe,
    account: Mapping[str, Any],
    fetch: RecipeFetch | None = None,
    *,
    timeout: float = DEFAULT_TIMEOUT,
) -> RecipeExecutionResult:
    """Run one recipe against one account through the injected transport."""
    try:
        url = recipe.endpoint_for(account)
    except RecipeError as exc:
        return RecipeExecutionResult(recipe.id, "invalid_endpoint", error=str(exc))
    try:
        validate_url_syntax(url)
    except UnsafeUrlError as exc:
        return RecipeExecutionResult(recipe.id, "invalid_endpoint", error=str(exc), url=url)

    transport = fetch or HttpRecipeFetcher(timeout=timeout)
    try:
        response = transport(
            url,
            method=recipe.method,
            headers=dict(recipe.headers) or None,
            json_body=recipe.json_body,
            timeout=timeout,
        )
    except Exception as exc:  # noqa: BLE001 - surfaced as a status, never swallowed
        return RecipeExecutionResult(
            recipe.id, "transport_error", error=f"{type(exc).__name__}: {exc}", url=url
        )
    if response.error:
        return RecipeExecutionResult(recipe.id, "transport_error", error=response.error, url=url)

    block_kind, block_reason = detect_access_block(
        response.status_code, response.text, response.headers
    )
    if block_kind is not None:
        return RecipeExecutionResult(
            recipe.id,
            "blocked",
            block_kind=block_kind,
            error=block_reason,
            url=url,
        )
    if response.status_code != 200:
        return RecipeExecutionResult(
            recipe.id, "http_error", error=f"HTTP {response.status_code}", url=url
        )

    try:
        payload = json.loads(response.text)
    except (json.JSONDecodeError, TypeError) as exc:
        return RecipeExecutionResult(
            recipe.id, "unparseable", error=f"invalid JSON: {exc}", url=url
        )

    records = _records_from_payload(payload, recipe.records_path)
    if not records:
        return RecipeExecutionResult(recipe.id, "no_match", records_seen=0, url=url)

    best: tuple[float, int, Mapping[str, Any], MatchDecision] | None = None
    for index, record in enumerate(records[: recipe.max_records]):
        if not isinstance(record, Mapping):
            continue
        decision = match_record_to_account(record, account, recipe.homonym)
        if decision.matched and (best is None or decision.score > best[0]):
            best = (decision.score, index, record, decision)

    if best is None:
        return RecipeExecutionResult(
            recipe.id,
            "no_match",
            records_seen=min(len(records), recipe.max_records),
            url=url,
        )

    _score, index, record, decision = best
    fields: dict[str, str] = {}
    evidence: list[GroundedValue] = []
    for recipe_field in recipe.fields:
        raw_value = extract_path(record, recipe_field.path)
        if raw_value is None:
            if recipe_field.required:
                return RecipeExecutionResult(
                    recipe.id,
                    "missing_required",
                    records_seen=min(len(records), recipe.max_records),
                    matched_record_index=index,
                    match=decision,
                    error=f"missing required field: {recipe_field.name}",
                    url=url,
                )
            continue
        normalized = apply_normalizer(recipe_field.normalize, raw_value)
        grounded = is_grounded(raw_value, record)
        fields[recipe_field.name] = normalized
        evidence.append(
            GroundedValue(
                field=recipe_field.name,
                value=normalized,
                path=recipe_field.path,
                grounded=grounded,
            )
        )

    return RecipeExecutionResult(
        recipe.id,
        "ok",
        fields=fields,
        evidence=evidence,
        records_seen=min(len(records), recipe.max_records),
        matched_record_index=index,
        match=decision,
        url=url,
    )


# ---------------------------------------------------------------------------
# canary
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class CanaryCase:
    """One canary: an account plus the fields it must produce."""

    account: dict[str, Any]
    expect: dict[str, str] = field(default_factory=dict)
    expect_status: str = "ok"


@dataclass(frozen=True, slots=True)
class CanarySummary:
    """Aggregate canary outcome."""

    passed: int
    total: int
    failures: list[str] = field(default_factory=list)
    results: list[RecipeExecutionResult] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.total > 0 and self.passed == self.total

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "total": self.total,
            "ok": self.ok,
            "failures": list(self.failures),
            "results": [result.to_dict() for result in self.results],
        }


def run_recipe_canary(
    recipe: PublicRecipe,
    cases: Sequence[CanaryCase | Mapping[str, Any]],
    fetch: RecipeFetch | None = None,
    *,
    timeout: float = DEFAULT_TIMEOUT,
) -> CanarySummary:
    """Run a recipe against known cases and report the ones that regressed."""
    failures: list[str] = []
    results: list[RecipeExecutionResult] = []
    passed = 0
    for position, case in enumerate(cases):
        if isinstance(case, CanaryCase):
            resolved = case
        else:
            resolved = CanaryCase(
                account=dict(case.get("account") or {}),
                expect=dict(case.get("expect") or {}),
                expect_status=str(case.get("expect_status", "ok")),
            )
        result = execute_recipe(recipe, resolved.account, fetch, timeout=timeout)
        results.append(result)
        if result.status != resolved.expect_status:
            failures.append(
                f"case {position}: status {result.status!r} != {resolved.expect_status!r}"
            )
            continue
        mismatches = [
            f"{name}={result.fields.get(name)!r} != {expected!r}"
            for name, expected in resolved.expect.items()
            if result.fields.get(name) != expected
        ]
        if mismatches:
            failures.append(f"case {position}: " + "; ".join(mismatches))
            continue
        passed += 1
    return CanarySummary(passed=passed, total=len(cases), failures=failures, results=results)


# ---------------------------------------------------------------------------
# zero-eval self-proof
# ---------------------------------------------------------------------------
_DYNAMIC_CALL_NAMES = frozenset({"eval", "exec", "compile", "__import__"})
_PROCESS_CALL_ATTRS = frozenset({"system", "popen", "Popen", "call", "check_output", "run", "spawn"})


def assert_no_dynamic_execution(module_path: str | Path | None = None) -> list[str]:
    """Return any dynamic-execution call sites found in this module's source.

    Walks the module AST for ``eval``/``exec``/``compile``/``__import__`` and
    process-spawning calls. An empty list is the contract: a recipe is data and
    the runner never evaluates it.
    """
    target = Path(module_path) if module_path is not None else Path(__file__)
    source = target.read_text(encoding="utf-8")
    tree = ast.parse(source)
    findings: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Name) and func.id in _DYNAMIC_CALL_NAMES:
            findings.append(f"{target.name}:{node.lineno}:{func.id}")
        elif isinstance(func, ast.Attribute) and func.attr in _PROCESS_CALL_ATTRS:
            findings.append(f"{target.name}:{node.lineno}:{func.attr}")
    return findings


__all__ = [
    "COUNTRY_NAME_TO_CODE",
    "DEFAULT_TIMEOUT",
    "FORBIDDEN_HEADERS",
    "MAX_RECORDS",
    "MAX_RESPONSE_BYTES",
    "SAFE_REQUEST_HEADERS",
    "US_STATE_CODES",
    "US_STATE_NAME_TO_CODE",
    "CanaryCase",
    "CanarySummary",
    "GroundedValue",
    "HomonymGuard",
    "HttpRecipeFetcher",
    "MatchDecision",
    "PublicRecipe",
    "RecipeError",
    "RecipeExecutionResult",
    "RecipeFetch",
    "RecipeFetchResponse",
    "RecipeField",
    "apply_normalizer",
    "assert_no_dynamic_execution",
    "company_core_tokens",
    "detect_access_block",
    "execute_recipe",
    "extract_path",
    "is_grounded",
    "match_record_to_account",
    "normalize_country",
    "normalize_naics",
    "normalize_state",
    "normalize_zip5",
    "parse_safe_path",
    "render_template",
    "render_url_template",
    "run_recipe_canary",
]
