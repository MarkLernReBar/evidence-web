"""Typed transport guard for search-engine and SERP responses.

A search client that returns "no results" is making a *claim about the world*.
When that claim is wrong the failure is silent: a CAPTCHA served with HTTP 200
looks like an empty page, a provider refusing with a non-200 status is folded
into the same bucket as a genuine empty, and a backend that quietly dropped the
request ("engine shedding") reports the same empty list. The result is an agent
that concludes "there is no such company" from a page it never actually read.

This module separates the three outcomes that a naive client collapses:

* **ok** — a 200 whose body was parsed, or a 200 carrying the provider's own
  structural empty-state marker. Only this verdict lets a caller treat an empty
  result as evidence of absence.
* **challenge** — a 200 carrying a structural bot-check (a challenge asset, a
  challenge widget mount, a challenge title, or challenge wording at the top of
  a thin page). The guard never solves or bypasses a challenge; it refuses.
* **http_error** — a non-200 status.
* **unverified_empty** — a 200 with zero parsed items and no empty-state marker.
  Not provably a provider fault and not provably clean, so it fails closed.

Detection is structural, never prose. A result snippet that merely *mentions*
``captcha`` or quotes challenge wording cannot trip a rule, because the rules
match real markup (attribute values inside a tag, challenge asset URLs in
``src``/``data-src``) and only the first 1500 characters of visible text. Empty
states are bound to captured provider markup through
:func:`register_empty_marker`; an engine with no registered marker can never
produce a clean empty, which is the correct default.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Literal

Verdict = Literal["ok", "challenge", "http_error", "unverified_empty"]
EmptyMarker = Callable[[str], bool]

CHALLENGE_TITLES = frozenset(
    {
        "captcha",
        "just a moment...",
        "just a moment",
        "attention required! | cloudflare",
        "robot challenge screen",
        "are you a robot?",
        "verify you are human",
        "checking your browser",
    }
)

# A challenge asset referenced from a real consuming attribute. A bare token in
# prose or a snippet is never an attribute value, so it cannot match.
_CHALLENGE_ASSET = re.compile(
    r"<(?:img|script|iframe|source|embed|object|link)\b[^>]*\b(?:src|data-src|href)\s*=\s*"
    r"""["'][^"']*(?:"""
    r"altcha\.js|/altcha/|challenge\.js|recaptcha/api\.js|/recaptcha/|"
    r"hcaptcha\.com/1/api\.js|/hcaptcha/|challenges\.cloudflare\.com|"
    r"cdn-cgi/challenge-platform|turnstile|/captcha|captcha-delivery\.com|"
    r"/checkcaptcha|/challenge"
    r""")[^"']*["']""",
    re.IGNORECASE | re.DOTALL,
)

# Challenge widget mounts: a named challenge marker as an attribute value inside
# a real tag open. `<\w+[^>]*` before the attribute means a snippet that merely
# quotes `class="g-recaptcha"` as text (after a closing `>`) can never match.
_CHALLENGE_CONTAINER = re.compile(
    r"""<\w+[^>]*\b(?:class|id|data-component|data-sitekey)\s*=\s*["'][^"']*\b("""
    r"""captcha-wrap|g-recaptcha|h-captcha|cf-turnstile|cf-chl|px-captcha|"""
    r"""checkbox-captcha|datadome-captcha|smart-captcha|sgcaptcha|altcha|"""
    r"""captcha-container|captcha-box|bot-challenge|challenge-form"""
    r""")\b[^"']*["']""",
    re.IGNORECASE,
)

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.DOTALL | re.IGNORECASE)
_TAG_RE = re.compile(r"<[^>]+>")
_WS_RE = re.compile(r"\s+")
_WORDING_WINDOW_CHARS = 1500

# Leading challenge wording on a thin page. The optional prefix tolerates a
# short site-name lead ("example.com checking your browser..."). Only the first
# 1500 characters of visible text are considered, so a page that discusses bot
# checks in prose stays content.
_CHALLENGE_WORDING = re.compile(
    r"^(?:[\w.-]{1,80}\s+)?"
    r"(?:enable javascript|javascript is (?:required|disabled)|please enable javascript|"
    r"verify (?:that )?(?:you'?re?|you are) not a robot|verify you are human|"
    r"we need to verify|complete the security check|checking your browser|"
    r"performing security verification|checking if the site connection is secure|"
    r"one more step|unusual traffic)\b",
    re.IGNORECASE,
)


class SerpGuardError(RuntimeError):
    """Base class for transport-guard refusals."""


class TransportHTTPError(SerpGuardError):
    """The engine answered with a non-200 status."""

    def __init__(self, engine: str, status_code: int, url: str = "") -> None:
        self.engine = engine
        self.status_code = status_code
        self.url = url
        super().__init__(f"TransportHTTPError: engine={engine} status={status_code} url={url}")


class ChallengeDetectedError(SerpGuardError):
    """The engine answered 200 with a structurally identified bot challenge.

    The guard refuses rather than parsing the challenge page and never attempts
    to solve or bypass it.
    """

    def __init__(self, engine: str, signals: tuple[str, ...], url: str = "") -> None:
        self.engine = engine
        self.signals = signals
        self.url = url
        super().__init__(
            f"ChallengeDetectedError: engine={engine} signals={','.join(signals)} url={url}"
        )


class UnverifiedEmptyError(SerpGuardError):
    """A zero-result answer that could not be proven a clean provider empty."""

    def __init__(self, engine: str, reason: str, url: str = "") -> None:
        self.engine = engine
        self.reason = reason
        self.url = url
        super().__init__(f"UnverifiedEmptyError: engine={engine} reason={reason} url={url}")


def _visible_text_window(body: str) -> str:
    text = _TAG_RE.sub(" ", body or "")
    text = _WS_RE.sub(" ", text).strip()
    return text[:_WORDING_WINDOW_CHARS]


def page_title(body: str) -> str:
    """Return the normalized, lowercased ``<title>`` text, or an empty string."""
    match = _TITLE_RE.search(body or "")
    if not match:
        return ""
    return _WS_RE.sub(" ", match.group(1)).strip().lower()


def detect_challenge_signals(body: str) -> tuple[str, ...]:
    """Return the structural challenge signals found in a response body.

    An empty tuple means "no challenge identified" — structural only, never a
    guess from prose. Pure function.
    """
    if not body:
        return ()
    signals: list[str] = []
    if _CHALLENGE_ASSET.search(body):
        signals.append("challenge_asset")
    if _CHALLENGE_CONTAINER.search(body):
        signals.append("challenge_container")
    if page_title(body) in CHALLENGE_TITLES:
        signals.append("challenge_title")
    if _CHALLENGE_WORDING.match(_visible_text_window(body)):
        signals.append("challenge_wording")
    return tuple(signals)


# ---------------------------------------------------------------------------
# empty-state markers
# ---------------------------------------------------------------------------
_EMPTY_MARKERS: dict[str, EmptyMarker] = {}


def register_empty_marker(engine: str, marker: EmptyMarker) -> None:
    """Bind an engine name to a structural empty-state detector.

    ``marker(body)`` must return ``True`` only for markup captured from the
    provider's real empty state. Registering a marker is what *allows* an engine
    to report a clean empty; engines without a marker fail closed.
    """
    key = (engine or "").strip().lower()
    if not key:
        raise ValueError("engine name must be non-empty")
    if not callable(marker):
        raise TypeError("marker must be callable")
    _EMPTY_MARKERS[key] = marker


def unregister_empty_marker(engine: str) -> None:
    """Remove a previously registered marker (used by tests)."""
    _EMPTY_MARKERS.pop((engine or "").strip().lower(), None)


def registered_engines() -> frozenset[str]:
    """Engines whose zero-result answers can be certified as clean empties."""
    return frozenset(_EMPTY_MARKERS)


def no_results_marker(engine: str, body: str) -> bool:
    """Whether ``body`` carries ``engine``'s registered structural empty state."""
    marker = _EMPTY_MARKERS.get((engine or "").strip().lower())
    if marker is None or not body:
        return False
    return bool(marker(body))


def empty_answer_verified(engine: str) -> bool | None:
    """Whether a clean empty from ``engine`` would be trustworthy.

    ``None`` — the engine has no registered marker, so no empty can be claimed.
    ``True`` — a clean empty would be validated against the same attempt's body.
    """
    if not engine:
        return None
    if (engine or "").strip().lower() in _EMPTY_MARKERS:
        return True
    return None


@dataclass(frozen=True, slots=True)
class TransportAssessment:
    """The verdict for one engine response.

    ``verdict`` is the machine-readable outcome; ``signals`` names the structural
    evidence behind a challenge; ``reason`` is a short human explanation.
    """

    engine: str
    status_code: int
    verdict: Verdict
    signals: tuple[str, ...] = ()
    parsed_items: int = 0
    empty_verified: bool = False
    reason: str = ""
    url: str = ""

    @property
    def is_clean(self) -> bool:
        """Whether this response may be treated as evidence of absence."""
        return self.verdict == "ok" and self.parsed_items == 0

    @property
    def ok(self) -> bool:
        return self.verdict == "ok"

    def to_dict(self) -> dict[str, object]:
        return {
            "engine": self.engine,
            "status_code": self.status_code,
            "verdict": self.verdict,
            "signals": list(self.signals),
            "parsed_items": self.parsed_items,
            "empty_verified": self.empty_verified,
            "reason": self.reason,
            "url": self.url,
        }


def assess_transport(
    engine: str,
    status_code: int,
    body: str,
    *,
    parsed_items: int = 0,
    url: str = "",
) -> TransportAssessment:
    """Classify one engine response without raising.

    This is the pure decision function; :func:`assert_transport` turns the
    assessment into typed exceptions for callers that prefer to fail loudly.
    """
    items = max(0, int(parsed_items))
    if status_code != 200:
        return TransportAssessment(
            engine=engine,
            status_code=status_code,
            verdict="http_error",
            parsed_items=items,
            reason=f"engine answered HTTP {status_code}",
            url=url,
        )
    signals = detect_challenge_signals(body)
    if signals:
        return TransportAssessment(
            engine=engine,
            status_code=status_code,
            verdict="challenge",
            signals=signals,
            parsed_items=items,
            reason=f"bot challenge detected via {','.join(signals)}",
            url=url,
        )
    if items > 0:
        return TransportAssessment(
            engine=engine,
            status_code=status_code,
            verdict="ok",
            parsed_items=items,
            reason=f"{items} parsed items",
            url=url,
        )
    if no_results_marker(engine, body):
        return TransportAssessment(
            engine=engine,
            status_code=status_code,
            verdict="ok",
            parsed_items=0,
            empty_verified=True,
            reason="provider empty-state marker present",
            url=url,
        )
    return TransportAssessment(
        engine=engine,
        status_code=status_code,
        verdict="unverified_empty",
        parsed_items=0,
        reason="zero parsed items without an empty-state marker (possible engine shedding)",
        url=url,
    )


def assert_transport(assessment: TransportAssessment) -> TransportAssessment:
    """Raise the typed error matching ``assessment`` and otherwise return it."""
    if assessment.verdict == "ok":
        return assessment
    if assessment.verdict == "http_error":
        raise TransportHTTPError(assessment.engine, assessment.status_code, assessment.url)
    if assessment.verdict == "challenge":
        raise ChallengeDetectedError(assessment.engine, assessment.signals, assessment.url)
    raise UnverifiedEmptyError(assessment.engine, assessment.reason, assessment.url)


def guard_response(
    engine: str,
    status_code: int,
    body: str,
    *,
    parsed_items: int = 0,
    url: str = "",
) -> TransportAssessment:
    """Assess and assert in one call: returns a clean assessment or raises."""
    return assert_transport(
        assess_transport(
            engine,
            status_code,
            body,
            parsed_items=parsed_items,
            url=url,
        )
    )


@dataclass
class AttemptLedger:
    """Per-attempt record of what the guard accepted and refused.

    A ledger is owned by one search attempt and never shared, so one request's
    proof can never certify another request's empty result.
    """

    engine: str
    assessments: list[TransportAssessment] = field(default_factory=list)

    def record(self, assessment: TransportAssessment) -> TransportAssessment:
        self.assessments.append(assessment)
        return assessment

    @property
    def accepted_clean_empty(self) -> bool:
        return any(a.empty_verified and a.parsed_items == 0 for a in self.assessments)

    def counts(self) -> dict[str, int]:
        tally: dict[str, int] = {}
        for assessment in self.assessments:
            tally[assessment.verdict] = tally.get(assessment.verdict, 0) + 1
        return tally


__all__ = [
    "CHALLENGE_TITLES",
    "AttemptLedger",
    "ChallengeDetectedError",
    "EmptyMarker",
    "SerpGuardError",
    "TransportAssessment",
    "TransportHTTPError",
    "UnverifiedEmptyError",
    "Verdict",
    "assess_transport",
    "assert_transport",
    "detect_challenge_signals",
    "empty_answer_verified",
    "guard_response",
    "no_results_marker",
    "page_title",
    "register_empty_marker",
    "registered_engines",
    "unregister_empty_marker",
]
