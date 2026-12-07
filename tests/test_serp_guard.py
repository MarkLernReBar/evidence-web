"""Tests for the typed SERP transport guard."""

from __future__ import annotations

import pytest
from conftest import CAPTCHA_HTML, CLOUDFLARE_HTML, EMPTY_HTML

from evidence_web.serp_guard import (
    AttemptLedger,
    ChallengeDetectedError,
    TransportHTTPError,
    UnverifiedEmptyError,
    assert_transport,
    assess_transport,
    detect_challenge_signals,
    empty_answer_verified,
    guard_response,
    no_results_marker,
    page_title,
    register_empty_marker,
    registered_engines,
    unregister_empty_marker,
)


def test_captcha_200_is_a_challenge() -> None:
    assessment = assess_transport("demo", 200, CAPTCHA_HTML, parsed_items=0)
    assert assessment.verdict == "challenge"
    assert "challenge_asset" in assessment.signals
    assert "challenge_container" in assessment.signals
    assert "challenge_title" in assessment.signals


def test_cloudflare_challenge_is_detected() -> None:
    signals = detect_challenge_signals(CLOUDFLARE_HTML)
    assert "challenge_asset" in signals
    assert "challenge_title" in signals


def test_challenge_wording_at_top_of_thin_page() -> None:
    body = "<html><body><h1>Checking your browser before accessing example.com</h1></body></html>"
    assert "challenge_wording" in detect_challenge_signals(body)


def test_prose_mentioning_captcha_is_not_a_challenge() -> None:
    body = (
        "<html><body><p>The diagnostics guide explains the captcha-wrap class and "
        "the altcha.js asset so engineers can recognise them.</p></body></html>"
    )
    assert detect_challenge_signals(body) == ()


def test_quoted_attribute_in_prose_is_not_a_challenge() -> None:
    body = (
        "<html><body><pre>&lt;div class=\"g-recaptcha\" data-sitekey=\"x\"&gt;</pre>"
        "<p>Set the attribute as shown above.</p></body></html>"
    )
    assert detect_challenge_signals(body) == ()


def test_non_200_is_an_http_error() -> None:
    assessment = assess_transport("demo", 503, "service unavailable", parsed_items=0)
    assert assessment.verdict == "http_error"


def test_zero_items_without_marker_is_unverified() -> None:
    assessment = assess_transport("demo", 200, "<html><body>results</body></html>", parsed_items=0)
    assert assessment.verdict == "unverified_empty"
    assert "shedding" in assessment.reason


def test_registered_marker_makes_a_clean_empty() -> None:
    register_empty_marker("demo", lambda body: "empty-state" in body)
    try:
        assessment = assess_transport("demo", 200, EMPTY_HTML, parsed_items=0)
        assert assessment.verdict == "ok"
        assert assessment.empty_verified
        assert assessment.is_clean
    finally:
        unregister_empty_marker("demo")


def test_unregistered_engine_fails_closed() -> None:
    assert no_results_marker("never-registered", EMPTY_HTML) is False
    assessment = assess_transport("never-registered", 200, EMPTY_HTML, parsed_items=0)
    assert assessment.verdict == "unverified_empty"


def test_parsed_items_short_circuit_the_marker() -> None:
    assessment = assess_transport("demo", 200, "<html><body>ok</body></html>", parsed_items=7)
    assert assessment.verdict == "ok"
    assert not assessment.empty_verified


def test_challenge_beats_parsed_items() -> None:
    assessment = assess_transport("demo", 200, CAPTCHA_HTML, parsed_items=3)
    assert assessment.verdict == "challenge"


def test_assert_transport_raises_typed_errors() -> None:
    with pytest.raises(TransportHTTPError):
        assert_transport(assess_transport("demo", 500, ""))
    with pytest.raises(ChallengeDetectedError):
        assert_transport(assess_transport("demo", 200, CAPTCHA_HTML))
    with pytest.raises(UnverifiedEmptyError):
        assert_transport(assess_transport("demo", 200, "<html></html>"))


def test_guard_response_returns_ok_and_raises_otherwise() -> None:
    ok = guard_response("demo", 200, "<html></html>", parsed_items=2)
    assert ok.verdict == "ok"
    with pytest.raises(ChallengeDetectedError):
        guard_response("demo", 200, CAPTCHA_HTML)


def test_register_empty_marker_validates_input() -> None:
    with pytest.raises(ValueError):
        register_empty_marker("", lambda body: True)
    with pytest.raises(TypeError):
        register_empty_marker("x", "not-callable")  # type: ignore[arg-type]


def test_registered_engines_lists_registrations() -> None:
    register_empty_marker("alpha", lambda body: True)
    try:
        assert "alpha" in registered_engines()
        assert empty_answer_verified("alpha") is True
        assert empty_answer_verified("beta") is None
    finally:
        unregister_empty_marker("alpha")


def test_page_title_normalization() -> None:
    assert page_title("<html><head><TITLE>  Captcha  </TITLE></head></html>") == "captcha"
    assert page_title("<html></html>") == ""


def test_attempt_ledger_is_per_attempt() -> None:
    ledger = AttemptLedger("demo")
    ledger.record(assess_transport("demo", 200, CAPTCHA_HTML))
    assert not ledger.accepted_clean_empty
    assert ledger.counts() == {"challenge": 1}
