"""Tests for the two-phase fetch budget governor and stall detector."""

from __future__ import annotations

import pytest

from evidence_web.budget_governor import (
    StallDetector,
    TwoPhaseBudgetGovernor,
    phase_ratio,
)


def test_floor_and_cap_split() -> None:
    governor = TwoPhaseBudgetGovernor(max_total_fetches=100)
    assert governor.phase1_floor == 60
    assert governor.phase2_cap == 40
    assert governor.total_remaining == 100


def test_phase2_cannot_touch_the_protected_floor() -> None:
    governor = TwoPhaseBudgetGovernor(max_total_fetches=100)
    granted, reason = governor.acquire_phase2(50)
    assert not granted
    assert reason == "phase1_floor_protected_against_cannibalization"
    assert governor.cannibalization_blocked == 50


def test_phase2_can_use_headroom_above_the_floor() -> None:
    governor = TwoPhaseBudgetGovernor(max_total_fetches=100)
    granted, reason = governor.acquire_phase2(30)
    assert granted
    assert reason == "ok"
    assert governor.phase2_used == 30


def test_complete_phase1_rolls_the_floor_forward() -> None:
    governor = TwoPhaseBudgetGovernor(max_total_fetches=100)
    for _ in range(20):
        assert governor.acquire_phase1()
    rollover = governor.complete_phase1()
    assert rollover == 40
    assert governor.phase1_rollover_to_phase2 == 40
    granted, _ = governor.acquire_phase2(60)
    assert granted


def test_complete_phase1_is_idempotent() -> None:
    governor = TwoPhaseBudgetGovernor(max_total_fetches=100)
    assert governor.complete_phase1() == 60
    assert governor.complete_phase1() == 0


def test_phase2_requires_a_hot_tier() -> None:
    governor = TwoPhaseBudgetGovernor(max_total_fetches=100)
    governor.complete_phase1()
    granted, reason = governor.acquire_phase2(5, admitted=True, tier="C")
    assert not granted
    assert reason.startswith("phase2_gated_non_hot_account")
    assert governor.unqualified_phase2_blocked == 5


def test_phase2_requires_admission() -> None:
    governor = TwoPhaseBudgetGovernor(max_total_fetches=100)
    governor.complete_phase1()
    granted, reason = governor.acquire_phase2(5, admitted=False, tier="A")
    assert not granted
    assert "admitted=False" in reason


def test_hot_tier_requirement_can_be_disabled() -> None:
    governor = TwoPhaseBudgetGovernor(max_total_fetches=100)
    governor.complete_phase1()
    granted, _ = governor.acquire_phase2(5, admitted=True, tier="C", require_hot_tier=False)
    assert granted


def test_global_budget_is_exhausted() -> None:
    governor = TwoPhaseBudgetGovernor(max_total_fetches=10)
    assert governor.acquire_phase1(10)
    governor.complete_phase1()
    granted, reason = governor.acquire_phase2(1)
    assert not granted
    assert reason == "global_fetch_budget_exhausted"


def test_zero_budget_is_inert() -> None:
    governor = TwoPhaseBudgetGovernor(max_total_fetches=0)
    assert governor.phase1_floor == 0
    assert not governor.acquire_phase1()
    assert governor.phase2_remaining == 0


def test_phase1_share_is_clamped() -> None:
    low = TwoPhaseBudgetGovernor(max_total_fetches=100, phase1_share=0.0)
    high = TwoPhaseBudgetGovernor(max_total_fetches=100, phase1_share=5.0)
    assert low.phase1_share == 0.10
    assert high.phase1_share == 0.95


def test_summary_is_complete() -> None:
    governor = TwoPhaseBudgetGovernor(max_total_fetches=100)
    governor.acquire_phase1(10)
    summary = governor.summary()
    for key in (
        "phase1_floor",
        "phase2_initial_cap",
        "phase1_used",
        "phase2_used",
        "cannibalization_blocked",
        "unqualified_phase2_blocked",
        "total_remaining",
    ):
        assert key in summary


def test_stall_detector_stops_after_three_flat_batches() -> None:
    detector = StallDetector()
    assert detector.record_batch(0) == (False, "continue")
    assert detector.record_batch(0) == (False, "continue")
    should_stop, reason = detector.record_batch(0)
    assert should_stop
    assert reason == "stall_exit:3_consecutive_flat_batches"
    assert detector.stalled


def test_stall_detector_resets_on_progress() -> None:
    detector = StallDetector()
    detector.record_batch(0)
    detector.record_batch(0)
    assert detector.record_batch(2) == (False, "continue")
    assert detector.consecutive_flat_batches == 0
    assert detector.total_new_qualified == 2


def test_stall_detector_custom_threshold() -> None:
    detector = StallDetector(max_flat_batches=1, min_new_qualified=3)
    should_stop, _ = detector.record_batch(2)
    assert should_stop


def test_phase_ratio_is_safe() -> None:
    assert phase_ratio(0, 0) == 0.0
    assert phase_ratio(5, 10) == pytest.approx(0.5)
    assert phase_ratio(-1, 10) == 0.0
