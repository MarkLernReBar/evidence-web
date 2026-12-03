"""Two-phase fetch budget governance.

A single ``max_total_fetches`` ceiling shared by every stage of a run is a
trap: the cheap, high-yield stage (identity, fit, and firmographic evidence)
runs first and looks under budget, so the expensive downstream stage
(contact/enrichment waterfalls) is allowed to spend the whole ceiling, and the
run ends with plenty of contacts and no idea whether the accounts qualified.
The budget was never *shared*; it was cannibalized in arrival order.

This module makes the split explicit. Phase 1 holds a protected floor it can
always spend; Phase 2 cannot touch that floor until Phase 1 declares itself
finished, at which point the unused remainder rolls forward so nothing is
wasted. Phase 2 is additionally gated to admitted, high-intent accounts, so a
long tail of cold accounts cannot drain the enrichment budget either.

:class:`StallDetector` is the companion guard for discovery loops: three
consecutive flat batches end the loop cleanly instead of burning the remaining
budget on a source that has stopped producing.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

BudgetPhase = Literal["phase1_evidence", "phase2_enrichment"]
DEFAULT_HOT_TIERS = frozenset({"A", "B", "HOT"})


@dataclass
class TwoPhaseBudgetGovernor:
    """Partition a fetch ceiling into a protected evidence floor and enrichment.

    * **Phase 1** (``phase1_evidence``) holds ``phase1_share`` of the ceiling
      (default 60%). Phase 2 cannot consume that floor before
      :meth:`complete_phase1` is called.
    * **Phase 2** (``phase2_enrichment``) is gated to admitted accounts in a
      hot tier. Every refusal is counted, so the reason a run spent less than
      its ceiling is visible rather than inferred.
    * :meth:`complete_phase1` rolls the unused floor into Phase 2.
    """

    max_total_fetches: int
    phase1_share: float = 0.60
    hot_tiers: frozenset[str] = field(default_factory=lambda: DEFAULT_HOT_TIERS)
    phase1_completed: bool = False
    phase1_used: int = 0
    phase2_used: int = 0
    cannibalization_blocked: int = 0
    unqualified_phase2_blocked: int = 0
    phase1_rollover_to_phase2: int = 0
    _phase1_floor: int = field(init=False, default=0)
    _phase2_cap: int = field(init=False, default=0)

    def __post_init__(self) -> None:
        total = max(0, int(self.max_total_fetches))
        self.max_total_fetches = total
        share = min(0.95, max(0.10, float(self.phase1_share)))
        self.phase1_share = share
        if total == 0:
            self._phase1_floor = 0
            self._phase2_cap = 0
            return
        floor = max(1, int(round(total * share)))
        self._phase1_floor = min(floor, total)
        self._phase2_cap = total - self._phase1_floor

    @property
    def phase1_floor(self) -> int:
        return self._phase1_floor

    @property
    def phase2_cap(self) -> int:
        return self._phase2_cap

    @property
    def total_used(self) -> int:
        return self.phase1_used + self.phase2_used

    @property
    def total_remaining(self) -> int:
        return max(0, self.max_total_fetches - self.total_used)

    @property
    def phase1_remaining(self) -> int:
        if self.phase1_completed:
            return 0
        return max(0, self.max_total_fetches - self.phase1_used - self.phase2_used)

    @property
    def phase2_remaining(self) -> int:
        if self.phase1_completed:
            return self.total_remaining
        reserved = max(0, self._phase1_floor - self.phase1_used)
        allowed = max(0, self.max_total_fetches - self.phase1_used - reserved)
        return max(0, allowed - self.phase2_used)

    def acquire_phase1(self, count: int = 1) -> bool:
        """Reserve ``count`` fetches for evidence gathering."""
        amount = max(1, int(count))
        if self.total_used + amount > self.max_total_fetches:
            return False
        self.phase1_used += amount
        return True

    def complete_phase1(self) -> int:
        """Mark evidence gathering done; return the fetches rolled into Phase 2."""
        if self.phase1_completed:
            return 0
        self.phase1_completed = True
        rollover = max(0, self._phase1_floor - self.phase1_used)
        self.phase1_rollover_to_phase2 = rollover
        return rollover

    def acquire_phase2(
        self,
        count: int = 1,
        *,
        admitted: bool = True,
        tier: str = "A",
        require_hot_tier: bool = True,
    ) -> tuple[bool, str]:
        """Reserve ``count`` enrichment fetches, gated to admitted hot accounts.

        Returns ``(granted, reason)``; the reason is ``"ok"`` on success and a
        stable machine-readable token otherwise.
        """
        amount = max(1, int(count))
        normalized_tier = str(tier or "").strip().upper()
        if not admitted or (require_hot_tier and normalized_tier not in self.hot_tiers):
            self.unqualified_phase2_blocked += amount
            return (
                False,
                f"phase2_gated_non_hot_account:admitted={admitted},tier={normalized_tier or 'none'}",
            )
        if self.total_used + amount > self.max_total_fetches:
            return False, "global_fetch_budget_exhausted"
        if amount > self.phase2_remaining:
            self.cannibalization_blocked += amount
            return False, "phase1_floor_protected_against_cannibalization"
        self.phase2_used += amount
        return True, "ok"

    def summary(self) -> dict[str, Any]:
        """A JSON-serializable snapshot of the budget and its refusals."""
        return {
            "max_total_fetches": self.max_total_fetches,
            "phase1_floor": self._phase1_floor,
            "phase2_initial_cap": self._phase2_cap,
            "phase1_share": self.phase1_share,
            "phase1_completed": self.phase1_completed,
            "phase1_used": self.phase1_used,
            "phase2_used": self.phase2_used,
            "phase1_rollover_to_phase2": self.phase1_rollover_to_phase2,
            "cannibalization_blocked": self.cannibalization_blocked,
            "unqualified_phase2_blocked": self.unqualified_phase2_blocked,
            "total_used": self.total_used,
            "total_remaining": self.total_remaining,
        }


@dataclass
class StallDetector:
    """End a discovery loop after ``max_flat_batches`` unproductive batches.

    A "flat" batch yields fewer than ``min_new_qualified`` net-new qualified
    items. Three in a row means the current source or query shape has stopped
    producing and the loop should stop rather than spend its remaining budget.
    """

    max_flat_batches: int = 3
    min_new_qualified: int = 1
    consecutive_flat_batches: int = 0
    total_batches: int = 0
    total_new_qualified: int = 0
    batch_history: list[int] = field(default_factory=list)

    def record_batch(self, new_qualified_count: int) -> tuple[bool, str]:
        """Record one batch outcome and return ``(should_stop, reason)``."""
        quantity = max(0, int(new_qualified_count))
        self.total_batches += 1
        self.total_new_qualified += quantity
        self.batch_history.append(quantity)
        if quantity < max(1, int(self.min_new_qualified)):
            self.consecutive_flat_batches += 1
        else:
            self.consecutive_flat_batches = 0
        threshold = max(1, int(self.max_flat_batches))
        if self.consecutive_flat_batches >= threshold:
            return True, f"stall_exit:{self.consecutive_flat_batches}_consecutive_flat_batches"
        return False, "continue"

    @property
    def stalled(self) -> bool:
        return self.consecutive_flat_batches >= max(1, int(self.max_flat_batches))

    def to_dict(self) -> dict[str, Any]:
        return {
            "max_flat_batches": self.max_flat_batches,
            "min_new_qualified": self.min_new_qualified,
            "consecutive_flat_batches": self.consecutive_flat_batches,
            "total_batches": self.total_batches,
            "total_new_qualified": self.total_new_qualified,
            "stalled": self.stalled,
            "batch_history": list(self.batch_history),
        }


def phase_ratio(used: int, cap: int) -> float:
    """Return ``used / cap`` clamped at zero, safe for a zero cap."""
    denominator = max(1, int(cap or 0))
    return max(0, int(used or 0)) / denominator


__all__ = [
    "BudgetPhase",
    "DEFAULT_HOT_TIERS",
    "StallDetector",
    "TwoPhaseBudgetGovernor",
    "phase_ratio",
]
