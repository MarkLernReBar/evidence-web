"""evidence-web: make web evidence honest.

A small toolkit for agents that read the public web and need to know the
difference between "the page said no" and "I never actually read the page".

* :mod:`evidence_web.url_safety` — SSRF validation and DNS-pinned fetching.
* :mod:`evidence_web.tls_pool` — subprocess-isolated TLS impersonation pool.
* :mod:`evidence_web.serp_guard` — typed transport guard for SERP responses.
* :mod:`evidence_web.ax_observe` — CDP accessibility/DOM observation with
  negative-evidence-safe render flags.
* :mod:`evidence_web.passage_select` — structure-aware verbatim passage
  selection.
* :mod:`evidence_web.recipe_runner` — declarative, zero-eval source recipes.
* :mod:`evidence_web.cdx_fallback` — SSRF-safe Common Crawl recovery.
* :mod:`evidence_web.budget_governor` — two-phase fetch budget governance.
"""

from __future__ import annotations

from .budget_governor import StallDetector, TwoPhaseBudgetGovernor
from .cdx_fallback import (
    ArchivedPage,
    CdxRecord,
    CdxRecoveryResult,
    fetch_cdx_fallback_sync,
    parse_cdx_ndjson,
)
from .passage_select import (
    ParsedDocument,
    PassageSelection,
    StructuredBlock,
    parse_structured_blocks,
    select_passages,
    verify_verbatim,
)
from .recipe_runner import (
    PublicRecipe,
    RecipeExecutionResult,
    execute_recipe,
    match_record_to_account,
    run_recipe_canary,
)
from .serp_guard import (
    ChallengeDetectedError,
    TransportAssessment,
    TransportHTTPError,
    UnverifiedEmptyError,
    assess_transport,
    guard_response,
    register_empty_marker,
)
from .tls_pool import FetchResult, TlsPool, TlsPoolConfig
from .url_safety import (
    UnsafeUrlError,
    ValidatedTarget,
    is_public_url,
    pin_target,
    safe_get,
    validate_and_resolve,
    validate_url_syntax,
)

__version__ = "0.1.0"

__all__ = [
    "ArchivedPage",
    "CdxRecord",
    "CdxRecoveryResult",
    "ChallengeDetectedError",
    "FetchResult",
    "ParsedDocument",
    "PassageSelection",
    "PublicRecipe",
    "RecipeExecutionResult",
    "StallDetector",
    "StructuredBlock",
    "TlsPool",
    "TlsPoolConfig",
    "TransportAssessment",
    "TransportHTTPError",
    "TwoPhaseBudgetGovernor",
    "UnsafeUrlError",
    "UnverifiedEmptyError",
    "ValidatedTarget",
    "__version__",
    "assess_transport",
    "execute_recipe",
    "fetch_cdx_fallback_sync",
    "guard_response",
    "is_public_url",
    "match_record_to_account",
    "parse_cdx_ndjson",
    "parse_structured_blocks",
    "pin_target",
    "register_empty_marker",
    "run_recipe_canary",
    "safe_get",
    "select_passages",
    "validate_and_resolve",
    "validate_url_syntax",
    "verify_verbatim",
]
