"""Tests for the declarative, zero-eval recipe runner."""

from __future__ import annotations

import json

import pytest

from evidence_web.recipe_runner import (
    CanaryCase,
    HomonymGuard,
    PublicRecipe,
    RecipeError,
    RecipeFetchResponse,
    apply_normalizer,
    assert_no_dynamic_execution,
    company_core_tokens,
    detect_access_block,
    execute_recipe,
    extract_path,
    is_grounded,
    match_record_to_account,
    normalize_country,
    normalize_naics,
    normalize_state,
    normalize_zip5,
    parse_safe_path,
    render_template,
    render_url_template,
    run_recipe_canary,
)


def _fetch(body: object, status: int = 200, headers: dict | None = None):
    text = body if isinstance(body, str) else json.dumps(body)

    def fetch(url: str, **kwargs: object) -> RecipeFetchResponse:
        return RecipeFetchResponse(status_code=status, text=text, headers=headers or {})

    return fetch


def test_safe_path_accepts_the_grammar() -> None:
    assert parse_safe_path("$") == []
    assert parse_safe_path("$.a.b") == [("key", "a"), ("key", "b")]
    assert parse_safe_path("a.b[0]") == [("key", "a"), ("key", "b"), ("index", 0)]


@pytest.mark.parametrize(
    "path",
    [
        "$.__class__",
        "$.a();b",
        "$[a]",
        "$.a[b]",
        "$.a + 1",
        "$.a['x']",
        "$.a|b",
        "   ",
    ],
)
def test_safe_path_rejects_everything_else(path: str) -> None:
    with pytest.raises(RecipeError):
        parse_safe_path(path)


def test_extract_path_walks_dicts_and_lists() -> None:
    data = {"a": {"b": [10, 20, {"c": "x"}]}}
    assert extract_path(data, "$.a.b[0]") == 10
    assert extract_path(data, "a.b[2].c") == "x"
    assert extract_path(data, "$.a.missing") is None
    assert extract_path(data, "$.a.b[9]") is None
    assert extract_path(data, "$.a.b.c") is None


def test_render_template_substitutes_only_variables() -> None:
    assert render_template("Hello {name}", {"name": "Ada"}) == "Hello Ada"
    assert render_template("{a}-{b}", {"a": 1, "b": None}) == "1-"
    with pytest.raises(RecipeError):
        render_template("Hello {missing}", {})
    with pytest.raises(RecipeError):
        render_template("Hello {name!r}", {"name": "Ada"})


def test_render_url_template_percent_encodes() -> None:
    assert render_url_template("https://x.test/?n={name}", {"name": "A B"}) == "https://x.test/?n=A%20B"


def test_normalizers() -> None:
    assert normalize_state("Texas") == "TX"
    assert normalize_state("tx") == "TX"
    assert normalize_country("United States") == "US"
    assert normalize_country("de") == "DE"
    assert normalize_zip5("75201-1234") == "75201"
    assert normalize_naics("23-81") == "2381"
    assert apply_normalizer("lower", "  MiXeD  ") == "mixed"
    with pytest.raises(RecipeError):
        apply_normalizer("unknown", "x")


def test_company_core_tokens_strip_suffixes_and_generic_words() -> None:
    tokens = company_core_tokens("The Sunrise Dental Group, LLC")
    assert "sunrise" in tokens
    assert "dental" in tokens
    assert "llc" not in tokens
    assert "group" not in tokens


def test_homonym_guard_rejects_another_state() -> None:
    decision = match_record_to_account(
        {"name": "Sunrise Dental", "state": "FL"},
        {"name": "Sunrise Dental", "state": "TX"},
    )
    assert not decision.matched
    assert any(reason.startswith("state_mismatch") for reason in decision.reasons)


def test_homonym_guard_accepts_the_right_state() -> None:
    decision = match_record_to_account(
        {"name": "Sunrise Dental Inc", "state": "TX"},
        {"name": "Sunrise Dental", "state": "TX"},
    )
    assert decision.matched
    assert decision.score > 0


def test_homonym_guard_requires_a_state_on_the_record() -> None:
    decision = match_record_to_account(
        {"name": "Sunrise Dental"},
        {"name": "Sunrise Dental", "state": "TX"},
    )
    assert not decision.matched
    assert "record_missing_state" in decision.reasons


def test_homonym_guard_rejects_an_unrelated_name() -> None:
    decision = match_record_to_account(
        {"name": "Bright Smile Orthodontics", "state": "TX"},
        {"name": "Sunrise Dental", "state": "TX"},
    )
    assert not decision.matched


def test_homonym_guard_domain_check() -> None:
    guard = HomonymGuard(require_state=False, require_domain=True)
    decision = match_record_to_account(
        {"name": "Sunrise Dental", "domain": "https://www.sunrisedental.com/"},
        {"name": "Sunrise Dental", "domain": "sunrisedental.com"},
        guard,
    )
    assert decision.matched


def test_recipe_rejects_forbidden_and_unknown_headers(recipe_dict: dict) -> None:
    recipe_dict["headers"] = {"authorization": "Bearer x"}
    with pytest.raises(ValueError):
        PublicRecipe.model_validate(recipe_dict)
    recipe_dict["headers"] = {"x-custom": "1"}
    with pytest.raises(ValueError):
        PublicRecipe.model_validate(recipe_dict)


def test_recipe_rejects_an_unsafe_endpoint(recipe_dict: dict) -> None:
    recipe_dict["endpoint"] = "http://localhost/api"
    with pytest.raises(ValueError):
        PublicRecipe.model_validate(recipe_dict)


def test_recipe_rejects_a_dangerous_endpoint_token(recipe_dict: dict) -> None:
    recipe_dict["endpoint"] = "https://registry.example.org/api?x=__import__"
    with pytest.raises(ValueError):
        PublicRecipe.model_validate(recipe_dict)


def test_recipe_rejects_duplicate_field_names(recipe_dict: dict) -> None:
    recipe_dict["fields"] = [
        {"name": "a", "path": "$.a"},
        {"name": "a", "path": "$.b"},
    ]
    with pytest.raises(ValueError):
        PublicRecipe.model_validate(recipe_dict)


def test_recipe_requires_at_least_one_field(recipe_dict: dict) -> None:
    recipe_dict["fields"] = []
    with pytest.raises(ValueError):
        PublicRecipe.model_validate(recipe_dict)


def test_execute_recipe_selects_the_matching_record(recipe_dict: dict, registry_body: dict) -> None:
    recipe = PublicRecipe.model_validate(recipe_dict)
    result = execute_recipe(recipe, {"name": "Sunrise Dental", "state": "TX"}, _fetch(registry_body))
    assert result.status == "ok"
    assert result.matched_record_index == 1
    assert result.fields["license"] == "TX-DEN-4471"
    assert result.fields["state"] == "TX"
    assert all(item.grounded for item in result.evidence)


def test_execute_recipe_reports_no_match(recipe_dict: dict, registry_body: dict) -> None:
    recipe = PublicRecipe.model_validate(recipe_dict)
    result = execute_recipe(recipe, {"name": "Absent Clinic", "state": "TX"}, _fetch(registry_body))
    assert result.status == "no_match"


def test_execute_recipe_detects_a_captcha(recipe_dict: dict) -> None:
    recipe = PublicRecipe.model_validate(recipe_dict)
    result = execute_recipe(
        recipe,
        {"name": "Sunrise Dental", "state": "TX"},
        _fetch("<html><title>Captcha</title><div class='g-recaptcha'></div></html>"),
    )
    assert result.status == "blocked"
    assert result.block_kind == "captcha"


def test_execute_recipe_reports_unparseable_json(recipe_dict: dict) -> None:
    recipe = PublicRecipe.model_validate(recipe_dict)
    result = execute_recipe(recipe, {"name": "Sunrise Dental", "state": "TX"}, _fetch("not json"))
    assert result.status == "unparseable"


def test_execute_recipe_reports_transport_error(recipe_dict: dict) -> None:
    recipe = PublicRecipe.model_validate(recipe_dict)

    def fetch(url: str, **kwargs: object) -> RecipeFetchResponse:
        raise RuntimeError("connection reset")

    result = execute_recipe(recipe, {"name": "Sunrise Dental", "state": "TX"}, fetch)
    assert result.status == "transport_error"


def test_execute_recipe_requires_required_fields(recipe_dict: dict) -> None:
    recipe = PublicRecipe.model_validate(recipe_dict)
    body = {"results": [{"name": "Sunrise Dental", "state": "TX"}]}
    result = execute_recipe(recipe, {"name": "Sunrise Dental", "state": "TX"}, _fetch(body))
    assert result.status == "missing_required"
    assert "license" in (result.error or "")


def test_execute_recipe_marks_ungrounded_values() -> None:
    recipe = PublicRecipe.model_validate(
        {
            "id": "obj_recipe",
            "endpoint": "https://registry.example.org/api",
            "records_path": "$.results",
            "fields": [
                {"name": "company", "path": "$.name"},
                {"name": "meta", "path": "$.meta"},
            ],
            "homonym": {"require_state": False},
        }
    )
    body = {"results": [{"name": "Sunrise Dental", "meta": {"depth": 1}}]}
    result = execute_recipe(recipe, {"name": "Sunrise Dental"}, _fetch(body))
    assert result.status == "ok"
    meta = next(item for item in result.evidence if item.field == "meta")
    assert not meta.grounded
    company = next(item for item in result.evidence if item.field == "company")
    assert company.grounded


def test_grounding_rejects_a_value_not_in_the_record() -> None:
    assert is_grounded("TX-1", {"license": "TX-1"})
    assert not is_grounded("TX-9", {"license": "TX-1"})


def test_detect_access_block_classifies() -> None:
    assert detect_access_block(429, "")[0] == "rate_limited"
    assert detect_access_block(403, "")[0] == "forbidden"
    assert detect_access_block(200, "Please enable JavaScript to continue")[0] == "paywall"
    assert detect_access_block(200, "All good")[0] is None


def test_canary_passes_and_fails(recipe_dict: dict, registry_body: dict) -> None:
    recipe = PublicRecipe.model_validate(recipe_dict)
    fetch = _fetch(registry_body)
    good = run_recipe_canary(
        recipe,
        [CanaryCase(account={"name": "Sunrise Dental", "state": "TX"}, expect={"license": "TX-DEN-4471"})],
        fetch,
    )
    assert good.ok
    bad = run_recipe_canary(
        recipe,
        [CanaryCase(account={"name": "Sunrise Dental", "state": "TX"}, expect={"license": "WRONG"})],
        fetch,
    )
    assert not bad.ok
    assert bad.failures


def test_zero_eval_self_proof() -> None:
    assert assert_no_dynamic_execution() == []


def test_recipe_to_dict_round_trip(recipe_dict: dict, registry_body: dict) -> None:
    recipe = PublicRecipe.model_validate(recipe_dict)
    result = execute_recipe(recipe, {"name": "Sunrise Dental", "state": "TX"}, _fetch(registry_body))
    payload = result.to_dict()
    assert payload["status"] == "ok"
    assert payload["match"]["matched"] is True
