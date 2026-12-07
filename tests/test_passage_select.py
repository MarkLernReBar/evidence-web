"""Tests for structure-aware splitting and verbatim passage selection."""

from __future__ import annotations

import json

from evidence_web.passage_select import (
    blocks_to_json,
    bm25_scores,
    estimate_tokens,
    normalize_content_type,
    normalize_with_map,
    parse_structured_blocks,
    select_passages,
    summarize_blocks,
    tokenize,
    verify_document,
    verify_verbatim,
)


def test_html_blocks_are_structural_and_verbatim(page_html: str) -> None:
    document = parse_structured_blocks(page_html, "html")
    kinds = {block.kind for block in document.blocks}
    assert "heading" in kinds
    assert "table" in kinds
    assert "list" in kinds
    assert verify_document(document)


def test_html_heading_path_is_attached(page_html: str) -> None:
    document = parse_structured_blocks(page_html, "html")
    prose = next(block for block in document.blocks if block.kind == "prose" and "practice" in block.text)
    assert prose.path == ("Sunrise Dental",)


def test_html_containers_do_not_duplicate_text(page_html: str) -> None:
    document = parse_structured_blocks(page_html, "html")
    texts = [block.text for block in document.blocks]
    assert len(texts) == len(set(texts))
    assert "Home About Contact" in texts


def test_json_blocks_use_record_and_field_paths() -> None:
    body = json.dumps(
        {"total": 2, "results": [{"name": "A", "state": "TX"}, {"name": "B", "state": "FL"}]}
    )
    document = parse_structured_blocks(body, "json")
    paths = [block.path[0] for block in document.blocks]
    assert "$.total" in paths
    assert "$.results[0]" in paths
    assert "$.results[1]" in paths
    assert verify_document(document)
    record = next(block for block in document.blocks if block.path == ("$.results[0]",))
    assert record.kind == "record"
    assert json.loads(record.text)["name"] == "A"


def test_json_scalar_array_elements_are_fields() -> None:
    document = parse_structured_blocks('{"tags": ["a", "b"]}', "json")
    paths = [block.path[0] for block in document.blocks]
    assert "$.tags[0]" in paths
    assert "$.tags[1]" in paths
    assert verify_document(document)


def test_xml_blocks_carry_element_paths() -> None:
    body = "<root><item><name>A</name><state>TX</state></item></root>"
    document = parse_structured_blocks(body, "xml")
    labels = ["".join(block.path) for block in document.blocks]
    assert "/root[0]/item[0]/name[0]" in labels
    assert verify_document(document)


def test_markdown_headings_and_paragraphs() -> None:
    body = "# Title\n\nFirst paragraph.\n\n## Section\n\nSecond paragraph.\n"
    document = parse_structured_blocks(body, "markdown")
    kinds = [block.kind for block in document.blocks]
    assert kinds.count("heading") == 2
    assert kinds.count("prose") == 2
    assert verify_document(document)


def test_normalize_content_type_aliases() -> None:
    assert normalize_content_type("text/html; charset=utf-8") == "html"
    assert normalize_content_type("application/ld+json") == "json"
    assert normalize_content_type("application/rss+xml") == "xml"
    assert normalize_content_type("text/markdown") == "text"
    assert normalize_content_type(None) == "text"


def test_normalize_with_map_offsets_point_back_at_the_source() -> None:
    raw = "Hello   world"
    normalized, offsets = normalize_with_map(raw, strip_tags=False)
    assert normalized == "Hello world"
    assert offsets == sorted(offsets)
    for index, position in enumerate(offsets):
        # A collapsed space maps to the next real character; every other
        # position points at the character it produced.
        if normalized[index] == " ":
            assert not raw[position].isspace()
        else:
            assert raw[position] == normalized[index]


def test_verbatim_holds_for_every_block(page_html: str) -> None:
    document = parse_structured_blocks(page_html, "html")
    for block in document.blocks:
        assert verify_verbatim(block, document.normalized)


def test_verify_verbatim_rejects_a_tampered_block(page_html: str) -> None:
    document = parse_structured_blocks(page_html, "html")
    block = document.blocks[0]
    tampered = block.__class__(
        id=block.id,
        kind=block.kind,
        path=block.path,
        text=block.text + " (edited)",
        source_start=block.source_start,
        source_end=block.source_end,
    )
    assert not verify_verbatim(tampered, document.normalized)


def test_tokenize_drops_stopwords() -> None:
    assert tokenize("The quick brown fox") == ["quick", "brown", "fox"]
    assert "the" in tokenize("the quick", keep_stopwords=True)


def test_estimate_tokens_has_a_floor() -> None:
    assert estimate_tokens("") == 0
    assert estimate_tokens("a") == 1
    assert estimate_tokens("a" * 400) == 100


def test_bm25_ranks_the_relevant_block_first(page_html: str) -> None:
    document = parse_structured_blocks(page_html, "html")
    scores = bm25_scores(document.blocks, "license")
    best = document.blocks[scores.index(max(scores))]
    assert "License" in best.text or "TX-DEN" in best.text


def test_bm25_without_query_terms_is_all_zero(page_html: str) -> None:
    document = parse_structured_blocks(page_html, "html")
    assert set(bm25_scores(document.blocks, "the of and")) == {0.0}


def test_select_passages_respects_the_token_budget(page_html: str) -> None:
    document = parse_structured_blocks(page_html, "html")
    selection = select_passages(document.blocks, "phone", max_tokens=8)
    assert selection.total_tokens <= 8
    assert selection.truncated
    assert selection.blocks


def test_select_passages_returns_document_order(page_html: str) -> None:
    document = parse_structured_blocks(page_html, "html")
    selection = select_passages(document.blocks, "dental phone license", max_tokens=500)
    starts = [block.source_start for block in selection.blocks]
    assert starts == sorted(starts)


def test_select_passages_groups_windows(page_html: str) -> None:
    document = parse_structured_blocks(page_html, "html")
    selection = select_passages(document.blocks, "", max_tokens=500, max_blocks_per_window=3)
    assert all(len(window.block_ids) <= 3 for window in selection.windows)
    assert selection.text()


def test_select_passages_without_query_takes_document_order(page_html: str) -> None:
    document = parse_structured_blocks(page_html, "html")
    selection = select_passages(document.blocks, "", max_tokens=500)
    assert [block.id for block in selection.blocks] == [block.id for block in document.blocks]


def test_summarize_and_serialize(page_html: str) -> None:
    document = parse_structured_blocks(page_html, "html")
    counts = summarize_blocks(document)
    assert counts["heading"] == 1
    payload = json.loads(blocks_to_json(document))
    assert len(payload) == len(document.blocks)
    assert payload[0]["kind"] in {"prose", "heading", "table", "list"}


def test_empty_document_yields_no_blocks() -> None:
    document = parse_structured_blocks("", "html")
    assert document.blocks == ()
    assert verify_document(document)
