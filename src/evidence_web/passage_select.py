"""Structure-aware, verbatim passage selection for retrieved documents.

Feeding a whole page to a model is wasteful and lossy: the model's context is
spent on navigation chrome, and the sentence that actually answers the question
is buried. Naive chunking is worse — a fixed-width window cuts a table row in
half and presents the halves as separate facts.

This module does two things, in order:

1. **Split structurally.** HTML is split on block elements (headings, prose,
   list items, table cells, code, quotes), JSON on its real object/array
   structure, XML on its element tree, and plain text on paragraphs and
   headings. Each block records its *exact* span in a normalized copy of the
   source document, so ``block.text`` is always a verbatim slice of the source —
   never paraphrased, summarized, or truncated mid-sentence.
2. **Select under a token budget.** Blocks are scored with BM25 against the
   query, the highest-scoring blocks are taken until the token budget is spent,
   and the survivors are re-grouped into adjacent windows so the model reads
   contiguous prose rather than isolated fragments.

The verbatim invariant is what makes the output usable as evidence: a caller can
re-check any selected block against the source with :func:`verify_verbatim`
before trusting a quote.
"""

from __future__ import annotations

import bisect
import json
import math
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field

CHARS_PER_TOKEN = 4.0
DEFAULT_MAX_TOKENS = 3000
DEFAULT_MAX_BLOCKS_PER_WINDOW = 32
DEFAULT_WINDOW_TARGET_TOKENS = 3000

# ---------------------------------------------------------------------------
# normalization with an exact raw-offset map
# ---------------------------------------------------------------------------
_WS_RE = re.compile(r"\s+")
_MD_HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*#*$")
_MD_LIST_RE = re.compile(r"^\s*(?:[-*+]|\d+[.)])\s+(.+)$")

_HTML_TAG_RE = re.compile(r"<(/?)([a-zA-Z][a-zA-Z0-9:-]*)([^>]*?)(/?)>", re.DOTALL)
_VOID_TAGS = frozenset(
    {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"}
)
_SKIP_CONTENT_TAGS = frozenset({"script", "style", "noscript", "template", "svg"})
_LEAF_TAGS = frozenset(
    {
        "p", "li", "td", "th", "caption", "dt", "dd",
        "h1", "h2", "h3", "h4", "h5", "h6",
        "pre", "blockquote", "figcaption", "summary",
    }
)
_CONTAINER_TAGS = frozenset(
    {
        "div", "section", "article", "main", "aside", "nav", "header", "footer",
        "form", "figure", "table", "thead", "tbody", "tfoot", "tr",
        "ul", "ol", "dl", "details", "fieldset", "address",
    }
)
_TABLE_TAGS = frozenset({"td", "th", "caption", "table", "thead", "tbody", "tfoot", "tr"})
_LIST_TAGS = frozenset({"li", "ul", "ol", "dl", "dt", "dd"})


def estimate_tokens(text: str) -> int:
    """Estimate tokens from character count (~4 chars/token), minimum 1."""
    if not text:
        return 0
    return max(1, math.ceil(len(text) / CHARS_PER_TOKEN))


def normalize_with_map(raw: str, *, strip_tags: bool) -> tuple[str, list[int]]:
    """Collapse whitespace (and optionally strip HTML tags) into a mapped string.

    Returns ``(normalized, offsets)`` where ``offsets[i]`` is the index in
    ``raw`` that produced ``normalized[i]``. The map is what lets a raw span be
    translated into a normalized span without guessing.
    """
    out: list[str] = []
    offsets: list[int] = []
    index = 0
    length = len(raw)
    pending_space = False
    while index < length:
        char = raw[index]
        if strip_tags and char == "<":
            close = raw.find(">", index)
            if close == -1:
                index += 1
                continue
            index = close + 1
            pending_space = True
            continue
        if char.isspace():
            pending_space = True
            index += 1
            continue
        if pending_space and out:
            out.append(" ")
            offsets.append(index)
        pending_space = False
        out.append(char)
        offsets.append(index)
        index += 1
    return "".join(out), offsets


def _map_span(offsets: Sequence[int], start: int, end: int) -> tuple[int, int] | None:
    if not offsets or start >= end:
        return None
    left = bisect.bisect_left(offsets, start)
    right = bisect.bisect_right(offsets, end - 1)
    if left >= right:
        return None
    return left, right


# ---------------------------------------------------------------------------
# blocks
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class StructuredBlock:
    """One verbatim, structurally meaningful unit of a document.

    ``source_start``/``source_end`` index into the normalized document, so
    ``normalized[source_start:source_end] == text`` always holds.
    """

    id: str
    kind: str
    path: tuple[str, ...]
    text: str
    source_start: int
    source_end: int

    @property
    def tokens(self) -> int:
        return estimate_tokens(self.text)

    @property
    def path_label(self) -> str:
        return " > ".join(self.path)

    def to_dict(self) -> dict[str, object]:
        return {
            "id": self.id,
            "kind": self.kind,
            "path": list(self.path),
            "text": self.text,
            "source_start": self.source_start,
            "source_end": self.source_end,
            "tokens": self.tokens,
        }


@dataclass(frozen=True, slots=True)
class ParsedDocument:
    """A normalized document plus its structural blocks."""

    content_type: str
    normalized: str
    blocks: tuple[StructuredBlock, ...]

    def by_id(self, block_id: str) -> StructuredBlock | None:
        for block in self.blocks:
            if block.id == block_id:
                return block
        return None

    @property
    def total_tokens(self) -> int:
        return sum(block.tokens for block in self.blocks)


@dataclass(frozen=True, slots=True)
class PassageWindow:
    """A contiguous group of selected blocks, joined for reading."""

    block_ids: tuple[str, ...]
    text: str
    tokens: int
    path: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class PassageSelection:
    """The result of selecting passages under a token budget."""

    query: str
    blocks: tuple[StructuredBlock, ...]
    windows: tuple[PassageWindow, ...]
    total_tokens: int
    truncated: bool
    scores: dict[str, float] = field(default_factory=dict)

    def text(self) -> str:
        return "\n\n".join(window.text for window in self.windows)

    def to_dict(self) -> dict[str, object]:
        return {
            "query": self.query,
            "total_tokens": self.total_tokens,
            "truncated": self.truncated,
            "blocks": [block.to_dict() for block in self.blocks],
            "windows": [
                {"block_ids": list(w.block_ids), "text": w.text, "tokens": w.tokens}
                for w in self.windows
            ],
        }


# ---------------------------------------------------------------------------
# raw span collection
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class _RawSpan:
    kind: str
    start: int
    end: int
    path: tuple[str, ...] = ()
    heading_level: int = 0
    is_container: bool = False


def _kind_for_tag(tag: str) -> str:
    if tag in {"h1", "h2", "h3", "h4", "h5", "h6"}:
        return "heading"
    if tag in _TABLE_TAGS:
        return "table"
    if tag in _LIST_TAGS:
        return "list"
    if tag == "pre":
        return "code"
    if tag == "blockquote":
        return "quote"
    return "prose"


def _collect_html_spans(raw: str) -> list[_RawSpan]:
    spans: list[_RawSpan] = []
    stack: list[tuple[str, int]] = []
    skip_depth = 0
    skip_tag = ""
    for match in _HTML_TAG_RE.finditer(raw):
        closing, tag, attrs, self_closing = match.groups()
        tag = tag.lower()
        if skip_depth:
            if closing and tag == skip_tag:
                skip_depth -= 1
                skip_tag = ""
            elif not closing and tag == skip_tag:
                skip_depth += 1
            continue
        if not closing and tag in _SKIP_CONTENT_TAGS and not self_closing:
            skip_depth = 1
            skip_tag = tag
            continue
        if closing:
            for position in range(len(stack) - 1, -1, -1):
                if stack[position][0] == tag:
                    _, inner_start = stack.pop(position)
                    span = _RawSpan(
                        kind=_kind_for_tag(tag),
                        start=inner_start,
                        end=match.start(),
                        heading_level=int(tag[1]) if tag in {"h1", "h2", "h3", "h4", "h5", "h6"} else 0,
                        is_container=tag in _CONTAINER_TAGS,
                    )
                    spans.append(span)
                    break
            continue
        if tag in _VOID_TAGS or self_closing:
            continue
        stack.append((tag, match.end()))
    return spans


def _innermost(spans: list[_RawSpan]) -> list[_RawSpan]:
    """Keep only spans that do not strictly contain another candidate.

    A container that holds block-level children adds nothing but duplication, so
    it is dropped; a container whose only content is text survives. The result
    is the set of innermost structural units.
    """
    kept: list[_RawSpan] = []
    for span in spans:
        contains_other = any(
            other is not span
            and span.start <= other.start
            and span.end >= other.end
            and (span.start, span.end) != (other.start, other.end)
            for other in spans
        )
        if not contains_other:
            kept.append(span)
    unique: dict[tuple[int, int], _RawSpan] = {}
    for span in kept:
        unique.setdefault((span.start, span.end), span)
    return sorted(unique.values(), key=lambda s: (s.start, s.end))


def _select_html_blocks(spans: list[_RawSpan]) -> list[_RawSpan]:
    leaves = [s for s in spans if not s.is_container]
    containers = [s for s in spans if s.is_container]
    text_only_containers = [
        container
        for container in containers
        if not any(
            leaf.start >= container.start and leaf.end <= container.end for leaf in leaves
        )
    ]
    return _innermost(leaves + text_only_containers)


# ---------------------------------------------------------------------------
# JSON span scanner
# ---------------------------------------------------------------------------
class _JsonScanner:
    """Recursive-descent JSON reader that records verbatim value spans.

    It never imports or evaluates anything; it walks the raw characters and
    reports where each value starts and ends.
    """

    def __init__(self, text: str) -> None:
        self.text = text
        self.index = 0
        self.length = len(text)
        self.spans: list[_RawSpan] = []

    def _skip_ws(self) -> None:
        while self.index < self.length and self.text[self.index].isspace():
            self.index += 1

    def _peek(self) -> str:
        return self.text[self.index] if self.index < self.length else ""

    def _scan_string(self) -> None:
        self.index += 1
        while self.index < self.length:
            char = self.text[self.index]
            if char == "\\":
                self.index += 2
                continue
            self.index += 1
            if char == '"':
                return

    def parse(self) -> None:
        self._skip_ws()
        self._parse_value((), suppress=False, emit_container=False)

    def _parse_value(self, path: tuple[str, ...], *, suppress: bool, emit_container: bool) -> None:
        self._skip_ws()
        char = self._peek()
        if char == "{":
            self._parse_object(path, suppress=suppress, emit_container=emit_container)
        elif char == "[":
            self._parse_array(path, suppress=suppress, emit_container=emit_container)
        else:
            self._parse_scalar(path, suppress=suppress)

    def _parse_scalar(self, path: tuple[str, ...], *, suppress: bool) -> None:
        self._skip_ws()
        start = self.index
        char = self._peek()
        if char == '"':
            self._scan_string()
        else:
            while self.index < self.length and self.text[self.index] not in ",}]":
                self.index += 1
        end = self.index
        if not suppress:
            self.spans.append(_RawSpan(kind="field", start=start, end=end, path=path))

    def _parse_object(self, path: tuple[str, ...], *, suppress: bool, emit_container: bool) -> None:
        start = self.index
        self.index += 1
        self._skip_ws()
        child_suppress = True if emit_container else suppress
        if self._peek() == "}":
            self.index += 1
            if emit_container and not suppress:
                self.spans.append(
                    _RawSpan(kind="record", start=start, end=self.index, path=path, is_container=True)
                )
            return
        while self.index < self.length:
            self._skip_ws()
            if self._peek() != '"':
                break
            key_start = self.index
            self._scan_string()
            key = self.text[key_start + 1 : self.index - 1]
            self._skip_ws()
            if self._peek() == ":":
                self.index += 1
            self._parse_value(path + (key,), suppress=child_suppress, emit_container=False)
            self._skip_ws()
            if self._peek() == ",":
                self.index += 1
                continue
            if self._peek() == "}":
                self.index += 1
                break
            break
        if emit_container and not suppress:
            self.spans.append(
                _RawSpan(kind="record", start=start, end=self.index, path=path, is_container=True)
            )

    def _parse_array(self, path: tuple[str, ...], *, suppress: bool, emit_container: bool) -> None:
        start = self.index
        self.index += 1
        self._skip_ws()
        index = 0
        if self._peek() == "]":
            self.index += 1
            if emit_container and not suppress:
                self.spans.append(
                    _RawSpan(kind="record", start=start, end=self.index, path=path, is_container=True)
                )
            return
        while self.index < self.length:
            child_path = path + (f"[{index}]",)
            self._skip_ws()
            element_is_container = self._peek() in "{[" and not suppress
            self._parse_value(
                child_path,
                suppress=suppress,
                emit_container=element_is_container,
            )
            index += 1
            self._skip_ws()
            if self._peek() == ",":
                self.index += 1
                continue
            if self._peek() == "]":
                self.index += 1
                break
            break
        if emit_container and not suppress:
            self.spans.append(
                _RawSpan(kind="record", start=start, end=self.index, path=path, is_container=True)
            )


def _path_label(parts: Sequence[str]) -> tuple[str, ...]:
    label = "$"
    for part in parts:
        if part.startswith("["):
            label += part
        else:
            label += "." + part
    return (label,)


# ---------------------------------------------------------------------------
# XML span scanner
# ---------------------------------------------------------------------------
_XML_TAG_RE = re.compile(r"<(/?)([a-zA-Z_][\w.:-]*)([^>]*?)(/?)>", re.DOTALL)


def _collect_xml_spans(raw: str) -> list[_RawSpan]:
    """Collect the innermost element spans of an XML document.

    Each element records a sibling-indexed path such as
    ``/results[0]/item[0]/name[0]``. Elements that contain other elements are
    dropped in favour of their children, so no text is duplicated.
    """
    spans: list[_RawSpan] = []
    stack: list[tuple[str, int, list[str]]] = []
    counters: dict[tuple[str, str], int] = {}
    for match in _XML_TAG_RE.finditer(raw):
        closing, tag, _attrs, self_closing = match.groups()
        if closing:
            for position in range(len(stack) - 1, -1, -1):
                frame = stack[position]
                if frame[0] == tag:
                    stack.pop(position)
                    spans.append(
                        _RawSpan(
                            kind="field",
                            start=frame[1],
                            end=match.start(),
                            path=tuple(frame[2]),
                        )
                    )
                    break
            continue
        parent_path = tuple(stack[-1][2]) if stack else ()
        key = ("/".join(parent_path), tag)
        index = counters.get(key, 0)
        counters[key] = index + 1
        if self_closing:
            continue
        stack.append((tag, match.end(), list(parent_path) + [f"/{tag}[{index}]"]))
    return _innermost([span for span in spans if span.start < span.end])


# ---------------------------------------------------------------------------
# plain text / markdown
# ---------------------------------------------------------------------------
def _collect_text_spans(raw: str) -> list[_RawSpan]:
    spans: list[_RawSpan] = []
    offset = 0
    paragraph_start: int | None = None
    for line in raw.splitlines(keepends=True):
        stripped = line.strip()
        heading = _MD_HEADING_RE.match(stripped)
        if heading:
            if paragraph_start is not None:
                spans.append(_RawSpan(kind="prose", start=paragraph_start, end=offset))
                paragraph_start = None
            spans.append(
                _RawSpan(
                    kind="heading",
                    start=offset + (len(line) - len(line.lstrip())),
                    end=offset + len(line.rstrip()),
                    heading_level=len(heading.group(1)),
                )
            )
        elif not stripped:
            if paragraph_start is not None:
                spans.append(_RawSpan(kind="prose", start=paragraph_start, end=offset))
                paragraph_start = None
        elif paragraph_start is None:
            paragraph_start = offset + (len(line) - len(line.lstrip()))
        offset += len(line)
    if paragraph_start is not None:
        spans.append(_RawSpan(kind="prose", start=paragraph_start, end=len(raw)))
    return spans


# ---------------------------------------------------------------------------
# parse
# ---------------------------------------------------------------------------
_CONTENT_TYPE_ALIASES = {
    "html": "html",
    "text/html": "html",
    "application/xhtml+xml": "html",
    "json": "json",
    "application/json": "json",
    "application/ld+json": "json",
    "xml": "xml",
    "text/xml": "xml",
    "application/xml": "xml",
    "rss": "xml",
    "atom": "xml",
    "application/rss+xml": "xml",
    "application/atom+xml": "xml",
    "application/xml-dtd": "xml",
    "text": "text",
    "text/plain": "text",
    "markdown": "text",
    "md": "text",
    "text/markdown": "text",
}


def normalize_content_type(content_type: str | None) -> str:
    """Map a MIME type or short name onto ``html``/``json``/``xml``/``text``."""
    key = (content_type or "").split(";", 1)[0].strip().lower()
    return _CONTENT_TYPE_ALIASES.get(key, "text")


def parse_structured_blocks(content: str, content_type: str | None = None) -> ParsedDocument:
    """Split ``content`` into verbatim structural blocks.

    ``content_type`` accepts a MIME type or the short names ``html``, ``json``,
    ``xml``, and ``text``/``markdown``. Unknown types fall back to text.
    """
    raw = content or ""
    kind = normalize_content_type(content_type)
    if kind == "json":
        scanner = _JsonScanner(raw)
        try:
            scanner.parse()
        except Exception:
            pass
        raw_spans = scanner.spans
    elif kind == "xml":
        raw_spans = _collect_xml_spans(raw)
    elif kind == "html":
        raw_spans = _select_html_blocks(_collect_html_spans(raw))
    else:
        raw_spans = _collect_text_spans(raw)

    normalized, offsets = normalize_with_map(raw, strip_tags=(kind == "html"))

    blocks: list[StructuredBlock] = []
    heading_state: dict[int, str] = {}
    for span in sorted(raw_spans, key=lambda s: (s.start, s.end)):
        mapped = _map_span(offsets, span.start, span.end)
        if mapped is None:
            continue
        norm_start, norm_end = mapped
        text = normalized[norm_start:norm_end]
        # Trim the whitespace the normalizer inserted at the block boundary and
        # move the span with it, so the text stays a verbatim slice.
        stripped = text.strip()
        if stripped != text:
            leading = len(text) - len(text.lstrip())
            norm_start += leading
            norm_end = norm_start + len(stripped)
            text = stripped
        if not text:
            continue
        if kind == "json":
            path = _path_label(span.path)
        elif kind == "xml":
            path = tuple(span.path)
        else:
            path = ()
        if span.kind == "heading":
            heading_state[span.heading_level] = text
            heading_state = {level: value for level, value in heading_state.items() if level <= span.heading_level}
            path = tuple(heading_state[level] for level in sorted(heading_state))
        elif kind in {"html", "text"}:
            path = tuple(heading_state[level] for level in sorted(heading_state))
        block = StructuredBlock(
            id=f"b{len(blocks):04d}",
            kind=span.kind,
            path=path,
            text=text,
            source_start=norm_start,
            source_end=norm_end,
        )
        blocks.append(block)
    return ParsedDocument(content_type=kind, normalized=normalized, blocks=tuple(blocks))


def verify_verbatim(block: StructuredBlock, normalized_source: str) -> bool:
    """Whether ``block.text`` is an exact slice of ``normalized_source``."""
    if block.source_start < 0 or block.source_end > len(normalized_source):
        return False
    return normalized_source[block.source_start : block.source_end] == block.text


def verify_document(document: ParsedDocument) -> bool:
    """Whether every block in ``document`` is verbatim against its own source."""
    return all(verify_verbatim(block, document.normalized) for block in document.blocks)


# ---------------------------------------------------------------------------
# BM25 selection
# ---------------------------------------------------------------------------
_STOPWORDS = frozenset(
    {
        "a", "an", "and", "are", "as", "at", "be", "but", "by", "for", "from",
        "has", "have", "he", "her", "his", "in", "is", "it", "its", "of", "on",
        "or", "that", "the", "their", "them", "they", "this", "to", "was", "were",
        "will", "with", "you", "your", "we", "our", "us", "if", "not", "no",
    }
)
_TOKEN_RE = re.compile(r"[a-z0-9]+")


def tokenize(text: str, *, keep_stopwords: bool = False) -> list[str]:
    """Lowercase, split on non-alphanumerics, and drop stopwords by default."""
    tokens = _TOKEN_RE.findall((text or "").lower())
    if keep_stopwords:
        return tokens
    return [token for token in tokens if token not in _STOPWORDS]


def bm25_scores(
    blocks: Sequence[StructuredBlock],
    query: str,
    *,
    k1: float = 1.5,
    b: float = 0.75,
) -> list[float]:
    """Score every block against ``query`` with Okapi BM25.

    A block that shares no term with the query scores 0.0; a query with no
    content terms gives every block 0.0, which lets callers fall back to
    document order.
    """
    if not blocks:
        return []
    query_terms = tokenize(query)
    if not query_terms:
        return [0.0] * len(blocks)
    documents = [tokenize(block.text) for block in blocks]
    lengths = [len(document) for document in documents]
    average_length = (sum(lengths) / len(lengths)) if lengths else 0.0
    document_frequency: dict[str, int] = {}
    for document in documents:
        for term in set(document):
            document_frequency[term] = document_frequency.get(term, 0) + 1
    total_docs = len(documents)
    scores: list[float] = []
    for document, length in zip(documents, lengths):
        frequencies: dict[str, int] = {}
        for term in document:
            frequencies[term] = frequencies.get(term, 0) + 1
        score = 0.0
        for term in query_terms:
            frequency = frequencies.get(term, 0)
            if not frequency:
                continue
            df = document_frequency.get(term, 0)
            idf = math.log(1.0 + (total_docs - df + 0.5) / (df + 0.5))
            denominator = frequency + k1 * (1.0 - b + b * (length / average_length if average_length else 0.0))
            score += idf * (frequency * (k1 + 1.0)) / denominator
        scores.append(score)
    return scores


def select_passages(
    blocks: Sequence[StructuredBlock],
    query: str = "",
    *,
    max_tokens: int = DEFAULT_MAX_TOKENS,
    max_blocks_per_window: int = DEFAULT_MAX_BLOCKS_PER_WINDOW,
    window_target_tokens: int = DEFAULT_WINDOW_TARGET_TOKENS,
) -> PassageSelection:
    """Select blocks under a token budget and regroup them into windows.

    With a query, blocks are ranked by BM25 and taken until the budget is spent;
    without one, blocks are taken in document order. Either way the selected
    blocks are returned in document order and grouped into adjacent windows so
    the reader sees contiguous prose.
    """
    ordered = list(blocks)
    scores = bm25_scores(ordered, query) if query else [0.0] * len(ordered)
    score_by_id = {block.id: score for block, score in zip(ordered, scores)}
    budget = max(0, int(max_tokens))

    if query:
        ranked = sorted(
            zip(ordered, scores),
            key=lambda item: (-item[1], item[0].source_start),
        )
        chosen: list[StructuredBlock] = []
        used = 0
        for block, _score in ranked:
            if used + block.tokens > budget and chosen:
                continue
            if block.tokens > budget and not chosen:
                continue
            chosen.append(block)
            used += block.tokens
            if used >= budget:
                break
    else:
        chosen = []
        used = 0
        for block in ordered:
            if used + block.tokens > budget and chosen:
                break
            chosen.append(block)
            used += block.tokens
            if used >= budget:
                break

    selected = sorted(chosen, key=lambda block: block.source_start)
    truncated = len(selected) < len(ordered)

    windows: list[PassageWindow] = []
    current: list[StructuredBlock] = []
    current_tokens = 0

    def _flush() -> None:
        nonlocal current, current_tokens
        if not current:
            return
        windows.append(
            PassageWindow(
                block_ids=tuple(block.id for block in current),
                text="\n\n".join(block.text for block in current),
                tokens=current_tokens,
                path=current[0].path,
            )
        )
        current = []
        current_tokens = 0

    for block in selected:
        exceeds_blocks = len(current) >= max(1, max_blocks_per_window)
        exceeds_tokens = current_tokens + block.tokens > max(1, window_target_tokens)
        if current and (exceeds_blocks or exceeds_tokens):
            _flush()
        current.append(block)
        current_tokens += block.tokens
    _flush()

    return PassageSelection(
        query=query,
        blocks=tuple(selected),
        windows=tuple(windows),
        total_tokens=sum(block.tokens for block in selected),
        truncated=truncated,
        scores={block_id: round(score, 6) for block_id, score in score_by_id.items()},
    )


def iter_block_texts(blocks: Iterable[StructuredBlock]) -> Iterable[str]:
    """Yield each block's verbatim text in the order given."""
    for block in blocks:
        yield block.text


def summarize_blocks(document: ParsedDocument) -> dict[str, int]:
    """Count blocks by kind, for a quick structural fingerprint."""
    counts: dict[str, int] = {}
    for block in document.blocks:
        counts[block.kind] = counts.get(block.kind, 0) + 1
    return counts


def blocks_to_json(document: ParsedDocument) -> str:
    """Serialize a parsed document's blocks to JSON."""
    return json.dumps([block.to_dict() for block in document.blocks], ensure_ascii=False, indent=2)


__all__ = [
    "CHARS_PER_TOKEN",
    "DEFAULT_MAX_BLOCKS_PER_WINDOW",
    "DEFAULT_MAX_TOKENS",
    "DEFAULT_WINDOW_TARGET_TOKENS",
    "ParsedDocument",
    "PassageSelection",
    "PassageWindow",
    "StructuredBlock",
    "blocks_to_json",
    "bm25_scores",
    "estimate_tokens",
    "iter_block_texts",
    "normalize_content_type",
    "normalize_with_map",
    "parse_structured_blocks",
    "select_passages",
    "summarize_blocks",
    "tokenize",
    "verify_document",
    "verify_verbatim",
]
