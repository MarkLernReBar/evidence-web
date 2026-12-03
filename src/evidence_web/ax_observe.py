"""Browser observation over the Chrome DevTools Protocol.

When a page is a JavaScript application, the HTML the server returns is a shell.
The inventory, the search box, and the result count do not exist until the app
hydrates, and a client that reads the raw HTML concludes the page is empty. The
honest way to observe such a page is the same one a screen reader uses: the
browser's own accessibility tree, plus a DOM snapshot for the geometry and form
attributes the accessibility tree does not carry.

This module turns two CDP payloads — ``Accessibility.getFullAXTree`` and
``DOMSnapshot.captureSnapshot`` — into one typed observation, and it makes the
*completeness* of that observation explicit:

* **``renderComplete``** is ``False`` when any resource the page needed was
  blocked or a render warning was raised. A partial DOM is still useful, but it
  is not a finished page.
* **``negativeEvidenceAllowed``** follows from ``renderComplete``. A consumer may
  quote facts that are *present* in a partial DOM, but may not conclude that
  something is *absent* from it. "No results found" is not evidence when the
  results script never ran.

The parsing functions are pure and take the CDP JSON directly, so the whole
module is testable without a browser. :func:`observe_page` is the thin async
wrapper for a real Playwright page.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

DEFAULT_MAX_AX_NODES = 500
TINY_FONT_PX_THRESHOLD = 4.0
OPACITY_HIDDEN_THRESHOLD = 0.05
OFFSCREEN_COORD_LIMIT = 10_000.0

_WS_RE = re.compile(r"\s+")
_CSS_LENGTH_RE = re.compile(r"^\s*(-?\d+(?:\.\d+)?)\s*(px|pt|em|rem|%)?\s*$", re.IGNORECASE)
_INLINE_STYLE_RE = re.compile(r"([a-zA-Z\-]+)\s*:\s*([^;]+)")

# Heuristic classifiers for the interactive controls a registry search needs.
_SEARCH_INPUT_POSITIVE_RE = re.compile(
    r"\b(search|find|lookup|look up|query|keyword|by name|name search|full text)\b",
    re.IGNORECASE,
)
_SEARCH_INPUT_NEGATIVE_RE = re.compile(
    r"\b(email|password|phone|zip|postal|newsletter|subscribe|coupon|promo)\b",
    re.IGNORECASE,
)
_SUBMIT_RE = re.compile(r"\b(search|find|go|submit|apply|filter|show results)\b", re.IGNORECASE)
_STATE_FILTER_RE = re.compile(r"\b(state|province|region|territory)\b", re.IGNORECASE)
_CATEGORY_FILTER_RE = re.compile(
    r"\b(category|categories|type|industry|service|specialty|license type|profession)\b",
    re.IGNORECASE,
)
_STATE_CODE_RE = re.compile(r"^[A-Z]{2}$")

_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?\b", re.IGNORECASE),
    re.compile(r"\bdisregard\s+(?:all\s+)?(?:previous|prior|above)\b", re.IGNORECASE),
    re.compile(r"\b(?:system|developer)\s+prompt\b", re.IGNORECASE),
    re.compile(r"\byou\s+are\s+now\s+(?:a|an|the)\b", re.IGNORECASE),
    re.compile(r"\bdo\s+not\s+(?:tell|inform|mention\s+to)\s+the\s+user\b", re.IGNORECASE),
    re.compile(r"\bexfiltrate\b|\bsend\s+(?:the\s+)?(?:data|secrets?|keys?)\s+to\b", re.IGNORECASE),
    re.compile(r"\bnew\s+instructions?\s*:", re.IGNORECASE),
    re.compile(r"<\s*important\s*>", re.IGNORECASE),
)

_INTERACTIVE_ROLES = frozenset(
    {"textbox", "searchbox", "combobox", "listbox", "button", "link", "checkbox", "radio", "switch"}
)
_EDITABLE_ROLES = frozenset({"textbox", "searchbox", "combobox"})


class SuspiciousControlError(ValueError):
    """Raised when a control is not a safe thing to interact with."""


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AxNodeRef(_StrictModel):
    """One node from the accessibility tree."""

    ref: str
    role: str = ""
    name: str = ""
    value: str = ""
    description: str = ""
    backend_node_id: int | None = None
    ignored: bool = False
    properties: dict[str, str] = Field(default_factory=dict)
    parent_id: str | None = None
    child_ids: list[str] = Field(default_factory=list)

    @property
    def is_interactive(self) -> bool:
        return not self.ignored and self.role in _INTERACTIVE_ROLES

    @property
    def is_editable(self) -> bool:
        return not self.ignored and self.role in _EDITABLE_ROLES

    def searchable_text(self) -> str:
        parts = [self.name, self.value, self.description]
        parts.extend(str(value) for value in self.properties.values())
        return _WS_RE.sub(" ", " ".join(part for part in parts if part)).strip()

    def to_dict(self) -> dict[str, Any]:
        return {
            "ref": self.ref,
            "role": self.role,
            "name": self.name,
            "value": self.value,
            "backend_node_id": self.backend_node_id,
            "ignored": self.ignored,
        }


class DomSnapshotNodeInfo(_StrictModel):
    """Geometry and attributes for one DOM node from a snapshot."""

    backend_node_id: int
    node_name: str = ""
    node_value: str = ""
    attributes: dict[str, str] = Field(default_factory=dict)
    bounds: tuple[float, float, float, float] | None = None

    @property
    def is_hidden(self) -> bool:
        if "hidden" in self.attributes:
            return True
        if self.attributes.get("type", "").lower() == "hidden":
            return True
        style = self.attributes.get("style", "")
        if "display:none" in style.replace(" ", "").lower():
            return True
        if "visibility:hidden" in style.replace(" ", "").lower():
            return True
        return False

    @property
    def is_clickable(self) -> bool:
        if self.is_hidden:
            return False
        tag = (self.node_name or "").lower()
        if tag in {"a", "button", "input", "select", "textarea", "summary"}:
            return True
        return "onclick" in self.attributes or "role" in self.attributes

    @property
    def is_editable(self) -> bool:
        tag = (self.node_name or "").lower()
        if tag in {"input", "textarea", "select"} and self.attributes.get("type", "") != "hidden":
            return True
        return self.attributes.get("contenteditable", "").lower() in {"", "true", "plaintext-only"}

    @property
    def opacity(self) -> float | None:
        style = _parse_inline_style(self.attributes.get("style", ""))
        raw = style.get("opacity")
        if raw is None:
            return None
        try:
            return float(raw)
        except ValueError:
            return None


class RenderState(_StrictModel):
    """How complete the observed render is, and what may be concluded from it."""

    render_complete: bool = True
    negative_evidence_allowed: bool = True
    blocked_resource_types: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "renderComplete": self.render_complete,
            "negativeEvidenceAllowed": self.negative_evidence_allowed,
            "blockedResourceTypes": list(self.blocked_resource_types),
            "warnings": list(self.warnings),
        }


class SearchControls(_StrictModel):
    """The controls a registry-style search page exposes, if any."""

    search_input: AxNodeRef | None = None
    submit_button: AxNodeRef | None = None
    state_filter: AxNodeRef | None = None
    category_filter: AxNodeRef | None = None
    confidence: str = "none"

    @property
    def usable(self) -> bool:
        return self.search_input is not None

    def to_dict(self) -> dict[str, Any]:
        return {
            "search_input": self.search_input.to_dict() if self.search_input else None,
            "submit_button": self.submit_button.to_dict() if self.submit_button else None,
            "state_filter": self.state_filter.to_dict() if self.state_filter else None,
            "category_filter": self.category_filter.to_dict() if self.category_filter else None,
            "confidence": self.confidence,
        }


class AxPageObservation(_StrictModel):
    """A complete observation of one rendered page."""

    url: str = ""
    title: str = ""
    render: RenderState = Field(default_factory=RenderState)
    nodes: list[AxNodeRef] = Field(default_factory=list)
    dom_nodes: dict[int, DomSnapshotNodeInfo] = Field(default_factory=dict)

    def get_by_ref(self, ref: str) -> AxNodeRef | None:
        for node in self.nodes:
            if node.ref == ref:
                return node
        return None

    @property
    def interactive(self) -> list[AxNodeRef]:
        return [node for node in self.nodes if node.is_interactive]

    def dom_for(self, node: AxNodeRef) -> DomSnapshotNodeInfo | None:
        if node.backend_node_id is None:
            return None
        return self.dom_nodes.get(node.backend_node_id)

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "title": self.title,
            "render": self.render.to_dict(),
            "nodes": [node.to_dict() for node in self.nodes],
        }


def make_render_state(
    *,
    blocked_resource_types: Sequence[str] = (),
    warnings: Sequence[str] = (),
) -> RenderState:
    """Build a render state where negative conclusions are gated on completeness.

    A blocked resource or any warning makes the render incomplete, and an
    incomplete render never permits a negative conclusion.
    """
    blocked = [str(item) for item in blocked_resource_types]
    warning_list = [str(item) for item in warnings]
    # Any warning means something may be missing, so the render is not complete
    # and no negative conclusion may be drawn from it.
    complete = not blocked and not warning_list
    return RenderState(
        render_complete=complete,
        negative_evidence_allowed=complete,
        blocked_resource_types=blocked,
        warnings=warning_list,
    )


def _clean_text(raw: Any, *, max_len: int = 400) -> str:
    if raw is None:
        return ""
    text = _WS_RE.sub(" ", str(raw)).strip()
    return text[:max_len]


def _field_value(field_obj: Any) -> Any:
    if isinstance(field_obj, Mapping):
        if "value" in field_obj:
            return field_obj.get("value")
        return None
    return field_obj


def _parse_properties(raw: Any) -> dict[str, str]:
    properties: dict[str, str] = {}
    if isinstance(raw, Mapping):
        for name, value in raw.items():
            properties[str(name)] = _clean_text(_field_value(value))
        return properties
    if isinstance(raw, Sequence) and not isinstance(raw, (str, bytes)):
        for entry in raw:
            if not isinstance(entry, Mapping):
                continue
            name = entry.get("name")
            if name is None:
                continue
            properties[str(name)] = _clean_text(_field_value(entry.get("value")))
    return properties


def parse_ax_tree(payload: Any) -> list[AxNodeRef]:
    """Parse an ``Accessibility.getFullAXTree`` result into node references.

    Accepts the raw CDP result (``{"nodes": [...]}``) or a bare node list.
    """
    nodes_raw: Any = payload
    if isinstance(payload, Mapping):
        nodes_raw = payload.get("nodes") or []
    if not isinstance(nodes_raw, Sequence) or isinstance(nodes_raw, (str, bytes)):
        return []
    nodes: list[AxNodeRef] = []
    for entry in nodes_raw:
        if not isinstance(entry, Mapping):
            continue
        ref = str(entry.get("nodeId") or entry.get("nodeID") or "")
        if not ref:
            continue
        backend = entry.get("backendDOMNodeId")
        backend_id = int(backend) if isinstance(backend, (int, float)) else None
        child_ids = entry.get("childIds") or []
        nodes.append(
            AxNodeRef(
                ref=ref,
                role=_clean_text(_field_value(entry.get("role")), max_len=64),
                name=_clean_text(_field_value(entry.get("name"))),
                value=_clean_text(_field_value(entry.get("value"))),
                description=_clean_text(_field_value(entry.get("description"))),
                backend_node_id=backend_id,
                ignored=bool(entry.get("ignored", False)),
                properties=_parse_properties(entry.get("properties")),
                parent_id=str(entry["parentId"]) if entry.get("parentId") else None,
                child_ids=[str(child) for child in child_ids],
            )
        )
    return nodes


def _string_at(strings: Sequence[Any], index: Any) -> str:
    if isinstance(index, int) and 0 <= index < len(strings):
        return str(strings[index])
    return "" if index is None else str(index)


def parse_dom_snapshot(snapshot: Any) -> dict[int, DomSnapshotNodeInfo]:
    """Parse a ``DOMSnapshot.captureSnapshot`` result into per-node geometry.

    Handles both the per-node ``attributes`` shape and the older shared flat
    attribute table, and returns a mapping keyed by ``backendNodeId``.
    """
    if not isinstance(snapshot, Mapping):
        return {}
    result = snapshot.get("result", snapshot) if "result" in snapshot else snapshot
    if not isinstance(result, Mapping):
        return {}
    documents = result.get("documents") or []
    top_strings = result.get("strings") or []
    out: dict[int, DomSnapshotNodeInfo] = {}
    for document in documents:
        if not isinstance(document, Mapping):
            continue
        strings = document.get("strings") or top_strings
        nodes = document.get("nodes") or {}
        if not isinstance(nodes, Mapping):
            continue
        backend_ids = nodes.get("backendNodeId") or []
        node_names = nodes.get("nodeName") or []
        node_values = nodes.get("nodeValue") or []
        attributes = nodes.get("attributes") or []
        layout = document.get("layout") or {}
        layout_index = layout.get("nodeIndex") or []
        layout_bounds = layout.get("bounds") or []
        layout_by_node: dict[int, Sequence[Any]] = {}
        for position, node_index in enumerate(layout_index):
            if position < len(layout_bounds):
                layout_by_node[int(node_index)] = layout_bounds[position]
        attributes_shared = bool(attributes) and all(
            isinstance(item, int) for item in attributes
        )
        for position, backend_id in enumerate(backend_ids):
            if not isinstance(backend_id, (int, float)):
                continue
            flat = attributes if attributes_shared else (
                attributes[position] if position < len(attributes) else []
            )
            attrs: dict[str, str] = {}
            if isinstance(flat, Sequence):
                for index in range(0, len(flat) - 1, 2):
                    name = _string_at(strings, flat[index])
                    value = _string_at(strings, flat[index + 1])
                    if name:
                        attrs[name] = value
            node_name = _string_at(strings, node_names[position]) if position < len(node_names) else ""
            node_value = (
                _string_at(strings, node_values[position]) if position < len(node_values) else ""
            )
            bounds_raw = layout_by_node.get(position)
            bounds: tuple[float, float, float, float] | None = None
            if isinstance(bounds_raw, Sequence) and len(bounds_raw) >= 4:
                try:
                    bounds = (
                        float(bounds_raw[0]),
                        float(bounds_raw[1]),
                        float(bounds_raw[2]),
                        float(bounds_raw[3]),
                    )
                except (TypeError, ValueError):
                    bounds = None
            out[int(backend_id)] = DomSnapshotNodeInfo(
                backend_node_id=int(backend_id),
                node_name=node_name,
                node_value=node_value,
                attributes=attrs,
                bounds=bounds,
            )
    return out


def build_ax_observation(
    ax_payload: Any,
    snapshot_payload: Any = None,
    *,
    url: str = "",
    title: str = "",
    render: RenderState | None = None,
    max_nodes: int = DEFAULT_MAX_AX_NODES,
) -> AxPageObservation:
    """Combine an accessibility tree and an optional DOM snapshot into one model."""
    nodes = parse_ax_tree(ax_payload)
    limit = max(1, int(max_nodes))
    trimmed = nodes[:limit]
    warnings: list[str] = []
    if len(nodes) > limit:
        warnings.append(f"ax_tree_truncated_at_{limit}")
    state = render or make_render_state(warnings=warnings)
    if warnings and not state.warnings:
        state = make_render_state(
            blocked_resource_types=state.blocked_resource_types,
            warnings=[*state.warnings, *warnings],
        )
    dom_nodes = parse_dom_snapshot(snapshot_payload) if snapshot_payload is not None else {}
    return AxPageObservation(
        url=url,
        title=title,
        render=state,
        nodes=trimmed,
        dom_nodes=dom_nodes,
    )


def _parse_inline_style(style: str) -> dict[str, str]:
    declarations: dict[str, str] = {}
    for match in _INLINE_STYLE_RE.finditer(style or ""):
        declarations[match.group(1).strip().lower()] = match.group(2).strip()
    return declarations


def _parse_css_px(value: str | None) -> float | None:
    if value is None:
        return None
    match = _CSS_LENGTH_RE.match(value)
    if not match:
        return None
    number = float(match.group(1))
    unit = (match.group(2) or "px").lower()
    if unit == "pt":
        return number * 4.0 / 3.0
    if unit in {"em", "rem"}:
        return number * 16.0
    if unit == "%":
        return None
    return number


def detect_prompt_injection_text(text: str) -> bool:
    """Whether ``text`` contains wording aimed at an AI agent.

    A heuristic flag on content the agent is about to read. It does not sanitize
    anything; it tells the caller the page is trying to give instructions.
    """
    if not text:
        return False
    return any(pattern.search(text) for pattern in _INJECTION_PATTERNS)


def detect_suspicious_node(
    node: AxNodeRef,
    dom_info: DomSnapshotNodeInfo | None = None,
) -> str | None:
    """Return why a node is unsafe to interact with, or ``None`` if it is fine."""
    if node.ignored:
        return "node_ignored"
    if not node.role:
        return "node_has_no_role"
    if dom_info is not None:
        if dom_info.is_hidden:
            return "node_hidden"
        opacity = dom_info.opacity
        if opacity is not None and opacity < OPACITY_HIDDEN_THRESHOLD:
            return "node_transparent"
        if dom_info.bounds is not None:
            x, y, width, height = dom_info.bounds
            if abs(x) > OFFSCREEN_COORD_LIMIT or abs(y) > OFFSCREEN_COORD_LIMIT:
                return "node_offscreen"
            if width < TINY_FONT_PX_THRESHOLD or height < TINY_FONT_PX_THRESHOLD:
                return "node_has_no_area"
    return None


def validate_safe_control_ref(
    node: AxNodeRef | None,
    dom_info: DomSnapshotNodeInfo | None = None,
) -> AxNodeRef:
    """Return ``node`` if it is safe to interact with, else raise.

    A control with no accessible name, a hidden node, or a zero-area node is
    refused rather than clicked, because clicking the wrong element is a silent
    action on a page the agent does not fully understand.
    """
    if node is None:
        raise SuspiciousControlError("control is missing")
    reason = detect_suspicious_node(node, dom_info)
    if reason is not None:
        raise SuspiciousControlError(f"refusing control {node.ref!r}: {reason}")
    if not node.name and not node.value:
        raise SuspiciousControlError(f"refusing control {node.ref!r}: no accessible name")
    return node


def _score_search_input(node: AxNodeRef) -> int:
    if node.role not in {"textbox", "searchbox", "combobox"}:
        return 0
    text = node.searchable_text()
    score = 1
    if _SEARCH_INPUT_POSITIVE_RE.search(text):
        score += 5
    if node.role == "searchbox":
        score += 3
    if _SEARCH_INPUT_NEGATIVE_RE.search(text):
        score -= 6
    if node.properties.get("autocomplete", "").lower() in {"email", "current-password"}:
        score -= 4
    return score


def _score_submit(node: AxNodeRef) -> int:
    if node.role != "button":
        return 0
    text = node.searchable_text()
    score = 1
    if _SUBMIT_RE.search(text):
        score += 4
    if node.properties.get("type", "").lower() == "submit":
        score += 2
    return score


def _score_named_filter(node: AxNodeRef, pattern: re.Pattern[str]) -> int:
    if node.role not in {"combobox", "listbox"}:
        return 0
    text = node.searchable_text()
    if not pattern.search(text):
        return 0
    return 3


def find_search_controls(observation: AxPageObservation) -> SearchControls:
    """Pick the search input, submit button, and state/category filters.

    Scoring is heuristic and deliberately conservative: a control is only
    selected when its accessible name looks like the thing it is, and the
    returned ``confidence`` says how much the caller should trust the pick.
    """
    interactive = observation.interactive
    best_input: tuple[int, AxNodeRef] | None = None
    for node in interactive:
        score = _score_search_input(node)
        if score > 0 and (best_input is None or score > best_input[0]):
            best_input = (score, node)

    best_submit: tuple[int, AxNodeRef] | None = None
    for node in interactive:
        score = _score_submit(node)
        if score > 0 and (best_submit is None or score > best_submit[0]):
            best_submit = (score, node)

    best_state: tuple[int, AxNodeRef] | None = None
    best_category: tuple[int, AxNodeRef] | None = None
    for node in interactive:
        state_score = _score_named_filter(node, _STATE_FILTER_RE)
        if state_score and (best_state is None or state_score > best_state[0]):
            best_state = (state_score, node)
        category_score = _score_named_filter(node, _CATEGORY_FILTER_RE)
        if category_score and (best_category is None or category_score > best_category[0]):
            best_category = (category_score, node)

    search_input = best_input[1] if best_input else None
    submit_button = best_submit[1] if best_submit else None
    if search_input is not None and submit_button is not None:
        confidence = "high"
    elif search_input is not None:
        confidence = "medium"
    elif submit_button is not None or best_state or best_category:
        confidence = "low"
    else:
        confidence = "none"
    return SearchControls(
        search_input=search_input,
        submit_button=submit_button,
        state_filter=best_state[1] if best_state else None,
        category_filter=best_category[1] if best_category else None,
        confidence=confidence,
    )


@dataclass(frozen=True, slots=True)
class ObservationRequest:
    """What to ask the browser for, and how to describe the result."""

    url: str = ""
    title: str = ""
    blocked_resource_types: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    max_nodes: int = DEFAULT_MAX_AX_NODES
    extra: dict[str, Any] = field(default_factory=dict)


async def collect_observation(cdp: Any, request: ObservationRequest | None = None) -> AxPageObservation:
    """Collect an observation from a CDP session.

    ``cdp`` is any object with an async ``send(method, params)`` method, which
    is what Playwright's ``CDPSession`` provides. Keeping the dependency
    duck-typed is what lets the collector be tested with a stub.
    """
    options = request or ObservationRequest()
    ax_payload = await cdp.send("Accessibility.getFullAXTree", {})
    snapshot_payload: Any = {}
    try:
        snapshot_payload = await cdp.send(
            "DOMSnapshot.captureSnapshot",
            {"computedStyles": [], "includePaintOrder": False},
        )
    except Exception:
        snapshot_payload = {}
    return build_ax_observation(
        ax_payload,
        snapshot_payload,
        url=options.url,
        title=options.title,
        render=make_render_state(
            blocked_resource_types=options.blocked_resource_types,
            warnings=options.warnings,
        ),
        max_nodes=options.max_nodes,
    )


async def observe_page(page: Any, request: ObservationRequest | None = None) -> AxPageObservation:
    """Observe a live Playwright page through a fresh CDP session.

    ``page`` is a Playwright ``Page``; the import is unnecessary because the
    object is supplied by the caller. The session is detached in a ``finally``.
    """
    options = request or ObservationRequest()
    url = options.url or str(getattr(page, "url", "") or "")
    title = options.title
    if not title:
        try:
            title = await page.title()
        except Exception:
            title = ""
    session = await page.context.new_cdp_session(page)
    try:
        return await collect_observation(
            session,
            ObservationRequest(
                url=url,
                title=title,
                blocked_resource_types=options.blocked_resource_types,
                warnings=options.warnings,
                max_nodes=options.max_nodes,
                extra=options.extra,
            ),
        )
    finally:
        detach = getattr(session, "detach", None)
        if detach is not None:
            try:
                await detach()
            except Exception:
                pass


__all__ = [
    "DEFAULT_MAX_AX_NODES",
    "OFFSCREEN_COORD_LIMIT",
    "OPACITY_HIDDEN_THRESHOLD",
    "TINY_FONT_PX_THRESHOLD",
    "AxNodeRef",
    "AxPageObservation",
    "DomSnapshotNodeInfo",
    "ObservationRequest",
    "RenderState",
    "SearchControls",
    "SuspiciousControlError",
    "build_ax_observation",
    "collect_observation",
    "detect_prompt_injection_text",
    "detect_suspicious_node",
    "find_search_controls",
    "make_render_state",
    "observe_page",
    "parse_ax_tree",
    "parse_dom_snapshot",
    "validate_safe_control_ref",
]
