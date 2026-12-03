"""Command-line entry points for evidence-web.

Three commands cover the pieces that are useful to run by hand:

* ``evidence-web check-url URL`` — validate a URL and print the public addresses
  it resolves to, or the reason it was refused.
* ``evidence-web parse-blocks PATH`` — split a document into verbatim structural
  blocks, optionally selecting the passages that answer a query.
* ``evidence-web run-recipe RECIPE.json`` — run a declarative recipe against an
  account, using a saved response fixture when one is supplied.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .passage_select import (
    parse_structured_blocks,
    select_passages,
    summarize_blocks,
    verify_document,
)
from .recipe_runner import (
    PublicRecipe,
    RecipeFetchResponse,
    execute_recipe,
)
from .url_safety import UnsafeUrlError, validate_and_resolve

EXIT_OK = 0
EXIT_REFUSED = 1
EXIT_USAGE = 2


def _print_json(payload: Any) -> None:
    print(json.dumps(payload, indent=2, ensure_ascii=False, default=str))


def cmd_check_url(args: argparse.Namespace) -> int:
    """Validate a URL and report its resolved public addresses."""
    try:
        if args.allow_private:
            # Test/local use only: parse without the public-address range check.
            parsed = urlsplit(args.url)
            scheme = (parsed.scheme or "").lower()
            if scheme not in {"http", "https"} or not parsed.hostname:
                raise UnsafeUrlError("only http and https URLs with a hostname are supported")
            hostname = parsed.hostname.lower()
            port = parsed.port or (443 if scheme == "https" else 80)
            result = {
                "url": args.url,
                "hostname": hostname,
                "port": port,
                "scheme": scheme,
                "addresses": [],
                "note": "private targets allowed; addresses not resolved",
                "allowed": True,
            }
        else:
            target = validate_and_resolve(args.url)
            result = {
                "url": target.url,
                "hostname": target.hostname,
                "port": target.port,
                "scheme": target.scheme,
                "addresses": list(target.addresses),
                "allowed": True,
            }
    except (UnsafeUrlError, OSError) as exc:
        if args.json:
            _print_json({"url": args.url, "allowed": False, "reason": str(exc)})
        else:
            print(f"REFUSED {args.url}: {exc}")
        return EXIT_REFUSED
    if args.json:
        _print_json(result)
    else:
        print(f"ALLOWED {result['scheme']}://{result['hostname']}:{result['port']}")
        for address in result["addresses"]:
            print(f"  -> {address}")
    return EXIT_OK


def cmd_parse_blocks(args: argparse.Namespace) -> int:
    """Split a file into structural blocks and optionally select passages."""
    path = Path(args.path)
    if not path.exists():
        print(f"file not found: {path}", file=sys.stderr)
        return EXIT_USAGE
    content = path.read_text(encoding="utf-8", errors="replace")
    content_type = args.content_type or ("html" if path.suffix.lower() in {".html", ".htm"} else "text")
    document = parse_structured_blocks(content, content_type)
    verbatim_ok = verify_document(document)

    if args.json:
        payload: dict[str, Any] = {
            "content_type": document.content_type,
            "blocks": [block.to_dict() for block in document.blocks],
            "counts": summarize_blocks(document),
            "verbatim_ok": verbatim_ok,
        }
        if args.query:
            selection = select_passages(document.blocks, args.query, max_tokens=args.max_tokens)
            payload["selection"] = selection.to_dict()
        _print_json(payload)
        return EXIT_OK

    print(f"{len(document.blocks)} blocks ({document.content_type}), verbatim={verbatim_ok}")
    counts = summarize_blocks(document)
    print("kinds: " + ", ".join(f"{kind}={count}" for kind, count in sorted(counts.items())))
    if args.query:
        selection = select_passages(document.blocks, args.query, max_tokens=args.max_tokens)
        print(f"\nquery: {args.query!r} -> {len(selection.blocks)} blocks, {selection.total_tokens} tokens")
        for block in selection.blocks:
            print(f"  [{block.id}] {block.kind}: {block.text[:100]}")
    else:
        for block in document.blocks:
            print(f"  [{block.id}] {block.kind}: {block.text[:100]}")
    return EXIT_OK


def _load_json(path: str) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def cmd_run_recipe(args: argparse.Namespace) -> int:
    """Run a declarative recipe against one account."""
    try:
        recipe = PublicRecipe.model_validate(_load_json(args.recipe))
    except Exception as exc:  # noqa: BLE001 - reported as a usage error
        print(f"invalid recipe: {exc}", file=sys.stderr)
        return EXIT_USAGE
    try:
        account = _load_json(args.account)
    except Exception as exc:  # noqa: BLE001 - reported as a usage error
        print(f"invalid account: {exc}", file=sys.stderr)
        return EXIT_USAGE
    if not isinstance(account, dict):
        print("account must be a JSON object", file=sys.stderr)
        return EXIT_USAGE

    fetch = None
    if args.fixture:
        try:
            fixture = _load_json(args.fixture)
        except Exception as exc:  # noqa: BLE001 - reported as a usage error
            print(f"invalid fixture: {exc}", file=sys.stderr)
            return EXIT_USAGE
        response = _fixture_response(fixture)

        def fetch(  # type: ignore[misc]
            url: str,
            *,
            method: str = "GET",
            headers: dict[str, str] | None = None,
            json_body: Any = None,
            timeout: float | None = None,
        ) -> RecipeFetchResponse:
            return response

    result = execute_recipe(recipe, account, fetch)
    if args.json:
        _print_json(result.to_dict())
    else:
        print(f"status: {result.status}")
        if result.url:
            print(f"url: {result.url}")
        if result.match:
            print(f"match: score={result.match.score:.2f} reasons={','.join(result.match.reasons)}")
        for name, value in result.fields.items():
            print(f"  {name}: {value}")
        for item in result.evidence:
            marker = "grounded" if item.grounded else "UNGROUNDED"
            print(f"  [{marker}] {item.field} <- {item.path}")
        if result.error:
            print(f"error: {result.error}")
    return EXIT_OK if result.status == "ok" else EXIT_REFUSED


def _fixture_response(fixture: Any) -> RecipeFetchResponse:
    if isinstance(fixture, str):
        return RecipeFetchResponse(status_code=200, text=fixture)
    if isinstance(fixture, dict):
        if "text" in fixture:
            return RecipeFetchResponse(
                status_code=int(fixture.get("status_code", 200)),
                text=str(fixture.get("text", "")),
                headers={str(k).lower(): str(v) for k, v in (fixture.get("headers") or {}).items()},
                final_url=str(fixture.get("final_url", "")),
            )
        return RecipeFetchResponse(status_code=200, text=json.dumps(fixture))
    return RecipeFetchResponse(status_code=200, text=str(fixture))


def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser for the ``evidence-web`` command."""
    parser = argparse.ArgumentParser(prog="evidence-web", description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    check = subparsers.add_parser("check-url", help="validate a URL for SSRF safety")
    check.add_argument("url", help="the URL to validate")
    check.add_argument(
        "--allow-private",
        action="store_true",
        help="skip resolution checks (test/local use only)",
    )
    check.add_argument("--json", action="store_true", help="emit JSON")
    check.set_defaults(func=cmd_check_url)

    blocks = subparsers.add_parser("parse-blocks", help="split a document into verbatim blocks")
    blocks.add_argument("path", help="path to the document")
    blocks.add_argument("--content-type", default=None, help="html, json, xml, or text")
    blocks.add_argument("--query", default="", help="select passages for this query")
    blocks.add_argument("--max-tokens", type=int, default=3000, help="selection token budget")
    blocks.add_argument("--json", action="store_true", help="emit JSON")
    blocks.set_defaults(func=cmd_parse_blocks)

    recipe = subparsers.add_parser("run-recipe", help="run a declarative source recipe")
    recipe.add_argument("recipe", help="path to the recipe JSON file")
    recipe.add_argument("--account", required=True, help="path to the account JSON file")
    recipe.add_argument("--fixture", default=None, help="path to a saved response fixture")
    recipe.add_argument("--json", action="store_true", help="emit JSON")
    recipe.set_defaults(func=cmd_run_recipe)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return an exit code."""
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    return int(args.func(args))


if __name__ == "__main__":  # pragma: no cover - exercised via the entry point
    raise SystemExit(main())
