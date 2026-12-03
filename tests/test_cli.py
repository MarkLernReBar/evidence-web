"""Tests for the evidence-web command line."""

from __future__ import annotations

import json
from pathlib import Path

from evidence_web.cli import main


def test_check_url_refuses_localhost(capsys) -> None:
    code = main(["check-url", "http://localhost/admin", "--json"])
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert code == 1
    assert payload["allowed"] is False
    assert "localhost" in payload["reason"]


def test_check_url_allow_private(capsys) -> None:
    code = main(["check-url", "http://127.0.0.1/", "--allow-private", "--json"])
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert code == 0
    assert payload["allowed"] is True


def test_check_url_human_output(capsys) -> None:
    code = main(["check-url", "http://localhost/"])
    captured = capsys.readouterr()
    assert code == 1
    assert "REFUSED" in captured.out


def test_parse_blocks_json(html_path: Path, capsys) -> None:
    code = main(["parse-blocks", str(html_path), "--content-type", "html", "--json"])
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert code == 0
    assert payload["verbatim_ok"] is True
    assert payload["counts"]["heading"] == 1


def test_parse_blocks_with_query(html_path: Path, capsys) -> None:
    code = main(
        [
            "parse-blocks",
            str(html_path),
            "--content-type",
            "html",
            "--query",
            "phone",
            "--max-tokens",
            "20",
            "--json",
        ]
    )
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert code == 0
    assert "selection" in payload
    assert payload["selection"]["total_tokens"] <= 20


def test_parse_blocks_human_output(html_path: Path, capsys) -> None:
    code = main(["parse-blocks", str(html_path)])
    captured = capsys.readouterr()
    assert code == 0
    assert "blocks" in captured.out


def test_parse_blocks_missing_file(tmp_path: Path, capsys) -> None:
    code = main(["parse-blocks", str(tmp_path / "nope.html")])
    captured = capsys.readouterr()
    assert code == 2
    assert "file not found" in captured.err


def test_run_recipe_with_fixture(tmp_path: Path, recipe_dict: dict, registry_body: dict, capsys) -> None:
    recipe_path = tmp_path / "recipe.json"
    recipe_path.write_text(json.dumps(recipe_dict), encoding="utf-8")
    account_path = tmp_path / "account.json"
    account_path.write_text(json.dumps({"name": "Sunrise Dental", "state": "TX"}), encoding="utf-8")
    fixture_path = tmp_path / "fixture.json"
    fixture_path.write_text(json.dumps({"text": json.dumps(registry_body)}), encoding="utf-8")

    code = main(
        [
            "run-recipe",
            str(recipe_path),
            "--account",
            str(account_path),
            "--fixture",
            str(fixture_path),
            "--json",
        ]
    )
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert code == 0
    assert payload["status"] == "ok"
    assert payload["fields"]["license"] == "TX-DEN-4471"


def test_run_recipe_reports_no_match(tmp_path: Path, recipe_dict: dict, registry_body: dict, capsys) -> None:
    recipe_path = tmp_path / "recipe.json"
    recipe_path.write_text(json.dumps(recipe_dict), encoding="utf-8")
    account_path = tmp_path / "account.json"
    account_path.write_text(json.dumps({"name": "Absent", "state": "TX"}), encoding="utf-8")
    fixture_path = tmp_path / "fixture.json"
    fixture_path.write_text(json.dumps(registry_body), encoding="utf-8")

    code = main(
        ["run-recipe", str(recipe_path), "--account", str(account_path), "--fixture", str(fixture_path)]
    )
    captured = capsys.readouterr()
    assert code == 1
    assert "no_match" in captured.out


def test_run_recipe_invalid_recipe(tmp_path: Path, capsys) -> None:
    recipe_path = tmp_path / "recipe.json"
    recipe_path.write_text(json.dumps({"id": "x"}), encoding="utf-8")
    account_path = tmp_path / "account.json"
    account_path.write_text("{}", encoding="utf-8")
    code = main(["run-recipe", str(recipe_path), "--account", str(account_path)])
    captured = capsys.readouterr()
    assert code == 2
    assert "invalid recipe" in captured.err

