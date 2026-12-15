"""Tests for tools/sarif-extract.py (per-flow export, schema v1.0)."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


def _load_sarif_extract():
    import sys

    spec = importlib.util.spec_from_file_location(
        "sarif_extract", REPO_ROOT / "tools" / "sarif-extract.py"
    )
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules["sarif_extract"] = module
    spec.loader.exec_module(module)
    return module


sarif_extract = _load_sarif_extract()


def _write_sarif(tmp_path: Path, sarif: dict) -> Path:
    path = tmp_path / "test.sarif"
    path.write_text(json.dumps(sarif), encoding="utf-8")
    return path


def _minimal_run(results: list) -> dict:
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "test", "rules": []}},
                "results": results,
            }
        ],
    }


def _location(uri: str, line: int, col: int = 1, snippet: str = "", message: str = "") -> dict:
    loc: dict = {
        "location": {
            "physicalLocation": {
                "artifactLocation": {"uri": uri},
                "region": {"startLine": line, "startColumn": col, "endLine": line, "endColumn": col + max(len(snippet), 1)},
            }
        }
    }
    if snippet:
        loc["location"]["physicalLocation"]["region"]["snippet"] = {"text": snippet}
    if message:
        loc["location"]["message"] = {"text": message}
    return loc


def _thread_flow(steps: list) -> dict:
    return {"threadFlows": [{"locations": steps}]}


def _result(rule_id: str, message: str, code_flows: list) -> dict:
    return {
        "ruleId": rule_id,
        "level": "warning",
        "message": {"text": message},
        "codeFlows": code_flows,
    }


def test_two_results_same_rule_no_cross_pairing(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.py").write_text("x = 1\n", encoding="utf-8")
    (repo / "b.py").write_text("y = 2\n", encoding="utf-8")

    sarif = _minimal_run(
        [
            _result(
                "python/XSS",
                "Flow A",
                [
                    {
                        "threadFlows": [
                            {
                                "locations": [
                                    _location("a.py", 1, snippet="request.args"),
                                    _location("a.py", 1, snippet="render(a)"),
                                ]
                            }
                        ]
                    }
                ],
            ),
            _result(
                "python/XSS",
                "Flow B",
                [
                    {
                        "threadFlows": [
                            {
                                "locations": [
                                    _location("b.py", 1, snippet="request.form"),
                                    _location("b.py", 1, snippet="render(b)"),
                                ]
                            }
                        ]
                    }
                ],
            ),
        ]
    )
    sarif_path = _write_sarif(tmp_path, sarif)
    rows = sarif_extract.build_corpus_rows(
        str(sarif_path),
        str(repo),
        "snyk",
        "test-scan",
        {"name": "repo", "url": "", "ref": "", "path": str(repo)},
    )
    assert len(rows) == 2
    pairs = {(r["source"]["segment"], r["sink"]["segment"]) for r in rows}
    assert ("request.args", "render(a)") in pairs
    assert ("request.form", "render(b)") in pairs
    assert ("request.args", "render(b)") not in pairs


def test_same_line_flow_is_point_kind(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "t.py").write_text("verify(host)\n", encoding="utf-8")

    sarif = _minimal_run(
        [
            _result(
                "java/TooPermissiveHostnameVerifier",
                "Always returns true",
                [
                    {
                        "threadFlows": [
                            {
                                "locations": [
                                    _location("t.py", 1, snippet="verify("),
                                    _location("t.py", 1, snippet="verify("),
                                    _location("t.py", 1, snippet="verify("),
                                ]
                            }
                        ]
                    }
                ],
            )
        ]
    )
    sarif_path = _write_sarif(tmp_path, sarif)
    rows = sarif_extract.build_corpus_rows(
        str(sarif_path),
        str(repo),
        "snyk",
        "test-scan",
        {"name": "repo", "url": "", "ref": "", "path": str(repo)},
    )
    assert len(rows) == 1
    assert rows[0]["flow_kind"] == "point"
    assert rows[0]["source"]["line"] == rows[0]["sink"]["line"] == 1


def test_opengrep_source_sink_message_hints(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "App.java").write_text("class App {}\n", encoding="utf-8")

    sarif = _minimal_run(
        [
            _result(
                "java.xss.rule",
                "XSS",
                [
                    {
                        "threadFlows": [
                            {
                                "locations": [
                                    _location(
                                        "App.java",
                                        1,
                                        snippet="request.getParameter(",
                                        message="Source: user input",
                                    ),
                                    _location("App.java", 1, snippet="param"),
                                    _location(
                                        "App.java",
                                        1,
                                        snippet="response.getWriter(",
                                        message="Sink: html output",
                                    ),
                                ]
                            }
                        ]
                    }
                ],
            )
        ]
    )
    sarif_path = _write_sarif(tmp_path, sarif)
    rows = sarif_extract.build_corpus_rows(
        str(sarif_path),
        str(repo),
        "opengrep",
        "test-scan",
        {"name": "repo", "url": "", "ref": "", "path": str(repo)},
    )
    assert len(rows) == 1
    chain_roles = [s["role"] for s in rows[0]["flow_chain"]]
    assert chain_roles[0] == "source"
    assert chain_roles[-1] == "sink"
    assert "propagator" in chain_roles


def test_snyk_finding_message_preserved(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "views.py").write_text("pass\n", encoding="utf-8")

    msg = "Unsanitized input from an HTTP parameter flows into render"
    sarif = _minimal_run(
        [
            _result(
                "python/XSS",
                msg,
                [
                    {
                        "threadFlows": [
                            {
                                "locations": [
                                    _location("views.py", 1, snippet="request.GET"),
                                    _location("views.py", 1, snippet="HttpResponse("),
                                ]
                            }
                        ]
                    }
                ],
            )
        ]
    )
    sarif_path = _write_sarif(tmp_path, sarif)
    rows = sarif_extract.build_corpus_rows(
        str(sarif_path),
        str(repo),
        "snyk",
        "test-scan",
        {"name": "repo", "url": "", "ref": "", "path": str(repo)},
    )
    assert len(rows) == 1
    assert rows[0]["finding_message"] == msg
    assert rows[0]["schema_version"] == "1.0"
    assert rows[0]["flow_kind"] == "path"
    assert len(rows[0]["flow_chain"]) == 2


def test_credential_rule_flow_kind(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "cfg.go").write_text("pass\n", encoding="utf-8")

    sarif = _minimal_run(
        [
            _result(
                "go/NoHardcodedCredentials",
                "Hardcoded credential",
                [
                    {
                        "threadFlows": [
                            {
                                "locations": [
                                    _location("cfg.go", 1, snippet="password"),
                                    _location("cfg.go", 2, snippet="Login: user"),
                                ]
                            }
                        ]
                    }
                ],
            )
        ]
    )
    sarif_path = _write_sarif(tmp_path, sarif)
    rows = sarif_extract.build_corpus_rows(
        str(sarif_path),
        str(repo),
        "snyk",
        "test-scan",
        {"name": "repo", "url": "", "ref": "", "path": str(repo)},
    )
    assert len(rows) == 1
    assert rows[0]["flow_kind"] == "credential"


def test_build_regenerate_manifest(tmp_path: Path) -> None:
    snyk_root = tmp_path / "snyk"
    work_root = tmp_path / "work"
    repo_name = "sample"
    (snyk_root / repo_name).mkdir(parents=True)
    (work_root / repo_name).mkdir(parents=True)
    (snyk_root / repo_name / "snyk.sarif").write_text('{"runs":[]}', encoding="utf-8")

    manifest = sarif_extract.build_regenerate_manifest(snyk_root, work_root)
    assert len(manifest["scans"]) == 1
    assert manifest["scans"][0]["repo_meta"]["name"] == repo_name
