"""Fix round 3 B (D-063): a remote MCP server's scope headers (e.g. X-MCP-Toolsets) are its scopes.

Before: only env, --flags and oauth.scopes were read, so widening the toolsets of a remote server through an
HTTP header was invisible (G2 / G3 missed, D-048 (iii)).
"""

import json

from grantlock.parsers.mcp import parse_mcp
from repo_builder import of_class, relock, run_check, write


def _remote(toolsets):
    return json.dumps({"mcpServers": {"code": {
        "type": "http",
        "url": "https://mcp.example.com/mcp/",
        "headers": {"Authorization": "Bearer ${CODE_HOST_PAT}", "X-MCP-Toolsets": toolsets},
    }}}, indent=2) + "\n"


def _repo(tmp_path, text):
    repo = tmp_path / "r"
    repo.mkdir()
    write(repo, {".github/CODEOWNERS": "* @acme/eng\n", ".mcp.json": text})
    relock(repo)
    return repo


def test_header_toolsets_are_scopes():
    entries, _ = parse_mcp(".mcp.json", _remote("repos, issues"))
    assert [(e["identity_id"], e["scopes"], e["scopes_known"], e["scope_source"]) for e in entries] == [
        ("unknown:CODE_HOST_PAT", ["toolset:issues", "toolset:repos"], True, "declared")]


def test_widening_header_toolsets_is_g2(tmp_path):
    repo = _repo(tmp_path, _remote("repos,issues"))
    write(repo, {".mcp.json": _remote("repos,issues,pull_requests")})
    f = run_check(repo)
    assert [(g["component"]["name"], g["file"]) for g in of_class(f, "G2")] == [("code", ".mcp.json")]
    assert of_class(f, "G3") == []


def test_all_toolsets_header_is_g3(tmp_path):
    repo = _repo(tmp_path, _remote("repos,issues"))
    write(repo, {".mcp.json": _remote("all")})
    f = run_check(repo)
    assert [(g["component"]["name"], g["file"]) for g in of_class(f, "G3")] == [("code", ".mcp.json")]


def test_narrowing_and_unchanged_headers_are_clean(tmp_path):
    repo = _repo(tmp_path, _remote("repos,issues"))
    assert run_check(repo)["findings"] == []
    write(repo, {".mcp.json": _remote("repos")})
    assert run_check(repo)["findings"] == []


def test_referenced_header_value_is_not_a_scope_list():
    entries, _ = parse_mcp(".mcp.json", _remote("${TOOLSETS}"))
    assert [(e["scopes"], e["scopes_known"]) for e in entries] == [([], False)]
