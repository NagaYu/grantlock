"""E-1 (D-054): GHA permission key table surfaces@2026-12, and the version (E-2, D-060: 0.2.0; D-076: 0.3.0; D-080: 0.3.1).

BUSINESS-PHASE1-DESIGN §3.2.2 / §3.4 V-1. Only the expansion of `read-all`/`write-all`
uses the per-key levels; an explicit `permissions:` mapping keeps key names as written.
"""

from pathlib import Path
import re

import grantlock
from grantlock import model
from grantlock.parsers.gha import normalize_permissions, parse_workflow

KEYS_2026_12 = [
    "actions", "artifact-metadata", "attestations", "checks", "code-quality", "contents",
    "copilot-requests", "deployments", "discussions", "id-token", "issues", "packages", "pages",
    "pull-requests", "security-events", "statuses", "vulnerability-alerts",
]


# --- the table ---------------------------------------------------------------

def test_table_is_the_17_current_keys_in_alphabetical_order():
    assert model.GHA_SCOPES == KEYS_2026_12
    assert model.GHA_SCOPES == sorted(model.GHA_SCOPES)
    assert len(model.GHA_SCOPES) == 17
    assert "repository-projects" not in model.GHA_SCOPES
    assert "models" not in model.GHA_SCOPES


def test_levels_per_key():
    assert set(model.GHA_SCOPE_LEVELS) == set(model.GHA_SCOPES)
    restricted = {"copilot-requests": ("write",), "id-token": ("write",), "vulnerability-alerts": ("read",)}
    for key in model.GHA_SCOPES:
        assert model.GHA_SCOPE_LEVELS[key] == restricted.get(key, ("read", "write")), key
    assert model.GHA_LEVELS == {"none": 0, "read": 1, "write": 2}


# --- read-all / write-all expansion -------------------------------------------

def test_read_all_is_15_read_keys():
    scopes, src, known = normalize_permissions("read-all")
    assert src == "read-all" and known is True
    assert scopes == [f"{k}:read" for k in KEYS_2026_12 if k not in ("copilot-requests", "id-token")]
    assert len(scopes) == 15
    assert "vulnerability-alerts:read" in scopes
    assert not any(s.startswith(("id-token:", "copilot-requests:")) for s in scopes)


def test_write_all_is_16_write_keys_and_vulnerability_alerts_read():
    scopes, src, known = normalize_permissions("write-all")
    assert src == "write-all" and known is True
    writes = [s for s in scopes if s.endswith(":write")]
    assert len(writes) == 16
    assert [s for s in scopes if not s.endswith(":write")] == ["vulnerability-alerts:read"]
    assert "id-token:write" in scopes and "copilot-requests:write" in scopes
    assert len(scopes) == 17
    assert not any(s.startswith("repository-projects:") for s in scopes)


def test_expansion_is_in_table_order():
    for perms in ("read-all", "write-all"):
        names = [s.split(":", 1)[0] for s in normalize_permissions(perms)[0]]
        assert names == [k for k in model.GHA_SCOPES if k in names]


# --- explicit mappings are unchanged (§3.2.2 item 5, §3.2.3) --------------------

def test_explicit_dict_keeps_names_as_written():
    assert normalize_permissions({"repository-projects": "write"}) == (["repository-projects:write"], "explicit", True)
    assert normalize_permissions({"no-such-key": "read"}) == (["no-such-key:read"], "explicit", True)
    assert normalize_permissions({"copilot-requests": "write", "contents": "read"}) == (
        ["contents:read", "copilot-requests:write"], "explicit", True)


def test_explicit_dict_level_check_is_not_per_key():
    # Not narrowed by E-1 (§3.2.3): a level outside a key's own set is still recorded.
    assert normalize_permissions({"id-token": "read"}) == (["id-token:read"], "explicit", True)
    assert normalize_permissions({"vulnerability-alerts": "write"}) == (["vulnerability-alerts:write"], "explicit", True)
    assert normalize_permissions({"contents": "admin"}) == ([], "explicit", True)


def test_write_all_workflow_entry_and_g3_material_unchanged():
    text = """
on: push
permissions: write-all
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - run: echo hi
"""
    entries, _ = parse_workflow(".github/workflows/w.yml", text)
    tok = [e for e in entries if e["identity_id"] == "github:GITHUB_TOKEN@.github/workflows/w.yml#a"]
    assert len(tok) == 1
    assert tok[0]["scope_source"] == "write-all"
    assert tok[0]["scopes"] == normalize_permissions("write-all")[0]
    assert model.wildcard_reasons(tok[0]["scopes"], tok[0]["scope_source"]) == ["permissions: write-all"]


# --- E-2 (0.2.0), then D-076 (0.3.0) and D-080 (0.3.1) ---------------------------

def test_version_is_0_3_1_everywhere():
    assert grantlock.__version__ == "0.3.1"
    assert model.GENERATOR == {"name": "grantlock", "version": "0.3.1"}
    pyproject = (Path(__file__).resolve().parent.parent / "pyproject.toml").read_text(encoding="utf-8")
    assert re.search(r'^version = "0\.3\.1"$', pyproject, re.M)
