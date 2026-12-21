"""The detector's fixes for the Action audit's A-1, A-2, A-6, A-8, A-9 and A-10 (D-078; released as 0.3.1, D-080).

The Action bundles them from 0.3.1 on.
Dummy values only.
"""
import json
import os
import re
from pathlib import Path

import pytest

from grantlock import cli, model, policy
from grantlock.cli import main
from grantlock.evidence import _code_cell
from repo_builder import DEPLOY, base_repo, relock, write

ROLE_FLOAT = ("apiVersion: rbac.authorization.k8s.io/v1\nkind: Role\nmetadata:\n  name: r\n  namespace: default\n"
              "rules: 1.5\n")
SA_EMPTY = "apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: ''\n  namespace: default\n"
DEEP_YAML = "- " * 3000 + "x\n"
DEEP_JSON = '{"mcpServers":' + "[" * 100000 + "]" * 100000 + "}"
GHA_INT_KEY = """name: Lint
on: [pull_request]
permissions:
  1: read
  contents: read
jobs:
  lint:
    runs-on: ubuntu-latest
    steps:
      - run: echo hi
"""
ADMIN_BINDING = """apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: deployer-admin
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: cluster-admin
subjects:
  - kind: ServiceAccount
    name: deployer
    namespace: production
"""
TF_BAD_ESCAPE = 'resource "aws_iam_role" "r" {\n  name = "deploy"\n  managed_policy_arns = ["arn:aws:iam::aws:policy/\\q"]\n}\n'
TF_DEEP_POLICY = ('resource "aws_iam_role" "r" {\n  name = "deploy"\n}\n'
                  'resource "aws_iam_role_policy" "p" {\n  role = aws_iam_role.r.id\n  policy = <<EOT\n'
                  '{"Statement": ' + "[" * 100000 + "]" * 100000 + '}\nEOT\n}\n')


def _check_json(repo, capsys, *extra):
    code = main(["check", "--repo", str(repo), "--format", "json", *extra])
    out, err = capsys.readouterr()
    return code, (json.loads(out) if code in (0, 1) else None), err


# --- A-1 / A-2: inputs the detector could not handle --------------------------------------------------------------

@pytest.mark.parametrize("rel,text", [
    ("tests/k8s/role.yaml", ROLE_FLOAT),
    ("tests/fixtures/.mcp.json", DEEP_JSON),
    ("tests/compose.yaml", DEEP_YAML),
    (".github/workflows/z.yml", DEEP_YAML),
    (".github/workflows/lint.yml", GHA_INT_KEY),
    ("infra/iam.tf", TF_BAD_ESCAPE),
    ("infra/policy.tf", TF_DEEP_POLICY),
    ("tests/k8s/sa.yaml", SA_EMPTY),
])
def test_crash_inputs_give_a_verdict(tmp_path, capsys, rel, text):
    repo = base_repo(tmp_path)
    write(repo, {rel: text})
    code, doc, err = _check_json(repo, capsys)
    assert code in (0, 1), err
    assert "Traceback" not in err


def test_malformed_object_does_not_hide_a_grant_in_the_same_file(tmp_path, capsys):
    repo = base_repo(tmp_path)
    write(repo, {"deploy/rbac.yaml": ROLE_FLOAT + "---\n" + ADMIN_BINDING})
    code, doc, _ = _check_json(repo, capsys)
    assert code == 1
    assert any(f["file"] == "deploy/rbac.yaml" and f["severity"] == "critical" for f in doc["findings"])


def test_empty_names_are_shown_not_dropped(tmp_path, capsys):
    assert model.make_component("k8s_service_account", "", "a.yaml")["name"] == model.EMPTY_NAME
    repo = base_repo(tmp_path)
    write(repo, {"tools/.mcp.json": '{"mcpServers": {"": {"command": "npx", "args": ["x-mcp"], '
                                    '"env": {"X_API_TOKEN": "${X_API_TOKEN}"}}}}\n'})
    assert main(["scan", "--repo", str(repo)]) == 0
    inv = json.loads(capsys.readouterr().out)
    assert any(e["component"]["name"] == model.EMPTY_NAME for e in inv["entries"])


# --- A-1: lock and policy read errors are input errors (2), not crashes ------------------------------------------

@pytest.mark.parametrize("data", [b'{"schema_version": "\xff"}', b"[" * 100000 + b"]" * 100000])
def test_lock_read_errors(tmp_path, capsys, data):
    repo = base_repo(tmp_path)
    (repo / "grantlock.json").write_bytes(data)
    code, _, err = _check_json(repo, capsys)
    assert code == 2
    assert err.startswith("error: ") and "grantlock.json" in err and "Traceback" not in err


def test_policy_too_deep(tmp_path, capsys):
    repo = base_repo(tmp_path)
    (repo / "grantlock.policy.json").write_text("[" * 100000 + "]" * 100000)
    code, _, err = _check_json(repo, capsys)
    assert code == 2 and "Traceback" not in err


def test_previous_lock_label(tmp_path, capsys):
    repo = base_repo(tmp_path)
    prev = tmp_path / "prev.json"
    prev.write_bytes(b"\xff")
    assert main(["evidence", "--repo", str(repo), "--output-dir", str(tmp_path / "ev"),
                 "--previous-lock", str(prev)]) == 2
    assert "previous lock (--previous-lock)" in capsys.readouterr().err


# --- internal errors: exit 3 ---------------------------------------------------------------------------------------

def test_uncaught_exception_exits_3(tmp_path, capsys, monkeypatch):
    repo = base_repo(tmp_path)

    def boom(*a, **k):
        raise KeyError("dummy")
    monkeypatch.setattr(cli, "scan", boom)
    assert main(["scan", "--repo", str(repo)]) == cli.EXIT_INTERNAL == 3
    out, err = capsys.readouterr()
    assert out == "" and "Traceback" in err and err.rstrip().splitlines()[-1].startswith("error: internal error (KeyError)")


def test_own_schema_violation_exits_3(tmp_path, capsys):
    repo = base_repo(tmp_path)
    write(repo, {"k8s/sa.yaml": SA_EMPTY.replace("''", "a" * 600)})   # names over 512 characters: still refused
    assert main(["scan", "--repo", str(repo)]) == 3
    assert "error: internal error: grantlock.inventory schema violation" in capsys.readouterr().err


# --- A-9: links ----------------------------------------------------------------------------------------------------

def test_default_lock_and_policy_must_not_be_links(tmp_path, capsys):
    repo = base_repo(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    (repo / "grantlock.json").rename(outside / "grantlock.json")
    (repo / "grantlock.json").symlink_to(outside / "grantlock.json")
    code, _, err = _check_json(repo, capsys)
    assert code == 2 and "symbolic link" in err
    (repo / "grantlock.json").unlink()
    (repo / "grantlock.json").mkdir()
    code, _, err = _check_json(repo, capsys)
    assert code == 2 and "not a regular file" in err
    (repo / "grantlock.json").rmdir()
    relock(repo)
    (outside / "p.json").write_text('{"schema_version": "1.0", "document": "grantlock.policy"}\n')
    (repo / "grantlock.policy.json").symlink_to(outside / "p.json")
    code, _, err = _check_json(repo, capsys)
    assert code == 2 and "symbolic link" in err


def test_explicit_lock_path_may_be_anywhere(tmp_path, capsys):
    repo = base_repo(tmp_path)
    other = tmp_path / "elsewhere.json"
    (repo / "grantlock.json").rename(other)
    code, doc, _ = _check_json(repo, capsys, "--lockfile", str(other))
    assert code == 0


def test_codeowners_through_a_linked_directory_is_not_read(tmp_path, capsys):
    repo = base_repo(tmp_path)
    write(repo, {".github/CODEOWNERS": None})
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "CODEOWNERS").write_text("* @outside-owner-dummy\n")
    (repo / "docs").symlink_to(outside)
    assert main(["scan", "--repo", str(repo)]) == 0
    out = capsys.readouterr().out
    assert "outside-owner-dummy" not in out
    assert all(e["owner"] is None for e in json.loads(out)["entries"])


# --- A-8: SARIF uri and evidence cells -----------------------------------------------------------------------------

def test_sarif_uri_is_percent_encoded(tmp_path, capsys):
    repo = base_repo(tmp_path)
    name = "deploy/e #1 50%,x:y.yml"
    write(repo, {".github/workflows/deploy.yml": None, ".github/workflows/" + name.split("/")[-1]:
                 DEPLOY.replace("role/gha-deploy", "role/AdministratorAccess")})
    out_file = tmp_path / "g.sarif"
    main(["check", "--repo", str(repo), "--format", "sarif", "--output", str(out_file)])
    sarif = json.loads(out_file.read_text())
    uris = {l["physicalLocation"]["artifactLocation"]["uri"] for r in sarif["runs"][0]["results"]
            for l in r["locations"]}
    assert ".github/workflows/e%20%231%2050%25%2Cx%3Ay.yml" in uris
    assert not any(re.search(r"[ #%,:](?![0-9A-F]{2})", u.replace("%", "")) for u in uris)


def test_evidence_code_cell():
    assert _code_cell("a.yml") == "`a.yml`"
    assert _code_cell("a|b") == "`a\\|b`"
    assert _code_cell("a`b\nc") == "``a`b c``"
    assert _code_cell("`x`") == "`` `x` ``"
    assert _code_cell("[x](https://example.invalid) @octocat <i>") == "`[x](https://example.invalid) @octocat <i>`"


# --- A-10: production patterns that backtrack exponentially are refused -------------------------------------------

@pytest.mark.parametrize("pattern", [r"^(a|aa)+$", r"(a+)+", r"(?:x*y*)*", r"(a)\1", r"([a-z]+)*",
                                     r"[a-z]+(-[a-z]+)*"])
def test_risky_patterns_refused(pattern):
    with pytest.raises(policy.PolicyError, match="is refused"):
        policy.merge_policy({"schema_version": "1.0", "document": "grantlock.policy", "production_patterns": [pattern]})


@pytest.mark.parametrize("pattern", policy.DEFAULT_PRODUCTION_PATTERNS +
                         [r"^prod-", r"(prod|live)", r".*prod.*", r"^[a-z0-9-]+-prd$", r"(?:prod)?live", r"x{1,1}y", r"(a?){2,}"])
def test_ordinary_patterns_accepted(pattern):
    pol = policy.merge_policy({"schema_version": "1.0", "document": "grantlock.policy",
                               "production_patterns": [pattern]})
    assert pol["production_patterns"] == [pattern]


def test_refused_policy_is_an_input_error(tmp_path, capsys):
    repo = base_repo(tmp_path)
    (repo / "grantlock.policy.json").write_text(json.dumps(
        {"schema_version": "1.0", "document": "grantlock.policy", "production_patterns": ["^(a|aa)+$"]}))
    code, _, err = _check_json(repo, capsys)
    assert code == 2 and "is refused" in err
