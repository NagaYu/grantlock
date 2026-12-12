"""Fix round 3 A (D-062): one rule, on every surface, for configuration values in credential-named keys.

The v2 false positives (D-048) came from compose treating a passwordless URL in a credential-named key as a
credential reference; D-049 fixed compose only. The MCP parser still did it, and a host name in a
credential-named key was an inline secret (G1) everywhere except compose. These tests pin the shared rule:
passwordless URLs (also partly interpolated ones whose referenced names are not credentials) and host names
are configuration; key-file paths, whole-value references, empty values, password-carrying URLs and
webhook URLs stay what they were.
"""

import json

from grantlock.parsers.compose import parse_compose
from grantlock.parsers.mcp import parse_mcp
from repo_builder import of_class, relock, run_check, write
from secret_guard import assert_no_secret_leak

OWNERS = "* @acme/platform\n"


def _mcp(env_a, env_b=None):
    servers = {"tickets": {"command": "npx", "args": ["-y", "@acme/tickets-mcp"], "env": env_a}}
    if env_b is not None:
        servers["reports"] = {"command": "npx", "args": ["-y", "@acme/reports-mcp"], "env": env_b}
    return json.dumps({"mcpServers": servers}, indent=2) + "\n"


def _ids(text):
    return sorted((e["identity_id"], e["credential"]["storage"]) for e in parse_mcp(".mcp.json", text)[0])


def _repo(tmp_path, files):
    repo = tmp_path / "r"
    repo.mkdir()
    write(repo, dict({".github/CODEOWNERS": OWNERS}, **files))
    relock(repo)
    return repo


CONFIG_ENV = {
    "DATABASE_URL": "postgresql://db.internal:5432/tickets",
    "REDIS_URL": "cache.internal:6379",
    "MONGODB_URI": "mongodb://${MONGO_HOST}:27017/tickets",
}


def test_mcp_passwordless_urls_and_hosts_are_configuration():
    assert _ids(_mcp(CONFIG_ENV)) == []


def test_mcp_shared_configuration_is_clean(tmp_path):
    repo = _repo(tmp_path, {".mcp.json": _mcp(CONFIG_ENV, dict(CONFIG_ENV))})
    assert run_check(repo)["findings"] == []


def test_mcp_credential_carrying_values_are_unchanged():
    env = {
        "LINEAR_API_KEY": "${LINEAR_KEY}",                                      # whole reference -> LINEAR_KEY
        "DATABASE_URL": "postgres://app:${PG_PASSWORD}@db.internal/tickets",    # password reference -> key name
        "GOOGLE_APPLICATION_CREDENTIALS": "/home/dev/.config/gcloud/sa.json",   # key-file path -> reference
        "SENTRY_AUTH_TOKEN": "",                                                # empty -> from the environment
        "TEAMS_WEBHOOK_URL": "https://example.webhook.office.com/hook/abc",     # webhook URL is the credential
    }
    got = _ids(_mcp(env))
    assert got == sorted([
        ("linear:LINEAR_KEY", "env"),
        ("postgres:DATABASE_URL", "env"),
        ("gcp:GOOGLE_APPLICATION_CREDENTIALS", "env"),
        ("sentry:SENTRY_AUTH_TOKEN", "env"),
        ("unknown:TEAMS_WEBHOOK_URL", "env"),
    ])


def test_mcp_url_with_literal_password_is_still_inline(tmp_path):
    pw = "FAKEmcpUrlPw5521"
    repo = _repo(tmp_path, {".mcp.json": _mcp(CONFIG_ENV)})
    leak = dict(CONFIG_ENV, DATABASE_URL=f"postgresql://app:{pw}@db.internal:5432/tickets")
    write(repo, {".mcp.json": _mcp(leak)})
    f = run_check(repo)
    assert [(g["component"]["name"], g["details"]["format"]["class"]) for g in of_class(f, "G1")] == [
        ("tickets", "connection_string_with_password")]
    assert_no_secret_leak(f, [pw])


def test_compose_partly_interpolated_passwordless_url_is_configuration(tmp_path):
    text = """services:
  api:
    image: ghcr.io/acme/api:1
    environment:
      REDIS_URL: redis://${REDIS_HOST:-cache}:6379/0
  worker:
    image: ghcr.io/acme/worker:1
    environment:
      REDIS_URL: redis://${REDIS_HOST:-cache}:6379/0
"""
    assert parse_compose("compose.yaml", text)[0] == []
    assert run_check(_repo(tmp_path, {"compose.yaml": text}))["findings"] == []


def test_compose_interpolated_password_is_still_a_credential():
    text = "services:\n  api:\n    environment:\n      DATABASE_URL: postgres://app:${PG_PASSWORD}@db:5432/app\n"
    assert [e["identity_id"] for e in parse_compose("compose.yaml", text)[0]] == ["postgres:DATABASE_URL"]


GHA = """name: CI
on: [push]
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    env:
      REDIS_URL: cache.internal:6379
      DATABASE_URL: postgres://localhost:5432/test
    steps:
      - uses: actions/checkout@v4
      - run: make test
"""

K8S = """apiVersion: apps/v1
kind: Deployment
metadata:
  name: tickets
  namespace: apps
spec:
  template:
    spec:
      containers:
        - name: app
          image: ghcr.io/acme/tickets:1
          env:
            - name: REDIS_URL
              value: redis.apps.svc.cluster.local:6379
"""


def test_host_names_are_not_inline_secrets_on_other_surfaces(tmp_path):
    repo = _repo(tmp_path, {".github/workflows/ci.yml": GHA, "deploy/tickets.yaml": K8S})
    assert run_check(repo)["findings"] == []


def test_mixed_case_or_unlabelled_values_still_inline():
    # the host rule is deliberately narrow: a mixed-case value or one without a dot/port is still a secret
    text = "services:\n  a:\n    environment:\n      REDIS_PASSWORD: Xk2.pQ9r\n      DB_PASSWORD: hunter2\n"
    got = sorted((e["identity_id"], e["credential"]["storage"]) for e in parse_compose("compose.yaml", text)[0])
    assert got == [("postgres:DB_PASSWORD", "inline"), ("redis:REDIS_PASSWORD", "inline")]
