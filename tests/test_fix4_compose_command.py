"""Fix round 4 A (D-069): a literal secret on a compose service's `command` / `entrypoint` line is G1.

Before: the compose parser read environment, build.args, env_file and secrets only, so a service started as
`command: [node, worker.js, --webhook-secret, <literal>]` was never inspected (holdout v3 §8, G1 compose).
Compose passes `command` / `entrypoint` to the container as an argv (the string form is split shell-like by
Compose, not run by a shell), so both forms are one argv and are read the same way.
"""

from grantlock import schemas
from grantlock.parsers.compose import parse_compose
from repo_builder import of_class, relock, run_check, write
from secret_guard import assert_no_secret_leak

SECRET = "FAKEcmdWebhookSecret0000000000"
GHP = "ghp_FAKEcomposeCmd000000000000000000000"
LEAKS = [SECRET, GHP]

BASE = """services:
  api:
    image: ghcr.io/acme/api:1
    environment:
      NODE_ENV: production
  worker:
    image: ghcr.io/acme/worker:1
%s"""


def _repo(tmp_path, worker=""):
    repo = tmp_path / "r"
    repo.mkdir()
    write(repo, {".github/CODEOWNERS": "* @acme/platform\n", "compose.yaml": BASE % worker})
    relock(repo)
    return repo


def _g1_after(tmp_path, worker):
    repo = _repo(tmp_path)
    write(repo, {"compose.yaml": BASE % worker})
    f = run_check(repo)
    assert_no_secret_leak(f, LEAKS)
    return [(g["file"], g["component"]["name"]) for g in of_class(f, "G1")]


def _command_entries(worker):
    entries, _ = parse_compose("compose.yaml", BASE % worker)
    assert_no_secret_leak(entries, LEAKS)
    return [e for e in entries if any(".command" in ev["locator"] or ".entrypoint" in ev["locator"] for ev in e["evidence"])]


def test_list_command_flag_then_value_is_g1(tmp_path):
    worker = f"    command:\n      - node\n      - dist/worker.js\n      - --webhook-secret\n      - {SECRET}\n"
    assert _g1_after(tmp_path, worker) == [("compose.yaml", "worker")]


def test_list_command_flag_equals_value_is_g1(tmp_path):
    worker = f'    command: ["node", "dist/worker.js", "--api-key={SECRET}"]\n'
    assert _g1_after(tmp_path, worker) == [("compose.yaml", "worker")]


def test_string_command_is_split_like_compose(tmp_path):
    worker = f"    command: node dist/worker.js --auth-token {SECRET} --port 8080\n"
    assert _g1_after(tmp_path, worker) == [("compose.yaml", "worker")]


def test_entrypoint_is_read_like_command(tmp_path):
    worker = f'    entrypoint: ["/app/worker", "-password", "{SECRET}"]\n'
    assert _g1_after(tmp_path, worker) == [("compose.yaml", "worker")]


def test_known_secret_shape_as_a_positional_argument_is_g1(tmp_path):
    worker = f'    command: ["publish", "{GHP}"]\n'
    assert _g1_after(tmp_path, worker) == [("compose.yaml", "worker")]


def test_ordinary_arguments_are_not_identities():
    worker = """    command:
      - node
      - dist/worker.js
      - --port
      - "8080"
      - --log-level=info
      - --config
      - /etc/worker/config.yaml
      - --token-file
      - /run/secrets/worker_token
      - --password
      - ${DB_PASSWORD}
      - --api-key=$$API_KEY
      - --secret-name
      - prod-worker
      - --redis-url
      - redis://cache:6379/0
      - --token
      - --verbose
      - --client-secret
      - changeme
    entrypoint: /usr/local/bin/tini -- docker-entrypoint.sh
"""
    assert _command_entries(worker) == []


def test_command_literal_is_scoped_to_its_service_not_shared(tmp_path):
    doc = f"""services:
  a:
    image: ghcr.io/acme/a:1
    command: ["run", "--metrics-token", "{SECRET}"]
  b:
    image: ghcr.io/acme/b:1
    command: ["run", "--metrics-token", "{SECRET}"]
"""
    repo = tmp_path / "r"
    repo.mkdir()
    write(repo, {".github/CODEOWNERS": "* @acme/platform\n", "compose.yaml": "services:\n  a:\n    image: x:1\n  b:\n    image: y:1\n"})
    relock(repo)
    write(repo, {"compose.yaml": doc})
    f = run_check(repo)
    assert sorted(g["component"]["name"] for g in of_class(f, "G1")) == ["a", "b"]
    assert of_class(f, "G5") == []


def test_command_literal_identity_is_named_by_service_and_flag():
    entries, _ = parse_compose("compose.yaml", BASE % f'    command: ["run", "--metrics-token", "{SECRET}"]\n')
    (e,) = [x for x in entries if x["credential"]["storage"] == "inline"]
    assert e["credential"]["name"] == "worker.command.metrics-token"
    assert e["component"]["kind"] == "compose_service"
    assert e["identity_id"].endswith(":command.metrics-token")


def test_full_scan_with_command_literal_validates_against_schema(tmp_path):
    import grantlock
    repo = _repo(tmp_path, f'    command: ["run", "--metrics-token", "{SECRET}"]\n')
    inv = grantlock.scan(repo)
    assert schemas.validation_errors(inv, schemas.DOC_INVENTORY) == []
    assert_no_secret_leak(inv, LEAKS)
