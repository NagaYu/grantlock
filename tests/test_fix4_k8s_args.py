"""Fix round 4 C (D-071): a literal secret in a container's `args` / `command` is G1.

Before: the Kubernetes parser read env, envFrom, volumes and imagePullSecrets of a container but never its
`args` / `command`, so `args: [serve, --metrics-token=<literal>]` was missed (holdout v3 §8, G1 k8s).
`$(VAR)` in args / command is Kubernetes' own expansion of a container env var: a reference, never a literal.
"""

import grantlock
from grantlock import schemas
from grantlock.parsers.k8s import parse_k8s
from repo_builder import of_class, relock, run_check, write
from secret_guard import assert_no_secret_leak

SECRET = "FAKEk8sArgsToken00000000"
LEAKS = [SECRET]

DEPLOY = """apiVersion: apps/v1
kind: Deployment
metadata:
  name: %s
  namespace: shop
spec:
  template:
    spec:
      containers:
        - name: api
          image: ghcr.io/acme/api:1
          env:
            - name: LOG_LEVEL
              value: info
%s
"""


def _repo(tmp_path, files):
    repo = tmp_path / "r"
    repo.mkdir()
    write(repo, {".github/CODEOWNERS": "* @acme/shop\n", **files})
    relock(repo)
    return repo


def _g1_after(tmp_path, block):
    repo = _repo(tmp_path, {"k8s/api.yaml": DEPLOY % ("shop-api", "")})
    write(repo, {"k8s/api.yaml": DEPLOY % ("shop-api", block)})
    f = run_check(repo)
    assert_no_secret_leak(f, LEAKS)
    return [(g["file"], g["component"]["name"]) for g in of_class(f, "G1")]


def _arg_entries(block):
    entries, _ = parse_k8s("k8s/api.yaml", DEPLOY % ("shop-api", block))
    assert_no_secret_leak(entries, LEAKS)
    return [e for e in entries if any(".args" in ev["locator"] or ".command" in ev["locator"] for ev in e["evidence"])]


def test_args_flag_equals_value_is_g1(tmp_path):
    block = f"          args:\n            - serve\n            - --metrics-token={SECRET}\n"
    assert _g1_after(tmp_path, block) == [("k8s/api.yaml", "shop-api")]


def test_args_flag_then_value_is_g1(tmp_path):
    block = f'          args: ["serve", "--api-key", "{SECRET}"]\n'
    assert _g1_after(tmp_path, block) == [("k8s/api.yaml", "shop-api")]


def test_command_is_read_like_args(tmp_path):
    block = f'          command: ["/app/server", "-auth-token={SECRET}"]\n'
    assert _g1_after(tmp_path, block) == [("k8s/api.yaml", "shop-api")]


def test_kubernetes_env_expansion_is_a_reference_not_a_literal():
    block = """          args:
            - --metrics-token=$(METRICS_TOKEN)
            - --api-key
            - $(API_KEY)
"""
    assert _arg_entries(block) == []


def test_ordinary_arguments_are_not_identities():
    block = """          command: ["/app/server"]
          args:
            - serve
            - --port=8080
            - --config=/etc/api/config.yaml
            - --log-level
            - info
            - --token-file=/var/run/secrets/tokens/api
            - --secret-name=shop-api
            - --leader-elect
            - --db-host=db.shop.svc.cluster.local
            - --password
            - --verbose
            - --client-secret=changeme
"""
    assert _arg_entries(block) == []


def test_args_literal_is_scoped_to_its_workload_not_shared(tmp_path):
    block = f'          args: ["serve", "--metrics-token={SECRET}"]\n'
    repo = _repo(tmp_path, {"k8s/a.yaml": DEPLOY % ("a", ""), "k8s/b.yaml": DEPLOY % ("b", "")})
    write(repo, {"k8s/a.yaml": DEPLOY % ("a", block), "k8s/b.yaml": DEPLOY % ("b", block)})
    f = run_check(repo)
    assert sorted(g["component"]["name"] for g in of_class(f, "G1")) == ["a", "b"]
    assert of_class(f, "G5") == []


def test_args_literal_identity_and_schema(tmp_path):
    (e,) = _arg_entries(f'          args: ["serve", "--metrics-token={SECRET}"]\n')
    assert e["credential"]["name"] == "api.args.metrics-token"
    assert e["credential"]["storage"] == "inline"
    assert e["component"]["kind"] == "k8s_workload"
    repo = _repo(tmp_path, {"k8s/api.yaml": DEPLOY % ("shop-api", f'          args: ["serve", "--metrics-token={SECRET}"]\n')})
    inv = grantlock.scan(repo)
    assert schemas.validation_errors(inv, schemas.DOC_INVENTORY) == []
    assert_no_secret_leak(inv, LEAKS)
