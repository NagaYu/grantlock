"""Fix round 4 B (D-070): a literal secret under a credential-named key in a ConfigMap's `data` is G1.

Before: the Kubernetes parser read Secret / SealedSecret only, so an API key placed in a ConfigMap next to
ordinary settings was missed (holdout v3 §8, G1 k8s). A ConfigMap is not a credential store: only a key whose
value is itself a literal secret becomes an identity; ordinary settings, placeholders and references never do,
and workloads that read the ConfigMap are not linked to it (no G5 / G6 through a ConfigMap in this round).
"""

import grantlock
from grantlock import schemas
from grantlock.parsers.k8s import parse_k8s
from repo_builder import of_class, relock, run_check, write
from secret_guard import assert_no_secret_leak

SECRET = "FAKEconfigMapApiKey0000"
AWS = "FAKEawsSecretInConfigMap000000000000000"
LEAKS = [SECRET, AWS]

CM = """apiVersion: v1
kind: ConfigMap
metadata:
  name: shop-payments
  namespace: shop
data:
  PAYMENTS_MODE: live
  LOG_LEVEL: info
%s"""
DEPLOY = """apiVersion: apps/v1
kind: Deployment
metadata:
  name: %s
  namespace: shop
spec:
  template:
    spec:
      containers:
        - name: app
          image: ghcr.io/acme/app:1
          envFrom:
            - configMapRef:
                name: shop-payments
          env:
            - name: PAYMENTS_API_KEY
              valueFrom:
                configMapKeyRef:
                  name: shop-payments
                  key: PAYMENTS_API_KEY
"""
SA = """apiVersion: v1
kind: ServiceAccount
metadata:
  name: shop
  namespace: shop
"""


def _repo(tmp_path, files):
    repo = tmp_path / "r"
    repo.mkdir()
    write(repo, {".github/CODEOWNERS": "* @acme/shop\n", **files})
    relock(repo)
    return repo


def test_literal_key_in_configmap_is_g1_on_the_configmap(tmp_path):
    repo = _repo(tmp_path, {"k8s/payments-config.yaml": CM % ""})
    write(repo, {"k8s/payments-config.yaml": CM % f"  PAYMENTS_API_KEY: {SECRET}\n"})
    f = run_check(repo)
    assert_no_secret_leak(f, LEAKS)
    assert [(g["file"], g["component"]["name"]) for g in of_class(f, "G1")] == [("k8s/payments-config.yaml", "shop-payments")]


def test_ordinary_configmap_settings_are_not_identities():
    data = """  REDIS_URL: redis://cache:6379/0
  DB_HOST: db.shop.svc.cluster.local
  API_KEY_HEADER: X-Api-Key
  SECRET_NAME: shop-payments
  JWT_SECRET: ""
  API_TOKEN: changeme
  DB_PASSWORD_FILE: /etc/shop/db-password
  GOOGLE_APPLICATION_CREDENTIALS: /var/secrets/google/key.json
  SESSION_SECRET: ${SESSION_SECRET}
  TOKEN_TTL_SECONDS: "3600"
  OAUTH_CLIENT_ID: shop-web
  app.properties: |
    server.port=8080
"""
    entries, _ = parse_k8s("k8s/payments-config.yaml", CM % data)
    assert entries == []


def test_configmap_identity_shape_and_schema(tmp_path):
    entries, _ = parse_k8s("k8s/payments-config.yaml", CM % f"  PAYMENTS_API_KEY: {SECRET}\n")
    assert_no_secret_leak(entries, LEAKS)
    (e,) = entries
    assert e["identity_id"] == "unknown:k8s-configmap:shop/shop-payments.PAYMENTS_API_KEY"
    assert e["component"]["kind"] == "k8s_secret"  # declaration kind: holds credential material, is not a consumer
    assert e["component"]["id"].endswith("#ConfigMap/shop/shop-payments")
    assert e["credential"]["storage"] == "inline"
    assert e["credential"]["type"] == "api_key"
    repo = _repo(tmp_path, {"k8s/payments-config.yaml": CM % f"  PAYMENTS_API_KEY: {SECRET}\n"})
    inv = grantlock.scan(repo)
    assert schemas.validation_errors(inv, schemas.DOC_INVENTORY) == []
    assert_no_secret_leak(inv, LEAKS)


def test_workloads_reading_the_configmap_are_not_linked(tmp_path):
    repo = _repo(tmp_path, {"k8s/payments-config.yaml": CM % "", "k8s/a.yaml": DEPLOY % "a", "k8s/b.yaml": DEPLOY % "b"})
    write(repo, {"k8s/payments-config.yaml": CM % f"  PAYMENTS_API_KEY: {SECRET}\n"})
    f = run_check(repo)
    assert sorted({(g["class"], g["component"]["name"]) for g in f["findings"]}) == [
        ("G1", "shop-payments"), ("G7", "shop-payments")]


def test_static_cloud_key_in_configmap_is_g1_not_declaration_g6(tmp_path):
    repo = _repo(tmp_path, {"k8s/payments-config.yaml": CM % "" + "---\n" + SA})
    write(repo, {"k8s/payments-config.yaml": CM % f"  AWS_SECRET_ACCESS_KEY: {AWS}\n" + "---\n" + SA})
    f = run_check(repo)
    assert_no_secret_leak(f, LEAKS)
    assert [g["component"]["name"] for g in of_class(f, "G1")] == ["shop-payments"]
    assert of_class(f, "G6") == []
