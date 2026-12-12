"""Fix round 3 D (D-065): a key file a workload reads from a Secret volume is a long-lived static key (G6).

Before: a credential-file env var (GOOGLE_APPLICATION_CREDENTIALS, *_KEY_FILE ...) holding a path was
configuration, and a Secret volume whose Secret is not in the repository had no provider, so mounting a
service-account key file into a workload produced G7 at most (D-048 (iv)).
"""

from grantlock.parsers.k8s import parse_k8s
from repo_builder import of_class, relock, run_check, write

# the ServiceAccount binding (kubernetes:serviceaccount:...) is filtered out where only the key matters

SA = """apiVersion: v1
kind: ServiceAccount
metadata:
  name: indexer
  namespace: search
  annotations:
    iam.gke.io/gcp-service-account: indexer@acme-search.iam.gserviceaccount.com
"""
DEPLOY = """apiVersion: apps/v1
kind: Deployment
metadata:
  name: indexer
  namespace: search
spec:
  template:
    spec:
      serviceAccountName: indexer
      containers:
        - name: indexer
          image: ghcr.io/acme/indexer:1
          env:
            - name: CONFIG_PATH
              value: /etc/indexer/config.yaml
%s
"""
KEY_ENV = """            - name: GOOGLE_APPLICATION_CREDENTIALS
              value: /etc/gcp/sa.json"""
MOUNT = """          volumeMounts:
            - name: gcp-key
              mountPath: /etc/gcp
              readOnly: true
      volumes:
        - name: gcp-key
          secret:
            secretName: indexer-credentials"""


def _repo(tmp_path, deploy):
    repo = tmp_path / "r"
    repo.mkdir()
    write(repo, {".github/CODEOWNERS": "* @acme/search\n", "k8s/sa.yaml": SA, "k8s/indexer.yaml": deploy})
    relock(repo)
    return repo


def test_federated_workload_without_key_file_is_clean(tmp_path):
    assert run_check(_repo(tmp_path, DEPLOY % ""))["findings"] == []


def test_mounted_key_file_resolves_to_the_secret_key():
    entries, _ = parse_k8s("k8s/indexer.yaml", DEPLOY % (KEY_ENV + "\n" + MOUNT))
    got = [(e["identity_id"], e["credential"]["type"], e["context"]["federation_available"]) for e in entries
           if not e["identity_id"].startswith("kubernetes:serviceaccount:")]
    assert got == [("gcp:k8s-secret:search/indexer-credentials.sa.json", "service_account", True)]


def test_mounting_a_key_file_is_g6(tmp_path):
    repo = _repo(tmp_path, DEPLOY % "")
    write(repo, {"k8s/indexer.yaml": DEPLOY % (KEY_ENV + "\n" + MOUNT)})
    f = run_check(repo)
    assert [(g["file"], g["component"]["name"]) for g in of_class(f, "G6")] == [("k8s/indexer.yaml", "indexer")]


def test_key_file_env_without_a_secret_volume_is_still_g6(tmp_path):
    repo = _repo(tmp_path, DEPLOY % "")
    write(repo, {"k8s/indexer.yaml": DEPLOY % KEY_ENV})
    f = run_check(repo)
    assert [(g["file"], g["component"]["name"], g["identity_id"]) for g in of_class(f, "G6")] == [
        ("k8s/indexer.yaml", "indexer", "gcp:GOOGLE_APPLICATION_CREDENTIALS")]


def test_plain_secret_volume_without_key_file_env_is_unchanged():
    plain = DEPLOY % MOUNT.replace("gcp-key", "certs").replace("/etc/gcp", "/etc/tls").replace("indexer-credentials", "indexer-tls")
    entries, _ = parse_k8s("k8s/indexer.yaml", plain)
    assert [(e["identity_id"], e["context"]["federation_available"]) for e in entries
            if not e["identity_id"].startswith("kubernetes:serviceaccount:")] == [
        ("unknown:k8s-secret:search/indexer-tls", False)]
