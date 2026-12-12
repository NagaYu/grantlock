"""Fix round 4 D (D-072): a stored OAuth *client secret* is a long-lived static key, wherever it is stored.

Before: `lifespan_for` made every (type=oauth, storage=vault_ref) entry `rotating` (D-008, written for the
delegated-OAuth identity of a remote MCP server whose tokens the client keeps). An AZURE_CLIENT_SECRET read from
a Kubernetes Secret / SealedSecret, a GitHub Actions secret or a compose file secret is vault_ref and classified
oauth, so it became `rotating` and never G6, although federation is available (holdout v3 §8, G6 k8s). The same
name read through an env var (MCP, compose environment) was `env` -> long_lived -> G6, which is why only some
surfaces showed it.
"""

from grantlock import model
from grantlock.parsers.k8s import parse_k8s
from repo_builder import of_class, relock, run_check, write

SEALED = """apiVersion: bitnami.com/v1alpha1
kind: SealedSecret
metadata:
  name: billing-azure-sp
  namespace: billing
spec:
  encryptedData:
    AZURE_CLIENT_SECRET: AgFAKEsealedValueNotARealCiphertext000000
"""
DEPLOY = """apiVersion: apps/v1
kind: Deployment
metadata:
  name: billing-worker
  namespace: billing
spec:
  template:
    spec:
      containers:
        - name: worker
          image: ghcr.io/acme/billing-worker:1
          env:
            - name: LOG_LEVEL
              value: info
%s
"""
ENVFROM = """          envFrom:
            - secretRef:
                name: billing-azure-sp"""
KEYREF = """            - name: AZURE_CLIENT_SECRET
              valueFrom:
                secretKeyRef:
                  name: billing-azure-sp
                  key: client_secret"""


def _repo(tmp_path, files):
    repo = tmp_path / "r"
    repo.mkdir()
    write(repo, {".github/CODEOWNERS": "* @acme/billing\n", **files})
    relock(repo)
    return repo


def test_lifespan_rule():
    assert model.lifespan_for("vault_ref", "oauth", "AZURE_CLIENT_SECRET") == "long_lived"
    assert model.lifespan_for("vault_ref", "oauth", "billing/billing-azure-sp.AZURE_CLIENT_SECRET") == "long_lived"
    assert model.lifespan_for("vault_ref", "oauth", "azure_client_secret") == "long_lived"
    assert model.lifespan_for("vault_ref", "oauth", "clientSecret") == "long_lived"
    # unchanged: delegated OAuth (D-008), refresh tokens and client ids stay rotating; no name -> as before
    assert model.lifespan_for("vault_ref", "oauth", "oauth:mcp.example.com") == "rotating"
    assert model.lifespan_for("vault_ref", "oauth", "GOOGLE_REFRESH_TOKEN") == "rotating"
    assert model.lifespan_for("vault_ref", "oauth", "AZURE_CLIENT_ID") == "rotating"
    assert model.lifespan_for("vault_ref", "oauth") == "rotating"
    assert model.lifespan_for("federated", "oauth", "AZURE_CLIENT_SECRET") == "ephemeral"


def test_sealed_secret_via_envfrom_is_long_lived():
    objs = parse_k8s("k8s/all.yaml", SEALED + "---\n" + DEPLOY % ENVFROM)[0]
    (w,) = [e for e in objs if e["component"]["kind"] == "k8s_workload"]
    assert (w["credential"]["provider"], w["credential"]["type"], w["lifespan"]) == ("azure", "oauth", "long_lived")


def test_sealed_secret_via_envfrom_is_g6(tmp_path):
    repo = _repo(tmp_path, {"k8s/azure-sp.yaml": SEALED, "k8s/worker.yaml": DEPLOY % ""})
    write(repo, {"k8s/worker.yaml": DEPLOY % ENVFROM})
    f = run_check(repo)
    assert [(g["file"], g["component"]["name"]) for g in of_class(f, "G6")] == [("k8s/worker.yaml", "billing-worker")]


def test_secret_key_ref_named_client_secret_is_g6(tmp_path):
    repo = _repo(tmp_path, {"k8s/worker.yaml": DEPLOY % ""})
    write(repo, {"k8s/worker.yaml": DEPLOY % KEYREF})
    f = run_check(repo)
    assert [g["component"]["name"] for g in of_class(f, "G6")] == ["billing-worker"]


GHA = """on: push
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - run: ./deploy.sh
        env:
          AZURE_CLIENT_ID: ${{ secrets.AZURE_CLIENT_ID }}
          AZURE_TENANT_ID: ${{ secrets.AZURE_TENANT_ID }}
%s"""


def test_gha_secret_azure_client_secret_is_g6_and_client_id_is_not(tmp_path):
    repo = _repo(tmp_path, {".github/workflows/deploy.yml": GHA % ""})
    write(repo, {".github/workflows/deploy.yml": GHA % "          AZURE_CLIENT_SECRET: ${{ secrets.AZURE_CLIENT_SECRET }}\n"})
    f = run_check(repo)
    assert [g["identity_id"] for g in of_class(f, "G6")] == ["azure:AZURE_CLIENT_SECRET"]


AZ_LOGIN = """on: push
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: azure/login@v2
        with:
          client-id: ${{ vars.AZURE_CLIENT_ID }}
          tenant-id: ${{ vars.AZURE_TENANT_ID }}
%s"""


def test_gha_azure_login_static_client_secret_input_is_long_lived(tmp_path):
    repo = _repo(tmp_path, {".github/workflows/deploy.yml": AZ_LOGIN % ""})
    write(repo, {".github/workflows/deploy.yml": AZ_LOGIN % "          client-secret: ${{ secrets.SP_PASSWORD_VALUE }}\n"})
    f = run_check(repo)
    assert [g["identity_id"] for g in of_class(f, "G6")] == ["azure:SP_PASSWORD_VALUE"]


def test_mcp_delegated_oauth_stays_rotating():
    from grantlock.parsers.mcp import parse_mcp
    entries, _ = parse_mcp(".mcp.json", '{"mcpServers": {"remote": {"url": "https://mcp.example.com/sse"}}}')
    assert [(e["credential"]["type"], e["lifespan"]) for e in entries] == [("oauth", "rotating")]
