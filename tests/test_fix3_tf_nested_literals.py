"""Fix round 3 C (D-064): literal secrets inside Terraform object/map expressions are G1.

Before: only attributes whose whole value was a plain string were inspected, so a literal key placed in a
map such as a Lambda's `environment { variables = { ... } }` or an ECS `container_definitions` was missed
(D-048 (ii)).
"""

from grantlock.parsers.terraform import parse_terraform
from repo_builder import of_class, relock, run_check, write
from secret_guard import assert_no_secret_leak

KEY = "sk-proj-FAKEnestedMapKey0000000000000000000000000000"
FN = '''resource "aws_lambda_function" "resizer" {
  function_name = "resizer"
  role          = aws_iam_role.resizer.arn
  handler       = "index.handler"
  runtime       = "nodejs20.x"

  environment {
    variables = {
      BUCKET       = aws_s3_bucket.media.bucket
      WIDTH        = "640"
      DATABASE_URL = "postgres://db.internal:5432/media"
      "LOG_LEVEL"  = "info"
    }
  }
}
'''
TASK = '''resource "aws_ecs_task_definition" "worker" {
  family = "worker"
  container_definitions = jsonencode([{
    name  = "worker"
    image = "ghcr.io/acme/worker:1"
    environment = [
      { name = "MODE", value = "batch" },
      { name = "PAYMENTS_API_KEY", value = "%s" }
    ]
  }])
}
'''


def _repo(tmp_path, files):
    repo = tmp_path / "r"
    repo.mkdir()
    write(repo, dict({".github/CODEOWNERS": "* @acme/infra\n"}, **files))
    relock(repo)
    return repo


def test_configuration_maps_are_clean(tmp_path):
    assert [e for e in parse_terraform("lambda.tf", FN)[0] if e["credential"]["storage"] == "inline"] == []
    assert run_check(_repo(tmp_path, {"infra/lambda.tf": FN}))["findings"] == []


def test_literal_key_in_lambda_environment_map_is_g1(tmp_path):
    repo = _repo(tmp_path, {"infra/lambda.tf": FN})
    leaked = FN.replace('      "LOG_LEVEL"  = "info"\n', f'      "LOG_LEVEL"  = "info"\n      SEARCH_OPENAI_KEY = "{KEY}"\n')
    write(repo, {"infra/lambda.tf": leaked})
    f = run_check(repo)
    g1 = of_class(f, "G1")
    assert [(g["file"], g["component"]["name"], g["details"]["format"]["class"]) for g in g1] == [
        ("infra/lambda.tf", "aws_lambda_function.resizer", "openai_key")]
    assert_no_secret_leak(f, [KEY])


def test_literal_in_list_of_objects_is_g1():
    pw = "FAKEecsTaskKey77"
    entries, _ = parse_terraform("ecs.tf", TASK % pw)
    inline = [(e["component"]["name"], e["credential"]["format"]["class"]) for e in entries if e["credential"]["storage"] == "inline"]
    assert inline == [("aws_ecs_task_definition.worker", "generic_literal")]
    assert_no_secret_leak(entries, [pw])


def test_interpolated_map_values_are_not_literals():
    text = FN.replace('"640"', '"${var.width}"').replace('"info"', '"${local.level}"')
    assert [e for e in parse_terraform("lambda.tf", text)[0] if e["credential"]["storage"] == "inline"] == []


RUN = '''resource "google_cloud_run_v2_service" "api" {
  name     = "api"
  location = "us-central1"
  template {
    containers {
      image = "us-docker.pkg.dev/acme/api:1"
      env {
        name  = "MODE"
        value = "serve"
      }
      env {
        name  = "LEDGER_DB_PASSWORD"
        value = "%s"
      }
    }
  }
}
'''


def test_name_value_block_is_judged_by_its_name():
    pw = "FAKErunEnvPw4410"
    entries, _ = parse_terraform("run.tf", RUN % pw)
    inline = [(e["component"]["name"], e["credential"]["name"]) for e in entries if e["credential"]["storage"] == "inline"]
    assert inline == [("google_cloud_run_v2_service.api",
                       "google_cloud_run_v2_service.api.template.containers.env.LEDGER_DB_PASSWORD")]
    assert_no_secret_leak(entries, [pw])


def test_name_value_block_with_configuration_is_clean():
    entries, _ = parse_terraform("run.tf", RUN % "postgres.internal:5432")
    assert [e for e in entries if e["credential"]["storage"] == "inline"] == []
