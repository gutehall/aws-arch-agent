"""V1 reports Terraform findings with the CF-* controls, at the HCL file and line."""
import json
from pathlib import Path

from typer.testing import CliRunner

from aws_arch_agent.agent.v1 import analyze_v1
from aws_arch_agent.cli import app

runner = CliRunner()

MAIN_TF = """\
variable "encrypt" {
  type = bool
}

resource "aws_s3_bucket" "data" {
  bucket = "my-data"
}

resource "aws_db_instance" "db" {
  storage_encrypted   = var.encrypt
  multi_az            = false
  deletion_protection = true
  backup_retention_period = 7
}
"""

NETWORK_TF = """\
resource "aws_vpc" "main" {
  cidr_block = "10.0.0.0/16"
}
"""


def _tf_repo(root: Path) -> Path:
    infra = root / "infra"
    infra.mkdir()
    (infra / "main.tf").write_text(MAIN_TF, encoding="utf-8")
    (infra / "network.tf").write_text(NETWORK_TF, encoding="utf-8")
    (infra / "main.tf").with_name("module.tf").write_text(
        'module "child" {\n  source = "../modules/child"\n}\n', encoding="utf-8"
    )
    child = root / "modules" / "child"
    child.mkdir(parents=True)
    (child / "main.tf").write_text('resource "aws_sqs_queue" "q" {}\n', encoding="utf-8")
    # A script the CDK regex pass would flag (SEC-005 pattern).
    (root / "scripts").mkdir()
    (root / "scripts" / "seed.py").write_text('s3.Bucket(self, "B")\n', encoding="utf-8")
    return infra


def test_terraform_repo_reports_cf_findings_at_hcl_lines(tmp_path: Path) -> None:
    _tf_repo(tmp_path)
    report, ctx, findings, warnings = analyze_v1(tmp_path, use_llm=False)
    assert ctx.source == "terraform"
    assert ctx.notes["terraform_modules"] == ["infra"]
    assert warnings == []
    assert all(f.id.startswith(("CF-", "REPO-")) for f in findings), {f.id for f in findings}
    by_id = {f.id: f for f in findings}
    s3 = by_id["CF-S3-001"]
    assert (s3.file, s3.line) == ("infra/main.tf", 5)
    assert s3.evidence == "aws_s3_bucket.data (aws_s3_bucket)"
    assert (by_id["CF-RDS-003"].file, by_id["CF-RDS-003"].line) == ("infra/main.tf", 9)
    assert "CF-RDS-001" not in by_id  # storage_encrypted = var.encrypt
    # Template-level control points at the resource that triggered it.
    assert (by_id["CF-FL-001"].file, by_id["CF-FL-001"].line) == ("infra/network.tf", 1)
    assert by_id["CF-FL-001"].evidence == "Template has 1 VPC(s) and 0 FlowLog(s) (aws_vpc.main)"
    # The local child module is scanned on its own, not as a root.
    assert ctx.notes["terraform_child_modules"] == ["modules/child"]
    assert "CF-S3-001" in report


def test_include_and_exclude_apply(tmp_path: Path) -> None:
    _tf_repo(tmp_path)
    _r, _c, findings, _w = analyze_v1(tmp_path, use_llm=False, rules_include=["CF-S3-001"])
    assert {f.id for f in findings} == {"CF-S3-001"}
    _r, _c, findings, _w = analyze_v1(tmp_path, use_llm=False, rules_exclude=["CF-S3-001"])
    assert "CF-S3-001" not in {f.id for f in findings}


def test_severity_threshold_applies(tmp_path: Path) -> None:
    _tf_repo(tmp_path)
    _r, _c, findings, _w = analyze_v1(tmp_path, use_llm=False, severity_threshold="high")
    assert findings and all(f.severity == "High" for f in findings)


def test_mixed_repo_runs_cloudformation_and_terraform(tmp_path: Path) -> None:
    _tf_repo(tmp_path)
    (tmp_path / "stack.yaml").write_text(
        'AWSTemplateFormatVersion: "2010-09-09"\nResources:\n  Q:\n    Type: AWS::SQS::Queue\n',
        encoding="utf-8",
    )
    _r, ctx, findings, _w = analyze_v1(tmp_path, use_llm=False)
    assert ctx.source == "mixed"
    files = {f.file for f in findings}
    assert "stack.yaml" in files
    assert "infra/main.tf" in files


def test_explicit_iac_terraform_on_mixed_repo(tmp_path: Path) -> None:
    _tf_repo(tmp_path)
    (tmp_path / "stack.yaml").write_text(
        'AWSTemplateFormatVersion: "2010-09-09"\nResources:\n  Q:\n    Type: AWS::SQS::Queue\n',
        encoding="utf-8",
    )
    _r, ctx, findings, _w = analyze_v1(tmp_path, use_llm=False, iac="terraform")
    assert ctx.source == "terraform"
    assert "stack.yaml" not in {f.file for f in findings}


def test_bad_terraform_file_is_a_warning(tmp_path: Path) -> None:
    (tmp_path / "main.tf").write_text('resource "aws_vpc" "v" {\n', encoding="utf-8")
    (tmp_path / "ok.tf").write_text('resource "aws_s3_bucket" "b" {}\n', encoding="utf-8")
    _r, _c, findings, warnings = analyze_v1(tmp_path, use_llm=False)
    assert any("main.tf" in w for w in warnings)
    assert any(f.id == "CF-S3-001" and f.file == "ok.tf" for f in findings)


def test_cli_sarif_has_hcl_location(tmp_path: Path) -> None:
    _tf_repo(tmp_path)
    out = tmp_path / "r.sarif"
    result = runner.invoke(
        app, ["--repo", str(tmp_path), "--no-llm", "--format", "sarif", "--out", str(out)]
    )
    assert result.exit_code == 0, result.output
    assert "Terraform infra (1/2)" in result.output
    results = json.loads(out.read_text(encoding="utf-8"))["runs"][0]["results"]
    s3 = next(r for r in results if r["ruleId"] == "CF-S3-001")
    loc = s3["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "infra/main.tf"
    assert loc["region"]["startLine"] == 5


def test_launch_template_finding_points_at_one_without_spot(tmp_path: Path) -> None:
    (tmp_path / "lt.tf").write_text(
        """resource "aws_launch_template" "spot" {
  instance_market_options {
    market_type = "spot"
  }
}

resource "aws_launch_template" "ondemand" {
  instance_type = "t3.micro"
}
""",
        encoding="utf-8",
    )
    _r, _c, findings, _w = analyze_v1(tmp_path, use_llm=False)
    sust = next(f for f in findings if f.id == "CF-SUST-003")
    assert (sust.file, sust.line) == ("lt.tf", 7)
    assert sust.evidence.endswith("(aws_launch_template.ondemand)")


def _write_plan(path: Path, resources: list[dict]) -> Path:
    path.write_text(
        json.dumps({"planned_values": {"root_module": {"resources": resources}}}), encoding="utf-8"
    )
    return path


DB_PLAN = [{
    "address": "aws_db_instance.db", "mode": "managed", "type": "aws_db_instance", "name": "db",
    "values": {"storage_encrypted": False},
}]


def test_tf_plan_fills_values_in_its_root_module(tmp_path: Path) -> None:
    infra = _tf_repo(tmp_path)
    plan = _write_plan(tmp_path / "plan.json", DB_PLAN)
    _r, ctx, findings, warnings = analyze_v1(tmp_path, use_llm=False, tf_plan=plan)
    assert warnings == []
    assert ctx.notes["terraform_plan_module"] == "infra"
    rds = next(f for f in findings if f.id == "CF-RDS-001")
    assert (rds.file, rds.line) == ("infra/main.tf", 9)
    assert infra.is_dir()


def test_without_tf_plan_scan_is_unchanged(tmp_path: Path) -> None:
    _tf_repo(tmp_path)
    _r, ctx, findings, warnings = analyze_v1(tmp_path, use_llm=False)
    assert "terraform_plan_module" not in ctx.notes
    assert "CF-RDS-001" not in {f.id for f in findings}
    assert warnings == []


def test_tf_plan_with_several_root_modules_uses_the_plan_dir(tmp_path: Path) -> None:
    infra = _tf_repo(tmp_path)
    other = tmp_path / "other"
    other.mkdir()
    (other / "main.tf").write_text('resource "aws_vpc" "v" {}\n', encoding="utf-8")
    _r, ctx, findings, warnings = analyze_v1(
        tmp_path, use_llm=False, tf_plan=_write_plan(infra / "plan.json", DB_PLAN)
    )
    assert warnings == []
    assert ctx.notes["terraform_plan_module"] == "infra"
    assert "CF-RDS-001" in {f.id for f in findings}
    # A plan outside every root module is not applied.
    _r, ctx, findings, warnings = analyze_v1(
        tmp_path, use_llm=False, tf_plan=_write_plan(tmp_path / "plan.json", DB_PLAN)
    )
    assert any("plan not applied" in w for w in warnings)
    assert "CF-RDS-001" not in {f.id for f in findings}


def test_missing_tf_plan_is_a_warning_and_the_scan_runs(tmp_path: Path) -> None:
    _tf_repo(tmp_path)
    out = tmp_path / "r.json"
    result = runner.invoke(app, [
        "--repo", str(tmp_path), "--no-llm", "--format", "json", "--out", str(out),
        "--tf-plan", str(tmp_path / "missing.json"),
    ])
    assert result.exit_code == 2, result.output
    report = json.loads(out.read_text(encoding="utf-8"))
    assert any("missing.json" in w for w in report["warnings"])
    assert any(f["id"] == "CF-S3-001" for f in report["findings"])


def test_cli_tf_plan(tmp_path: Path) -> None:
    _tf_repo(tmp_path)
    plan = _write_plan(tmp_path / "plan.json", DB_PLAN)
    out = tmp_path / "r.json"
    result = runner.invoke(app, [
        "--repo", str(tmp_path), "--no-llm", "--format", "json", "--out", str(out),
        "--tf-plan", str(plan),
    ])
    assert result.exit_code == 0, result.output
    assert any(f["id"] == "CF-RDS-001" for f in json.loads(out.read_text(encoding="utf-8"))["findings"])


def test_tf_plan_on_non_terraform_source_is_a_warning(tmp_path: Path) -> None:
    (tmp_path / "cdk.json").write_text('{"app": "npx ts-node bin/app.ts"}', encoding="utf-8")
    plan = _write_plan(tmp_path / "plan.json", DB_PLAN)
    _r, ctx, _f, warnings = analyze_v1(tmp_path, use_llm=False, tf_plan=plan)
    assert ctx.source == "cdk"
    assert any("--tf-plan applies only" in w for w in warnings)


def test_child_modules_are_scanned_at_any_depth_and_remote_ones_are_named(tmp_path: Path) -> None:
    (tmp_path / "main.tf").write_text(
        'module "bucket" {\n  source = "./modules/bucket"\n}\n'
        'module "reg" {\n  source = "terraform-aws-modules/vpc/aws"\n}\n'
        'module "many" {\n  source   = "./modules/bucket"\n  for_each = toset(["a"])\n}\n',
        encoding="utf-8",
    )
    outer = tmp_path / "modules" / "bucket"
    inner = outer / "inner"
    inner.mkdir(parents=True)
    (outer / "main.tf").write_text(
        'module "inner" {\n  source = "./inner"\n}\n'
        'resource "aws_s3_bucket" "b" {\n  bucket = "outer"\n}\n',
        encoding="utf-8",
    )
    (inner / "main.tf").write_text('resource "aws_s3_bucket" "deep" {\n  bucket = "inner"\n}\n', encoding="utf-8")
    _r, ctx, findings, warnings = analyze_v1(tmp_path, use_llm=False)
    assert ctx.notes["terraform_modules"] == ["."]
    assert ctx.notes["terraform_child_modules"] == ["modules/bucket", "modules/bucket/inner"]
    assert ctx.notes["terraform_remote_modules_skipped"] == ["terraform-aws-modules/vpc/aws"]
    s3 = {(f.file, f.line) for f in findings if f.id == "CF-S3-001"}
    assert ("modules/bucket/main.tf", 4) in s3
    assert ("modules/bucket/inner/main.tf", 1) in s3
    assert any("module.many uses count or for_each" in w for w in warnings)


def test_tf_plan_expands_count_and_for_each_instances(tmp_path: Path) -> None:
    (tmp_path / "main.tf").write_text(
        'variable "enc" {}\n'
        'resource "aws_db_instance" "counted" {\n  count             = 2\n  storage_encrypted = var.enc\n}\n'
        'resource "aws_db_instance" "keyed" {\n  for_each          = toset(["a", "b"])\n'
        '  storage_encrypted = var.enc\n}\n',
        encoding="utf-8",
    )
    values = lambda enc: {"storage_encrypted": enc}  # noqa: E731
    plan = _write_plan(tmp_path / "plan.json", [
        {"address": "aws_db_instance.counted[0]", "mode": "managed", "index": 0, "values": values(True)},
        {"address": "aws_db_instance.counted[1]", "mode": "managed", "index": 1, "values": values(False)},
        {"address": 'aws_db_instance.keyed["a"]', "mode": "managed", "index": "a", "values": values(False)},
        {"address": 'aws_db_instance.keyed["b"]', "mode": "managed", "index": "b", "values": values(True)},
    ])
    _r, _c, findings, _w = analyze_v1(tmp_path, use_llm=False, tf_plan=plan)
    hits = {f.evidence.split(" ")[0] for f in findings if f.id == "CF-RDS-001"}
    assert hits == {"aws_db_instance.counted[1]", 'aws_db_instance.keyed["a"]'}
    _r, _c, findings, _w = analyze_v1(tmp_path, use_llm=False)
    assert not any(f.id == "CF-RDS-001" for f in findings)


def test_tf_plan_data_source_value_reaches_the_check(tmp_path: Path) -> None:
    (tmp_path / "main.tf").write_text(
        'data "aws_kms_key" "k" {\n  key_id = "alias/x"\n}\n'
        'resource "aws_db_instance" "db" {\n  storage_encrypted = data.aws_kms_key.k.enabled\n}\n',
        encoding="utf-8",
    )
    plan = tmp_path / "plan.json"
    plan.write_text(json.dumps({
        "planned_values": {"root_module": {"resources": [
            {"address": "aws_db_instance.db", "mode": "managed", "values": {"storage_encrypted": False}},
        ]}},
        "prior_state": {"values": {"root_module": {"resources": [
            {"address": "data.aws_kms_key.k", "mode": "data", "values": {"enabled": False}},
        ]}}},
    }), encoding="utf-8")
    _r, _c, findings, _w = analyze_v1(tmp_path, use_llm=False, tf_plan=plan)
    assert any(f.id == "CF-RDS-001" for f in findings)


def _module_repo(tmp_path: Path) -> None:
    """Root calls ./modules/db twice; the child calls ./inner. Encryption comes from var.enc."""
    (tmp_path / "main.tf").write_text(
        'module "a" {\n  source = "./modules/db"\n  enc    = false\n}\n'
        'module "b" {\n  source = "./modules/db"\n  enc    = var.b_enc\n}\n',
        encoding="utf-8",
    )
    db = tmp_path / "modules" / "db"
    (db / "inner").mkdir(parents=True)
    (db / "main.tf").write_text(
        'variable "enc" {}\n'
        'resource "aws_db_instance" "db" {\n  storage_encrypted = var.enc\n}\n'
        'module "inner" {\n  source = "./inner"\n  enc    = var.enc\n}\n',
        encoding="utf-8",
    )
    (db / "inner" / "main.tf").write_text(
        'variable "enc" {}\n'
        'resource "aws_db_instance" "inner" {\n  storage_encrypted = var.enc\n}\n',
        encoding="utf-8",
    )


def _module_plan(path: Path, a_enc: bool, b_enc: bool) -> Path:
    def module(address: str, enc: bool) -> dict:
        db = lambda module, name: {  # noqa: E731
            "address": f"{module}.aws_db_instance.{name}", "mode": "managed",
            "values": {"storage_encrypted": enc},
        }
        inner = f"{address}.module.inner"
        return {"address": address, "resources": [db(address, "db")], "child_modules": [
            {"address": inner, "resources": [db(inner, "inner")]}
        ]}
    path.write_text(json.dumps({"planned_values": {"root_module": {
        "resources": [], "child_modules": [module("module.a", a_enc), module("module.b", b_enc)],
    }}}), encoding="utf-8")
    return path


def _rds(findings: list) -> list[tuple[str, int]]:
    return sorted((f.file, f.line) for f in findings if f.id == "CF-RDS-001")


def test_tf_plan_fills_var_in_nested_child_modules(tmp_path: Path) -> None:
    _module_repo(tmp_path)
    _r, _c, findings, warnings = analyze_v1(tmp_path, use_llm=False)
    assert _rds(findings) == []  # var.enc is unknown from HCL alone
    plan = _module_plan(tmp_path / "plan.json", a_enc=False, b_enc=True)
    _r, ctx, findings, warnings = analyze_v1(tmp_path, use_llm=False, tf_plan=plan)
    assert warnings == []
    assert ctx.notes["terraform_child_modules"] == ["modules/db", "modules/db/inner"]
    # module.a (and module.a.module.inner) is unencrypted; module.b is fine.
    assert _rds(findings) == [("modules/db/inner/main.tf", 2), ("modules/db/main.tf", 2)]


def test_tf_plan_child_called_twice_reports_a_shared_finding_once(tmp_path: Path) -> None:
    _module_repo(tmp_path)
    plan = _module_plan(tmp_path / "plan.json", a_enc=False, b_enc=False)
    _r, _c, findings, _w = analyze_v1(tmp_path, use_llm=False, tf_plan=plan)
    assert _rds(findings) == [("modules/db/inner/main.tf", 2), ("modules/db/main.tf", 2)]
    plan = _module_plan(tmp_path / "plan.json", a_enc=True, b_enc=True)
    _r, _c, findings, _w = analyze_v1(tmp_path, use_llm=False, tf_plan=plan)
    assert _rds(findings) == []


def test_tf_plan_child_modules_on_the_v2_terraform_path(tmp_path: Path) -> None:
    from aws_arch_agent.agent.v2_graph import analyze_v2

    _module_repo(tmp_path)
    plan = _module_plan(tmp_path / "plan.json", a_enc=True, b_enc=False)
    _r, _c, findings, _w = analyze_v2(
        tmp_path, use_llm=False, skip_synth=True, iac="terraform", tf_plan=plan
    )
    assert _rds(findings) == [("modules/db/inner/main.tf", 2), ("modules/db/main.tf", 2)]


def test_tf_plan_expands_looped_module_call(tmp_path: Path) -> None:
    (tmp_path / "main.tf").write_text(
        'module "db" {\n  source = "./db"\n  count  = 2\n  enc    = count.index == 0\n}\n',
        encoding="utf-8",
    )
    (tmp_path / "db").mkdir()
    (tmp_path / "db" / "main.tf").write_text(
        'variable "enc" {}\nresource "aws_db_instance" "db" {\n  storage_encrypted = var.enc\n}\n',
        encoding="utf-8",
    )
    _r, _c, findings, warnings = analyze_v1(tmp_path, use_llm=False)
    assert any("module.db uses count or for_each" in w for w in warnings)
    assert _rds(findings) == []
    plan = tmp_path / "plan.json"
    plan.write_text(json.dumps({"planned_values": {"root_module": {"child_modules": [
        {"address": f"module.db[{i}]", "resources": [{
            "address": f"module.db[{i}].aws_db_instance.db", "mode": "managed",
            "values": {"storage_encrypted": i == 0},
        }]} for i in (0, 1)
    ]}}}), encoding="utf-8")
    _r, _c, findings, warnings = analyze_v1(tmp_path, use_llm=False, tf_plan=plan)
    assert warnings == []
    assert _rds(findings) == [("db/main.tf", 2)]


def test_tf_plan_for_each_buckets_with_split_parts(tmp_path: Path) -> None:
    (tmp_path / "main.tf").write_text(
        'resource "aws_s3_bucket" "b" {\n  for_each = var.names\n  bucket   = each.value\n}\n'
        'resource "aws_s3_bucket_public_access_block" "p" {\n  for_each = aws_s3_bucket.b\n'
        '  bucket                  = each.value.id\n  block_public_acls       = true\n'
        '  block_public_policy     = true\n  ignore_public_acls      = true\n'
        '  restrict_public_buckets = true\n}\n',
        encoding="utf-8",
    )
    res = lambda address, values: {"address": address, "mode": "managed", "values": values}  # noqa: E731
    plan = _write_plan(tmp_path / "plan.json", [
        res('aws_s3_bucket.b["logs"]', {"bucket": "logs"}),
        res('aws_s3_bucket.b["data"]', {"bucket": "data"}),
        res('aws_s3_bucket_public_access_block.p["logs"]', {}),
    ])
    _r, _c, findings, _w = analyze_v1(tmp_path, use_llm=False, tf_plan=plan)
    hits = {f.evidence.split(" ")[0] for f in findings if f.id == "CF-S3-001"}
    assert hits == {'aws_s3_bucket.b["data"]'}


def test_tf_plan_child_module_finding_names_its_calls(tmp_path: Path) -> None:
    _module_repo(tmp_path)
    plan = _module_plan(tmp_path / "plan.json", a_enc=False, b_enc=True)
    _r, _c, findings, _w = analyze_v1(tmp_path, use_llm=False, tf_plan=plan)
    db = next(f for f in findings if f.id == "CF-RDS-001" and f.file == "modules/db/main.tf")
    assert db.recommendation.endswith("Module call with this finding: module.a.")
    plan = _module_plan(tmp_path / "plan.json", a_enc=False, b_enc=False)
    _r, _c, findings, _w = analyze_v1(tmp_path, use_llm=False, tf_plan=plan)
    inner = next(f for f in findings if f.id == "CF-RDS-001" and f.file == "modules/db/inner/main.tf")
    assert inner.recommendation.endswith(
        "Module calls with this finding: module.a.module.inner, module.b.module.inner."
    )


def test_fail_on_exit_1_wins_over_warning_exit_2(tmp_path: Path) -> None:
    _tf_repo(tmp_path)
    result = runner.invoke(app, [
        "--repo", str(tmp_path), "--no-llm", "--format", "json", "--out", str(tmp_path / "r.json"),
        "--tf-plan", str(tmp_path / "missing.json"), "--fail-on", "high",
    ])
    assert result.exit_code == 1, result.output


def test_unresolved_arguments_and_remote_modules_are_reported(tmp_path: Path) -> None:
    (tmp_path / "main.tf").write_text(
        'variable "enable_encryption" {\n  type = bool\n}\n'
        'resource "aws_db_instance" "db" {\n  engine = "postgres"\n'
        '  storage_encrypted = var.enable_encryption\n}\n'
        'module "vpc" {\n  source = "terraform-aws-modules/vpc/aws"\n}\n',
        encoding="utf-8",
    )
    report, ctx, _findings, _warnings = analyze_v1(tmp_path, use_llm=False)
    gaps = ctx.notes["terraform_unresolved"]["."]
    assert gaps["resources"] == 1 and gaps["properties"] >= 1
    assert "depend on var/local and were not checked (.)" in report
    assert "Pass --tf-plan" in report
    assert "1 remote module(s) not read (terraform-aws-modules/vpc/aws)" in report
    assert "CF-ALARM-001" in report
