"""Regression tests for logic bugs found in a review of the repo-level rules."""
import json
from pathlib import Path

from aws_arch_agent.agent.v1 import analyze_v1
from aws_arch_agent.rules import repo_practices as rp

ENDPOINT = {"Type": "AWS::SageMaker::Endpoint", "Properties": {"EndpointConfigName": "c"}}
AGENT = {"Type": "AWS::Bedrock::Agent", "Properties": {"AgentName": "a"}}


def _write(root: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


def _scan_ids(root: Path, resources: dict, files: dict[str, str]) -> set[str]:
    root.mkdir(parents=True, exist_ok=True)
    _write(root, {"stack.template.json": json.dumps({"Resources": resources}), "README.md": "# App\n", **files})
    _r, _c, findings, _w = analyze_v1(root, use_llm=False)
    return {f.id for f in findings}


def test_compiled_js_next_to_ts_counts_once(tmp_path: Path) -> None:
    code = ("new lambda.Function(this, 'F', { reservedConcurrentExecutions: 300 });\n"
            "new ec2.Vpc(this, 'V', { natGateways: 2 });\n")
    _write(tmp_path, {"lib/stack.ts": code, "lib/stack.js": code})
    limits = rp.declared_limits(tmp_path)
    assert limits["lambda_concurrency"] == [("lib/stack.ts", 300)]
    assert limits["elastic_ips"] == [("lib/stack.ts", 2)]


def test_link_local_hosts_are_local() -> None:
    for host in ("169.254.169.254", "169.254.170.2", "[fe80::1]", "[fd00:ec2::254]"):
        assert rp._LOCAL_HOST.search(host), host
    assert not rp._LOCAL_HOST.search("api.example.com")


def test_commands_that_skip_tests_are_not_a_test_gate() -> None:
    for command in ("./gradlew build -x test", "gradle build --exclude-task test",
                    "mvn -DskipTests verify", "./mvnw -Dmaven.test.skip=true verify"):
        assert not rp._TEST_COMMANDS.search(command), command
    for command in ("./gradlew test", "./gradlew build test", "mvn verify", "mvn -B test"):
        assert rp._TEST_COMMANDS.search(command), command


def test_repo_license_file_is_not_a_data_terms_note(tmp_path: Path) -> None:
    assert "REPO-218" in _scan_ids(tmp_path, {"E": ENDPOINT}, {"LICENSE.md": "MIT License\n"})


def test_stack_drift_is_not_model_drift_detection(tmp_path: Path) -> None:
    build = {"buildspec.yml": "phases:\n  build:\n    commands:\n"
                              "      - aws cloudformation detect-stack-drift --stack-name app\n"}
    assert "REPO-246" in _scan_ids(tmp_path, {"E": ENDPOINT}, build)
    assert rp._DRIFT_TOOLS_PATTERN.search("alert on data drift")


def test_literal_model_id_needs_a_version_part() -> None:
    for text in ('open("meta.json")', "load('meta.yaml')", 'url = "amazon.com"'):
        assert not rp._LITERAL_MODEL_ID.search(text), text
    for text in ('"anthropic.claude-3-5-sonnet-20240620-v1:0"', "'us.amazon.nova-pro-v1:0'",
                 '"meta.llama3-8b-instruct-v1:0"'):
        assert rp._LITERAL_MODEL_ID.search(text), text


def test_unquoted_yaml_unused_access_analyzer() -> None:
    assert rp._UNUSED_ACCESS_IN_IAC.search("Properties:\n  Type: ACCOUNT_UNUSED_ACCESS\n")


def test_eventbridge_source_as_yaml_block_list() -> None:
    assert rp._RUNTIME_THREAT_IN_IAC.search("EventPattern:\n  source:\n    - aws.guardduty\n")
    assert rp._GENAI_ACCESS_MONITORING_IN_IAC.search("EventPattern:\n  source:\n    - aws.bedrock\n")


def test_latency_alarm_with_ref_metric_name_does_not_crash() -> None:
    template = {"Resources": {
        "A": {"Type": "AWS::CloudWatch::Alarm", "Properties": {"MetricName": {"Ref": "MetricParam"}}},
        "B": {"Type": "AWS::CloudWatch::Alarm", "Properties": {"MetricName": "TargetResponseTime", "Threshold": 1}},
    }}
    assert rp._cf_latency_threshold("template.json", json.dumps(template)) is True


def test_s3_without_lifecycle_finding_names_the_file(tmp_path: Path) -> None:
    _write(tmp_path, {"main.tf": 'resource "aws_s3_bucket" "b" {\n  bucket = "b"\n}\n'})
    findings = rp.UnneededDataNotDeleted().run(tmp_path)
    assert findings and findings[0].file == "main.tf"


def test_literal_dashboard_body_keeps_its_quotes() -> None:
    body = '{"widgets":[{"type":"alarm","properties":{"alarms":["arn"]}}]}'
    template = {"Resources": {"D": {"Type": "AWS::CloudWatch::Dashboard", "Properties": {"DashboardBody": body}}}}
    bodies = rp._cf_dashboard_bodies("template.json", json.dumps(template))
    assert bodies == [body]
    assert rp._ALARM_WIDGET.search(bodies[0])


def test_public_workloads_with_yaml_date_tag() -> None:
    text = ("Resources:\n"
            "  Pub:\n    Type: AWS::EC2::Subnet\n    Properties:\n      MapPublicIpOnLaunch: true\n"
            "  Odd:\n    Type: AWS::EC2::Subnet\n    Properties: oops\n"
            "  Vm:\n    Type: AWS::EC2::Instance\n    Properties:\n      SubnetId: !Ref Pub\n"
            "      Tags:\n        - Key: Created\n          Value: 2024-01-01\n")
    assert rp._cf_public_workloads("template.yaml", text)


def test_one_line_terraform_tags_map() -> None:
    assert rp._tag_key("dataclassification").search('tags = { DataClassification = "confidential" }')


def test_on_demand_elsewhere_is_not_an_on_demand_stream() -> None:
    assert not rp._ON_DEMAND_STREAM.search('capacity_type = "ON_DEMAND"')
    for text in ('stream_mode = "ON_DEMAND"', "stream_mode='ON_DEMAND'", "StreamMode: ON_DEMAND",
                 "kinesis.StreamMode.ON_DEMAND"):
        assert rp._ON_DEMAND_STREAM.search(text), text


def test_volume_size_is_read_inside_the_volume() -> None:
    tf = ('resource "aws_ebs_volume" "d" {\n  availability_zone = "a"\n  size = 20\n}\n'
          'resource "aws_lambda_function" "f" {\n  ephemeral_storage {\n    size = 10240\n  }\n}\n')
    assert rp._volume_sizes("main.tf", tf) == [20]
    cf = json.dumps({"Resources": {
        "V": {"Type": "AWS::EC2::Volume", "Properties": {"Size": 30, "AvailabilityZone": "a"}},
        "F": {"Type": "AWS::Lambda::Function", "Properties": {"EphemeralStorage": {"Size": 10240}}}}})
    assert rp._volume_sizes("t.json", cf) == [30]
    cdk = ("new ec2.Volume(this, 'V', { availabilityZone: 'a', size: Size.gibibytes(800) });\n"
           "new lambda.Function(this, 'F', { ephemeralStorageSize: Size.gibibytes(10) });\n")
    assert rp._volume_sizes("lib/s.ts", cdk) == [800]
    assert rp._volume_sizes("s.py", "ec2.Volume(self, 'V', availability_zone='a', size=Size.gibibytes(900))\n") == [900]


def _aurora(readers: int) -> str:
    resources = {"Cluster": {"Type": "AWS::RDS::DBCluster", "Properties": {
        "Engine": "aurora-postgresql", "DBClusterIdentifier": "orders"}}}
    for i in range(1 + readers):
        resources[f"Db{i}"] = {"Type": "AWS::RDS::DBInstance", "Properties": {
            "DBClusterIdentifier": {"Ref": "Cluster"}, "DBInstanceClass": "db.r6g.large"}}
    return json.dumps({"Resources": resources})


def test_aurora_cluster_with_one_writer_has_no_readers() -> None:
    assert not any(k == "Aurora cluster with readers" for k, _ in rp._cross_az_sites("t.json", _aurora(0)))
    assert any(k == "Aurora cluster with readers" for k, _ in rp._cross_az_sites("t.json", _aurora(1)))


def test_cdk_member_asset_used_through_this_is_not_unused(tmp_path: Path) -> None:
    ts = ("export class S extends Stack {\n  public readonly lb: elbv2.ApplicationLoadBalancer;\n"
          "  constructor() {\n    this.lb = new elbv2.ApplicationLoadBalancer(this, 'LB', { vpc });\n"
          "    this.lb.addListener('L', { port: 443 });\n  }\n}\n")
    _write(tmp_path / "a", {"lib/stack.ts": ts})
    assert not any(" lb " in f for f in rp.unused_assets(tmp_path / "a"))
    py = ("self.lb = elbv2.ApplicationLoadBalancer(self, 'LB', vpc=vpc)\n"
          "self.lb.add_listener('L', port=443)\n")
    _write(tmp_path / "b", {"app/stack.py": py})
    assert not any(" lb " in f for f in rp.unused_assets(tmp_path / "b"))
    unused = "const lb = new elbv2.ApplicationLoadBalancer(this, 'LB', { vpc });\n"
    _write(tmp_path / "c", {"lib/stack.ts": unused})
    assert any(" lb " in f for f in rp.unused_assets(tmp_path / "c"))


def test_logical_id_equal_to_type_name_is_still_reported(tmp_path: Path) -> None:
    yaml_text = ("Resources:\n  LoadBalancer:\n    Type: AWS::ElasticLoadBalancingV2::LoadBalancer\n"
                 "    Properties:\n      Subnets: [a, b]\n")
    _write(tmp_path, {"template.yaml": yaml_text})
    assert any("LoadBalancer (template.yaml" in f for f in rp.unused_assets(tmp_path))


def test_app_code_product_code_is_not_a_marketplace_product(tmp_path: Path) -> None:
    _write(tmp_path / "a", {"src/models.ts": "export interface Item {\n  productCode: string;\n}\n"})
    assert not rp.marketplace_uses(tmp_path / "a")
    template = {"Resources": {"I": {"Type": "AWS::EC2::Instance", "Properties": {"ProductCodes": ["abc"]}}}}
    _write(tmp_path / "b", {"t.json": json.dumps(template)})
    assert rp.marketplace_uses(tmp_path / "b")


def test_cdk_desired_capacity_sets_the_group_ceiling() -> None:
    assert rp._cdk_group_size("AutoScalingGroup", "{ vpc, instanceType, desiredCapacity: 3 }") == (True, None)
    assert rp._cdk_group_size("AutoScalingGroup", "{ vpc, instanceType }") == (True, 1)
    assert rp._cdk_group_size("AutoScalingGroup", "{ vpc, desiredCapacity: props.n }") == (False, None)
    assert rp._cdk_group_size("AutoScalingGroup", "{ minCapacity: 2, desiredCapacity: 2 }") == (True, 2)


def test_cdk_table_defaults_to_provisioned() -> None:
    assert rp._cdk_provisioned_table("Table", "{ partitionKey: { name: 'id', type: STRING } }")
    assert not rp._cdk_provisioned_table(
        "Table", "{ partitionKey: { name: 'id' }, replicationRegions: ['eu-west-1'] }")
    assert not rp._cdk_provisioned_table(
        "Table", "{ partitionKey: { name: 'id' }, billingMode: BillingMode.PAY_PER_REQUEST }")


def test_feature_flags_is_not_a_temporary_stack() -> None:
    assert not rp._temporary("infra/feature-flags.tf")
    assert not rp._temporary("infra/featureToggles.ts")
    assert rp._temporary("infra/feature-login/main.tf")


def test_dns_ttl_is_not_an_end_date_tag() -> None:
    for text in ('resource "aws_route53_record" "r" {\n  ttl = 300\n}\n', '{"TTL": "300"}', "ttl = \"300\"\n"):
        assert not rp._TTL_TAG.search(text), text
    for text in ('tags = {\n  ttl = "2027-01-31"\n}\n', "- Key: ttl\n  Value: '2027-01-31'\n",
                 "Tags.of(stack).add('ttl', '2027-01-31')"):
        assert rp._TTL_TAG.search(text), text


def _endpoint_repo(service_name: str) -> str:
    return ("Resources:\n"
            "  Fn:\n    Type: AWS::Lambda::Function\n    Properties:\n      VpcConfig:\n"
            "        SubnetIds: [a]\n"
            "  Nat:\n    Type: AWS::EC2::NatGateway\n    Properties:\n      SubnetId: a\n"
            "  Table:\n    Type: AWS::DynamoDB::Table\n    Properties:\n      BillingMode: PAY_PER_REQUEST\n"
            "  Ep:\n    Type: AWS::EC2::VPCEndpoint\n    Properties:\n"
            f"      ServiceName: {service_name}\n      VpcId: v\n")


def test_one_s3_endpoint_does_not_cover_dynamodb(tmp_path: Path) -> None:
    _write(tmp_path / "sub", {"template.yaml": _endpoint_repo("!Sub com.amazonaws.${AWS::Region}.s3")})
    assert any("DynamoDB" in f for f in rp.unavoidable_transfer(tmp_path / "sub"))
    _write(tmp_path / "ref", {"template.yaml": _endpoint_repo("!Ref EndpointService")})
    assert not any("DynamoDB" in f for f in rp.unavoidable_transfer(tmp_path / "ref"))


def test_cdk_dashboard_with_host_metrics_and_iam_actions_has_no_workload_metric(tmp_path: Path) -> None:
    ts = ("import * as cloudwatch from 'aws-cdk-lib/aws-cloudwatch';\n"
          "const d = new cloudwatch.Dashboard(this, 'D');\n"
          "d.addWidgets(new cloudwatch.GraphWidget({ left: [ new cloudwatch.Metric({ namespace: 'AWS/EC2', "
          "metricName: 'CPUUtilization' }) ] }));\n"
          "role.addToPolicy(new iam.PolicyStatement({ actions: ['s3:GetObject', 's3:PutObject'], resources: ['*'] }));\n")
    _write(tmp_path, {"lib/stack.ts": ts})
    files, workload, _host = rp.dashboard_content(tmp_path)
    assert files == ["lib/stack.ts"] and not workload


def test_log_group_retention_does_not_answer_classified_data_lifecycle(tmp_path: Path) -> None:
    bucket = ('resource "aws_s3_bucket" "b" {\n  bucket = "b"\n  tags = {\n'
              '    DataClassification = "confidential"\n  }\n}\n')
    logs = 'resource "aws_cloudwatch_log_group" "l" {\n  name = "l"\n  retention_in_days = 30\n}\n'
    _write(tmp_path / "a", {"main.tf": bucket + logs})
    assert rp.ClassifiedDataWithoutLifecycle().run(tmp_path / "a")
    lifecycle = 'resource "aws_s3_bucket_lifecycle_configuration" "b" {\n  bucket = "b"\n}\n'
    _write(tmp_path / "b", {"main.tf": bucket + logs + lifecycle})
    assert not rp.ClassifiedDataWithoutLifecycle().run(tmp_path / "b")


def test_review_followups_odd_values() -> None:
    cf = json.dumps({"Resources": {"V": {"Type": "AWS::EC2::Volume", "Properties": {"Size": "\u00b2"}}}})
    assert rp._volume_sizes("t.json", cf) == []
    for text in ("{ ttl: 60 * 1000 }", "ttl = 300s\n", "{ ttl: 300 }"):
        assert not rp._TTL_TAG.search(text), text


def test_app_json_product_code_is_not_a_marketplace_product(tmp_path: Path) -> None:
    _write(tmp_path, {"src/products.json": '[{"productCode": "abc"}]'})
    assert not rp.marketplace_uses(tmp_path)


def test_cdk_member_declared_and_assigned_but_never_read_is_unused(tmp_path: Path) -> None:
    ts = ("export class S extends Stack {\n  public readonly lb: elbv2.ApplicationLoadBalancer;\n"
          "  constructor() {\n    this.lb = new elbv2.ApplicationLoadBalancer(this, 'LB', { vpc });\n  }\n}\n")
    _write(tmp_path, {"lib/stack.ts": ts})
    assert any(" lb " in f for f in rp.unused_assets(tmp_path))
