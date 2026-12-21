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
