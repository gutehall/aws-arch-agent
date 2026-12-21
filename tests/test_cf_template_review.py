"""Regression tests for logic bugs found in a review of the CloudFormation rules."""
import json
from pathlib import Path

from aws_arch_agent.rules.cf_template import run_cf_rules


def _ids(tmp_path: Path, resources: dict) -> list[str]:
    cdk_out = tmp_path / "cdk.out"
    cdk_out.mkdir()
    (cdk_out / "stack.template.json").write_text(json.dumps({"Resources": resources}), encoding="utf-8")
    return [f.id for f in run_cf_rules(cdk_out)]


def _rds(**props: object) -> dict:
    base = {
        "Engine": "postgres", "EngineVersion": "16", "Port": 5433, "MasterUsername": "appuser",
        "MonitoringInterval": 60, "EnableCloudwatchLogsExports": ["postgresql"],
        "DBInstanceClass": "db.r7g.large",
    }
    return {"Type": "AWS::RDS::DBInstance", "Properties": {**base, **props}}


def test_rds_string_booleans_and_intrinsics(tmp_path: Path) -> None:
    """String "true" and an Fn::If are not reported as off; string "false" is."""
    ids = _ids(tmp_path, {"Db": _rds(
        EnableIAMDatabaseAuthentication="true",
        CopyTagsToSnapshot={"Fn::If": ["C", True, False]},
        AutoMinorVersionUpgrade="false",
    )})
    assert "CF-RDS-008" not in ids
    assert "CF-RDS-010" not in ids
    assert "CF-RDS-009" in ids


def test_rds_unset_settings(tmp_path: Path) -> None:
    """Unset IAM auth and tag copy are reported; unset minor upgrades default to on."""
    ids = _ids(tmp_path, {"Db": _rds()})
    assert "CF-RDS-008" in ids
    assert "CF-RDS-010" in ids
    assert "CF-RDS-009" not in ids


def test_gateway_load_balancer_has_no_access_log_finding(tmp_path: Path) -> None:
    ids = _ids(tmp_path, {"Lb": {
        "Type": "AWS::ElasticLoadBalancingV2::LoadBalancer", "Properties": {"Type": "gateway"}}})
    assert "CF-ALB-001" not in ids


def test_conditional_lb_attribute_is_not_judged(tmp_path: Path) -> None:
    attrs = [{"Fn::If": ["Prod", {"Key": "deletion_protection.enabled", "Value": "true"},
                         {"Ref": "AWS::NoValue"}]}]
    ids = _ids(tmp_path, {"Lb": {
        "Type": "AWS::ElasticLoadBalancingV2::LoadBalancer",
        "Properties": {"LoadBalancerAttributes": attrs}}})
    assert "CF-ALB-005" not in ids


def test_unset_lb_attribute_still_reported(tmp_path: Path) -> None:
    ids = _ids(tmp_path, {"Lb": {
        "Type": "AWS::ElasticLoadBalancingV2::LoadBalancer",
        "Properties": {"LoadBalancerAttributes": [{"Key": "idle_timeout.timeout_seconds", "Value": "60"}]}}})
    assert "CF-ALB-001" in ids
    assert "CF-ALB-005" in ids


def test_named_replication_group_is_checked(tmp_path: Path) -> None:
    ids = _ids(tmp_path, {"Cache": {"Type": "AWS::ElastiCache::ReplicationGroup", "Properties": {
        "ReplicationGroupId": "my-cache", "ReplicationGroupDescription": "x",
        "Engine": "redis", "CacheNodeType": "cache.t3.micro"}}})
    assert "CF-EC-003" in ids


def test_cluster_in_replication_group_is_skipped(tmp_path: Path) -> None:
    ids = _ids(tmp_path, {"Node": {"Type": "AWS::ElastiCache::CacheCluster", "Properties": {
        "ReplicationGroupId": "my-cache", "Engine": "redis", "CacheNodeType": "cache.t3.micro"}}})
    assert not [i for i in ids if i.startswith("CF-EC-")]


def _lambda_reading(db: str) -> dict:
    return {"Type": "AWS::Lambda::Function", "Properties": {
        "Runtime": "python3.12", "Environment": {"Variables": {"H": {"Fn::GetAtt": [db, "Endpoint.Address"]}}}}}


def test_lambda_outside_vpc_public_db_not_reported(tmp_path: Path) -> None:
    ids = _ids(tmp_path, {
        "Db": {"Type": "AWS::RDS::DBInstance", "Properties": {"Engine": "mysql", "PubliclyAccessible": "true"}},
        "Fn": _lambda_reading("Db"),
    })
    assert "CF-LAM-011" not in ids


def test_lambda_outside_vpc_conditional_db_not_reported(tmp_path: Path) -> None:
    ids = _ids(tmp_path, {
        "Db": {"Type": "AWS::RDS::DBInstance", "Properties": {
            "Engine": "mysql", "PubliclyAccessible": {"Fn::If": ["C", True, False]}}},
        "Fn": _lambda_reading("Db"),
    })
    assert "CF-LAM-011" not in ids


def test_lambda_outside_vpc_private_db_reported(tmp_path: Path) -> None:
    ids = _ids(tmp_path, {
        "Db": {"Type": "AWS::RDS::DBInstance", "Properties": {"Engine": "mysql"}},
        "Fn": _lambda_reading("Db"),
    })
    assert "CF-LAM-011" in ids


def _java(runtime: str) -> dict:
    return {"Fn": {"Type": "AWS::Lambda::Function", "Properties": {"Runtime": runtime}}}


def test_snapstart_not_suggested_for_java8(tmp_path: Path) -> None:
    assert "CF-LAM-010" not in _ids(tmp_path, _java("java8.al2"))


def test_snapstart_suggested_for_java21(tmp_path: Path) -> None:
    assert "CF-LAM-010" in _ids(tmp_path, _java("java21"))


def _sg(rule: dict) -> dict:
    return {"Sg": {"Type": "AWS::EC2::SecurityGroup", "Properties": {
        "GroupDescription": "x", "SecurityGroupIngress": [{"CidrIp": "0.0.0.0/0", **rule}]}}}


def test_icmp_open_to_world_is_not_a_sensitive_port(tmp_path: Path) -> None:
    for protocol in ("icmp", "50", 47):
        sub = tmp_path / str(protocol)
        sub.mkdir()
        assert "CF-SG-001" not in _ids(sub, _sg({"IpProtocol": protocol}))


def test_tcp_ssh_open_to_world_still_reported(tmp_path: Path) -> None:
    assert "CF-SG-001" in _ids(tmp_path, _sg({"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22}))


def test_eks_cloudformation_logging_shape(tmp_path: Path) -> None:
    on = {"Type": "AWS::EKS::Cluster", "Properties": {
        "RoleArn": "arn", "ResourcesVpcConfig": {"SubnetIds": ["s"]},
        "Logging": {"ClusterLogging": {"EnabledTypes": [{"Type": "api"}, {"Type": "audit"}]}}}}
    assert "CF-EKS-001" not in _ids(tmp_path, {"C": on})
    off = {"Type": "AWS::EKS::Cluster", "Properties": {"RoleArn": "arn", "ResourcesVpcConfig": {"SubnetIds": ["s"]}}}
    sub = tmp_path / "off"
    sub.mkdir()
    assert "CF-EKS-001" in _ids(sub, {"C": off})


def test_rds_core_settings_accept_string_true(tmp_path: Path) -> None:
    ids = _ids(tmp_path, {"D": {"Type": "AWS::RDS::DBInstance", "Properties": {
        "Engine": "postgres", "DBInstanceClass": "db.t3.micro", "StorageEncrypted": "true",
        "MultiAZ": "true", "DeletionProtection": "true", "BackupRetentionPeriod": 7}}})
    assert not {"CF-RDS-001", "CF-RDS-003", "CF-RDS-005"} & set(ids)


def test_rds_core_settings_unset_still_reported(tmp_path: Path) -> None:
    ids = _ids(tmp_path, {"D": {"Type": "AWS::RDS::DBInstance", "Properties": {
        "Engine": "postgres", "DBInstanceClass": "db.t3.micro", "BackupRetentionPeriod": 7}}})
    assert {"CF-RDS-001", "CF-RDS-003", "CF-RDS-005"} <= set(ids)


def test_conditional_blocks_are_not_judged(tmp_path: Path) -> None:
    cond = {"Fn::If": ["C", {"Status": "Enabled"}, {"Ref": "AWS::NoValue"}]}
    ids = _ids(tmp_path, {
        "B": {"Type": "AWS::S3::Bucket", "Properties": {"VersioningConfiguration": cond, "LoggingConfiguration": cond}},
        "F": {"Type": "AWS::Lambda::Function", "Properties": {
            "Runtime": "python3.12", "DeadLetterConfig": cond, "TracingConfig": cond}},
        "T": {"Type": "AWS::DynamoDB::Table", "Properties": {
            "PointInTimeRecoverySpecification": cond, "SSESpecification": cond}},
        "S": {"Type": "AWS::ApiGateway::Stage", "Properties": {"AccessLogSetting": cond, "TracingEnabled": cond}},
        "Trail": {"Type": "AWS::CloudTrail::Trail", "Properties": {
            "IsLogging": True, "EnableLogFileValidation": "true", "IsMultiRegionTrail": "true"}},
    })
    for rule in ("CF-S3-003", "CF-S3-004", "CF-LAM-001", "CF-LAM-002", "CF-DDB-001", "CF-DDB-002",
                 "CF-APIGW-001", "CF-APIGW-002", "CF-CT-001", "CF-CT-002"):
        assert rule not in ids, rule


def test_unset_blocks_still_reported(tmp_path: Path) -> None:
    ids = _ids(tmp_path, {
        "B": {"Type": "AWS::S3::Bucket", "Properties": {}},
        "F": {"Type": "AWS::Lambda::Function", "Properties": {"Runtime": "python3.12"}},
        "T": {"Type": "AWS::DynamoDB::Table", "Properties": {}},
        "S": {"Type": "AWS::ApiGateway::Stage", "Properties": {}},
    })
    for rule in ("CF-S3-003", "CF-S3-004", "CF-LAM-001", "CF-LAM-002", "CF-DDB-001", "CF-APIGW-001", "CF-APIGW-002"):
        assert rule in ids, rule


def test_ecs_intrinsic_launch_type_does_not_skip_resource(tmp_path: Path) -> None:
    cdk_out = tmp_path / "cdk.out"
    cdk_out.mkdir()
    template = {"Resources": {"S": {"Type": "AWS::ECS::Service", "Properties": {
        "LaunchType": {"Fn::If": ["X", "FARGATE", "EC2"]}}}}}
    (cdk_out / "s.template.json").write_text(json.dumps(template), encoding="utf-8")
    warnings: list[str] = []
    run_cf_rules(cdk_out, warnings=warnings)
    assert not any("skipped resource" in w for w in warnings)


def test_sagemaker_schedule_matched_by_literal_endpoint_name(tmp_path: Path) -> None:
    ids = _ids(tmp_path, {
        "E": {"Type": "AWS::SageMaker::Endpoint", "Properties": {
            "EndpointName": "prod-ep", "EndpointConfigName": {"Fn::GetAtt": ["C", "EndpointConfigName"]}}},
        "S": {"Type": "AWS::SageMaker::MonitoringSchedule", "Properties": {
            "EndpointName": "prod-ep", "MonitoringScheduleConfig": {}}},
    })
    assert "CF-SAGE-006" not in ids


def test_sagemaker_schedule_for_another_endpoint_still_reported(tmp_path: Path) -> None:
    ids = _ids(tmp_path, {
        "E": {"Type": "AWS::SageMaker::Endpoint", "Properties": {
            "EndpointName": "prod-ep", "EndpointConfigName": {"Fn::GetAtt": ["C", "EndpointConfigName"]}}},
        "S": {"Type": "AWS::SageMaker::MonitoringSchedule", "Properties": {
            "EndpointName": "other-ep", "MonitoringScheduleConfig": {}}},
    })
    assert "CF-SAGE-006" in ids


def test_ssm_parameter_with_non_string_ref_does_not_crash(tmp_path: Path) -> None:
    _ids(tmp_path, {"P": {"Type": "AWS::SSM::Parameter", "Properties": {
        "Name": "/app/db_password", "Type": "String", "Value": {"Ref": {"Fn::If": ["C", "A", "B"]}}}}})


def test_sqs_string_true(tmp_path: Path) -> None:
    ids = _ids(tmp_path, {"Q": {"Type": "AWS::SQS::Queue", "Properties": {"SqsManagedSseEnabled": "true"}}})
    assert "CF-SQS-001" not in ids
