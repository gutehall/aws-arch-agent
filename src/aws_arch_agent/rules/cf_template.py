"""CloudFormation template-based rules (S3, RDS, ALB, CloudTrail, KMS, Lambda, DynamoDB, etc.) run after cdk synth."""
from __future__ import annotations
import fnmatch
import ipaddress
import json
import re
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Iterator, List, TypeGuard

from aws_arch_agent.models import Finding, Severity
from aws_arch_agent.progress import report
from aws_arch_agent.rules.secret_names import is_literal_secret, is_secret_name
from aws_arch_agent.rules import (
    account,
    ai_gate,
    eks_versions,
    environments,
    estimates,
    generations,
    iam_policy,
    lambda_runtimes,
    nonprod,
    regions,
    stack_cost,
    tag_policy,
    usage_signals,
)
from aws_arch_agent.rules.repo_practices import (
    _ACCELERATOR_ALARM_METRIC,
    _ACCELERATOR_TYPE,
    _ANOMALY_BAND,
    _DEPENDENCY_NAMESPACE,
    _EDGE_METRIC,
    _EDGE_NAMESPACE,
    _INSTANCE_STORE,
    _RESPONSE_AUTOMATION,
    _TRACE_NAMESPACE,
)
from aws_arch_agent.rules.resource_model import TF_MODULE_CALL, Resource, resources_from_cf_template
from aws_arch_agent.rules.terraform_model import TfVariable
from aws_arch_agent.tools.cdk_synth import list_cf_templates
from aws_arch_agent.tools.cfn_yaml import TEMPLATE_MAX_BYTES, parse_template_with_lines
from aws_arch_agent.tools.files import read_text_capped
from aws_arch_agent.tools.paths import to_repo_relative

# Sensitive ports for security group checks (SSH, RDP, Postgres, MySQL, Mongo)
# Ports CF-SG-001 reports when open to the internet: SSH, RDP, databases (Security Hub
# EC2.13, EC2.14) and the high-risk ports of Security Hub EC2.19.
SENSITIVE_PORTS = {
    20, 21, 22, 23, 25, 110, 135, 143, 445, 1433, 1434, 3000, 3306, 3389, 4333, 5000, 5432,
    5500, 5601, 8080, 8088, 8888, 9200, 9300, 27017,
}

# Static rule dropped when the CF rule already reported that control.
CF_COVERS_STATIC: dict[str, tuple[str, ...]] = {
    "CF-ALARM-001": ("OPS-010",),
    "CF-ALARM-002": ("OPS-011",),
    "CF-ALARM-003": ("OPS-027",),
    "CF-DASH-001": ("OPS-021",),
    "CF-R53-002": ("SEC-032",),
    "CF-R53-003": ("SEC-031",),
    "CF-ACM-001": ("REL-022",),
    "CF-GA-001": ("REL-020",),
    "CF-APPSYNC-001": ("SEC-048",),
    "CF-APPSYNC-003": ("SEC-049",),
    "CF-APPSYNC-004": ("PERF-013",),
    "CF-TRANSFER-002": ("SEC-051",),
    "CF-APPRUNNER-001": ("OPS-018",),
    "CF-SAGE-002": ("SEC-046",),
    "CF-SAGE-004": ("SEC-047",),
    "CF-FSX-001": ("SEC-050",),
    "CF-ATH-001": ("SEC-042",),
    "CF-GLUE-001": ("SEC-043",),
    "CF-GLUE-002": ("OPS-015",),
    "CF-S3-001": ("SEC-005",),
    "CF-S3-002": ("SEC-006",),
    "CF-VPC-001": ("SEC-022",),
    "CF-FL-001": ("OPS-002",),
    "CF-PATCH-001": ("OPS-026",),
    "CF-EC2-001": ("SEC-066",),
    "CF-SNS-001": ("SEC-014",),
    "CF-LAM-003": ("SEC-068",),
    "CF-CF-001": ("SEC-018",),
    "CF-CF-002": ("SEC-019",),
    "CF-CF-003": ("SEC-024",),
    "CF-CF-005": ("OPS-007",),
    "CF-CF-006": ("COST-011",),
    "CF-CF-007": ("SUST-006",),
    # Reports only the managed CachingDisabled policy on a static path. The two never both
    # fire: PERF-006 needs source with no cache policy or TTL, and CachingDisabled is one.
    "CF-CF-013": ("PERF-006",),
    "CF-WAF-001": ("SEC-024",),
    "CF-EFS-001": ("SEC-037",),
    "CF-KIN-001": ("SEC-038",),
    "CF-KIN-002": ("REL-019",),
    "CF-EC-001": ("SEC-025",),
    "CF-EC-002": ("SEC-025",),
    "CF-OS-001": ("SEC-039",),
    "CF-OS-002": ("SEC-039",),
    "CF-OS-003": ("SEC-041",),
    "CF-OS-004": ("SEC-040",),
    "CF-RS-001": ("SEC-059",),
    "CF-DOCDB-001": ("SEC-060",),
    "CF-NEP-001": ("SEC-061",),
    "CF-MSK-001": ("SEC-044",),
    "CF-MSK-002": ("SEC-045",),
    "CF-EBS-002": ("COST-008",),
    "CF-GEN-001": ("SUST-007",),
    "CF-S3-010": ("REL-026",),
    "CF-S3-011": ("OPS-025",),
    "CF-S3-006": ("COST-013",),
    "CF-S3-007": ("COST-007",),
    "CF-DDB-003": ("COST-003",),
    "CF-EIP-001": ("COST-012",),
    "CF-SM-001": ("SEC-015",),
    "CF-COG-001": ("SEC-034",),
    "CF-COG-002": ("SEC-035",),
    "CF-COG-003": ("SEC-036",),
    "CF-ECR-001": ("SEC-028",),
    "CF-ECR-002": ("SEC-029",),
    "CF-ECR-003": ("SEC-030",),
    "CF-ECS-002": ("SEC-020",),
    "CF-ECS-003": ("SEC-058",),
    "CF-ECS-010": ("OPS-008",),
    "CF-ECS-011": ("PERF-007",),
    "CF-IAM-001": ("SEC-001",),
    "CF-IAM-002": ("SEC-001",),
    "CF-IAM-003": ("SEC-002",),
    # Action "*" on Resource "*" is reported once, as admin, so it covers both wildcards.
    "CF-IAM-008": ("SEC-067", "SEC-001", "SEC-002"),
    "CF-IAM-009": ("SEC-069",),
    "CF-IAM-010": ("SEC-070",),
    "CF-IAM-011": ("SEC-071",),
    "CF-SQS-001": ("SEC-013",),
    "CF-SQS-002": ("REL-008",),
    "CF-SQS-003": ("REL-024",),
    "CF-SFN-001": ("REL-015",),
    "CF-SFN-002": ("OPS-012",),
    "CF-EB-001": ("OPS-013",),
    "CF-EB-002": ("REL-029",),
    # Sensitive ports include SSH (SEC-003) and the DB ports (SEC-004). CF-SG-002 is the
    # same rule open on every port, reported instead of CF-SG-001.
    "CF-SG-001": ("SEC-003", "SEC-004"),
    "CF-SG-002": ("SEC-003", "SEC-004"),
    "CF-SG-003": ("SEC-054",),
    "CF-NAT-001": ("REL-012",),
    "CF-VPC-004": ("REL-032",),
    "CF-TGW-002": ("OPS-016",),
    "CF-DDB-001": ("REL-004",),
    "CF-DDB-002": ("SEC-008",),
    # RetentionDays.INFINITE synthesises to a log group with no RetentionInDays.
    "CF-CW-001": ("COST-001",),
    "CF-CW-002": ("SEC-062",),
    "CF-APIGW-001": ("OPS-005",),
    "CF-APIGW-V2-001": ("OPS-005",),
    # OPS-003 looks at API Gateway and Lambda only, which these three checks cover.
    "CF-APIGW-002": ("OPS-003",),
    "CF-CB-003": ("SEC-053",),
    "CF-CB-004": ("OPS-020",),
    "CF-CP-001": ("SEC-052",),
    "CF-CP-002": ("REL-021",),
    "CF-CP-003": ("OPS-017",),
    "CF-APIGW-003": ("SEC-009",),
    "CF-APIGW-V2-003": ("SEC-009",),
    "CF-APIGW-004": ("SEC-010",),
    "CF-APIGW-005": ("REL-006",),
    "CF-APIGW-V2-004": ("REL-006",),
    "CF-APIGW-006": ("REL-028",),
    "CF-APIGW-008": ("PERF-004",),
    "CF-APIGW-V2-002": ("OPS-003",),
    "CF-LAM-002": ("OPS-003",),
    # Reports every function without a DLQ. REL-003 fires only when no function in the source
    # has a DLQ or an onFailure destination, so then every function gets CF-LAM-001: a superset.
    "CF-LAM-001": ("REL-003",),
    "CF-LAM-004": ("SEC-057",),
    "CF-LAM-005": ("SEC-017", "BP-002"),
    "CF-LAM-006": ("REL-027",),
    "CF-LAM-007": ("REL-009",),
    "CF-LAM-009": ("REL-033",),
    "CF-RDS-002": ("REL-002",),
    "CF-RDS-004": ("SEC-064",),
    "CF-RDS-005": ("REL-030",),
    "CF-RDS-006": ("SEC-021",),
    "CF-RDS-007": ("OPS-009",),
    "CF-RDS-014": ("COST-010",),
    "CF-DDB-005": ("REL-005",),
    "CF-EC-003": ("REL-016",),
    "CF-EFS-002": ("REL-017",),
    "CF-EFS-003": ("REL-018",),
    "CF-BAK-001": ("SEC-063",),
    "CF-BAK-002": ("REL-014",),
    "CF-BAK-005": ("REL-013",),
    "CF-S3-003": ("REL-031",),
    "CF-KMS-001": ("SEC-007",),
    "CF-KMS-002": ("SEC-023",),
    "CF-SSM-001": ("SEC-033",),
    # Checks every ELBv2 load balancer, so NLBs too.
    "CF-ALB-001": ("OPS-006",),
    "CF-ALB-002": ("SEC-011",),
    "CF-ALB-003": ("SEC-012",),
    "CF-ALB-007": ("REL-007",),
    # COST-006 is a NAT gateway with no VPC endpoints: CF-COST-002 reports every NAT
    # gateway, and CF-VPC-002/003 the missing S3 and DynamoDB gateway endpoints.
    "CF-COST-002": ("COST-006",),
    "CF-VPC-002": ("COST-006",),
    "CF-VPC-003": ("COST-006",),
    # Once partial; each template check now also reads the case the CDK rule flagged beyond it,
    # or the CDK rule was narrowed to what the template check owns.
    "CF-NACL-001": ("SEC-055",),  # also a VPC with no custom network ACL
    "CF-RDS-003": ("REL-001",),  # also an Aurora cluster with one DB instance
    "CF-ECS-013": ("COST-002",),  # COST-002 flags ECS services with no scaling
    "CF-LAM-010": ("PERF-015",),  # once advice: a Java runtime with SnapStart off
    "CF-LAM-011": ("REL-010",),  # once advice: a function outside the VPC that names a private store
    # PERF-001 matches Lambda, EC2 instances and ECS services: one check each.
    "CF-PERF-001": ("PERF-001",),
    "CF-PERF-005": ("PERF-001",),
    "CF-PERF-006": ("PERF-001",),
    "CF-PERF-002": ("PERF-002",),  # APIs and ALBs; CloudFront, ElastiCache, API cache or DAX
    "CF-PERF-003": ("PERF-008",),  # PERF-008 reads RDS instance types only
    # SUST-001 reads fleets: Auto Scaling groups (ECS on EC2 runs on one), Fargate, launch templates.
    "CF-SUST-001": ("SUST-001",),
    "CF-SUST-002": ("SUST-001",),
    "CF-SUST-003": ("SUST-001",),
}

# Template checks that name a CDK rule's control but cover only part of it, so the CDK
# finding stays. Each value is (CDK rules, why the pair is not in CF_COVERS_STATIC).
CF_PARTLY_COVERS_STATIC: dict[str, tuple[tuple[str, ...], str]] = {
    "CF-CT-001": (("OPS-001",), "checks an existing trail; OPS-001 reports no trail at all"),
    "CF-CT-002": (("OPS-001",), "checks an existing trail; OPS-001 reports no trail at all"),
    "CF-CT-003": (("OPS-001",), "checks an existing trail; OPS-001 reports no trail at all"),
    "CF-GLUE-003": (("OPS-019",), "reports a literal job-bookmark-disable; OPS-019 also covers a "
                    "job with the option unset, which another job's disable would hide"),
        # Not a gap: tag_policy.REPLACED_STATIC_RULES drops BP-001 once the policy ran.
    "CF-TAG-001": (("BP-001",), "replaced through tag_policy.REPLACED_STATIC_RULES"),
}


def _is_large_instance_class(instance_class: Any) -> bool:
    """True if instance class suggests right-sizing review (xlarge, 2xlarge, etc.)."""
    if not instance_class or not isinstance(instance_class, str):
        return False
    s = instance_class.lower()
    return (
        "2xlarge" in s or "4xlarge" in s or "8xlarge" in s
        or "12xlarge" in s or "16xlarge" in s or "24xlarge" in s
        or s.endswith("xlarge")
    )


def _is_intrinsic(value: dict) -> bool:
    """True when every key is Ref or Fn::*, so the value is not a literal map."""
    if not value:
        return False
    return all(isinstance(key, str) and (key == "Ref" or key.startswith("Fn::")) for key in value)


def _redrive_has_dlq(redrive: Any) -> bool | None:
    """True when a dead-letter target is set, False when absent, None when unresolved."""
    if isinstance(redrive, str):
        try:
            parsed = json.loads(redrive)
        except json.JSONDecodeError:
            return None
        return _redrive_has_dlq(parsed)
    if not isinstance(redrive, dict):
        return None
    if "deadLetterTargetArn" in redrive or "DeadLetterTargetArn" in redrive:
        return True
    if _is_intrinsic(redrive):
        return None
    return False


_DISABLED_SSE = frozenset({"NONE", "DISABLED", "UNENCRYPTED"})


def _s3_encryption_disabled(enc: Any) -> bool:
    """True when the template opts out of encryption. Omission is the SSE-S3 default."""
    if not isinstance(enc, dict):
        return False
    configs = enc.get("ServerSideEncryptionConfiguration")
    if isinstance(configs, dict):
        configs = [configs]
    if not isinstance(configs, list):
        return False
    for item in configs:
        if not isinstance(item, dict):
            continue
        default = item.get("ServerSideEncryptionByDefault")
        if not isinstance(default, dict):
            continue
        algorithm = default.get("SSEAlgorithm")
        if isinstance(algorithm, str) and algorithm.strip().upper() in _DISABLED_SSE:
            return True
    return False


def _backup_retention_missing(value: Any) -> bool:
    """Zero days disables backups. An unresolved intrinsic is not treated as zero."""
    if value is None:
        return True
    if isinstance(value, bool):
        return False
    if isinstance(value, (int, float)):
        return value == 0
    if isinstance(value, str):
        return value.strip() == "0"
    return False


def _port_in_sensitive(from_port: Any, to_port: Any) -> bool:
    """True if the port range overlaps any sensitive port."""
    if from_port is None or to_port is None:
        return True
    try:
        f, t = int(from_port), int(to_port)
        return any(f <= p <= t for p in SENSITIVE_PORTS)
    except (TypeError, ValueError):
        return True


def _read_template_with_lines(path: Path) -> tuple[dict, dict[str, int], str | None]:
    """Parse one template with each logical ID's line. A bad file is an error string, not an empty template."""
    if not path.is_file():
        return {}, {}, f"Template file not found: {path}"
    try:
        text = read_text_capped(path, TEMPLATE_MAX_BYTES)
        doc, lines = parse_template_with_lines(path, text)
    except Exception as exc:
        return {}, {}, f"Failed to parse template {path.name}: {exc}"
    doc = doc or {}
    if not isinstance(doc, dict):
        return {}, {}, f"Template {path.name} is not an object"
    return doc, lines, None


def _read_template(path: Path) -> tuple[dict, str | None]:
    """Parse one template. A bad file is an error string, not an empty template."""
    doc, _, error = _read_template_with_lines(path)
    return doc, error


# Canonical types with per-resource checks (the rest only feed template-level counts).
_PER_RESOURCE_TYPES = frozenset({
    "emr_cluster", "emr_security_configuration", "dms_replication_instance", "dms_endpoint",
    "s3_bucket", "db_instance", "rds_cluster", "instance", "lb", "cloudtrail", "kms_key",
    "lambda_function", "dynamodb_table", "security_group", "security_group_ingress_rule",
    "cloudwatch_log_group", "sqs_queue", "api_gateway_stage", "apigatewayv2_stage",
    "autoscaling_group", "ecs_service", "eks_cluster",
    "iam_policy", "iam_role", "iam_user", "iam_group",
    "resource_policy", "ecr_repository", "lambda_permission",
    "sns_topic", "ebs_volume", "efs_file_system", "kinesis_stream",
    "elasticache_replication_group", "launch_template",
    "opensearch_domain", "redshift_cluster", "docdb_cluster", "neptune_cluster", "msk_cluster",
    "cloudfront_distribution", "subnet", "ecs_task_definition",
    "secretsmanager_secret", "cognito_user_pool", "eip", "launch_configuration",
    "elasticache_cluster", "scalable_target",
    "security_group_egress_rule", "network_acl_entry", "network_acl", "transit_gateway",
    "lb_listener", "lb_target_group", "elb", "lambda_url",
    "sfn_state_machine", "events_rule", "events_target", "event_bus", "event_bus_policy",
    "backup_vault", "backup_vault_lock", "backup_plan", "backup_selection",
    "efs_access_point", "efs_backup_policy", "ecs_cluster",
    "autoscaling_policy", "autoscaling_schedule", "autoscaling_attachment",
    "athena_workgroup", "glue_job", "glue_security_configuration", "firehose_delivery_stream",
    "cloudwatch_log_delivery_source",
    "sagemaker_notebook_instance", "sagemaker_endpoint_config", "sagemaker_endpoint", "bedrock_agent",
    "fsx_file_system", "fsx_data_repository_association",
    "appsync_graphql_api", "appsync_api_cache", "transfer_server", "apprunner_service",
    "elastic_beanstalk_environment", "elastic_beanstalk_configuration_template",
    "route53_hosted_zone", "route53_record_set", "route53_record_set_group", "route53_dnssec",
    "route53_key_signing_key", "route53_query_log", "acm_certificate",
    "globalaccelerator_endpoint_group",
    "cloudwatch_alarm", "cloudwatch_composite_alarm", "cloudwatch_dashboard",
    "guardduty_detector", "guardduty_detector_feature", "securityhub_hub", "securityhub_standard",
    "securityhub_configuration_policy", "config_configuration_recorder", "macie_session",
    "budgets_budget", "budgets_action",
})
# Parameter groups only feed CF-RDS-006; they have no checks of their own.


# Properties each per-resource check reads. A finding is dropped when any of them is unresolved.
CHECK_PROPERTIES: dict[str, frozenset[str]] = {
    check_id: frozenset(props) for check_id, props in {
        "CF-S3-001": {"PublicAccessBlockConfiguration"},
        "CF-S3-002": {"BucketEncryption"},
        "CF-S3-003": {"VersioningConfiguration"},
        "CF-S3-004": {"LoggingConfiguration"},
        "CF-S3-005": {"BucketPolicy"},
        "CF-RDS-001": {"StorageEncrypted", "DBClusterIdentifier"},
        "CF-RDS-002": {"BackupRetentionPeriod", "DBClusterIdentifier"},
        "CF-RDS-003": {"MultiAZ", "DBClusterIdentifier"},
        "CF-RDS-005": {"DeletionProtection", "DBClusterIdentifier"},
        "CF-RDS-004": {"PubliclyAccessible"},
        "CF-RDS-006": set(),  # _ssl_enforced reads the group and skips what it cannot read
        "CF-RDS-007": {"MonitoringInterval"},
        "CF-RDS-008": {"EnableIAMDatabaseAuthentication", "Engine", "DBClusterIdentifier"},
        "CF-RDS-009": {"AutoMinorVersionUpgrade"},
        "CF-RDS-010": {"CopyTagsToSnapshot", "DBClusterIdentifier", "Engine"},
        "CF-RDS-011": {"EnableCloudwatchLogsExports", "DBClusterIdentifier", "Engine"},
        "CF-RDS-012": {"Port", "Engine", "DBClusterIdentifier", "SnapshotIdentifier"},
        "CF-RDS-013": {"MasterUsername", "Engine", "DBClusterIdentifier"},
        "CF-RDS-014": {"DBInstanceClass", "DBClusterInstanceClass", "Engine"},
        "CF-PERF-003": {"DBInstanceClass"},
        "CF-PERF-004": {"InstanceType"},
        "CF-EC2-001": {"MetadataOptions", "LaunchTemplate", "LaunchTemplateData"},
        "CF-ALB-001": {"LoadBalancerAttributes"},
        "CF-ALB-002": {"Protocol", "DefaultActions"},
        "CF-ALB-003": {"Protocol", "SslPolicy"},
        "CF-NLB-001": {"Protocol", "Port"},
        "CF-ALB-004": {"LoadBalancerAttributes", "Type"},
        "CF-ALB-005": {"LoadBalancerAttributes"},
        "CF-ALB-006": {"LoadBalancerAttributes", "Type"},
        "CF-ALB-007": {"Protocol", "TargetType", "HealthCheckEnabled", "HealthCheckPath"},
        "CF-CLB-001": {"Listeners"},
        "CF-CLB-002": {"Listeners"},
        "CF-CLB-003": {"AccessLoggingPolicy"},
        "CF-CLB-004": {"CrossZone"},
        "CF-CLB-005": {"ConnectionDrainingPolicy"},
        "CF-CT-001": {"EnableLogFileValidation"},
        "CF-CT-002": {"IsMultiRegionTrail"},
        "CF-CT-003": {"KmsKeyId"},
        "CF-CT-004": {"CloudWatchLogsLogGroupArn"},
        "CF-KMS-001": {"KeyPolicy"},
        "CF-SNS-001": {"KmsMasterKeyId"},
        "CF-EBS-001": {"Encrypted", "SnapshotId", "BlockDeviceMappings"},
        "CF-EFS-001": {"Encrypted"},
        "CF-KIN-001": {"StreamEncryption"},
        "CF-EC-001": {"AtRestEncryptionEnabled", "Engine"},
        "CF-EC-002": {"TransitEncryptionEnabled"},
        "CF-OS-001": {"EncryptionAtRestOptions"},
        "CF-OS-002": {"NodeToNodeEncryptionOptions"},
        "CF-RS-001": {"Encrypted", "SnapshotIdentifier"},
        "CF-DOCDB-001": {"StorageEncrypted", "SnapshotIdentifier"},
        "CF-NEP-001": {"StorageEncrypted", "SnapshotIdentifier", "SourceDBClusterIdentifier"},
        "CF-MSK-001": {"EncryptionInfo"},
        "CF-RP-001": {
            "PolicyDocument", "RepositoryPolicyText", "Policy", "Statement", "Condition",
            "Principal", "SourceArn", "SourceAccount", "PrincipalOrgID", "FunctionUrlAuthType",
        },
        "CF-LAM-001": {"DeadLetterConfig"},
        "CF-LAM-002": {"TracingConfig"},
        "CF-LAM-003": {"Runtime", "PackageType"},
        "CF-LAM-004": {"AuthType"},
        "CF-LAM-005": {"Environment"},
        "CF-LAM-006": {"ReservedConcurrentExecutions"},
        # Template-level: they read Timeout, VpcConfig and references and skip the unknown.
        "CF-LAM-007": set(),
        "CF-LAM-008": set(),
        "CF-CF-001": {"DistributionConfig"},
        "CF-CF-002": {"DistributionConfig"},
        "CF-CF-003": {"DistributionConfig"},
        "CF-CF-004": {"DistributionConfig"},
        # Reads DBClusterIdentifier on instances only; _deletion_finding checks it.
        "CF-DEL-001": set(),
        "CF-SM-001": set(),  # judged on the template's rotation schedules
        "CF-EBS-002": {"VolumeType"},  # Size only feeds the estimate
        "CF-EIP-001": {"InstanceId", "NetworkInterfaceId", "PublicIpv4Pool"},
        "CF-TAG-001": set(),  # tag_policy reads Tags and skips unreadable ones itself
        "CF-GEN-001": set(),  # reads only literal types; an unknown one is absent, not judged
        "CF-PERF-005": set(),  # same: reads only literal types
        "CF-S3-006": {"LifecycleConfiguration"},
        "CF-S3-007": {"LifecycleConfiguration", "IntelligentTieringConfigurations"},
        "CF-DDB-003": {"BillingMode"},
        "CF-COG-001": {"MfaConfiguration"},
        "CF-COG-002": {"Policies"},
        "CF-COG-003": {"UserPoolAddOns", "UserPoolTier"},
        "CF-ECR-001": {"ImageScanningConfiguration"},
        "CF-ECR-002": {"ImageTagMutability"},
        "CF-ECR-003": {"LifecyclePolicy"},
        "CF-ECS-001": {"ContainerDefinitions"},
        "CF-ECS-002": {"ContainerDefinitions", "RuntimePlatform"},
        "CF-ECS-003": {"ContainerDefinitions", "RuntimePlatform"},
        "CF-EC2-002": {"MapPublicIpOnLaunch"},
        "CF-EC2-003": {"NetworkInterfaces"},
        "CF-WAF-001": {"Type", "Scheme"},
        "CF-PERF-001": {"Architectures"},
        "CF-DDB-001": {"PointInTimeRecoverySpecification"},
        "CF-DDB-002": {"SSESpecification"},
        "CF-SG-001": {"SecurityGroupIngress", "CidrIp", "CidrIpv6", "FromPort", "ToPort"},
        "CF-SG-002": {"SecurityGroupIngress", "CidrIp", "CidrIpv6", "FromPort", "ToPort", "IpProtocol"},
        "CF-SG-003": {"SecurityGroupEgress", "CidrIp", "CidrIpv6", "FromPort", "ToPort", "IpProtocol"},
        "CF-NACL-001": {"Entries", "Egress", "RuleAction", "CidrBlock", "Ipv6CidrBlock",
                        "Protocol", "PortRange"},
        "CF-TGW-001": {"AutoAcceptSharedAttachments"},
        # Template-level: they read AZs and references and skip what they cannot read.
        "CF-NAT-001": set(),
        "CF-TGW-002": set(),
        "CF-CW-001": {"RetentionInDays"},
        "CF-CW-002": {"KmsKeyId"},
        # Template-level: _implicit_log_group_findings skips names it cannot read.
        "CF-CW-003": set(),
        "CF-SQS-001": {"SqsManagedSseEnabled", "KmsMasterKeyId"},
        "CF-SQS-002": {"RedrivePolicy"},
        "CF-APIGW-001": {"AccessLogSetting"},
        "CF-APIGW-002": {"TracingEnabled"},
        "CF-APIGW-V2-001": {"AccessLogSettings"},
        "CF-APIGW-V2-002": {"TracingEnabled"},
        # Template-level: _error_handling_findings skips what it cannot read.
        **{c: set() for c in ("CF-SFN-001", "CF-SFN-002", "CF-SFN-003", "CF-EB-001", "CF-EB-002",
                              "CF-SQS-003")},
        # Template-level: _warehouse_findings skips what it cannot read.
        **{c: set() for c in ("CF-RS-002", "CF-RS-003", "CF-RS-004", "CF-RS-005", "CF-RS-006", "CF-RS-007",
                              "CF-RS-008",
                              "CF-DOCDB-002", "CF-DOCDB-003", "CF-DOCDB-004", "CF-NEP-002", "CF-NEP-003",
                              "CF-NEP-004", "CF-NEP-005")},
        # Template-level: _search_streaming_findings skips what it cannot read.
        **{c: set() for c in ("CF-OS-003", "CF-OS-004", "CF-OS-005", "CF-OS-006", "CF-OS-007",
                              "CF-MSK-002", "CF-MSK-003", "CF-KIN-002")},
        # Template-level: _kms_ssm_findings skips what it cannot read.
        **{c: set() for c in ("CF-KMS-002", "CF-KMS-003", "CF-SSM-001", "CF-SSM-002")},
        # Template-level: _data_store_findings skips what it cannot read.
        **{c: set() for c in ("CF-DDB-004", "CF-DDB-005", "CF-EC-003", "CF-EC-004", "CF-EC-005", "CF-EC-006",
                              "CF-EC-007", "CF-EFS-002", "CF-EFS-003", "CF-EFS-004", "CF-EFS-005")},
        # Template-level: _container_findings skips what it cannot read.
        **{c: set() for c in ("CF-ECS-004", "CF-ECS-005", "CF-ECS-006", "CF-ECS-007", "CF-ECS-008",
                              "CF-ECS-009", "CF-ECS-010", "CF-ECS-011", "CF-ECS-012", "CF-PERF-006", "CF-EKS-004")},
        # Template-level: _autoscaling_findings skips what it cannot read.
        **{c: set() for c in ("CF-ASG-001", "CF-ASG-002", "CF-ASG-003", "CF-ASG-004", "CF-ASG-005",
                              "CF-ASG-006")},
        # Template-level: _emr_dms_findings skips what it cannot read.
        **{c: set() for c in ("CF-EMR-001", "CF-EMR-002", "CF-EMR-003", "CF-DMS-001", "CF-DMS-002",
                              "CF-DMS-003", "CF-DMS-004")},
        # Template-level: _cloudfront_settings_findings skips what it cannot read.
        **{c: set() for c in ("CF-CF-005", "CF-CF-006", "CF-CF-007", "CF-CF-008", "CF-CF-009", "CF-CF-010",
                              "CF-CF-011", "CF-CF-012", "CF-CF-013")},
        # Template-level: _s3_settings_findings skips what it cannot read.
        **{c: set() for c in ("CF-S3-008", "CF-S3-009", "CF-S3-010", "CF-S3-011", "CF-S3-012")},
        # Template-level: _analytics_findings skips what it cannot read.
        **{c: set() for c in ("CF-ATH-001", "CF-ATH-002", "CF-GLUE-001", "CF-GLUE-002", "CF-GLUE-003",
                              "CF-FH-001")},
        # Template-level: _sagemaker_fsx_findings skips what it cannot read.
        **{c: set() for c in ("CF-SAGE-001", "CF-SAGE-002", "CF-SAGE-003", "CF-SAGE-004", "CF-SAGE-005",
                              "CF-FSX-001", "CF-FSX-002", "CF-FSX-003")},
        # Template-level: _ai_findings skips what it cannot read.
        **{c: set() for c in ("CF-BEDROCK-001", "CF-BEDROCK-003", "CF-BEDROCK-004", "CF-BEDROCK-005",
                              "CF-BEDROCK-006", "CF-BEDROCK-007", "CF-BEDROCK-008", "CF-BEDROCK-009",
                              "CF-BEDROCK-010", "CF-BEDROCK-011", "CF-BEDROCK-012",
                              "CF-BEDROCK-013", "CF-BEDROCK-014", "CF-BEDROCK-015", "CF-BEDROCK-016",
                              "CF-BEDROCK-017", "CF-BEDROCK-018", "CF-BEDROCK-019",
                              "CF-BEDROCK-020", "CF-BEDROCK-021", "CF-SAGE-016",
                              "CF-AGENTCORE-001", "CF-AGENTCORE-002", "CF-AGENTCORE-003", "CF-SAGE-006",
                              "CF-SAGE-007", "CF-SAGE-008", "CF-SAGE-009", "CF-SAGE-010", "CF-SAGE-011",
                              "CF-SAGE-012", "CF-SAGE-013", "CF-SAGE-014", "CF-SAGE-015")},
        # Template-level: _app_services_findings skips what it cannot read.
        **{c: set() for c in ("CF-APPSYNC-001", "CF-APPSYNC-002", "CF-APPSYNC-003", "CF-APPSYNC-004",
                              "CF-TRANSFER-001", "CF-TRANSFER-002", "CF-TRANSFER-003", "CF-APPRUNNER-001",
                              "CF-BEANSTALK-001", "CF-BEANSTALK-002", "CF-BEANSTALK-003")},
        # Template-level: _dns_certificate_findings skips what it cannot read.
        **{c: set() for c in ("CF-R53-001", "CF-R53-002", "CF-R53-003", "CF-ACM-001", "CF-ACM-002",
                              "CF-ACM-003", "CF-GA-001")},
        # Template-level: _monitoring_findings skips what it cannot read.
        **{c: set() for c in ("CF-ALARM-001", "CF-ALARM-002", "CF-ALARM-003", "CF-DASH-001",
                              "CF-CT-005")},
        # Template-level: _account_baseline_findings skips what it cannot read.
        **{c: set() for c in ("CF-GD-001", "CF-SH-001", "CF-CFG-001", "CF-MACIE-001", "CF-BUDGET-001")},
        # Template-level: _practice_findings skips what it cannot read.
        **{c: set() for c in ("CF-SYN-001", "CF-LOGS-001", "CF-CE-001", "CF-EBS-003", "CF-RDS-015",
                              "CF-S3-013")},
        # Template-level: _cdk_parity_findings skips what it cannot read.
        "CF-ECS-013": set(),
        # Template-level: _lambda_property_findings skips what it cannot read.
        "CF-LAM-010": set(), "CF-LAM-011": set(),
        # Template-level: _backup_findings skips what it cannot read.
        **{c: set() for c in ("CF-BAK-001", "CF-BAK-002", "CF-BAK-003", "CF-BAK-004", "CF-BAK-005",
                              "CF-BAK-006")},
        # Template-level: _retention_findings skips what it cannot read.
        **{c: set() for c in ("CF-MDB-001", "CF-EB-003")},
        # Template-level: _ci_cd_findings skips what it cannot read.
        **{c: set() for c in ("CF-CB-001", "CF-CB-002", "CF-CB-003", "CF-CB-004", "CF-CB-005",
                              "CF-CP-001", "CF-CP-002", "CF-CP-003")},
        # Template-level: _api_gateway_findings skips what it cannot read.
        **{c: set() for c in ("CF-APIGW-003", "CF-APIGW-004", "CF-APIGW-005", "CF-APIGW-006",
                              "CF-APIGW-007", "CF-APIGW-008", "CF-APIGW-009", "CF-APIGW-V2-003",
                              "CF-APIGW-V2-004")},
        "CF-SUST-001": {"MixedInstancesPolicy"},
        "CF-SUST-002": {"CapacityProviderStrategy", "LaunchType"},
        "CF-EKS-001": {"Logging"},
        "CF-IAM-001": {"PolicyDocument", "Policies"},
        "CF-IAM-002": {"PolicyDocument", "Policies"},
        "CF-IAM-003": {"PolicyDocument", "Policies"},
        # Known admin access stays admin whatever else is unknown, so nothing drops it.
        "CF-IAM-008": set(),
        # Template-level: _identity_findings skips what it cannot read.
        **{c: set() for c in ("CF-IAM-009", "CF-IAM-010", "CF-IAM-011")},
        "CF-IAM-004": {"AssumeRolePolicyDocument"},
        "CF-IAM-005": {"AssumeRolePolicyDocument"},
        "CF-IAM-006": {"AssumeRolePolicyDocument"},
        "CF-IAM-007": {"AssumeRolePolicyDocument"},
        "CF-EKS-002": {"ResourcesVpcConfig"},
        "CF-EKS-003": {"EncryptionConfig"},
    }.items()
}


# Themes of each template check. Every check the module can emit is listed;
# tests/test_themes.py fails when one is missing.
_F, _SB, _ID, _DP, _NET, _RES, _OBS, _SUS = (
    "finops", "security-baseline", "identity", "data-protection",
    "network-exposure", "resilience", "observability", "sustainability",
)
CF_THEMES: dict[str, tuple[str, ...]] = {
    "CF-GD-001": (_SB,), "CF-SH-001": (_SB,), "CF-CFG-001": (_OBS, _SB), "CF-MACIE-001": (_DP, _SB),
    "CF-BUDGET-001": (_F,),
    "CF-SYN-001": (_OBS,), "CF-LOGS-001": (_OBS,), "CF-CE-001": (_F,),
    "CF-EBS-003": (_F, _SUS), "CF-RDS-015": (_SUS,), "CF-S3-013": (_F, _SUS),
    "CF-ECS-013": (_F,),
    "CF-LAM-010": (_RES,), "CF-LAM-011": (_RES, _NET),
    "CF-ALARM-001": (_OBS,), "CF-ALARM-002": (_OBS,), "CF-ALARM-003": (_OBS,), "CF-ALARM-004": (_OBS,),
    "CF-DEMAND-001": (_F,), "CF-DEMAND-002": (_SUS, _F),
    "CF-OBS-001": (_OBS,), "CF-OBS-002": (_OBS,), "CF-OBS-003": (_OBS,),
    "CF-DASH-001": (_OBS,),
    "CF-CT-004": (_OBS, _SB), "CF-CT-005": (_OBS, _DP),
    "CF-R53-001": (_OBS, _SB), "CF-R53-002": (_SB,), "CF-R53-003": (_RES,),
    "CF-ACM-001": (_RES,), "CF-ACM-002": (_DP,), "CF-ACM-003": (_SB,), "CF-GA-001": (_RES,),
    "CF-APPSYNC-001": (_OBS, _SB), "CF-APPSYNC-002": (_ID,), "CF-APPSYNC-003": (_NET,), "CF-APPSYNC-004": (_RES,),
    "CF-TRANSFER-001": (_DP,), "CF-TRANSFER-002": (_OBS, _SB), "CF-TRANSFER-003": (_NET,),
    "CF-APPRUNNER-001": (_OBS,),
    "CF-BEANSTALK-001": (_OBS,), "CF-BEANSTALK-002": (_SB,), "CF-BEANSTALK-003": (_OBS,),
    "CF-SAGE-001": (_NET,), "CF-SAGE-002": (_NET,), "CF-SAGE-003": (_SB, _ID), "CF-SAGE-004": (_DP,),
    "CF-SAGE-005": (_RES,), "CF-SAGE-006": (_OBS,), "CF-SAGE-007": (_F,), "CF-SAGE-008": (_NET,),
    "CF-SAGE-009": (_DP,), "CF-SAGE-010": (_OBS,), "CF-SAGE-011": (_RES,), "CF-SAGE-012": (_DP,),
    "CF-SAGE-013": (_RES,), "CF-SAGE-014": (_ID,), "CF-SAGE-015": (_DP,),
    "CF-BEDROCK-001": (_SB,), "CF-BEDROCK-003": (_RES,), "CF-BEDROCK-004": (_OBS, _SB),
    "CF-BEDROCK-005": (_SB,), "CF-BEDROCK-006": (_DP,), "CF-BEDROCK-007": (_RES,), "CF-BEDROCK-008": (_RES,),
    "CF-BEDROCK-009": (_F,), "CF-BEDROCK-010": (_SB,), "CF-BEDROCK-011": (_DP,), "CF-BEDROCK-012": (_SB,),
    "CF-BEDROCK-013": (_SB,), "CF-BEDROCK-014": (_DP,), "CF-BEDROCK-015": (_ID,), "CF-BEDROCK-016": (_ID,),
    "CF-BEDROCK-017": (_ID,), "CF-BEDROCK-018": (_SB,), "CF-BEDROCK-019": (_SB,),
    "CF-BEDROCK-020": (_ID,), "CF-BEDROCK-021": (_ID,), "CF-SAGE-016": (_ID,),
    "CF-AGENTCORE-001": (_NET,), "CF-AGENTCORE-002": (_ID,), "CF-AGENTCORE-003": (_DP,),
    "CF-FSX-001": (_DP,), "CF-FSX-002": (_F,), "CF-FSX-003": (_RES,),
    "CF-S3-008": (_DP,), "CF-S3-009": (_NET, _DP), "CF-S3-010": (_RES, _DP), "CF-S3-011": (_OBS, _DP),
    "CF-S3-012": (_F,),
    "CF-EMR-001": (_NET,), "CF-EMR-002": (_DP,), "CF-EMR-003": (_DP,),
    "CF-DMS-001": (_NET,), "CF-DMS-002": (_SB,), "CF-DMS-003": (_DP,), "CF-DMS-004": (_RES,),
    "CF-ATH-001": (_DP,), "CF-ATH-002": (_DP,), "CF-GLUE-001": (_DP,), "CF-GLUE-002": (_OBS,),
    "CF-GLUE-003": (_RES,), "CF-FH-001": (_DP,),
    "CF-ASG-001": (_RES,), "CF-ASG-002": (_RES,), "CF-ASG-003": (_SB, _ID), "CF-ASG-004": (_NET,),
    "CF-ASG-005": (_SB,), "CF-ASG-006": (_F,),
    "CF-ALB-001": (_OBS,), "CF-ALB-002": (_DP, _NET), "CF-ALB-003": (_DP, _NET),
    "CF-NLB-001": (_DP, _NET), "CF-RS-008": (_DP, _NET),
    "CF-ALB-004": (_NET,), "CF-ALB-005": (_RES,), "CF-ALB-006": (_NET,), "CF-ALB-007": (_RES,),
    "CF-CLB-001": (_DP, _NET), "CF-CLB-002": (_DP,), "CF-CLB-003": (_OBS,), "CF-CLB-004": (_RES,),
    "CF-CLB-005": (_RES,), "CF-APIGW-001": (_OBS,), "CF-APIGW-002": (_OBS,),
    "CF-APIGW-V2-001": (_OBS,), "CF-APIGW-V2-002": (_OBS,),
    "CF-APIGW-003": (_ID, _NET), "CF-APIGW-004": (_DP, _NET), "CF-APIGW-005": (_RES,),
    "CF-APIGW-006": (_RES,), "CF-APIGW-007": (_DP,), "CF-APIGW-008": (_F,), "CF-APIGW-009": (_ID,),
    "CF-APIGW-V2-003": (_ID, _NET), "CF-APIGW-V2-004": (_RES,),
    "CF-CB-001": (_DP, _ID), "CF-CB-002": (_DP, _ID), "CF-CB-003": (_SB,), "CF-CB-004": (_OBS,),
    "CF-CB-005": (_OBS, _DP), "CF-CP-001": (_DP,), "CF-CP-002": (_RES,), "CF-CP-003": (_OBS,),
    "CF-CF-001": (_DP, _NET), "CF-CF-002": (_DP, _NET), "CF-CF-003": (_NET,), "CF-CF-004": (_NET, _ID),
    "CF-CF-005": (_OBS,), "CF-CF-006": (_F,), "CF-CF-007": (_SUS, _F), "CF-CF-008": (_NET,), "CF-CF-009": (_RES,),
    "CF-CF-010": (_DP, _NET), "CF-CF-011": (_DP, _NET), "CF-CF-012": (_F,), "CF-CF-013": (_RES,),
    "CF-COG-001": (_ID,), "CF-COG-002": (_ID,), "CF-COG-003": (_ID,),
    "CF-COST-002": (_F,), "CF-CT-001": (_OBS, _SB), "CF-CT-002": (_OBS,), "CF-CT-003": (_OBS, _DP),
    "CF-CW-001": (_F, _DP), "CF-CW-002": (_DP,), "CF-CW-003": (_F, _DP),
    "CF-DDB-001": (_RES, _DP), "CF-DDB-002": (_DP,), "CF-DEL-001": (_DP, _RES), "CF-DOCDB-001": (_DP,),
    "CF-EBS-001": (_DP,), "CF-EBS-002": (_F,), "CF-EC-001": (_DP,), "CF-EC-002": (_DP,),
    "CF-EC2-001": (_SB, _ID), "CF-EC2-002": (_NET,), "CF-EC2-003": (_NET,),
    "CF-ECR-001": (_SB,), "CF-ECR-002": (_SB,), "CF-ECR-003": (_SB, _F),
    "CF-ECS-001": (_SB,), "CF-ECS-002": (_SB,), "CF-ECS-003": (_SB,), "CF-ECS-004": (_SB, _NET),
    "CF-ECS-005": (_NET,), "CF-ECS-006": (_SB,), "CF-ECS-007": (_DP, _ID), "CF-ECS-008": (_OBS,),
    "CF-ECS-009": (_SB,), "CF-ECS-010": (_OBS,), "CF-ECS-011": (_F,), "CF-ECS-012": (_RES,), "CF-EKS-004": (_SB,),
    "CF-EFS-001": (_DP,),
    "CF-EIP-001": (_F,), "CF-EKS-001": (_OBS,), "CF-EKS-002": (_NET,), "CF-EKS-003": (_DP,),
    "CF-ENV-001": (_F,), "CF-ENV-002": (_F,), "CF-ENV-003": (_F,), "CF-ENV-004": (_F,),
    "CF-ENV-005": (_F,), "CF-ENV-006": (_F,), "CF-FL-001": (_OBS, _NET),
    "CF-PATCH-001": (_SB,),
    "CF-GEN-001": (_F, _SUS), "CF-IAM-001": (_ID,), "CF-IAM-002": (_ID,), "CF-IAM-003": (_ID,),
    "CF-IAM-004": (_ID,), "CF-IAM-005": (_ID,), "CF-IAM-006": (_ID,), "CF-IAM-007": (_ID,),
    "CF-IAM-008": (_ID,), "CF-IAM-009": (_ID,), "CF-IAM-010": (_ID,), "CF-IAM-011": (_ID,),
    "CF-KIN-001": (_DP,), "CF-KMS-001": (_ID, _DP),
    "CF-RS-002": (_NET,), "CF-RS-003": (_RES,), "CF-RS-004": (_OBS,), "CF-RS-005": (_SB,),
    "CF-RS-006": (_NET,), "CF-RS-007": (_SB,), "CF-DOCDB-002": (_RES,), "CF-DOCDB-003": (_OBS,),
    "CF-DOCDB-004": (_RES, _DP), "CF-NEP-002": (_OBS,), "CF-NEP-003": (_RES, _DP), "CF-NEP-004": (_RES,),
    "CF-NEP-005": (_ID,),
    "CF-KIN-002": (_RES,), "CF-MSK-002": (_ID,), "CF-MSK-003": (_NET,), "CF-OS-003": (_NET,),
    "CF-OS-004": (_ID,), "CF-OS-005": (_DP, _NET), "CF-OS-006": (_OBS,), "CF-OS-007": (_RES,),
    "CF-KMS-002": (_DP,), "CF-KMS-003": (_RES,), "CF-SSM-001": (_DP,), "CF-SSM-002": (_F,),
    "CF-LAM-001": (_RES,), "CF-LAM-002": (_OBS,), "CF-LAM-003": (_SB,),
    "CF-LAM-004": (_ID, _NET), "CF-LAM-005": (_DP, _ID), "CF-LAM-006": (_RES,),
    "CF-LAM-007": (_RES,), "CF-LAM-008": (_RES,), "CF-LAM-009": (_RES,),
    "CF-MSK-001": (_DP,), "CF-NEP-001": (_DP,), "CF-OS-001": (_DP,), "CF-OS-002": (_DP,),
    "CF-PAR-001": (_DP, _ID), "CF-PAR-002": (_DP, _ID),
    "CF-PERF-001": (_F, _SUS), "CF-PERF-002": (_RES,), "CF-PERF-003": (_F,), "CF-PERF-004": (_F,),
    "CF-PERF-005": (_F, _SUS), "CF-PERF-006": (_F, _SUS),
    "CF-RDS-001": (_DP,), "CF-RDS-002": (_RES, _DP), "CF-RDS-003": (_RES,), "CF-RDS-004": (_NET,),
    "CF-RDS-006": (_DP, _NET), "CF-RDS-007": (_OBS,), "CF-RDS-008": (_ID,), "CF-RDS-009": (_SB,),
    "CF-RDS-010": (_F,), "CF-RDS-011": (_OBS,), "CF-RDS-012": (_NET,), "CF-RDS-013": (_ID,),
    "CF-RDS-014": (_F, _SUS),
    "CF-RDS-005": (_RES, _DP), "CF-RP-001": (_ID, _NET), "CF-RS-001": (_DP,),
    "CF-S3-001": (_NET, _DP), "CF-S3-002": (_DP,), "CF-S3-003": (_RES, _DP), "CF-S3-004": (_OBS,),
    "CF-S3-006": (_F, _DP), "CF-S3-007": (_F,), "CF-DDB-003": (_F, _RES),
    "CF-S3-005": (_DP, _NET), "CF-SG-001": (_NET,), "CF-SG-002": (_NET,), "CF-SG-003": (_NET,),
    "CF-NACL-001": (_NET,), "CF-NAT-001": (_RES,), "CF-TGW-001": (_NET, _ID), "CF-TGW-002": (_OBS, _NET), "CF-SM-001": (_DP, _ID), "CF-SNS-001": (_DP,),
    "CF-DDB-004": (_RES, _DP), "CF-DDB-005": (_RES, _DP), "CF-EC-003": (_RES,), "CF-EC-004": (_RES, _DP),
    "CF-EC-005": (_SB,), "CF-EC-006": (_ID,), "CF-EC-007": (_NET,), "CF-EFS-002": (_RES, _DP),
    "CF-EFS-003": (_F,), "CF-EFS-004": (_DP, _ID), "CF-EFS-005": (_ID,),
    "CF-BAK-001": (_DP,), "CF-BAK-002": (_RES, _DP), "CF-BAK-003": (_RES, _DP), "CF-BAK-006": (_F,),
    "CF-MDB-001": (_RES, _DP), "CF-EB-003": (_F,),
    "CF-BAK-004": (_DP, _RES), "CF-BAK-005": (_RES, _DP),
    "CF-SFN-001": (_RES,), "CF-SFN-002": (_OBS,), "CF-SFN-003": (_OBS,), "CF-EB-001": (_OBS, _RES),
    "CF-EB-002": (_RES,), "CF-SQS-003": (_RES,),
    "CF-SQS-001": (_DP,), "CF-SQS-002": (_RES,),
    "CF-SUST-001": (_SUS, _F), "CF-SUST-002": (_SUS, _F), "CF-SUST-003": (_SUS, _F),
    "CF-SUST-004": (_SUS, _F), "CF-SUST-005": (_SUS, _RES), "CF-SUST-006": (_SUS, _F), "CF-SUST-007": (_SUS, _F),
    "CF-TAG-001": (_F,), "CF-TAG-002": (_F,), "CF-VPC-001": (_NET, _F), "CF-VPC-002": (_F,), "CF-VPC-003": (_F,), "CF-WAF-001": (_NET,),
    "CF-VPC-004": (_RES,), "CF-VPC-005": (_RES,), "CF-VPC-006": (_RES,),
}

# Title of each template check, for the rule catalog. A check with a computed title or
# several titles has one general title here. tests/test_rule_cards.py fails when one is missing.
CF_TITLES: dict[str, str] = {
    "CF-ACM-001": "ACM certificate does not use DNS validation",
    "CF-ACM-002": "ACM certificate uses an RSA key shorter than 2,048 bits",
    "CF-ACM-003": "ACM certificate opts out of certificate transparency logging",
    "CF-ALARM-001": "Stack has no CloudWatch alarm on its main resources",
    "CF-ALARM-002": "CloudWatch alarm has no action",
    "CF-ALARM-003": "Alarms have no escalation path in this template",
    "CF-ALARM-004": "Alarms start no automated response beyond a notification",
    "CF-DEMAND-001": "Demand has no buffer or throttle",
    "CF-DEMAND-002": "Demand spikes reach the workload unflattened",
    "CF-OBS-001": "No alarm on the datastores and queues in this stack",
    "CF-OBS-002": "Alarms watch only infrastructure metrics, not the workload's",
    "CF-OBS-003": "Workload traces are not analyzed",
    "CF-ALB-001": "ALB access logs not enabled (template-level)",
    "CF-ALB-002": "HTTP listener does not redirect to HTTPS",
    "CF-ALB-003": "Listener TLS policy allows TLS 1.0 or 1.1",
    "CF-NLB-001": "Load balancer listener passes plain TCP",
    "CF-ALB-004": "ALB does not drop invalid HTTP headers",
    "CF-ALB-005": "Load balancer deletion protection not enabled",
    "CF-ALB-006": "ALB desync mitigation mode is monitor",
    "CF-ALB-007": "Target group health check is off or has no path",
    "CF-APIGW-001": "API Gateway REST stage access logging not enabled",
    "CF-APIGW-002": "API Gateway stage X-Ray tracing not enabled",
    "CF-APIGW-003": "API Gateway method has no authorization",
    "CF-APIGW-004": "API Gateway allows TLS 1.0",
    "CF-APIGW-005": "API Gateway stage has no throttling",
    "CF-APIGW-006": "API Gateway method does not validate requests",
    "CF-APIGW-007": "API Gateway cache data is not encrypted",
    "CF-APIGW-008": "API Gateway stage does not cache GET responses",
    "CF-APIGW-009": "API Gateway stage has no client certificate",
    "CF-APIGW-V2-001": "API Gateway V2 stage access logging not enabled",
    "CF-APIGW-V2-002": "API Gateway V2 stage X-Ray tracing not enabled",
    "CF-APIGW-V2-003": "API Gateway route has no authorization",
    "CF-APIGW-V2-004": "API Gateway V2 stage has no default route throttling",
    "CF-APPRUNNER-001": "App Runner service has observability off",
    "CF-APPSYNC-001": "AppSync API has no field-level logging",
    "CF-APPSYNC-002": "AppSync API is authenticated only with an API key",
    "CF-APPSYNC-003": "AppSync API has no WAF web ACL in this template",
    "CF-APPSYNC-004": "AppSync API has no cache in this template",
    "CF-ASG-001": "Auto Scaling group behind a load balancer does not use ELB health checks",
    "CF-ASG-002": "Auto Scaling group uses one Availability Zone",
    "CF-ASG-003": "Launch configuration does not require IMDSv2",
    "CF-ASG-004": "Launch configuration assigns public IP addresses",
    "CF-ASG-005": "Auto Scaling group uses a launch configuration",
    "CF-ASG-006": "Auto Scaling group has a fixed size and no scaling policy",
    "CF-ATH-001": "Athena workgroup does not encrypt query results",
    "CF-ATH-002": "Athena workgroup lets clients override its settings",
    "CF-BAK-001": "Backup vault has no customer managed key",
    "CF-BAK-002": "Backup plan does not copy to another Region",
    "CF-BAK-003": "Backup plan keeps recovery points under 7 days",
    "CF-BAK-006": "Backup plan rule never deletes recovery points",
    "CF-MDB-001": "MemoryDB cluster has no automatic snapshots",
    "CF-EB-003": "EventBridge archive keeps events forever",
    "CF-BAK-004": "Production backup vault has no Vault Lock",
    "CF-BAK-005": "Stateful resource is not covered by AWS Backup",
    "CF-BEANSTALK-001": "Elastic Beanstalk environment does not use enhanced health",
    "CF-BEANSTALK-002": "Elastic Beanstalk environment has managed updates off",
    "CF-BEANSTALK-003": "Elastic Beanstalk environment does not stream logs to CloudWatch",
    "CF-BUDGET-001": "Budget sends no notifications",
    "CF-SYN-001": "Public endpoint has no canary or real-user monitoring",
    "CF-LOGS-001": "Log groups have no metric filter, subscription or analysis",
    "CF-CE-001": "Cost anomaly monitor has no subscription",
    "CF-EBS-003": "EBS volume is not attached in this template",
    "CF-RDS-015": "RDS storage cannot grow (no MaxAllocatedStorage)",
    "CF-S3-013": "Versioned S3 bucket never expires noncurrent versions",
    "CF-ECS-013": "ECS service has no Application Auto Scaling target",
    "CF-LAM-010": "Java Lambda function has SnapStart off",
    "CF-LAM-011": "Lambda function reaches a private database but has no VPC config",
    "CF-CB-001": "CodeBuild environment variable holds a secret in plain text",
    "CF-CB-002": "CodeBuild source URL contains credentials",
    "CF-CB-003": "CodeBuild project uses privileged mode",
    "CF-CB-004": "CodeBuild project logs are turned off",
    "CF-CB-005": "CodeBuild S3 logs are not encrypted",
    "CF-CF-001": "CloudFront behavior allows plain HTTP",
    "CF-CF-002": "CloudFront allows TLS older than TLSv1.2_2021",
    "CF-CF-003": "CloudFront distribution has no WAF web ACL",
    "CF-CF-004": "CloudFront S3 origin does not use Origin Access Control",
    "CF-CF-005": "CloudFront distribution has no access logs",
    "CF-CF-006": "CloudFront distribution uses all edge locations",
    "CF-CF-007": "CloudFront behavior does not compress responses",
    "CF-CF-008": "CloudFront distribution with an S3 origin has no default root object",
    "CF-CF-009": "CloudFront distribution has no origin failover",
    "CF-CF-010": "CloudFront sends plain HTTP to a custom origin",
    "CF-CF-011": "CloudFront allows SSLv3 to a custom origin",
    "CF-CF-012": "CloudFront certificate uses a dedicated IP address",
    "CF-CF-013": "CloudFront does not cache static paths",
    "CF-CFG-001": "Config recorder does not record all resources",
    "CF-CLB-001": "Classic Load Balancer has no HTTPS or SSL listener",
    "CF-CLB-002": "Classic Load Balancer uses an IAM server certificate",
    "CF-CLB-003": "Classic Load Balancer access logs not enabled",
    "CF-CLB-004": "Classic Load Balancer cross-zone load balancing is off",
    "CF-CLB-005": "Classic Load Balancer connection draining is off",
    "CF-COG-001": "Cognito user pool does not use MFA",
    "CF-COG-002": "Cognito password policy is weak",
    "CF-COG-003": "Cognito threat protection is off",
    "CF-COST-002": "NAT Gateway incurs data processing cost",
    "CF-CP-001": "CodePipeline artifact store has no customer KMS key",
    "CF-CP-002": "CodePipeline deploys to production with no manual approval",
    "CF-CP-003": "CodePipeline has no notifications",
    "CF-CT-001": "CloudTrail log file validation not enabled",
    "CF-CT-002": "CloudTrail is not multi-region",
    "CF-CT-003": "CloudTrail log files not encrypted with KMS",
    "CF-CT-004": "CloudTrail does not send events to CloudWatch Logs",
    "CF-CT-005": "No trail records S3 data events on a sensitive bucket",
    "CF-CW-001": "Log group has no retention period (infinite retention)",
    "CF-CW-002": "Log group not encrypted with KMS",
    "CF-CW-003": "Service creates a log group that never expires",
    "CF-DASH-001": "Large stack has no CloudWatch dashboard",
    "CF-DDB-001": "DynamoDB point-in-time recovery not enabled",
    "CF-DDB-002": "DynamoDB server-side encryption not explicitly enabled",
    "CF-DDB-003": "DynamoDB provisioned capacity has no autoscaling",
    "CF-DDB-004": "DynamoDB table has no deletion protection",
    "CF-DDB-005": "DynamoDB table has no point-in-time recovery or AWS Backup",
    "CF-DEL-001": "Stateful resource is deleted with the stack",
    "CF-DMS-001": "DMS replication instance is publicly accessible",
    "CF-DMS-002": "DMS replication instance does not apply minor version upgrades",
    "CF-DMS-003": "DMS endpoint does not use SSL",
    "CF-DMS-004": "DMS replication instance in a prod stack is not Multi-AZ",
    "CF-DOCDB-001": "DocumentDB cluster is not encrypted at rest",
    "CF-DOCDB-002": "DocumentDB cluster keeps backups for under 7 days",
    "CF-DOCDB-003": "DocumentDB cluster does not export audit logs",
    "CF-DOCDB-004": "DocumentDB cluster has no deletion protection",
    "CF-EB-001": "EventBridge rule target has no dead-letter queue",
    "CF-EB-002": "EventBridge rule target has no retry policy",
    "CF-EBS-001": "EBS volume is not encrypted",
    "CF-EBS-002": "EBS volume or block device uses gp2 instead of gp3",
    "CF-EC-001": "ElastiCache replication group is not encrypted at rest",
    "CF-EC-002": "ElastiCache replication group is not encrypted in transit",
    "CF-EC-003": "ElastiCache replication group has no failover across zones",
    "CF-EC-004": "ElastiCache has no automatic backups",
    "CF-EC-005": "ElastiCache minor version upgrades are off",
    "CF-EC-006": "Redis below version 6 has no AUTH token",
    "CF-EC-007": "ElastiCache uses the default subnet group",
    "CF-EC2-001": "EC2 instance metadata does not require IMDSv2",
    "CF-EC2-002": "Subnet assigns public IPs automatically",
    "CF-EC2-003": "EC2 instance requests a public IP address",
    "CF-ECR-001": "ECR repository does not scan images on push",
    "CF-ECR-002": "ECR image tags are mutable",
    "CF-ECR-003": "ECR repository has no lifecycle policy",
    "CF-ECS-001": "ECS container runs in privileged mode",
    "CF-ECS-002": "ECS container root filesystem is writable",
    "CF-ECS-003": "ECS container runs or may run as root",
    "CF-ECS-004": "ECS container with host networking runs privileged or as root",
    "CF-ECS-005": "ECS service assigns public IP addresses",
    "CF-ECS-006": "ECS task shares the host's process namespace",
    "CF-ECS-007": "ECS container environment variable holds a secret",
    "CF-ECS-008": "ECS container has no logging configuration",
    "CF-ECS-009": "ECS Fargate service is pinned to an old platform version",
    "CF-ECS-010": "ECS cluster does not use Container Insights",
    "CF-ECS-011": "Fargate task CPU and memory are not a published pair",
    "CF-ECS-012": "ECS service has no deployment circuit breaker with rollback",
    "CF-EFS-001": "EFS file system is not encrypted at rest",
    "CF-EFS-002": "EFS file system has automatic backups off",
    "CF-EFS-003": "EFS file system has no lifecycle policy",
    "CF-EFS-004": "EFS access point root directory is the file system root",
    "CF-EFS-005": "EFS access point does not enforce a user identity",
    "CF-EIP-001": "Elastic IP is not used in this template",
    "CF-EKS-001": "EKS cluster control plane logging not enabled",
    "CF-EKS-002": "EKS cluster API endpoint is public to the internet",
    "CF-EKS-003": "EKS secrets are not encrypted with a customer-managed KMS key",
    "CF-EKS-004": "EKS cluster runs a Kubernetes version past standard support",
    "CF-EMR-001": "EMR cluster runs in a subnet that assigns public IPs",
    "CF-EMR-002": "EMR cluster or security configuration does not encrypt data at rest",
    "CF-EMR-003": "EMR security configuration does not encrypt data in transit",
    "CF-ENV-001": "Multi-AZ database or cache in a non-production stack",
    "CF-ENV-002": "Provisioned concurrency in a non-production stack",
    "CF-ENV-003": "Large instance in a non-production stack",
    "CF-ENV-004": "Non-production stack runs more than one NAT gateway",
    "CF-ENV-005": "Long log retention in a non-production stack",
    "CF-ENV-006": "Provisioned DynamoDB capacity in a non-production stack",
    "CF-FH-001": "Firehose delivery stream is not encrypted at rest",
    "CF-FL-001": "VPC has no flow logs in this template",
    "CF-PATCH-001": "EC2 instances have no patch baseline in this template",
    "CF-FSX-001": "FSx file system has no customer managed key",
    "CF-FSX-002": "FSx file system does not copy tags to backups",
    "CF-FSX-003": "FSx file system has automatic backups off",
    "CF-GA-001": "Global Accelerator endpoint group has no health check settings",
    "CF-GD-001": "GuardDuty detector is off or has protection features off",
    "CF-GEN-001": "Previous-generation instance type",
    "CF-GLUE-001": "Glue job or security configuration does not encrypt its data",
    "CF-GLUE-002": "Glue job does not publish CloudWatch metrics",
    "CF-GLUE-003": "Glue job has job bookmarks turned off",
    "CF-IAM-001": "IAM policy allows all actions",
    "CF-IAM-002": "IAM policy allows every action of a service",
    "CF-IAM-003": "IAM policy allows write actions on all resources",
    "CF-IAM-004": "IAM role can be assumed by any AWS account",
    "CF-IAM-005": "IAM role trusts another account without an external ID",
    "CF-IAM-006": "IAM service role trust has no aws:SourceAccount or aws:SourceArn",
    "CF-IAM-007": "IAM role trusts GitHub Actions OIDC without restricting the repository",
    "CF-IAM-008": "IAM principal has full admin access",
    "CF-IAM-009": "IAM user has a console password",
    "CF-IAM-010": "IAM access key is created in the template",
    "CF-IAM-011": "IAM user has policies attached directly",
    "CF-KIN-001": "Kinesis stream is not encrypted at rest",
    "CF-KIN-002": "Kinesis stream keeps records for only 24 hours",
    "CF-KMS-001": "KMS key policy allows any principal",
    "CF-KMS-002": "KMS key rotation is not enabled",
    "CF-KMS-003": "KMS key for stored data has a short deletion window",
    "CF-LAM-001": "Lambda function has no dead-letter configuration",
    "CF-LAM-002": "Lambda active tracing (X-Ray) not enabled",
    "CF-LAM-003": "Lambda function runtime is deprecated or close to deprecation",
    "CF-LAM-004": "Lambda function URL has no authentication",
    "CF-LAM-005": "Lambda environment variable holds a secret",
    "CF-LAM-006": "Lambda function has no reserved concurrency",
    "CF-LAM-007": "Lambda timeout does not fit its trigger",
    "CF-LAM-008": "Lambda function in a VPC uses subnets in one AZ",
    "CF-LAM-009": "Lambda function invokes another function synchronously",
    "CF-MACIE-001": "Macie session is paused",
    "CF-MSK-001": "MSK cluster allows unencrypted traffic",
    "CF-MSK-002": "MSK cluster allows unauthenticated clients",
    "CF-MSK-003": "MSK cluster has public access on",
    "CF-NACL-001": "Network ACL allows SSH or RDP from 0.0.0.0/0 or ::/0",
    "CF-NAT-001": "One NAT gateway serves private subnets in several Availability Zones",
    "CF-NEP-001": "Neptune cluster is not encrypted at rest",
    "CF-NEP-002": "Neptune cluster does not export audit logs",
    "CF-NEP-003": "Neptune cluster has no deletion protection",
    "CF-NEP-004": "Neptune cluster keeps backups for under 7 days",
    "CF-NEP-005": "Neptune cluster does not use IAM authentication",
    "CF-OS-001": "OpenSearch domain is not encrypted at rest",
    "CF-OS-002": "OpenSearch domain does not encrypt node-to-node traffic",
    "CF-OS-003": "OpenSearch domain is not in a VPC",
    "CF-OS-004": "OpenSearch domain has no fine-grained access control",
    "CF-OS-005": "OpenSearch domain allows HTTP or TLS below 1.2",
    "CF-OS-006": "OpenSearch domain does not publish all its logs",
    "CF-OS-007": "OpenSearch domain does not survive losing a node or zone",
    "CF-PAR-001": "Secret parameter or variable is not marked sensitive",
    "CF-PAR-002": "Parameter or variable has a secret as its default value",
    "CF-PERF-001": "Lambda function does not use ARM64 (Graviton)",
    "CF-PERF-002": "Consider CloudFront or ElastiCache for caching",
    "CF-PERF-003": "RDS instance class is large — verify right-sizing",
    "CF-PERF-004": "EC2 instance type is large — verify right-sizing",
    "CF-PERF-005": "EC2 instance type has a Graviton equivalent",
    "CF-PERF-006": "ECS task definition runs on X86_64 (not Graviton)",
    "CF-R53-001": "Public hosted zone does not log DNS queries",
    "CF-R53-002": "Public hosted zone has no DNSSEC in this template",
    "CF-R53-003": "Failover or weighted DNS record has no health check",
    "CF-RDS-001": "RDS storage encryption not enabled",
    "CF-RDS-002": "RDS backup retention not set",
    "CF-RDS-003": "RDS Multi-AZ not enabled",
    "CF-RDS-004": "RDS instance is publicly accessible",
    "CF-RDS-005": "RDS deletion protection not enabled",
    "CF-RDS-006": "RDS does not require TLS connections",
    "CF-RDS-007": "RDS enhanced monitoring not enabled",
    "CF-RDS-008": "RDS IAM database authentication not enabled",
    "CF-RDS-009": "RDS automatic minor version upgrades are off",
    "CF-RDS-010": "RDS does not copy tags to snapshots",
    "CF-RDS-011": "RDS logs are not exported to CloudWatch Logs",
    "CF-RDS-012": "RDS uses the engine's default port",
    "CF-RDS-013": "RDS uses a default master username",
    "CF-RDS-014": "RDS instance class is not Graviton",
    "CF-RP-001": "Resource policy allows any principal",
    "CF-RS-001": "Redshift cluster sets Encrypted to false",
    "CF-RS-002": "Redshift cluster is publicly accessible",
    "CF-RS-003": "Redshift cluster has no automated snapshots",
    "CF-RS-004": "Redshift cluster has no audit logging",
    "CF-RS-005": "Redshift cluster does not take major version upgrades",
    "CF-RS-006": "Redshift cluster does not use enhanced VPC routing",
    "CF-RS-007": "Redshift cluster uses a default name",
    "CF-RS-008": "Redshift cluster does not require SSL",
    "CF-S3-001": "S3 bucket may miss full PublicAccessBlock",
    "CF-S3-002": "S3 bucket encryption explicitly disabled",
    "CF-S3-003": "S3 bucket versioning not enabled",
    "CF-S3-004": "S3 bucket server access logging not configured",
    "CF-S3-005": "S3 bucket allows requests without TLS",
    "CF-S3-006": "S3 bucket has no lifecycle rules",
    "CF-S3-007": "S3 bucket never moves objects to a cheaper storage class",
    "CF-S3-008": "S3 bucket uses ACLs to manage access",
    "CF-S3-009": "S3 bucket has a public ACL",
    "CF-S3-010": "Critical or production S3 bucket has no replication",
    "CF-S3-011": "S3 replication rule has no metrics or replication time control",
    "CF-S3-012": "S3 bucket uses SSE-KMS without an S3 Bucket Key",
    "CF-SAGE-001": "SageMaker notebook has direct internet access",
    "CF-SAGE-002": "SageMaker notebook is not in a VPC",
    "CF-SAGE-003": "SageMaker notebook gives users root access",
    "CF-SAGE-004": "SageMaker volume has no customer managed key",
    "CF-SAGE-005": "SageMaker endpoint variant runs on one instance",
    "CF-SAGE-006": "SageMaker endpoint has no monitoring schedule",
    "CF-SAGE-007": "SageMaker notebook has no lifecycle configuration to stop it when idle",
    "CF-SAGE-008": "SageMaker domain apps reach the internet outside the VPC",
    "CF-SAGE-009": "SageMaker domain storage has no customer managed key",
    "CF-SAGE-010": "SageMaker endpoint config captures no inference data",
    "CF-SAGE-011": "SageMaker endpoint has no automatic scaling",
    "CF-SAGE-012": "SageMaker feature group store has no customer managed key",
    "CF-SAGE-013": "SageMaker model is not deployed from the model registry",
    "CF-SAGE-014": "IAM policy lets a principal invoke every SageMaker endpoint",
    "CF-SAGE-015": "SageMaker endpoint captures inference data with no customer managed key",
    "CF-BEDROCK-001": "Bedrock agent has no guardrail",
    "CF-BEDROCK-003": "Bedrock agent sets no idle session timeout",
    "CF-BEDROCK-004": "Bedrock model invocation logging is not set up",
    "CF-BEDROCK-005": "Bedrock guardrail has no content or sensitive-information filter",
    "CF-BEDROCK-006": "Bedrock agent or prompt has no customer managed key",
    "CF-BEDROCK-007": "Bedrock agent has no alias, so only its DRAFT version exists",
    "CF-BEDROCK-008": "Bedrock prompt has no prompt version",
    "CF-BEDROCK-009": "Bedrock prompt variant sets no maximum tokens",
    "CF-BEDROCK-010": "Bedrock guardrail denies no topics",
    "CF-BEDROCK-011": "Bedrock guardrail filters no PII entities",
    "CF-BEDROCK-012": "Bedrock guardrail has no contextual grounding check for a knowledge base",
    "CF-BEDROCK-013": "Bedrock guardrail has no prompt attack filter on input",
    "CF-BEDROCK-014": "Bedrock guardrail's sensitive-information filters do not act on responses",
    "CF-BEDROCK-015": "Agent role can also be assumed by IAM principals or federated users",
    "CF-BEDROCK-016": "Agent role has no permissions boundary",
    "CF-BEDROCK-017": "Agent role grants every action of a service or writes on every resource",
    "CF-BEDROCK-018": "Bedrock guardrail's harmful-content filters do not act on prompts",
    "CF-BEDROCK-019": "Bedrock guardrail's harmful-content filters do not act on responses",
    "CF-BEDROCK-020": "IAM policy lets a principal invoke every Bedrock model",
    "CF-BEDROCK-021": "Role a Bedrock service assumes reads data stores on every resource",
    "CF-SAGE-016": "SageMaker execution role grants every action of a service or full-access managed policies",
    "CF-AGENTCORE-001": "AgentCore runtime uses the public network mode",
    "CF-AGENTCORE-002": "AgentCore gateway has no inbound authorizer",
    "CF-AGENTCORE-003": "AgentCore memory has no customer managed key",
    "CF-SFN-001": "Step Functions tasks have no retry or catch",
    "CF-SFN-002": "Step Functions state machine has no X-Ray tracing",
    "CF-SFN-003": "Step Functions state machine has no logging",
    "CF-SG-001": "Security group allows 0.0.0.0/0 or ::/0 on sensitive port",
    "CF-SG-002": "Security group allows all inbound traffic from 0.0.0.0/0 or ::/0",
    "CF-SG-003": "Security group allows all outbound traffic to 0.0.0.0/0",
    "CF-SH-001": "Security Hub hub leaves out the FSBP standard",
    "CF-SM-001": "Secrets Manager secret is not rotated",
    "CF-SNS-001": "SNS topic has no KMS server-side encryption",
    "CF-SQS-001": "SQS queue server-side encryption not explicitly configured",
    "CF-SQS-002": "SQS queue has no redrive policy (dead-letter queue)",
    "CF-SQS-003": "SQS visibility timeout is shorter than its Lambda timeout",
    "CF-SSM-001": "SSM parameter that looks like a secret is not encrypted",
    "CF-SSM-002": "SSM parameter pays for the advanced tier it does not need",
    "CF-SUST-001": "Auto Scaling Group does not use Spot or mixed instances",
    "CF-SUST-002": "ECS Fargate service does not use FARGATE_SPOT",
    "CF-SUST-003": "Launch template(s) do not use Spot",
    "CF-SUST-004": "Accelerated instances have no utilization alarm or schedule",
    "CF-SUST-005": "Instance store holds data and the stack has no durable store",
    "CF-SUST-006": "Several EBS volumes and no shared file system or bucket",
    "CF-SUST-007": "AWS Backup selects a cache or a temporary bucket",
    "CF-TAG-001": "Resource does not meet the required tag policy",
    "CF-TAG-002": "Resources are not tagged with who created and owns them",
    "CF-TGW-001": "Transit gateway accepts shared attachments automatically",
    "CF-TGW-002": "Transit gateway has no flow logs",
    "CF-TRANSFER-001": "Transfer Family server allows FTP",
    "CF-TRANSFER-002": "Transfer Family server has no logging",
    "CF-TRANSFER-003": "Transfer Family server has a public endpoint",
    "CF-VPC-001": "VPC has no VPC endpoints in this template",
    "CF-VPC-002": "S3 traffic goes through the NAT gateway",
    "CF-VPC-003": "DynamoDB traffic goes through the NAT gateway",
    "CF-VPC-004": "A subnet tier uses one Availability Zone",
    "CF-VPC-005": "Subnets leave no room in the VPC CIDR to grow",
    "CF-VPC-006": "VPCs are peered in a mesh with no transit gateway",
    "CF-WAF-001": "Load balancer or API stage has no WAF web ACL in this template",
}


def _imds_gap(options: Any, defers: bool) -> tuple[Severity, str] | None:
    """(severity, what is wrong) when MetadataOptions does not require IMDSv2, else None.

    options: the MetadataOptions object. defers: an instance that takes its metadata
    settings from a launch template (that template is checked on its own).
    Only literal values are judged: an intrinsic or variable gives no finding.
    """
    if options is not None and (not isinstance(options, dict) or _is_intrinsic(options)):
        return None
    options = options or {}
    tokens = options.get("HttpTokens")
    endpoint = options.get("HttpEndpoint")
    if endpoint == "disabled" or tokens == "required":
        return None
    if endpoint is not None and type(endpoint) is not str:
        return None  # endpoint from a variable or intrinsic: it may be disabled
    if tokens is None:
        if defers:
            return None
        severity: Severity = "Medium"
        detail = (
            "MetadataOptions.HttpTokens is not set. The instance then requires IMDSv2 only "
            "if its AMI declares ImdsSupport v2.0 or the account default requires it."
        )
    elif type(tokens) is str and tokens == "optional":
        severity = "High"
        detail = "MetadataOptions.HttpTokens is optional, so IMDSv1 requests are accepted."
    else:
        return None
    return severity, detail


def _imds_finding(res: Resource, template_path: Path, options: Any, defers: bool) -> Finding | None:
    """CF-EC2-001 for one instance or launch template."""
    gap = _imds_gap(options, defers)
    if gap is None:
        return None
    severity, detail = gap
    return Finding(
        id="CF-EC2-001",
        title="EC2 instance metadata does not require IMDSv2",
        severity=severity,
        category="Security",
        file=res.file or str(template_path),
        line=res.line,
        evidence=f"{res.name} ({res.source_type})",
        recommendation=(
            f"{detail} With IMDSv1, an SSRF bug in the workload can read the instance role's "
            "credentials. Set HttpTokens: required. "
            "In CDK: set requireImdsv2: true, or apply InstanceRequireImdsv2Aspect to the app."
        ),
    )
_IAM_TYPES = frozenset({"iam_policy", "iam_role", "iam_user", "iam_group"})

# CloudFront security policies, oldest first. Below TLSv1.2_2021 allows weak TLS or ciphers.
_CLOUDFRONT_TLS = (
    "SSLv3", "TLSv1", "TLSv1_2016", "TLSv1.1_2016", "TLSv1.2_2018", "TLSv1.2_2019",
    "TLSv1.2_2021", "TLSv1.2_2025", "TLSv1.3_2025",
)
_CLOUDFRONT_TLS_MIN = _CLOUDFRONT_TLS.index("TLSv1.2_2021")


def _cloudfront_findings(res: Resource, template_path: Path) -> List[Finding]:
    """CF-CF-001 (allow-all behavior), CF-CF-002 (old TLS policy), CF-CF-003 (no WebACLId),
    CF-CF-004 (S3 origin without Origin Access Control).

    Only literal values are judged. The default *.cloudfront.net certificate is not given
    a TLS finding: its minimum protocol cannot be set.
    """
    config = res.properties.get("DistributionConfig")
    if not isinstance(config, dict) or _is_intrinsic(config):
        return []
    out: List[Finding] = []

    def add(fid: str, severity: Severity, title: str, recommendation: str) -> None:
        out.append(Finding(
            id=fid, title=title, severity=severity, category="Security",
            file=res.file or str(template_path), line=res.line,
            evidence=f"{res.name} ({res.source_type})", recommendation=recommendation,
        ))

    behaviors = [("default", config.get("DefaultCacheBehavior"))]
    extra = config.get("CacheBehaviors")
    for item in extra if isinstance(extra, list) else []:
        path = item.get("PathPattern") if isinstance(item, dict) else None
        behaviors.append((path if type(path) is str else "a path", item))
    open_paths = [
        name for name, b in behaviors
        if isinstance(b, dict) and b.get("ViewerProtocolPolicy") == "allow-all"
    ]
    if open_paths:
        add("CF-CF-001", "Medium", "CloudFront behavior allows plain HTTP",
            f"Behaviors with ViewerProtocolPolicy allow-all: {', '.join(open_paths)}. "
            "Set redirect-to-https or https-only (Security Hub CloudFront.3). "
            "In CDK: viewerProtocolPolicy: ViewerProtocolPolicy.REDIRECT_TO_HTTPS.")

    cert = config.get("ViewerCertificate")
    if isinstance(cert, dict) and not _is_intrinsic(cert) and _flag(cert.get("CloudFrontDefaultCertificate")) is False:
        version = cert.get("MinimumProtocolVersion", "TLSv1")  # the default with your own certificate
        if type(version) is str and version in _CLOUDFRONT_TLS and _CLOUDFRONT_TLS.index(version) < _CLOUDFRONT_TLS_MIN:
            add("CF-CF-002", "Medium", "CloudFront allows TLS older than TLSv1.2_2021",
                f"MinimumProtocolVersion is {version}. Set TLSv1.2_2021 or newer "
                "(Security Hub CloudFront.15). "
                "In CDK: minimumProtocolVersion: SecurityPolicyProtocol.TLS_V1_2_2021.")

    if config.get("WebACLId") is None:
        add("CF-CF-003", "Low", "CloudFront distribution has no WAF web ACL",
            "Set WebACLId to an AWS WAF web ACL (scope CLOUDFRONT) to filter common attacks "
            "(Security Hub CloudFront.6). In CDK: webAclId on the Distribution.")
    out.extend(_s3_origin_findings(res, template_path, config))
    return out


# S3 REST endpoints: bucket.s3.amazonaws.com, bucket.s3.eu-north-1.amazonaws.com,
# bucket.s3-eu-north-1.amazonaws.com, bucket.s3.dualstack.eu-north-1.amazonaws.com.
_S3_REST_DOMAIN = re.compile(r"\.s3(?:[.-][a-z0-9-]+){0,2}\.amazonaws\.com(?:\.cn)?$", re.IGNORECASE)
# Website endpoints (bucket.s3-website-eu-north-1..., bucket.s3-website.eu-north-1...) cannot use OAC.
_S3_WEBSITE_DOMAIN = re.compile(r"\.s3-website[.-]", re.IGNORECASE)
# Terraform bucket attributes that are an S3 REST domain.
_S3_DOMAIN_ATTR = re.compile(r"\baws_s3_bucket\.[\w-]+\.bucket(?:_regional)?_domain_name\b")


def _is_s3_origin(origin: dict) -> bool:
    domain = origin.get("DomainName")
    if isinstance(domain, str) and _S3_WEBSITE_DOMAIN.search(domain):
        return False
    if origin.get("S3OriginConfig") is not None:
        return True
    # A Terraform expression is a str subclass: a template string or a bucket attribute.
    return isinstance(domain, str) and (
        _S3_REST_DOMAIN.search(domain) is not None or _S3_DOMAIN_ATTR.search(domain) is not None
    )


def _s3_origin_access(origin: dict) -> str | None:
    """"oac", "oai", "none", or None when unknown, for one S3 origin."""
    if origin.get("OriginAccessControlId") not in (None, ""):
        return "oac"
    config = origin.get("S3OriginConfig")
    if isinstance(config, dict) and _is_intrinsic(config):
        return None
    oai = config.get("OriginAccessIdentity") if isinstance(config, dict) else None
    if isinstance(oai, dict) and "Fn::Unresolved" in oai:  # a Terraform variable: unknown
        return None
    if oai not in (None, ""):
        return "oai"
    return "none"


def _s3_origin_findings(res: Resource, template_path: Path, config: dict) -> List[Finding]:
    """CF-CF-004: an S3 origin without Origin Access Control (Medium), or with only a
    legacy Origin Access Identity (Low)."""
    origins = config.get("Origins")
    by_access: dict[str, list[str]] = {}
    for i, origin in enumerate(origins if isinstance(origins, list) else []):
        if not isinstance(origin, dict) or _is_intrinsic(origin) or not _is_s3_origin(origin):
            continue
        access = _s3_origin_access(origin)
        if access in ("oai", "none"):
            name = origin.get("Id")
            by_access.setdefault(access, []).append(name if type(name) is str else f"origin {i + 1}")
    if not by_access:
        return []
    # One finding per distribution: findings are deduplicated on id, file and evidence.
    none, oai = by_access.get("none", []), by_access.get("oai", [])
    parts = []
    if none:
        parts.append(f"No OAC or OAI on origins: {', '.join(none)}; the bucket must then be "
                     "public for CloudFront to read it.")
    if oai:
        parts.append(f"Legacy OAI on origins: {', '.join(oai)}; OAI does not support SSE-KMS "
                     "or newer Regions.")
    return [Finding(
        id="CF-CF-004",
        title=("CloudFront S3 origin has no Origin Access Control" if none
               else "CloudFront S3 origin uses a legacy Origin Access Identity"),
        severity="Medium" if none else "Low",
        category="Security",
        file=res.file or str(template_path),
        line=res.line,
        evidence=f"{res.name} ({res.source_type})",
        recommendation=(
            " ".join(parts)
            + " Create an AWS::CloudFront::OriginAccessControl, set OriginAccessControlId on the "
            "origin, and allow cloudfront.amazonaws.com with aws:SourceArn of the distribution "
            "in the bucket policy (Security Hub CloudFront.13). "
            "In CDK: origins.S3BucketOrigin.withOriginAccessControl(bucket)."
        ),
    )]


# The managed CachingDisabled cache policy. A behavior using it does not cache, and so does not compress.
_CACHING_DISABLED_POLICY = "4135ea2d-6df8-44a3-9df3-4b5a84be39ad"
# Path patterns that plainly serve static files. A longer path such as /api/assets/* is not judged.
_STATIC_PATH = re.compile(
    r"\*\.(?:js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|otf|eot)$"
    r"|^/?(?:_next/)?(?:static|assets|images|img|fonts|css|js)/\*$",
    re.IGNORECASE,
)
# An S3 website endpoint, as a literal, a CloudFormation attribute or a Terraform attribute. It only speaks HTTP.
_S3_WEBSITE_ORIGIN = re.compile(r"s3-website|website_endpoint|website_domain|WebsiteURL")


def _names_one_origin(value: Any) -> bool:
    """True when an origin id can be compared. Two unknown Terraform values are not the same id."""
    return value is not None and not (isinstance(value, dict) and "Fn::Unresolved" in value)


def _readable(value: Any) -> TypeGuard[dict]:
    return isinstance(value, dict) and not _is_intrinsic(value)


def _unset(block: Any, key: str) -> bool:
    """True when a {key: value} block is missing or does not set key; False when the block is
    an intrinsic such as Fn::If, or not a map, so the scan cannot read it."""
    if block is None:
        return True
    return _readable(block) and not block.get(key)


def _origins_behind(config: dict, target: Any) -> list[dict] | None:
    """The origins a behavior's TargetOriginId leads to, through an origin group too. None when the
    scan cannot tie them. With one origin, every behavior goes there."""
    origins = config.get("Origins")
    if not isinstance(origins, list) or not origins:
        return None
    if len(origins) == 1:
        return [origins[0]] if _readable(origins[0]) else None
    if not _names_one_origin(target):
        return None
    known = [o for o in origins if _readable(o)]
    direct = [o for o in known if o.get("Id") == target]
    if direct:
        return direct
    groups = config.get("OriginGroups")
    items = groups.get("Items") if isinstance(groups, dict) else None
    for group in items if isinstance(items, list) else []:
        if not (isinstance(group, dict) and group.get("Id") == target):
            continue
        members = group.get("Members")
        listed = members.get("Items") if isinstance(members, dict) else None
        ids = [m.get("OriginId") for m in listed if isinstance(m, dict)] if isinstance(listed, list) else []
        ids = [i for i in ids if _names_one_origin(i)]
        found = [o for o in known if o.get("Id") in ids]
        return found if found and isinstance(listed, list) and len(found) == len(listed) else None
    return None


def _changes_request(behavior: dict) -> bool:
    """True when a function may rewrite the request, such as / to /index.html. Unknown counts."""
    for key in ("FunctionAssociations", "LambdaFunctionAssociations"):
        value = behavior.get(key)
        if value is None:
            continue
        if not isinstance(value, list):
            return True
        for item in value:
            if not isinstance(item, dict) or item.get("EventType") not in ("viewer-response", "origin-response"):
                return True
    return False


def _default_goes_to_s3(config: dict) -> bool:
    """True when the default behavior serves an S3 origin, so the root URL reaches the bucket.

    When the target cannot be tied, every origin must be a readable S3 origin: a distribution that
    also has an API origin may send its root URL to the API.
    """
    default = config.get("DefaultCacheBehavior")
    origins = config.get("Origins")
    if not _readable(default) or _changes_request(default) or not isinstance(origins, list):
        return False
    behind = _origins_behind(config, default.get("TargetOriginId"))
    if behind is None:
        if not all(_readable(o) for o in origins):
            return False
        behind = origins
    return bool(behind) and all(_is_s3_origin(o) and o.get("CustomOriginConfig") is None for o in behind)


def _no_origin_group(config: dict) -> bool:
    """True when no origin group with two or more origins is set. Unknown is not judged."""
    groups = config.get("OriginGroups")
    if groups is None:
        return True
    if not _readable(groups):
        return False
    items = groups.get("Items")
    if items is None:
        return True
    if not isinstance(items, list):
        return False
    for group in items:
        members = group.get("Members") if _readable(group) else None
        listed = members.get("Items") if _readable(members) else None
        if not isinstance(listed, list) or len(listed) >= 2:
            return False
    return True


def _custom_origins(config: dict) -> list[tuple[str, dict, dict]]:
    """(name, origin, CustomOriginConfig) for each origin with custom settings the scan can read."""
    origins = config.get("Origins")
    out = []
    for i, origin in enumerate(origins if isinstance(origins, list) else []):
        if not _readable(origin) or origin.get("S3OriginConfig") is not None:
            continue
        settings = origin.get("CustomOriginConfig")
        if _readable(settings):
            name = origin.get("Id")
            out.append((name if type(name) is str else f"origin {i + 1}", origin, settings))
    return out


def _plain_http_origins(config: dict, behaviors: list[tuple[str, dict]]) -> tuple[list[str], list[str]]:
    """Custom origins that get plain HTTP: (http-only, match-viewer behind an allow-all behavior).
    S3 website endpoints are left out: they cannot use HTTPS."""
    http_only, matching = [], []
    open_targets = [
        _origins_behind(config, b.get("TargetOriginId")) or []
        for _, b in behaviors if b.get("ViewerProtocolPolicy") == "allow-all"
    ]
    for name, origin, settings in _custom_origins(config):
        if _S3_WEBSITE_ORIGIN.search(json.dumps(origin.get("DomainName"), default=str)):
            continue
        policy = settings.get("OriginProtocolPolicy")
        if policy == "http-only":
            http_only.append(name)
        elif policy == "match-viewer" and any(origin is o for target in open_targets for o in target):
            matching.append(name)
    return http_only, matching


def _compress_off(behavior: dict) -> bool:
    """True when turning on Compress would work. The CachingDisabled policy cannot compress, and a
    cache policy the scan cannot read may be that policy."""
    policy = behavior.get("CachePolicyId")
    if policy is not None and (type(policy) is not str or policy.lower() == _CACHING_DISABLED_POLICY):
        return False
    return _flag(behavior.get("Compress")) is False


def _may_log_in_realtime(config: dict) -> bool:
    """True when a behavior sends real-time logs, or a behavior the scan cannot read might."""
    default = config.get("DefaultCacheBehavior")
    extra = config.get("CacheBehaviors")
    if extra is not None and not isinstance(extra, list):
        return True
    behaviors = [default, *(extra or [])]
    return any(not _readable(b) or b.get("RealtimeLogConfigArn") not in (None, "") for b in behaviors)


def _has_log_delivery(dist: Resource, sources: List[Resource], usable: List[Resource]) -> bool:
    """True when a v2 standard logging delivery source names the distribution. A source the scan
    cannot tie to any resource counts for all distributions."""
    for source in sources:
        arn = source.properties.get("ResourceArn")
        if _value_mentions(arn, dist.name):
            return True
        if type(arn) is str:  # a literal ARN of another distribution still counts: it cannot be tied
            if ":cloudfront:" in arn:
                return True
            continue
        if not any(_value_mentions(arn, r.name) for r in usable if r is not source):
            return True
    return False


def _cloudfront_settings_findings(resources: List[Resource], template_path: Path) -> List[Finding]:
    """Logging (CF-CF-005), price class (CF-CF-006), compression (CF-CF-007), default root object
    (CF-CF-008), origin failover (CF-CF-009), origin TLS (CF-CF-010, CF-CF-011), dedicated IP
    certificates (CF-CF-012) and caching on static paths (CF-CF-013). A value the scan cannot read
    is not judged."""
    usable = [r for r in resources if not r.malformed]
    dists = [r for r in usable if r.type == "cloudfront_distribution"]
    sources = [r for r in usable if r.type == "cloudwatch_log_delivery_source"]
    out: List[Finding] = []

    def add(res: Resource, check_id: str, title: str, severity: Severity, category: str,
            recommendation: str) -> None:
        out.append(Finding(
            id=check_id, title=title, severity=severity, category=category,
            file=res.file or str(template_path), line=res.line,
            evidence=f"{res.name} ({res.source_type})", recommendation=recommendation,
        ))

    for dist in dists:
        config = dist.properties.get("DistributionConfig")
        if not _readable(config):
            continue
        behaviors: list[tuple[str, dict]] = []
        if _readable(config.get("DefaultCacheBehavior")):
            behaviors.append(("default", config["DefaultCacheBehavior"]))
        extra = config.get("CacheBehaviors")
        for item in extra if isinstance(extra, list) else []:
            if _readable(item):
                path = item.get("PathPattern")
                behaviors.append((path if type(path) is str else "a path", item))

        if (config.get("Logging") is None and not _may_log_in_realtime(config)
                and not _has_log_delivery(dist, sources, usable)):
            add(dist, "CF-CF-005", "CloudFront distribution has no access logs", "Low", "Operational Excellence",
                "This distribution has no Logging, no real-time log config on a behavior, and no log delivery "
                "source, so requests cannot be traced after an incident. Set Logging to an S3 bucket "
                "(Security Hub CloudFront.5 reads only this legacy standard logging), or deliver standard logs "
                "with AWS::Logs::DeliverySource. In CDK: enableLogging: true and logBucket on the Distribution.")

        # A multi-tenant distribution has no price class.
        price = config.get("PriceClass")
        if config.get("ConnectionMode") in (None, "direct") and price in (None, "PriceClass_All"):
            add(dist, "CF-CF-006", "CloudFront distribution uses all edge locations", "Low", "Cost Optimization",
                f"PriceClass is {price or 'unset, which means PriceClass_All'}. If most viewers are in North "
                "America, Europe or Asia, PriceClass_100 or PriceClass_200 can cost less, with slower responses "
                "for viewers elsewhere. Keep this if you serve viewers worldwide. "
                "In CDK: priceClass: cloudfront.PriceClass.PRICE_CLASS_100.")

        uncompressed = [name for name, b in behaviors if _compress_off(b)]
        if uncompressed:
            add(dist, "CF-CF-007", "CloudFront behavior does not compress responses", "Low", "Sustainability",
                f"Compress is not true on behaviors: {', '.join(uncompressed)}, so text files cost more to send "
                "and take longer to load. Set Compress to true, and use a cache policy that allows Gzip and "
                "Brotli. In CDK: compress: true on the behavior.")

        if config.get("DefaultRootObject") in (None, "") and _default_goes_to_s3(config):
            add(dist, "CF-CF-008", "CloudFront distribution with an S3 origin has no default root object", "Low",
                "Security",
                "The default behavior serves an S3 origin and DefaultRootObject is not set, so a request for "
                "the root URL goes to the bucket itself and may expose a listing or an error from S3 "
                "(Security Hub CloudFront.1). Set DefaultRootObject, such as index.html. "
                "In CDK: defaultRootObject on the Distribution.")

        if _no_origin_group(config):
            add(dist, "CF-CF-009", "CloudFront distribution has no origin failover", "Low", "Reliability",
                "No origin group with two origins is set, so CloudFront has nothing to fail over to when the "
                "origin is down (Security Hub CloudFront.4). This also reports a distribution with one origin: "
                "many have one on purpose, and then you can ignore this. If this content must stay up, add a "
                "second origin and an origin group. In CDK: origins.OriginGroup.")

        http_only, matching = _plain_http_origins(config, behaviors)
        if http_only or matching:
            parts = []
            if http_only:
                parts.append(f"OriginProtocolPolicy is http-only on origins: {', '.join(http_only)}.")
            if matching:
                parts.append(f"OriginProtocolPolicy is match-viewer on origins: {', '.join(matching)}, behind a "
                             "behavior with ViewerProtocolPolicy allow-all.")
            add(dist, "CF-CF-010", "CloudFront sends plain HTTP to a custom origin", "Medium", "Security",
                f"{' '.join(parts)} Traffic between CloudFront and the origin can then be read or changed "
                "(Security Hub CloudFront.9). Set https-only, and give the origin a certificate. "
                "In CDK: protocolPolicy: cloudfront.OriginProtocolPolicy.HTTPS_ONLY on the origin.")

        weak = [
            name for name, _o, settings in _custom_origins(config)
            if isinstance(settings.get("OriginSSLProtocols"), list) and "SSLv3" in settings["OriginSSLProtocols"]
        ]
        if weak:
            add(dist, "CF-CF-011", "CloudFront allows SSLv3 to a custom origin", "Medium", "Security",
                f"OriginSSLProtocols includes SSLv3 on origins: {', '.join(weak)}, and SSLv3 is deprecated and "
                "not secure (Security Hub CloudFront.10). Allow only TLSv1.2. "
                "In CDK: originSslProtocols: [cloudfront.OriginSslPolicy.TLS_V1_2] on the origin.")

        cert = config.get("ViewerCertificate")
        if _readable(cert) and cert.get("SslSupportMethod") == "vip":
            add(dist, "CF-CF-012", "CloudFront certificate uses a dedicated IP address", "Low", "Cost Optimization",
                "SslSupportMethod is vip, which has a large monthly charge for dedicated IP addresses at each "
                "edge location. Set sni-only, unless you must serve very old clients without SNI "
                "(Security Hub CloudFront.8). In CDK: sslSupportMethod: cloudfront.SSLMethod.SNI.")

        no_cache = [
            name for name, b in behaviors
            if type(b.get("PathPattern")) is str and _STATIC_PATH.search(b["PathPattern"])
            and type(b.get("CachePolicyId")) is str and b["CachePolicyId"].lower() == _CACHING_DISABLED_POLICY
        ]
        if no_cache:
            add(dist, "CF-CF-013", "CloudFront does not cache static paths", "Low", "Performance Efficiency",
                f"Behaviors with the managed CachingDisabled policy on static paths: {', '.join(no_cache)}. Each "
                "request for these files goes to the origin. Use the managed CachingOptimized policy, and name "
                "files by content hash so a new version gets a new URL. "
                "In CDK: cachePolicy: cloudfront.CachePolicy.CACHING_OPTIMIZED.")
    return out


def _references(text: str, name: str) -> bool:
    """True when a dumped ResourceArn refers to a resource by logical id or Terraform address."""
    if "." in name:  # Terraform address: aws_lb.app -> aws_lb.app.arn, aws_lb.app[0].arn
        return re.search(rf"(?<![\w.]){re.escape(name)}(?:\[[^\]]*\])?\.", text) is not None
    return f'"{name}"' in text or f"${{{name}}}" in text or f"${{{name}." in text


def _waf_coverage(resources: List[Resource], *extra_types: str) -> tuple[set[str], bool]:
    """Names of ALBs and API stages, and of any extra types, a WAF association in this template
    points at.

    The second value is True when an association points at something the scan cannot
    tie to a resource: it may then cover any of them.
    """
    targets = [r.name for r in resources if r.type in ("lb", "api_gateway_stage", *extra_types)]
    covered: set[str] = set()
    unlinked = False
    for r in resources:
        if r.type != "waf_association":
            continue
        arn = r.properties.get("ResourceArn")
        text = arn if type(arn) is str else json.dumps(arn, default=str)
        hits = {name for name in targets if _references(text, name)}
        covered |= hits
        unlinked = unlinked or not hits
    return covered, unlinked


def _rotation_coverage(resources: List[Resource]) -> tuple[set[str], bool]:
    """Names of secrets a rotation schedule in this template points at.

    A schedule points at a secret by Ref / Terraform address, or by the secret's literal
    name. The second value is True when a schedule points at something the scan cannot
    tie to a secret: it may then rotate any of them.
    """
    secrets = [r for r in resources if r.type == "secretsmanager_secret"]
    covered: set[str] = set()
    unlinked = False
    for r in resources:
        if r.type != "secretsmanager_secret_rotation":
            continue
        target = r.properties.get("SecretId")
        text = target if type(target) is str else json.dumps(target, default=str)
        hits = {s.name for s in secrets if _references(text, s.name) or _names_secret(target, s)}
        covered |= hits
        unlinked = unlinked or not hits
    return covered, unlinked


def _names_secret(target: Any, secret: Resource) -> bool:
    """A literal SecretId that is the secret's Name, or its ARN (which ends ':secret:<Name>-<6 chars>')."""
    name = secret.properties.get("Name")
    if type(target) is not str or type(name) is not str:
        return False
    return target == name or re.search(rf":secret:{re.escape(name)}-[A-Za-z0-9]{{6}}$", target) is not None


def _rotation_finding(res: Resource, template_path: Path) -> Finding:
    """CF-SM-001 for a secret that no rotation schedule in this template points at."""
    return Finding(
        id="CF-SM-001",
        title="Secrets Manager secret is not rotated",
        severity="Medium",
        category="Security",
        file=res.file or str(template_path),
        line=res.line,
        evidence=f"{res.name} ({res.source_type})",
        recommendation=(
            "No AWS::SecretsManager::RotationSchedule (Terraform aws_secretsmanager_secret_rotation) "
            "in this template points at it, so the secret keeps its value until someone changes "
            "it by hand (Security Hub SecretsManager.1). Add a rotation schedule with a rotation "
            "Lambda or a hosted rotation function. A secret for a third-party credential that "
            "cannot be rotated this way can exclude CF-SM-001. In CDK: secret.addRotationSchedule()."
        ),
    )


_PASSWORD_CLASSES = ("RequireLowercase", "RequireUppercase", "RequireNumbers", "RequireSymbols")


def _cognito_findings(res: Resource, template_path: Path) -> List[Finding]:
    """CF-COG-001 (MFA off), CF-COG-002 (weak password policy), CF-COG-003 (no threat protection)."""
    props = res.properties
    out: List[Finding] = []

    def add(fid: str, severity: Severity, title: str, recommendation: str) -> None:
        out.append(Finding(
            id=fid, title=title, severity=severity, category="Security",
            file=res.file or str(template_path), line=res.line,
            evidence=f"{res.name} ({res.source_type})", recommendation=recommendation,
        ))

    mfa = props.get("MfaConfiguration")
    if mfa is None or mfa == "OFF":
        add("CF-COG-001", "High", "Cognito user pool does not use MFA",
            f"MfaConfiguration is {'not set (OFF)' if mfa is None else 'OFF'}, so a password alone "
            "signs a user in. Set it to ON, or to OPTIONAL with threat protection, and enable "
            "EnabledMfas (SOFTWARE_TOKEN_MFA). In CDK: mfa: cognito.Mfa.REQUIRED.")

    weak = _weak_password_policy(props.get("Policies"))
    if weak:
        add("CF-COG-002", "Medium", "Cognito password policy is weak",
            f"{weak} Set Policies.PasswordPolicy.MinimumLength to 12 or more and require "
            "lowercase, uppercase, numbers and symbols. "
            "In CDK: passwordPolicy with minLength: 12 and every require flag set to true.")

    add_ons = props.get("UserPoolAddOns")
    if add_ons is None:
        mode: Any = None
    elif isinstance(add_ons, dict) and not _is_intrinsic(add_ons):
        mode = add_ons.get("AdvancedSecurityMode")
    else:
        mode = "unknown"  # an intrinsic: not judged
    if mode is None or mode == "OFF":
        tier = props.get("UserPoolTier", "ESSENTIALS")
        plan = "" if type(tier) is not str or tier == "PLUS" else (
            "Threat protection needs the Plus feature plan (UserPoolTier: PLUS), which costs more "
            "per active user. ")
        add("CF-COG-003", "Low", "Cognito threat protection is off",
            "UserPoolAddOns.AdvancedSecurityMode is not set or OFF, so compromised-credential and "
            f"adaptive-authentication checks do not run. {plan}Set it to ENFORCED, or AUDIT to "
            "log risks first. In CDK: featurePlan: cognito.FeaturePlan.PLUS and "
            "standardThreatProtectionMode: cognito.StandardThreatProtectionMode.FULL_FUNCTION.")
    return out


def _weak_password_policy(policies: Any) -> str | None:
    """Why the password policy is weak, or None when it is strong or cannot be read.

    No PasswordPolicy means the Cognito default: 8 characters, every character class.
    Inside a PasswordPolicy, an unset class requirement is false.
    """
    if policies is not None and (not isinstance(policies, dict) or _is_intrinsic(policies)):
        return None
    policy = (policies or {}).get("PasswordPolicy")
    if policy is None:
        return "No PasswordPolicy is set, so Cognito requires only 8 characters."
    if not isinstance(policy, dict) or _is_intrinsic(policy):
        return None
    reasons = []
    length = policy.get("MinimumLength", 8)
    if type(length) is str and length.isdigit():
        length = int(length)
    if type(length) is int and length < 12:
        reasons.append(f"MinimumLength is {length}.")
    flags = {k: _flag(policy.get(k)) for k in _PASSWORD_CLASSES}
    if None not in flags.values():
        missing = [k for k, on in flags.items() if not on]
        if len(missing) == len(_PASSWORD_CLASSES):
            reasons.append("No character class is required.")
    return " ".join(reasons) or None


def _gp2_finding(res: Resource, template_path: Path) -> Finding | None:
    """CF-EBS-002: a volume on gp2, set or by default (AWS::EC2::Volume and aws_ebs_volume
    default to gp2). The estimate needs a literal Size; a volume sized by its snapshot has none."""
    volume_type = res.properties.get("VolumeType", "gp2")
    if volume_type != "gp2":
        return None  # another type, or an intrinsic
    finding = Finding(
        id="CF-EBS-002",
        title="EBS volume uses gp2 instead of gp3",
        severity="Low",
        category="Cost Optimization",
        file=res.file or str(template_path),
        line=res.line,
        evidence=f"{res.name} ({res.source_type})",
        recommendation=(
            ("VolumeType is gp2." if "VolumeType" in res.properties else "VolumeType is not set, so it is gp2.")
            + " gp3 costs about 20% less per GB and includes 3,000 IOPS and 125 MB/s at any "
            "size. Set VolumeType to gp3. Over 1,000 GiB, set Iops to keep the gp2 baseline "
            "(3 per GiB); over 170 GiB, set Throughput if the workload needs more than 125 MB/s. "
            "In CDK: volumeType: ec2.EbsDeviceVolumeType.GP3."
        ),
    )
    return estimates.apply(finding, estimates.gp2_volume(res.properties.get("Size")))


def _eips_in_use(resources: List[Resource]) -> set[str]:
    """Elastic IPs another resource in this template refers to (a NAT gateway's AllocationId,
    an EIPAssociation, a load balancer's SubnetMappings, ...), or that name their instance."""
    eips = [r for r in resources if r.type == "eip"]
    used = {e.name for e in eips if e.properties.get("InstanceId") or e.properties.get("NetworkInterfaceId")}
    for r in resources:
        if r.type == "eip":
            continue
        if r.source_type.startswith("AWS::"):
            text = json.dumps(r.properties, default=str)
            used |= {e.name for e in eips if _references(text, e.name)}
        else:
            used |= {e.name for e in eips if e.name in r.references}
    return used


def _eip_finding(res: Resource, template_path: Path) -> Finding | None:
    """CF-EIP-001: an Elastic IP nothing in this template uses. Public IPv4 addresses are
    billed by the hour attached or not; one from your own BYOIP pool is not."""
    pool = res.properties.get("PublicIpv4Pool")
    if pool is not None and pool != "amazon":
        return None
    finding = Finding(
        id="CF-EIP-001",
        title="Elastic IP is not used in this template",
        severity="Low",
        category="Cost Optimization",
        file=res.file or str(template_path),
        line=res.line,
        evidence=f"{res.name} ({res.source_type})",
        recommendation=(
            "No NAT gateway, instance, network interface, association or load balancer in this "
            "template uses it, and every public IPv4 address is billed by the hour. If nothing "
            "outside the template uses it either, release it."
        ),
    )
    return estimates.apply(finding, estimates.idle_public_ipv4())


def _autoscaled_tables(resources: List[Resource]) -> tuple[set[str], bool]:
    """DynamoDB tables an Application Auto Scaling target in this template scales.

    A target names its table in ResourceId (table/<name>): by Ref, Terraform address or the
    table's literal name. The second value is True when a DynamoDB target names something
    the scan cannot tie to a table: it may then scale any of them.
    """
    tables = [r for r in resources if r.type == "dynamodb_table"]
    covered: set[str] = set()
    unlinked = False
    for r in resources:
        if r.type != "scalable_target":
            continue
        namespace = r.properties.get("ServiceNamespace")
        if type(namespace) is str and namespace != "dynamodb":
            continue
        target = r.properties.get("ResourceId")
        text = target if type(target) is str else json.dumps(target, default=str)
        if "/index/" in text:
            continue  # scales a global secondary index, not the table's own capacity
        hits = {
            t.name for t in tables
            if _references(text, t.name) or t.name in r.references
            or (type(t.properties.get("TableName")) is str
                and re.search(rf"table/{re.escape(t.properties['TableName'])}(?:$|[\"/])", text) is not None)
        }
        covered |= hits
        unlinked = unlinked or not hits
    return covered, unlinked


# Services with a free gateway VPC endpoint: (service name suffix, check id, label).
_GATEWAY_SERVICES = (("s3", "CF-VPC-002", "S3"), ("dynamodb", "CF-VPC-003", "DynamoDB"))


def _endpoint_service(value: Any) -> str | None:
    """The service an endpoint's ServiceName names: "s3", "dynamodb", "" for another
    service, or None when the scan cannot tell (a Ref, a data source, a variable)."""
    if isinstance(value, dict) and len(value) == 1:
        fn, arg = next(iter(value.items()))
        if fn == "Fn::Sub":
            value = arg[0] if isinstance(arg, list) and arg else arg
        elif fn == "Fn::Join" and isinstance(arg, list) and len(arg) == 2 \
                and type(arg[0]) is str and isinstance(arg[1], list):
            value = arg[0].join(p if type(p) is str else "${x}" for p in arg[1])
    if not isinstance(value, str) or value.endswith("}"):
        return None
    match = re.search(r"\.(s3|dynamodb)$", value)
    if match:
        return match.group(1)
    # A service name ends in a literal segment: com.amazonaws.<region>.ec2, aws.sagemaker...
    return "" if re.match(r"^(?:com\.amazonaws|aws)\.", value) else None


def _endpoint_is_gateway(res: Resource) -> bool | None:
    """Gateway is the default type in CloudFormation and Terraform. None: not readable."""
    if "VpcEndpointType" in res.unresolved:
        return None
    kind = res.properties.get("VpcEndpointType", "Gateway")
    return kind.lower() == "gateway" if type(kind) is str else None


def _points_at(res: Resource, key: str, target: Resource) -> bool:
    """True when res refers to target: in property key (CloudFormation), or anywhere in
    the block (Terraform)."""
    if res.source_type.startswith("AWS::"):
        value = res.properties.get(key)
        text = value if type(value) is str else json.dumps(value, default=str)
        return _references(text, target.name)
    return target.name in res.references



# Engine family -> (default port, parameter that enforces TLS, values that turn it on).
_RDS_ENGINES: dict[str, tuple[int, str, tuple[str, ...]]] = {
    "aurora-postgresql": (5432, "rds.force_ssl", ("1",)),
    "aurora-mysql": (3306, "require_secure_transport", ("on", "1", "true")),
    "aurora": (3306, "require_secure_transport", ("on", "1", "true")),
    "postgres": (5432, "rds.force_ssl", ("1",)),
    "mysql": (3306, "require_secure_transport", ("on", "1", "true")),
    "mariadb": (3306, "require_secure_transport", ("on", "1", "true")),
    "sqlserver": (1433, "rds.force_ssl", ("1",)),
    "oracle": (1521, "", ()),  # TLS is an option group setting, not read
    "db2": (50000, "", ()),
}
# Engines with IAM database authentication and Graviton (db.*g) instance classes.
_RDS_OPEN_SOURCE = ("aurora", "mysql", "mariadb", "postgres")
_DEFAULT_DB_USERS = frozenset({"admin", "postgres", "root", "sa", "administrator", "master", "awsuser"})
_GRAVITON_CLASS = re.compile(r"^db\.[a-z]+\d+g[a-z]*\.")


def _rds_engine(props: dict) -> str | None:
    """The engine family key in _RDS_ENGINES, or None when unknown."""
    engine = props.get("Engine")
    if not isinstance(engine, str):
        return None
    engine = engine.strip().lower()
    for family in _RDS_ENGINES:  # aurora-* before aurora, before the plain engines
        if engine == family or engine.startswith(family + "-"):
            return family
    return None


def _major_version(value: Any) -> int | None:
    if isinstance(value, (int, float)):
        return int(value)
    if isinstance(value, str):
        match = re.match(r"\s*(\d+)", value)
        return int(match.group(1)) if match else None
    return None


def _ssl_enforced(res: Resource, family: str, param_groups: List[Resource]) -> bool | None:
    """True when the linked parameter group turns TLS on, False when it does not (or no
    group / a default group is linked), None when the group cannot be read.

    RDS for PostgreSQL 15 and later sets rds.force_ssl=1 in its default parameter groups,
    and a custom group starts from those defaults, so only an explicit 0 turns it off.
    """
    _port, name, on = _RDS_ENGINES[family]
    key = "DBClusterParameterGroupName" if res.type == "rds_cluster" else "DBParameterGroupName"
    if key in res.unresolved or "EngineVersion" in res.unresolved:
        return None
    linked = res.properties.get(key)
    default_group = linked is None or (isinstance(linked, str) and linked.lower().startswith("default."))
    group = None if default_group else next((g for g in param_groups if _points_at(res, key, g) or (
        isinstance(linked, str) and g.properties.get("Name") == linked)), None)
    # PostgreSQL's major version, from EngineVersion or the group family (postgres16). With
    # neither, AWS picks the current default major, which is 15 or later: unknown here.
    major = _major_version(res.properties.get("EngineVersion"))
    if major is None and group is not None:
        major = _major_version(re.sub(r"^\D+", "", str(group.properties.get("Family", ""))))
    if family == "postgres" and major is None:
        on_by_default: bool | None = None
    else:
        on_by_default = family == "postgres" and major is not None and major >= 15
    if default_group:
        return on_by_default
    if group is None or group.malformed or "Parameters" in group.unresolved:
        return None
    params = group.properties.get("Parameters")
    if not isinstance(params, dict) or _is_intrinsic(params):
        return None
    if name not in params:
        return on_by_default
    value = params[name]
    if isinstance(value, bool):
        value = "1" if value else "0"
    if not isinstance(value, (str, int)):
        return None
    return str(value).strip().lower() in on


def _rds_settings_findings(
    res: Resource, template_path: Path, param_groups: List[Resource]
) -> List[Finding]:
    """CF-RDS-006..014 on a DB instance or cluster.

    An Aurora member instance (DBClusterIdentifier) takes its engine settings from the
    cluster, so it is judged only for what is set per instance: enhanced monitoring, minor
    version upgrades and the instance class.
    """
    props = res.properties
    instance = res.type == "db_instance"
    member = instance and "DBClusterIdentifier" in props
    restored = any(k in props for k in ("SnapshotIdentifier", "DBSnapshotIdentifier",
                                         "SourceDBInstanceIdentifier", "SourceDBClusterIdentifier"))
    family = _rds_engine(props)
    open_source = family is not None and family.startswith(_RDS_OPEN_SOURCE)
    aurora = family is not None and family.startswith("aurora")
    out: List[Finding] = []

    def add(check_id: str, title: str, severity: Severity, category: str, recommendation: str) -> None:
        out.append(Finding(
            id=check_id, title=title, severity=severity, category=category,
            file=res.file or str(template_path), line=res.line,
            evidence=f"{res.name} ({res.source_type})", recommendation=recommendation,
        ))

    owns_settings = not member and not (instance and aurora)
    if owns_settings and family is not None and _RDS_ENGINES[family][1]:
        if _ssl_enforced(res, family, param_groups) is False:
            param = _RDS_ENGINES[family][1]
            value = "1" if param == "rds.force_ssl" else "ON"
            group = "DB cluster parameter group" if res.type == "rds_cluster" else "DB parameter group"
            add("CF-RDS-006", "RDS does not require TLS connections", "Medium", "Security",
                f"Link a {group} that sets {param} to {value}, so clients cannot connect in clear "
                "text. A default parameter group does not set it. In CDK: parameters: "
                f"{{ '{param}': '{value}' }} on an rds.ParameterGroup.")

    if instance:
        interval = props.get("MonitoringInterval")
        if interval is None or interval in (0, "0"):
            add("CF-RDS-007", "RDS enhanced monitoring not enabled", "Low", "Operational Excellence",
                "Set MonitoringInterval (for example 60) and MonitoringRoleArn, so OS metrics are "
                "collected for the DB instance (Security Hub RDS.6). In CDK: monitoringInterval: "
                "Duration.seconds(60).")

    if owns_settings and open_source and _flag(props.get("EnableIAMDatabaseAuthentication")) is False:
        control = "RDS.12" if res.type == "rds_cluster" else "RDS.10"
        add("CF-RDS-008", "RDS IAM database authentication not enabled", "Low", "Security",
            "Set EnableIAMDatabaseAuthentication: true, so apps can connect with short-lived IAM "
            f"tokens instead of a stored password (Security Hub {control}). In CDK: "
            "iamAuthentication: true.")

    # Unset means on (the AWS default), so only an explicit false counts.
    auto_minor = props.get("AutoMinorVersionUpgrade")
    if auto_minor is not None and _flag(auto_minor) is False:
        add("CF-RDS-009", "RDS automatic minor version upgrades are off", "Low", "Security",
            "Set AutoMinorVersionUpgrade: true, so security patches in minor engine versions are "
            "applied in the maintenance window (Security Hub RDS.13).")

    if owns_settings and _flag(props.get("CopyTagsToSnapshot")) is False:
        control = "RDS.16" if res.type == "rds_cluster" else "RDS.17"
        add("CF-RDS-010", "RDS does not copy tags to snapshots", "Low", "Operational Excellence",
            "Set CopyTagsToSnapshot: true, so snapshots carry the owner and cost tags (Security Hub "
            f"{control}). In CDK: copyTagsToSnapshot: true.")

    if owns_settings and family is not None:
        exports = props.get("EnableCloudwatchLogsExports")
        if exports is None or exports == []:
            add("CF-RDS-011", "RDS logs are not exported to CloudWatch Logs", "Low", "Operational Excellence",
                "Set EnableCloudwatchLogsExports to the engine's logs (for example postgresql, or "
                "error, general and slowquery for MySQL), so they are kept and searchable (Security "
                "Hub RDS.9). In CDK: cloudwatchLogsExports.")

    if owns_settings and family is not None and not restored:
        port = props.get("Port")
        default_port = _RDS_ENGINES[family][0]
        if port is None or str(port).strip() == str(default_port):
            add("CF-RDS-012", "RDS uses the engine's default port", "Low", "Security",
                f"Set Port to something other than {default_port}. It does not stop a targeted "
                "attack, but it drops much automated scanning (Security Hub RDS.23). In CDK: port.")
        user = props.get("MasterUsername")
        if isinstance(user, str) and user.strip().lower() in _DEFAULT_DB_USERS:
            control = "RDS.24" if res.type == "rds_cluster" else "RDS.25"
            add("CF-RDS-013", "RDS uses a default master username", "Low", "Security",
                f"MasterUsername is {user!r}, a name attackers try first. Use a custom name (Security "
                f"Hub {control}). It can only be set when the database is created. In CDK: "
                "credentials: rds.Credentials.fromGeneratedSecret('<custom name>').")

    db_class = props.get("DBInstanceClass") if instance else props.get("DBClusterInstanceClass")
    if open_source and isinstance(db_class, str) and db_class.startswith("db.") \
            and db_class != "db.serverless" and not _GRAVITON_CLASS.match(db_class):
        add("CF-RDS-014", "RDS instance class is not Graviton", "Low", "Cost Optimization",
            f"{db_class} is x86. The Graviton class of the same size (db.r7g, db.m7g, db.t4g) costs "
            "less for the same work on this engine. In CDK: ec2.InstanceClass.R7G or M7G.")
    return out


# A value the scan cannot read: an intrinsic, or a Terraform expression.
_UNKNOWN = object()


def _lb_attribute(attrs: Any, key: str) -> Any:
    """An ELBv2 LoadBalancerAttributes value as lower-case text, None when not set, or
    _UNKNOWN when the list or the value is not a literal."""
    if attrs is None:
        return None
    if not isinstance(attrs, list):
        return _UNKNOWN
    unknown = False
    for item in attrs:
        if not isinstance(item, dict) or _is_intrinsic(item):
            unknown = True  # an Fn::If or other intrinsic item may set the key
            continue
        if item.get("Key") != key:
            continue
        value = item.get("Value")
        if isinstance(value, bool):
            return "true" if value else "false"
        return value.strip().lower() if isinstance(value, str) else _UNKNOWN
    return _UNKNOWN if unknown else None


# ELBv2 security policies that allow TLS 1.0 or 1.1. ELBSecurityPolicy-2016-08 is also
# what CloudFormation, the CLI, CDK and Terraform use when SslPolicy is not set.
_WEAK_ELB_POLICY = re.compile(
    r"^ELBSecurityPolicy-(?:2015-05|2016-08|FS-2018-06|TLS-1-[01]-|FS-1-1-|TLS13-1-[01]-)"
)
_DEFAULT_ELB_POLICY = "ELBSecurityPolicy-2016-08"


def _redirects_to_https(actions: Any) -> bool | None:
    """True when a listener's default action redirects to HTTPS. None when unreadable."""
    if not isinstance(actions, list):
        return None if actions is not None else False
    for action in actions:
        if not isinstance(action, dict):
            return None
        kind = action.get("Type")
        if not isinstance(kind, str):
            return None
        if kind.lower() != "redirect":
            continue
        config = action.get("RedirectConfig")
        protocol = config.get("Protocol") if isinstance(config, dict) else None
        if not isinstance(protocol, str):
            return None
        if protocol.upper() == "HTTPS":
            return True
    return False


def _is_acm_certificate(value: Any) -> bool | None:
    """True for an ACM certificate, False for an IAM server certificate, None when the
    value cannot be read (a Ref to a parameter, an import, a name).

    A Terraform reference names the resource type (aws_acm_certificate.web.arn)."""
    text = value if isinstance(value, str) else json.dumps(value, default=str)
    if ":acm:" in text or "aws_acm_certificate" in text:
        return True
    if (":iam:" in text and "server-certificate" in text) or "aws_iam_server_certificate" in text:
        return False
    return None


def _flag_off(block: Any, key: str) -> bool:
    """True when a {key: bool} setting is missing or false; False when it is on or when the
    block or the value is an intrinsic the scan cannot read."""
    if block is None:
        return True
    if not isinstance(block, dict) or _is_intrinsic(block):
        return False
    value = block.get(key)
    if value is None or value is False:
        return True
    return isinstance(value, str) and value.strip().lower() == "false"


def _load_balancer_findings(res: Resource, template_path: Path) -> List[Finding]:
    """ELBv2 load balancers (CF-ALB-001, 004, 005, 006), listeners (CF-ALB-002, 003),
    target groups (CF-ALB-007) and Classic Load Balancers (CF-CLB-001..005)."""
    props = res.properties
    out: List[Finding] = []

    def add(check_id: str, title: str, severity: Severity, category: str, recommendation: str) -> None:
        out.append(Finding(
            id=check_id, title=title, severity=severity, category=category,
            file=res.file or str(template_path), line=res.line,
            evidence=f"{res.name} ({res.source_type})", recommendation=recommendation,
        ))

    if res.type == "lb":
        attrs = props.get("LoadBalancerAttributes")
        kind = props.get("Type", "application")
        # A Gateway Load Balancer has no access logs to turn on.
        if kind in ("application", "network") and _lb_attribute(
                attrs, "access_logs.s3.enabled") in (None, "false"):
            add("CF-ALB-001", "ALB access logs not enabled (template-level)", "Low", "Observability",
                "Consider enabling access logs to S3 for audit and incident analysis, balanced against "
                "cost (Security Hub ELB.5).")
        if kind == "application" and _lb_attribute(
                attrs, "routing.http.drop_invalid_header_fields.enabled") in (None, "false"):
            add("CF-ALB-004", "ALB does not drop invalid HTTP headers", "Low", "Security",
                "Set the attribute routing.http.drop_invalid_header_fields.enabled to true, so headers "
                "that do not match the HTTP spec are removed before they reach the targets (Security "
                "Hub ELB.4). In Terraform: drop_invalid_header_fields = true.")
        if _lb_attribute(attrs, "deletion_protection.enabled") in (None, "false"):
            add("CF-ALB-005", "Load balancer deletion protection not enabled", "Low", "Reliability",
                "Set the attribute deletion_protection.enabled to true for production load balancers, so "
                "they cannot be deleted by mistake (Security Hub ELB.6). In CDK: deletionProtection: true.")
        if kind == "application" and _lb_attribute(attrs, "routing.http.desync_mitigation_mode") == "monitor":
            add("CF-ALB-006", "ALB desync mitigation mode is monitor", "Low", "Security",
                "Set routing.http.desync_mitigation_mode to defensive (the default) or strictest. Monitor "
                "lets requests that may be HTTP desync attacks through (Security Hub ELB.12).")

    if res.type == "lb_listener":
        protocol = props.get("Protocol")
        protocol = protocol.upper() if isinstance(protocol, str) else None
        if protocol == "HTTP" and _redirects_to_https(props.get("DefaultActions")) is False:
            add("CF-ALB-002", "HTTP listener does not redirect to HTTPS", "Medium", "Security",
                "Make the HTTP listener's default action a redirect to HTTPS (port 443, HTTP_301), so "
                "no request is served in clear text (Security Hub ELB.1). In CDK: redirectHTTP: true, or "
                "ListenerAction.redirect({ protocol: 'HTTPS', port: '443' }).")
        port = props.get("Port")
        port = int(port) if isinstance(port, str) and port.isdigit() else port
        if protocol == "TCP" and isinstance(port, int) and not isinstance(port, bool) \
                and port not in _TLS_PASSTHROUGH_PORTS:
            add("CF-NLB-001", "Load balancer listener passes plain TCP", "Low", "Security",
                f"This listener takes plain TCP on port {port}, so the load balancer does not "
                "encrypt the connection. Use a TLS listener with an ACM certificate (Protocol: TLS, "
                "Certificates, SslPolicy). Port 443 and 8443 are read as TLS passed through to the "
                "targets. In CDK: protocol: elbv2.Protocol.TLS, certificates: [cert].")
        if protocol in ("HTTPS", "TLS"):
            policy = props.get("SslPolicy", _DEFAULT_ELB_POLICY)
            if isinstance(policy, str) and _WEAK_ELB_POLICY.match(policy):
                unset = "SslPolicy" not in props
                add("CF-ALB-003", "Listener TLS policy allows TLS 1.0 or 1.1", "Medium", "Security",
                    ("No SslPolicy is set, so the listener uses ELBSecurityPolicy-2016-08, which allows "
                     "TLS 1.0. " if unset else f"{policy} allows TLS below 1.2. ")
                    + "Set SslPolicy to ELBSecurityPolicy-TLS13-1-2-2021-06 or newer. In CDK: "
                    "sslPolicy: elbv2.SslPolicy.RECOMMENDED_TLS.")

    if res.type == "lb_target_group" and props.get("TargetType", "instance") != "lambda":
        protocol = props.get("Protocol")
        enabled = props.get("HealthCheckEnabled")
        if enabled is False or (isinstance(enabled, str) and enabled.lower() == "false"):
            add("CF-ALB-007", "Target group health checks are off", "Low", "Reliability",
                "Turn health checks on, so the load balancer stops sending traffic to failed targets. "
                "In CDK: healthCheck: { enabled: true, path: '/health' }.")
        elif isinstance(protocol, str) and protocol.upper() in ("HTTP", "HTTPS") \
                and "HealthCheckPath" not in props:
            add("CF-ALB-007", "Target group has no health check path", "Low", "Reliability",
                "Set HealthCheckPath to an endpoint that checks the app and its dependencies. The "
                "default is /, which often only shows that the web server is up. In CDK: "
                "healthCheck: { path: '/health' }.")

    if res.type == "elb":
        listeners = props.get("Listeners")
        listeners = [x for x in listeners if isinstance(x, dict)] if isinstance(listeners, list) else []
        protocols = [x.get("Protocol") for x in listeners]
        if protocols and all(isinstance(p, str) and p.upper() in ("HTTP", "TCP") for p in protocols):
            add("CF-CLB-001", "Classic Load Balancer has no HTTPS or SSL listener", "Medium", "Security",
                "Add an HTTPS or SSL listener with a certificate and stop serving clear text (Security "
                "Hub ELB.3). Better: move to an Application or Network Load Balancer.")
        if any(_is_acm_certificate(x.get("SSLCertificateId")) is False for x in listeners
               if str(x.get("Protocol", "")).upper() in ("HTTPS", "SSL")):
            add("CF-CLB-002", "Classic Load Balancer uses an IAM server certificate", "Low", "Security",
                "Use a certificate from AWS Certificate Manager, which renews it for you (Security Hub ELB.2).")
        if _flag_off(props.get("AccessLoggingPolicy"), "Enabled"):
            add("CF-CLB-003", "Classic Load Balancer access logs not enabled", "Low", "Observability",
                "Set AccessLoggingPolicy with Enabled: true and an S3 bucket (Security Hub ELB.5).")
        if _flag_off({"Enabled": props["CrossZone"]} if "CrossZone" in props else None, "Enabled"):
            add("CF-CLB-004", "Classic Load Balancer cross-zone load balancing is off", "Low", "Reliability",
                "Set CrossZone: true, so each AZ's nodes spread traffic over targets in every AZ "
                "(Security Hub ELB.9). It is off by default in CloudFormation.")
        if _flag_off(props.get("ConnectionDrainingPolicy"), "Enabled"):
            add("CF-CLB-005", "Classic Load Balancer connection draining is off", "Low", "Reliability",
                "Set ConnectionDrainingPolicy with Enabled: true, so in-flight requests finish when a "
                "target is removed (Security Hub ELB.7).")
    return out


def _lambda_access_findings(res: Resource, template_path: Path) -> List[Finding]:
    """CF-LAM-004 (function URL with no auth), CF-LAM-005 (secret in an environment
    variable) and CF-LAM-006 (no reserved concurrency)."""
    props = res.properties
    out: List[Finding] = []

    def add(check_id: str, title: str, severity: Severity, category: str, recommendation: str) -> None:
        out.append(Finding(
            id=check_id, title=title, severity=severity, category=category,
            file=res.file or str(template_path), line=res.line,
            evidence=f"{res.name} ({res.source_type})", recommendation=recommendation,
        ))

    if res.type == "lambda_url":
        if props.get("AuthType") == "NONE":
            add("CF-LAM-004", "Lambda function URL has no authentication", "High", "Security",
                "AuthType NONE makes the function a public endpoint anyone can call. Set AuthType: "
                "AWS_IAM and sign requests, or put API Gateway with an authorizer in front. In CDK: "
                "authType: lambda.FunctionUrlAuthType.AWS_IAM.")
        return out

    env = props.get("Environment")
    variables = env.get("Variables") if isinstance(env, dict) else None
    if isinstance(variables, dict) and not _is_intrinsic(variables):
        names = sorted(k for k, v in variables.items() if is_secret_name(str(k)) and is_literal_secret(v))
        if names:
            add("CF-LAM-005", "Lambda environment variable holds a secret", "High", "Security",
                f"{', '.join(names)} look like secrets set as literal values, so they are in the "
                "template, the console and the function configuration. Store them in Secrets "
                "Manager or SSM Parameter Store (SecureString) and read them at runtime; pass "
                "only the secret's ARN or name in the environment.")

    if props.get("ReservedConcurrentExecutions") is None:
        add("CF-LAM-006", "Lambda function has no reserved concurrency", "Low", "Reliability",
            "Set ReservedConcurrentExecutions on functions that must keep capacity, or that must "
            "not exhaust the account's concurrency or a downstream database. In CDK: "
            "reservedConcurrentExecutions.")
    return out


def _subnets_in_one_az(ids: list, subnets: List[Resource]) -> bool:
    """True when every subnet is in this template and all are in one AZ. A subnet that is not in
    this template, or whose AZ cannot be read, gives False."""
    azs: set[str] = set()
    for item in ids:
        text = item if type(item) is str else json.dumps(item, default=str)
        subnet = next((s for s in subnets if _references(text, s.name)), None)
        az = _az_key(subnet) if subnet is not None else None
        if az is None:
            return False
        azs.add(az)
    return len(azs) == 1


def _lambda_wiring_findings(resources: List[Resource], template_path: Path) -> List[Finding]:
    """CF-LAM-007: the 3 second default timeout on a function an event source mapping
    polls for, or the 900 second maximum behind API Gateway (which stops waiting at 29
    seconds). CF-LAM-008: a VPC function whose subnets are all in one AZ (Security Hub
    Lambda.5).

    API Gateway is read from AWS::Lambda::Permission with principal apigateway.amazonaws.com.
    A subnet that is not in this template, or whose AZ cannot be read, is not judged.
    """
    functions = [r for r in resources if r.type == "lambda_function" and not r.malformed]
    if not functions:
        return []
    mappings = [r for r in resources if r.type == "lambda_event_source_mapping" and not r.malformed]
    api_permissions = [
        r for r in resources if r.type == "lambda_permission" and not r.malformed
        and isinstance(r.properties.get("Principal"), str)
        and r.properties["Principal"].startswith("apigateway.")
    ]
    subnets = [r for r in resources if r.type == "subnet" and not r.malformed]
    out: List[Finding] = []

    def finding(fn: Resource, check_id: str, title: str, severity: Severity, recommendation: str) -> Finding:
        return Finding(id=check_id, title=title, severity=severity, category="Reliability",
                       file=fn.file or str(template_path), line=fn.line,
                       evidence=f"{fn.name} ({fn.source_type})", recommendation=recommendation)

    for fn in functions:
        timeout = None if "Timeout" in fn.unresolved else fn.properties.get("Timeout", 3)
        polled = any(_points_at(m, "FunctionName", fn) for m in mappings)
        behind_api = any(_points_at(p, "FunctionName", fn) for p in api_permissions)
        if polled and timeout in (3, "3"):
            out.append(finding(
                fn, "CF-LAM-007", "Lambda timeout left at the 3 second default for a queue or stream", "Low", (
                    "An event source mapping polls for this function, and a batch that takes longer "
                    "than 3 seconds fails and is retried. Set Timeout to what a batch needs, and set "
                    "the SQS visibility timeout to at least 6 times that. In CDK: timeout.")))
        elif behind_api and timeout in (900, "900"):
            out.append(finding(
                fn, "CF-LAM-007", "Lambda timeout is 900 seconds behind API Gateway", "Low", (
                    "API Gateway stops waiting after 29 seconds by default, so a 15 minute timeout "
                    "only keeps failed calls running and billed. Set Timeout just above the API "
                    "timeout. In CDK: timeout: Duration.seconds(30).")))

        vpc = fn.properties.get("VpcConfig")
        ids = vpc.get("SubnetIds") if isinstance(vpc, dict) and "VpcConfig" not in fn.unresolved else None
        if not isinstance(ids, list) or not ids:
            continue
        if _subnets_in_one_az(ids, subnets):
            out.append(finding(
                fn, "CF-LAM-008", "Lambda function in a VPC uses subnets in one AZ", "Medium", (
                    "All of this function's subnets are in one Availability Zone, so an AZ failure "
                    "stops it. Give it subnets in at least two AZs (Security Hub Lambda.5). In CDK: "
                    "vpcSubnets: { subnetType: ec2.SubnetType.PRIVATE_WITH_EGRESS }.")))
    return out


_INVOKE_ACTION = "lambda:invokefunction"
# The functions cr.Provider adds to run a custom resource handler at deploy time.
_CDK_PROVIDER_FRAMEWORK = re.compile(r"framework-?(?:onEvent|isComplete|onTimeout)", re.I)
# Policy resources that attach to the role named in Roles (or RoleName) / the role block.
_ROLE_POLICY_TYPES = (
    "AWS::IAM::Policy", "AWS::IAM::ManagedPolicy", "AWS::IAM::RolePolicy", "aws_iam_role_policy",
)
_ROLE_ATTACHMENT_TYPES = (
    "aws_iam_role_policy_attachment", "aws_iam_role_policy_attachments_exclusive",
    "aws_iam_policy_attachment",
)
_EVENT_INVOKE_TYPES = ("AWS::Lambda::EventInvokeConfig", "aws_lambda_function_event_invoke_config")
_LAMBDA_CHAIN_RECOMMENDATION = (
    "This function's role lets it call the other function synchronously, so the caller waits "
    "on the callee and fails, times out or is throttled with it. Put an SQS queue, an "
    "EventBridge bus or a Step Functions state machine between them, or invoke "
    "asynchronously (InvocationType Event) with an on-failure destination "
    "(AWS::Lambda::EventInvokeConfig, Terraform aws_lambda_function_event_invoke_config). "
    "In CDK: a queue with SqsEventSource, or onFailure on the callee, instead of grantInvoke."
)


def _role_documents(role: Resource, resources: List[Resource]) -> list[dict]:
    """Policy documents attached to a role: inline Policies, policy resources naming it,
    managed policies of this template it lists, and Terraform policy attachments."""
    docs = [doc for _label, doc in _policy_documents(role.properties)]
    policies = [r for r in resources if r.type == "iam_policy" and not r.malformed]
    attached: set[str] = set()
    for pol in policies:
        if pol.source_type in _ROLE_POLICY_TYPES and (
                _points_at(pol, "Roles", role) or _points_at(pol, "RoleName", role)):
            attached.add(pol.name)
        elif pol.source_type in _ROLE_ATTACHMENT_TYPES and role.name in pol.references:
            attached |= {p.name for p in policies if p.name in pol.references}
        elif _points_at(role, "ManagedPolicyArns", pol):
            attached.add(pol.name)
    for pol in policies:
        if pol.name in attached:
            docs.extend(doc for _label, doc in _policy_documents(pol.properties))
    return docs


def _invokes(doc: dict, callee: Resource) -> bool:
    """True when an Allow statement grants lambda:InvokeFunction (or a wildcard that covers
    it) on the callee, named by Ref, GetAtt, Sub or Terraform address."""
    for stmt in iam_policy.statements(doc):
        if stmt.get("Effect") != "Allow" or "Resource" not in stmt:
            continue
        actions = iam_policy.literals(stmt.get("Action"))
        if not any(fnmatch.fnmatchcase(_INVOKE_ACTION, a.lower()) for a in actions):
            continue
        if _references(json.dumps(stmt["Resource"], default=str), callee.name):
            return True
    return False


def _async_with_destination(callee: Resource, configs: List[Resource]) -> bool:
    """The callee has an event invoke config with an on-success or on-failure destination."""
    for config in configs:
        if not _points_at(config, "FunctionName", callee):
            continue
        destinations = config.properties.get("DestinationConfig")
        if "DestinationConfig" in config.unresolved:
            return True  # set from a variable: assume it routes somewhere
        if isinstance(destinations, dict) and any(
                destinations.get(key) for key in ("OnFailure", "OnSuccess")):
            return True
    return False


def _lambda_chain_findings(resources: List[Resource], template_path: Path) -> List[Finding]:
    """CF-LAM-009: a function whose role may invoke another function of this template, when
    the callee has no event invoke config with a destination (a sign it is called
    asynchronously). Step Functions and other services' roles are not function roles, so
    orchestration does not fire. CDK's custom resource helpers are skipped."""
    functions = [r for r in resources if r.type == "lambda_function" and not r.malformed]
    if len(functions) < 2:
        return []
    roles = [r for r in resources if r.type == "iam_role" and not r.malformed]
    configs = [r for r in resources if r.source_type in _EVENT_INVOKE_TYPES and not r.malformed]
    out: List[Finding] = []
    for caller in functions:
        if _CDK_HELPER_FUNCTION.search(caller.name) or _CDK_PROVIDER_FRAMEWORK.search(caller.name):
            continue
        role = next((r for r in roles if _points_at(caller, "Role", r)), None)
        if role is None:
            continue
        docs = _role_documents(role, resources)
        callees = [
            fn.name for fn in functions
            if fn is not caller and any(_invokes(doc, fn) for doc in docs)
            and not _async_with_destination(fn, configs)
        ]
        if callees:
            out.append(Finding(
                id="CF-LAM-009", title=CF_TITLES["CF-LAM-009"], severity="Medium",
                category="Reliability", file=caller.file or str(template_path),
                line=caller.line,
                evidence=(f"{caller.name} ({caller.source_type}): role {role.name} allows "
                          f"lambda:InvokeFunction on {', '.join(callees)}"),
                recommendation=_LAMBDA_CHAIN_RECOMMENDATION,
            ))
    return out


_BODY_METHODS = ("POST", "PUT", "PATCH", "ANY")


def _is_true(value: Any) -> bool:
    return value is True or (isinstance(value, str) and value.strip().lower() == "true")


def _unread(value: Any) -> bool:
    """True for a value only known at deploy time: a Ref, Fn::If, or an unknown Terraform value."""
    return isinstance(value, dict) and _is_intrinsic(value)


def _throttling_plans(plans: List[Resource]) -> List[Resource]:
    """The usage plans that throttle, on the plan or on one of its stages."""
    return [p for p in plans if p.properties.get("Throttle") or any(
        isinstance(s, dict) and s.get("Throttle") for s in p.properties.get("ApiStages") or [])]


def _rest_stage_may_throttle(stage: Resource, api: Resource | None, rest_apis: List[Resource],
                             plans: List[Resource]) -> bool:
    """True when a REST stage throttles in MethodSettings, a throttling usage plan may cover it, or
    its settings cannot be read. A plan the scan cannot tie (or a stage with no known API) counts."""
    settings = stage.properties.get("MethodSettings")
    if "MethodSettings" in stage.unresolved or _unread(settings):
        return True
    settings = [m for m in settings if isinstance(m, dict)] if isinstance(settings, list) else []
    if any(m.get("ThrottlingRateLimit") is not None or m.get("ThrottlingBurstLimit") is not None for m in settings):
        return True
    return any(api is None or _points_at(p, "ApiStages", api) or _points_at(p, "ApiStages", stage)
               or not any(_points_at(p, "ApiStages", a) for a in rest_apis) for p in plans)


def _v2_stage_may_throttle(stage: Resource) -> bool:
    """True when an HTTP or WebSocket stage sets a default route throttle, or it cannot be read."""
    defaults = stage.properties.get("DefaultRouteSettings")
    if "DefaultRouteSettings" in stage.unresolved or (isinstance(defaults, dict) and _is_intrinsic(defaults)):
        return True
    defaults = defaults if isinstance(defaults, dict) else {}
    return defaults.get("ThrottlingRateLimit") is not None or defaults.get("ThrottlingBurstLimit") is not None


def _api_gateway_findings(resources: List[Resource], template_path: Path) -> List[Finding]:
    """REST API (CF-APIGW-003..009) and HTTP / WebSocket API (CF-APIGW-V2-003/004) checks.

    Methods and stages are tied to their API by RestApiId / ApiId, usage plans by ApiStages.
    A value the scan cannot read is not judged; a usage plan it cannot tie to an API counts
    as throttling all of them.
    """
    usable = [r for r in resources if not r.malformed]
    of = {t: [r for r in usable if r.type == t] for t in (
        "api_gateway_rest_api", "api_gateway_method", "api_gateway_stage", "api_gateway_domain_name",
        "api_gateway_usage_plan", "apigatewayv2_api", "apigatewayv2_route", "apigatewayv2_stage",
        "apigatewayv2_domain_name")}
    out: List[Finding] = []

    def add(res: Resource, check_id: str, title: str, severity: Severity, category: str,
            recommendation: str) -> None:
        out.append(Finding(
            id=check_id, title=title, severity=severity, category=category,
            file=res.file or str(template_path), line=res.line,
            evidence=f"{res.name} ({res.source_type})", recommendation=recommendation,
        ))

    def api_of(res: Resource, key: str, kind: str) -> Resource | None:
        return next((a for a in of[kind] if _points_at(res, key, a)), None)

    # REST methods: no auth, no request validation.
    for method in of["api_gateway_method"]:
        props = method.properties
        verb = props.get("HttpMethod")
        if not isinstance(verb, str) or verb.upper() == "OPTIONS":
            continue
        auth = props.get("AuthorizationType") or "NONE"
        if "AuthorizationType" not in method.unresolved and "ApiKeyRequired" not in method.unresolved \
                and auth == "NONE" and not _is_true(props.get("ApiKeyRequired")) \
                and not _unread(props.get("ApiKeyRequired")):
            add(method, "CF-APIGW-003", "API Gateway method has no authorization", "High", "Security",
                f"{verb.upper()} takes requests from anyone: AuthorizationType is NONE and no API key is "
                "required. Use an IAM, Cognito or Lambda authorizer; if the API is public on purpose, "
                "add throttling and WAF. In CDK: defaultMethodOptions with an authorizer.")
        if verb.upper() in _BODY_METHODS and "RequestValidatorId" not in method.unresolved \
                and not props.get("RequestValidatorId"):
            add(method, "CF-APIGW-006", "API Gateway method does not validate requests", "Low", "Reliability",
                f"{verb.upper()} takes a request body that API Gateway passes on unchecked. Add a request "
                "validator (body and parameters) and a model, so malformed requests are rejected before "
                "the backend. In CDK: requestValidatorOptions.")

    # TLS on the default endpoint and on custom domains.
    for rest_api in of["api_gateway_rest_api"]:
        props = rest_api.properties
        disabled = props.get("DisableExecuteApiEndpoint")
        if "SecurityPolicy" in rest_api.unresolved or _is_true(disabled) or _unread(disabled):
            continue
        endpoint = props.get("EndpointConfiguration")
        types = endpoint.get("Types") if isinstance(endpoint, dict) else None
        private = isinstance(types, list) and "PRIVATE" in types
        endpoint_unread = _unread(endpoint) or _unread(types) or (
            isinstance(types, list) and any(_unread(t) for t in types))
        policy = props.get("SecurityPolicy")
        # Regional and edge APIs default to TLS_1_0; Terraform's provider may not expose it.
        default_weak = policy is None and not private and not endpoint_unread \
            and rest_api.source_type.startswith("AWS::")
        if policy == "TLS_1_0" or default_weak:
            add(rest_api, "CF-APIGW-004", "API Gateway endpoint allows TLS 1.0", "Medium", "Security",
                ("No SecurityPolicy is set, so the default execute-api endpoint uses TLS_1_0. "
                 if default_weak else "SecurityPolicy is TLS_1_0. ")
                + "Set SecurityPolicy to TLS_1_2 or a SecurityPolicy_TLS13_* policy, or disable the "
                "default endpoint and serve the API from a custom domain.")
    for domain in of["api_gateway_domain_name"] + of["apigatewayv2_domain_name"]:
        if domain.type == "api_gateway_domain_name":
            policies = [domain.properties.get("SecurityPolicy")]
        else:
            configs = domain.properties.get("DomainNameConfigurations")
            policies = [c.get("SecurityPolicy") for c in configs if isinstance(c, dict)] \
                if isinstance(configs, list) else []
        if "TLS_1_0" in policies:  # domains default to TLS_1_2
            add(domain, "CF-APIGW-004", "API Gateway custom domain allows TLS 1.0", "Medium", "Security",
                "SecurityPolicy is TLS_1_0. Set it to TLS_1_2 or a SecurityPolicy_TLS13_* policy. In CDK: "
                "securityPolicy: apigateway.SecurityPolicy.TLS_1_2.")

    # REST stages: throttling, cache encryption, caching for GET, client certificate.
    plans = _throttling_plans(of["api_gateway_usage_plan"])
    for stage in of["api_gateway_stage"]:
        props = stage.properties
        api = api_of(stage, "RestApiId", "api_gateway_rest_api")
        settings_known = "MethodSettings" not in stage.unresolved
        settings = props.get("MethodSettings")
        settings = [m for m in settings if isinstance(m, dict)] if isinstance(settings, list) else []
        if not _rest_stage_may_throttle(stage, api, of["api_gateway_rest_api"], plans):
            add(stage, "CF-APIGW-005", "API Gateway stage has no throttling", "Low", "Reliability",
                "Set ThrottlingRateLimit and ThrottlingBurstLimit in MethodSettings, or attach a usage plan "
                "with a throttle, so one client cannot use up the account's API Gateway limit. In CDK: "
                "deployOptions: { throttlingRateLimit, throttlingBurstLimit }.")
        if settings_known and any(_is_true(m.get("CachingEnabled")) and not _is_true(m.get("CacheDataEncrypted"))
                                  and not _unread(m.get("CacheDataEncrypted")) for m in settings):
            add(stage, "CF-APIGW-007", "API Gateway cache data is not encrypted", "Medium", "Security",
                "Set CacheDataEncrypted: true in every MethodSettings entry that turns caching on "
                "(Security Hub APIGateway.5). In CDK: cacheDataEncrypted: true.")
        has_get = api is not None and any(
            _points_at(m, "RestApiId", api) and str(m.properties.get("HttpMethod", "")).upper() == "GET"
            for m in of["api_gateway_method"])
        if has_get and "CacheClusterEnabled" not in stage.unresolved and not _is_true(props.get("CacheClusterEnabled")):
            add(stage, "CF-APIGW-008", "API Gateway stage does not cache GET responses", "Low",
                "Performance Efficiency",
                "This API has GET methods and the stage has no cache. If responses can be reused, set "
                "CacheClusterEnabled with a CacheClusterSize and turn CachingEnabled on for those methods "
                "(the cache is billed per hour). In CDK: deployOptions: { cachingEnabled: true }.")
        if "ClientCertificateId" not in stage.unresolved and not props.get("ClientCertificateId"):
            add(stage, "CF-APIGW-009", "API Gateway stage has no client certificate", "Low", "Security",
                "Set ClientCertificateId to an AWS::ApiGateway::ClientCertificate, so the backend can check "
                "that calls come from API Gateway (Security Hub APIGateway.2). Not needed for Lambda "
                "integrations, which API Gateway calls with IAM.")

    # HTTP and WebSocket APIs.
    for route in of["apigatewayv2_route"]:
        key = route.properties.get("RouteKey")
        if not isinstance(key, str) or key.upper().startswith("OPTIONS ") or "AuthorizationType" in route.unresolved:
            continue
        api = api_of(route, "ApiId", "apigatewayv2_api")
        protocol = api.properties.get("ProtocolType") if api is not None else None
        # WebSocket APIs authorize on $connect only; an HTTP route key is "VERB /path".
        if (protocol == "WEBSOCKET" or (" " not in key and key != "$default")) and key != "$connect":
            continue
        # $default exists on both kinds of API, so it needs a known HTTP API.
        if key == "$default" and protocol != "HTTP":
            continue
        if (route.properties.get("AuthorizationType") or "NONE") == "NONE":
            add(route, "CF-APIGW-V2-003", "API Gateway route has no authorization", "High", "Security",
                f"Route {key} takes requests from anyone. Set AuthorizationType to JWT, AWS_IAM or CUSTOM "
                "with an authorizer (Security Hub APIGateway.8). In CDK: defaultAuthorizer on the HttpApi.")
    for stage in of["apigatewayv2_stage"]:
        if not _v2_stage_may_throttle(stage):
            add(stage, "CF-APIGW-V2-004", "API Gateway V2 stage has no default route throttling", "Low",
                "Reliability",
                "Set DefaultRouteSettings with ThrottlingRateLimit and ThrottlingBurstLimit, so one client "
                "cannot use up the account's limit. In CDK: throttle on the HttpStage.")
    return out


# user:secret@ or a bare token@ in a URL. A bare short name (git@, user@) is not a credential.
_URL_CREDENTIALS = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://(?:[^/@\s:]+:[^/@\s]+|[A-Za-z0-9_-]{20,})@")
_AWS_KEY_VALUE = re.compile(r"(?:AKIA|ASIA)[A-Z0-9]{16}")
# Security Hub CodeBuild.2 fails on these names whatever the value, when stored as plain text.
_AWS_KEY_NAMES = frozenset({"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"})


def _has_url_credentials(location: Any) -> bool:
    if type(location) is not str or "{{" in location or "${" in location:
        return False
    return _URL_CREDENTIALS.match(location) is not None


def _plaintext_secret_names(environment: Any) -> list[str]:
    """Names of PLAINTEXT build variables that hold a secret. Never the values: they go in reports."""
    variables = environment.get("EnvironmentVariables") if isinstance(environment, dict) else None
    names: set[str] = set()
    for item in variables if isinstance(variables, list) else []:
        if not isinstance(item, dict) or item.get("Type", "PLAINTEXT") != "PLAINTEXT":
            continue
        name, value = item.get("Name"), item.get("Value")
        named = isinstance(name, str) and (
            name in _AWS_KEY_NAMES or (is_secret_name(name) and is_literal_secret(value)))
        if named or (type(value) is str and _AWS_KEY_VALUE.fullmatch(value.strip())):
            names.add(name if isinstance(name, str) else "(unnamed)")
    return sorted(names)


def _log_statuses(logs: Any) -> tuple[str, str, dict] | None:
    """(CloudWatch status, S3 status, S3 settings) with the service defaults, ENABLED and
    DISABLED, or None when a status cannot be read."""
    logs = logs if isinstance(logs, dict) else {}
    if _unread(logs):
        return None
    cloudwatch, s3 = logs.get("CloudWatchLogs") or {}, logs.get("S3Logs") or {}
    if not isinstance(cloudwatch, dict) or not isinstance(s3, dict) or _unread(cloudwatch) or _unread(s3):
        return None
    cloudwatch_status, s3_status = cloudwatch.get("Status", "ENABLED"), s3.get("Status", "DISABLED")
    if not isinstance(cloudwatch_status, str) or not isinstance(s3_status, str):
        return None
    return cloudwatch_status, s3_status, s3


def _prod_without_approval(pipeline: Resource) -> bool:
    """True when a deploy in a prod-named stage has no manual approval before it. In a
    prod-named pipeline with no prod-named stage, the last deploy is the one that counts.
    Actions with one RunOrder run together, so an approval only gates a later RunOrder."""
    stages = pipeline.properties.get("Stages")
    if "Stages" in pipeline.unresolved or not isinstance(stages, list):
        return False
    name = pipeline.properties.get("Name")
    pipeline_prod = environments.from_words(name if isinstance(name, str) else pipeline.name) == "prod"
    approved, saw_prod_stage = False, False
    last_deploy_approved: bool | None = None
    for stage in stages:
        actions = stage.get("Actions") if isinstance(stage, dict) else None
        if not isinstance(actions, list):
            return False
        groups: dict[int, set[str]] = {}
        for action in actions:
            type_id = action.get("ActionTypeId") if isinstance(action, dict) else None
            category = type_id.get("Category") if isinstance(type_id, dict) else None
            if not isinstance(category, str):
                return False
            try:
                groups.setdefault(int(action.get("RunOrder", 1)), set()).add(category)
            except (TypeError, ValueError):
                return False
        stage_name = stage.get("Name")
        stage_prod = isinstance(stage_name, str) and environments.from_words(stage_name) == "prod"
        for order in sorted(groups):
            if "Deploy" in groups[order]:
                if stage_prod and not approved:
                    return True
                saw_prod_stage = saw_prod_stage or stage_prod
                last_deploy_approved = approved
            if "Approval" in groups[order]:
                approved = True
    return pipeline_prod and not saw_prod_stage and last_deploy_approved is False


def _notifies(rule: Resource, pipeline: Resource, pipelines: List[Resource], projects: List[Resource]) -> bool:
    """True when a notification or EventBridge rule may report on this pipeline. A rule the
    scan cannot tie to a resource counts for all pipelines, unless it is for CodeBuild."""
    key = "EventPattern" if rule.type == "events_rule" else "Resource"
    if key in rule.unresolved:
        return True
    value = rule.properties.get(key)
    text = value if type(value) is str else json.dumps(value, default=str)
    if _points_at(rule, key, pipeline):
        return True
    if any(_points_at(rule, key, p) for p in pipelines):
        return False
    if rule.type == "events_rule":
        return "aws.codepipeline" in text or _unread(value)
    return ":codebuild:" not in text and not any(_points_at(rule, key, p) for p in projects)


def _ci_cd_findings(resources: List[Resource], template_path: Path) -> List[Finding]:
    """CodeBuild (CF-CB-001..005) and CodePipeline (CF-CP-001..003). A value the scan cannot
    read is not judged. Findings name secret variables and never quote a value or a URL."""
    usable = [r for r in resources if not r.malformed]
    projects = [r for r in usable if r.type == "codebuild_project"]
    pipelines = [r for r in usable if r.type == "codepipeline"]
    rules = [r for r in usable if r.type in ("codestar_notification_rule", "events_rule")]
    out: List[Finding] = []

    def add(res: Resource, check_id: str, title: str, severity: Severity, category: str,
            recommendation: str) -> None:
        out.append(Finding(
            id=check_id, title=title, severity=severity, category=category,
            file=res.file or str(template_path), line=res.line,
            evidence=f"{res.name} ({res.source_type})", recommendation=recommendation,
        ))

    for project in projects:
        props = project.properties
        environment = props.get("Environment")
        names = _plaintext_secret_names(environment) if "Environment" not in project.unresolved else []
        if names:
            add(project, "CF-CB-001", "CodeBuild environment variable holds a secret in plain text", "High",
                "Security",
                f"Stored as PLAINTEXT: {', '.join(names)}. Anyone who can read the project configuration "
                "or the console sees the values (Security Hub CodeBuild.2). Store them in Secrets Manager or SSM "
                "Parameter Store and set Type to SECRETS_MANAGER or PARAMETER_STORE, or use the build "
                "role instead of AWS keys. In CDK: type: BuildEnvironmentVariableType.SECRETS_MANAGER.")
        secondary = props.get("SecondarySources")
        sources = [props.get("Source")] + (secondary if isinstance(secondary, list) else [])
        if any(isinstance(s, dict) and _has_url_credentials(s.get("Location")) for s in sources):
            add(project, "CF-CB-002", "CodeBuild source URL contains credentials", "High", "Security",
                "A source location has sign-in details or a token in its URL, so they are in the template "
                "and the project configuration (Security Hub CodeBuild.1). Keep only the repository path "
                "in the URL and connect to the provider with OAuth or an AWS CodeConnections connection. "
                "Rotate the exposed credential.")
        if isinstance(environment, dict) and _is_true(environment.get("PrivilegedMode")):
            add(project, "CF-CB-003", "CodeBuild project uses privileged mode", "Medium", "Security",
                "PrivilegedMode gives the build container elevated access to the build host. Turn it off "
                "unless the build must run the Docker daemon, for example to build images. In CDK: "
                "privileged: false.")
        statuses = None if "LogsConfig" in project.unresolved else _log_statuses(props.get("LogsConfig"))
        if statuses is not None:
            cloudwatch_status, s3_status, s3 = statuses
            if cloudwatch_status == "DISABLED" and s3_status == "DISABLED":
                add(project, "CF-CB-004", "CodeBuild project logs are turned off", "Low",
                    "Operational Excellence",
                    "Both CloudWatch Logs and S3 logs are off, so build output is lost (Security Hub "
                    "CodeBuild.4). Set LogsConfig.CloudWatchLogs.Status to ENABLED, or send logs to S3. "
                    "In CDK: logging.")
            if s3_status == "ENABLED" and _is_true(s3.get("EncryptionDisabled")):
                add(project, "CF-CB-005", "CodeBuild S3 logs are not encrypted", "Low", "Security",
                    "EncryptionDisabled is true on S3Logs, and build logs can hold sensitive output "
                    "(Security Hub CodeBuild.3). Remove it or set it to false. In CDK: encrypted: true.")

    for pipeline in pipelines:
        props = pipeline.properties
        stores = [props.get("ArtifactStore")] if "ArtifactStore" not in pipeline.unresolved else []
        if "ArtifactStores" not in pipeline.unresolved and isinstance(props.get("ArtifactStores"), list):
            stores += [s.get("ArtifactStore") for s in props["ArtifactStores"] if isinstance(s, dict)]
        if any(isinstance(s, dict) and not _unread(s) and not s.get("EncryptionKey") for s in stores):
            add(pipeline, "CF-CP-001", "CodePipeline artifact store has no customer KMS key", "Low", "Security",
                "With no EncryptionKey, artifacts use the AWS managed key for S3, which other accounts "
                "cannot be granted and you cannot control with a key policy. Set EncryptionKey to a "
                "customer KMS key. In CDK: an artifactBucket with encryptionKey, or crossAccountKeys: true.")
        if _prod_without_approval(pipeline):
            add(pipeline, "CF-CP-002", "CodePipeline deploys to production with no manual approval", "Low",
                "Reliability",
                "A production deploy runs with no manual approval action before it, so a bad change "
                "reaches production unreviewed. Add an action with Category Approval and Provider Manual "
                "in an earlier stage or RunOrder. In CDK: new ManualApprovalAction().")
        if not any(_notifies(r, pipeline, pipelines, projects) for r in rules):
            add(pipeline, "CF-CP-003", "CodePipeline has no notifications", "Low", "Operational Excellence",
                "No AWS::CodeStarNotifications::NotificationRule or EventBridge rule reports on this "
                "pipeline, so failed runs go unnoticed. Add a notification rule for failed executions. "
                "In CDK: pipeline.notifyOn() or pipeline.onStateChange().")
    return out


# Resources that hold data for as long as the key that encrypts it exists.
_KEY_DATA_TYPES = frozenset({
    "db_instance", "rds_cluster", "dynamodb_table", "s3_bucket", "efs_file_system",
    "cloudwatch_log_group", "ebs_volume", "kinesis_stream", "opensearch_domain", "redshift_cluster", "docdb_cluster",
    "neptune_cluster", "msk_cluster", "elasticache_replication_group", "secretsmanager_secret",
})
_STANDARD_TIER_BYTES = 4096
# Data types that only the advanced tier supports.
_ADVANCED_DATA_TYPES = ("url", "json", "jsonc")


def _value_mentions(value: Any, name: str) -> bool:
    """True when a value, not a map key, names a resource. A tag's "Key" is not a key named Key."""
    if isinstance(value, dict):
        return any(_value_mentions(v, name) for v in value.values())
    if isinstance(value, list):
        return any(_value_mentions(v, name) for v in value)
    if not isinstance(value, str):
        return False
    return value == name or value.startswith(f"{name}.") or _references(json.dumps(value), name)


def _refers_to(res: Resource, target: Resource) -> bool:
    """True when res refers to target anywhere in its properties (CloudFormation, and merged
    Terraform blocks such as a bucket's encryption) or in its block (Terraform)."""
    return target.name in res.references or _value_mentions(res.properties, target.name)


def _parameter_name(parameter: Resource) -> str:
    """The last part of the parameter's name, which says what it holds (/app/db/password ->
    password), or the logical id or Terraform label when the name cannot be read."""
    name = parameter.properties.get("Name")
    if isinstance(name, dict) and isinstance(name.get("Fn::Sub"), str):
        name = name["Fn::Sub"]
    last = name.rstrip("/").rsplit("/", 1)[-1] if isinstance(name, str) else ""
    if not last or "${" in last:
        last = parameter.name.rsplit(".", 1)[-1]
    return last.replace("-", "_")  # is_secret_name reads api_key, not api-key


def _holds_setting(value: Any, resource_names: set[str]) -> bool:
    """True for a value that cannot be the secret itself: an ARN, a flag, a number, or a reference
    to a resource in the template. A template parameter or a dynamic reference can hold the
    secret, and a String parameter stores it in plain text."""
    if isinstance(value, (bool, int, float)):
        return True
    if isinstance(value, dict):
        attribute = value.get("Fn::GetAtt")
        attribute = attribute[-1] if isinstance(attribute, list) and attribute else attribute
        template = value.get("Fn::Sub")
        return (type(value.get("Ref")) is str and value.get("Ref") in resource_names) \
            or (isinstance(attribute, str) and attribute.endswith("Arn")) \
            or (isinstance(template, str) and template.startswith("arn:"))
    return type(value) is str and "{{resolve:" not in value and not is_literal_secret(value)


def _kms_ssm_findings(resources: List[Resource], template_path: Path) -> List[Finding]:
    """KMS keys (CF-KMS-002/003) and SSM parameters (CF-SSM-001/002). A setting the scan cannot
    read is not judged. CF-SSM-001 judges the name and type, so a value from a template parameter
    still counts. Findings never quote a parameter's value."""
    usable = [r for r in resources if not r.malformed]
    names = {r.name for r in usable}
    holders = [r for r in usable if r.type in _KEY_DATA_TYPES
               or (r.type == "ssm_parameter" and r.properties.get("Type") == "SecureString")]
    out: List[Finding] = []

    def add(res: Resource, check_id: str, title: str, severity: Severity, category: str,
            recommendation: str) -> None:
        out.append(Finding(
            id=check_id, title=title, severity=severity, category=category,
            file=res.file or str(template_path), line=res.line,
            evidence=f"{res.name} ({res.source_type})", recommendation=recommendation,
        ))

    for key in (r for r in usable if r.type == "kms_key"):
        props = key.properties
        rotation = props.get("EnableKeyRotation")
        # Automatic rotation exists only for symmetric keys with AWS KMS key material.
        rotatable = props.get("KeySpec", "SYMMETRIC_DEFAULT") == "SYMMETRIC_DEFAULT" \
            and props.get("Origin", "AWS_KMS") == "AWS_KMS" and not props.get("CustomKeyStoreId")
        if rotatable and not {"EnableKeyRotation", "KeySpec"} & key.unresolved \
                and not _is_true(rotation) and not _unread(rotation):
            add(key, "CF-KMS-002", "KMS key rotation is not enabled", "Medium", "Security",
                "Set EnableKeyRotation: true (Security Hub KMS.4). KMS then makes new key material "
                "every year and keeps the old material, so existing data still decrypts. In CDK: "
                "enableKeyRotation: true.")
        try:
            window = None if "PendingWindowInDays" in key.unresolved else int(props.get("PendingWindowInDays", 30))
        except (TypeError, ValueError):
            window = None
        users: list[str] = []
        if window is not None and window < 30:
            found = {r.name for r in holders if _refers_to(r, key)}
            # A split Terraform block, such as a bucket's encryption, refers to both.
            for side in (r for r in usable if r.type is None and key.name in r.references):
                found |= {r.name for r in holders if r.name in side.references}
            users = sorted(found)
        if users:
            add(key, "CF-KMS-003", "KMS key for stored data has a short deletion window", "Low", "Reliability",
                f"The waiting period is {window} days and this key encrypts {', '.join(users)}. Data is "
                "lost for good when the key is deleted, so keep the full time to cancel. Set "
                "PendingWindowInDays (Terraform deletion_window_in_days) to 30. In CDK: "
                "pendingWindow: Duration.days(30).")

    for parameter in (r for r in usable if r.type == "ssm_parameter"):
        props = parameter.properties
        value = props.get("Value")
        if props.get("Type") == "String" and is_secret_name(_parameter_name(parameter)) \
                and not _holds_setting(value, names):
            add(parameter, "CF-SSM-001", "SSM parameter that looks like a secret is not encrypted", "Medium",
                "Security",
                ("Its name looks like a secret and its type is String, so anyone who can read the parameter "
                 "sees the value in plain text. Use type = \"SecureString\" with a KMS key."
                 if not parameter.source_type.startswith("AWS::") else
                 "Its name looks like a secret and its type is String, so anyone who can read the parameter "
                 "sees the value in plain text. CloudFormation cannot create a SecureString: use "
                 "AWS::SecretsManager::Secret, or create the SecureString outside the stack and read it "
                 "with an ssm-secure dynamic reference, in a property that supports one.")
                + " In CDK: secretsmanager.Secret.")
        if "Tier" in parameter.unresolved or props.get("Tier") != "Advanced" or props.get("Policies") \
                or props.get("DataType") in _ADVANCED_DATA_TYPES or type(value) is not str:
            continue
        if len(value.encode("utf-8")) < _STANDARD_TIER_BYTES:
            add(parameter, "CF-SSM-002", "SSM parameter pays for the advanced tier it does not need", "Low",
                "Cost Optimization",
                "The value fits the free standard tier (4 KB) and no parameter policy is set. Unless the "
                "parameter is shared across accounts, use Tier: Standard. An advanced parameter cannot be "
                "downgraded: delete it and create it again. The tier does not change throughput, which is "
                "a separate account setting.")
    return out


_STREAM_CONSUMER_TYPES = frozenset({
    "lambda_event_source_mapping", "kinesis_stream_consumer", "kinesis_analytics_application",
    "firehose_delivery_stream",
})
_OPENSEARCH_LOGS = (("ES_APPLICATION_LOGS", "error"), ("AUDIT_LOGS", "audit"))


def _missing_opensearch_logs(options: Any) -> list[str]:
    """The log types not published. An entry with no Enabled value is on; an unread one counts."""
    options = options if isinstance(options, dict) else {}
    if _unread(options):
        return []
    missing = []
    for key, label in _OPENSEARCH_LOGS:
        entry = options.get(key)
        if entry is None or (isinstance(entry, dict) and entry.get("Enabled") is not None
                             and _flag(entry.get("Enabled")) is False):
            missing.append(label)
    return missing


def _thin_opensearch_cluster(config: Any) -> str | None:
    """Why the domain has too few data nodes or one zone. Unset means one node, zone awareness off."""
    config = config if isinstance(config, dict) else {}
    if _unread(config):
        return None
    try:
        count: int | None = int(config.get("InstanceCount", 1))
    except (TypeError, ValueError):
        count = None
    problems = []
    if count is not None and count < 3:
        problems.append(f"{count} data node{'' if count == 1 else 's'}")
    if _flag(config.get("ZoneAwarenessEnabled")) is False:
        problems.append("zone awareness off")
    return " and ".join(problems) or None


def _msk_auth_on(block: Any) -> bool | None:
    """Whether one MSK authentication method is on: None when unread."""
    if block is None:
        return False
    if not isinstance(block, dict) or _is_intrinsic(block):
        return None
    if block.get("Enabled") is None and block.get("CertificateAuthorityArnList"):
        return True
    return _flag(block.get("Enabled"))


def _msk_allows_anonymous(authentication: Any) -> bool:
    """True when anyone with network access can connect: unauthenticated is on, or no method
    that identifies a client is. A value the scan cannot read is not judged."""
    authentication = authentication if isinstance(authentication, dict) else {}
    if _unread(authentication):
        return False
    sasl = authentication.get("Sasl")
    if _unread(sasl):
        return False
    sasl = sasl if isinstance(sasl, dict) else {}
    secure = [_msk_auth_on(sasl.get("Iam")), _msk_auth_on(sasl.get("Scram")), _msk_auth_on(authentication.get("Tls"))]
    anonymous = _msk_auth_on(authentication.get("Unauthenticated"))
    if anonymous is True:
        return True
    return anonymous is False and all(on is False for on in secure)


def _search_streaming_findings(resources: List[Resource], template_path: Path) -> List[Finding]:
    """OpenSearch (CF-OS-003..007), MSK (CF-MSK-002/003) and Kinesis (CF-KIN-002). A value the
    scan cannot read is not judged."""
    usable = [r for r in resources if not r.malformed]
    consumers = [r for r in usable if r.type in _STREAM_CONSUMER_TYPES]
    out: List[Finding] = []

    def add(res: Resource, check_id: str, title: str, severity: Severity, category: str,
            recommendation: str) -> None:
        out.append(Finding(
            id=check_id, title=title, severity=severity, category=category,
            file=res.file or str(template_path), line=res.line,
            evidence=f"{res.name} ({res.source_type})", recommendation=recommendation,
        ))

    for domain in (r for r in usable if r.type == "opensearch_domain"):
        props = domain.properties
        if "VPCOptions" not in domain.unresolved and not props.get("VPCOptions"):
            add(domain, "CF-OS-003", "OpenSearch domain is not in a VPC", "Medium", "Security",
                "With no VPCOptions the domain has a public endpoint, and a domain cannot move into a VPC "
                "later: create a new one and migrate (Security Hub Opensearch.2). In CDK: vpc and "
                "vpcSubnets.")
        if "AdvancedSecurityOptions" not in domain.unresolved \
                and _flag_off(props.get("AdvancedSecurityOptions"), "Enabled"):
            add(domain, "CF-OS-004", "OpenSearch domain has no fine-grained access control", "Medium",
                "Security",
                "Set AdvancedSecurityOptions.Enabled: true, so access is decided per user, index and "
                "document (Security Hub Opensearch.7). It also needs EnforceHTTPS and node-to-node and "
                "at-rest encryption. In CDK: fineGrainedAccessControl.")
        endpoint = props.get("DomainEndpointOptions")
        if "DomainEndpointOptions" not in domain.unresolved and not _unread(endpoint):
            endpoint = endpoint if isinstance(endpoint, dict) else {}
            policy = endpoint.get("TLSSecurityPolicy")
            weak = isinstance(policy, str) and "TLS-1-0" in policy
            if _flag(endpoint.get("EnforceHTTPS")) is False or weak:
                add(domain, "CF-OS-005", "OpenSearch domain allows HTTP or TLS below 1.2", "Medium", "Security",
                    ("TLSSecurityPolicy allows TLS 1.0. " if weak else "EnforceHTTPS is not true. ")
                    + "Set EnforceHTTPS: true and TLSSecurityPolicy to Policy-Min-TLS-1-2-PFS-2023-10 "
                    "(Security Hub Opensearch.8). In CDK: enforceHttps: true and tlsSecurityPolicy.")
        missing = [] if "LogPublishingOptions" in domain.unresolved else _missing_opensearch_logs(
            props.get("LogPublishingOptions"))
        if missing:
            add(domain, "CF-OS-006", "OpenSearch domain does not publish all its logs", "Low",
                "Operational Excellence",
                f"Not published: {' and '.join(missing)} logs. Send ES_APPLICATION_LOGS and AUDIT_LOGS to "
                "CloudWatch Logs in LogPublishingOptions (Security Hub Opensearch.4 and Opensearch.5). "
                "Audit logs also need fine-grained access control. In CDK: logging.")
        thin = None if "ClusterConfig" in domain.unresolved else _thin_opensearch_cluster(props.get("ClusterConfig"))
        if thin:
            add(domain, "CF-OS-007", "OpenSearch domain does not survive losing a node or zone", "Low", "Reliability",
                f"This domain has {thin}. Set InstanceCount to at least 3 and ZoneAwarenessEnabled: true "
                "(Security Hub Opensearch.6). In CDK: capacity.dataNodes and zoneAwareness.")

    for cluster in (r for r in usable if r.type == "msk_cluster"):
        props = cluster.properties
        if "ClientAuthentication" not in cluster.unresolved and _msk_allows_anonymous(props.get("ClientAuthentication")):
            add(cluster, "CF-MSK-002", "MSK cluster allows unauthenticated clients", "Medium", "Security",
                "Any client that can reach the brokers can read and write topics. Turn on IAM, SASL/SCRAM "
                "or mutual TLS in ClientAuthentication and turn Unauthenticated off (Security Hub MSK.6). "
                "In CDK: clientAuthentication.")
        info = props.get("BrokerNodeGroupInfo")
        connectivity = info.get("ConnectivityInfo") if isinstance(info, dict) else None
        public = connectivity.get("PublicAccess") if isinstance(connectivity, dict) else None
        if "BrokerNodeGroupInfo" not in cluster.unresolved and isinstance(public, dict) \
                and public.get("Type") == "SERVICE_PROVIDED_EIPS":
            add(cluster, "CF-MSK-003", "MSK cluster has public access on", "High", "Security",
                "PublicAccess gives the brokers internet addresses. Set PublicAccess.Type to DISABLED and "
                "connect from inside the VPC, through peering or PrivateLink (Security Hub MSK.4).")

    for stream in (r for r in usable if r.type == "kinesis_stream"):
        if "RetentionPeriodHours" in stream.unresolved:
            continue
        try:
            hours = int(stream.properties.get("RetentionPeriodHours", 24))
        except (TypeError, ValueError):
            continue
        readers = sorted(r.name for r in consumers if _refers_to(r, stream))
        if hours <= 24 and readers:
            add(stream, "CF-KIN-002", "Kinesis stream keeps records for only 24 hours", "Low", "Reliability",
                f"{', '.join(readers)} read this stream. If a consumer is down for longer than a day, "
                "records are lost. Set RetentionPeriodHours to cover your longest expected outage, such "
                "as 168 (billed per shard hour). In CDK: retentionPeriod: Duration.days(7).")
    return out


_MIN_BACKUP_DAYS = 7


def _days(res: Resource, key: str, default: int) -> int | None:
    """A retention setting in days, or None when the scan cannot read it."""
    if key in res.unresolved:
        return None
    try:
        return int(res.properties.get(key, default))
    except (TypeError, ValueError):
        return None


def _short_backups(res: Resource) -> int | None:
    """Days of backup under the minimum, or None. Unset on a cluster restored from a snapshot or
    another cluster is not judged: the template does not show what it starts with."""
    restored = any(res.properties.get(k) is not None for k in ("SnapshotIdentifier", "SourceDBClusterIdentifier"))
    if restored and res.properties.get("BackupRetentionPeriod") is None:
        return None
    days = _days(res, "BackupRetentionPeriod", 1)
    return days if days is not None and days < _MIN_BACKUP_DAYS else None


# The AWS service in the ARN of each type AWS Backup can select (CF-BAK-005).
_BACKUP_SERVICES = {
    "db_instance": "rds", "rds_cluster": "rds", "dynamodb_table": "dynamodb",
    "efs_file_system": "elasticfilesystem", "ebs_volume": "ec2", "fsx_file_system": "fsx",
}
# Sources that name where this stack runs. The others are only the scan's default.
_STACK_REGION_SOURCES = frozenset({
    "Terraform provider", "Terraform plan", "CDK stack env", "availability zones", "--region / config",
})
_BACKUP_ARN_REGION = re.compile(r"arn:[^:\s]+:backup:([^:$\s]+):")


def _copies_to_another_region(action: Any, vaults: List[Resource], region: regions.Resolved) -> bool:
    """False only when a copy action stays in the stack's region. One the scan cannot place counts."""
    if not isinstance(action, dict):
        return True
    arn = action.get("DestinationBackupVaultArn")
    text = arn
    if isinstance(arn, dict):
        if any(_value_mentions(arn, v.name) for v in vaults):
            return False  # a vault in this template, and a template deploys to one region
        sub = arn.get("Fn::Sub")
        text = sub[0] if isinstance(sub, list) and sub else sub
    if type(text) is not str:
        return True  # an intrinsic, or a Terraform expression: its provider may be another region
    if "${AWS::Region}" in text:
        return False
    match = _BACKUP_ARN_REGION.search(text)
    if match is None or region.source not in _STACK_REGION_SOURCES:
        return True
    return match.group(1) != region.region


def _tag_may_match(tags: dict[str, Any] | None, condition: Any) -> bool:
    """False only when the resource's readable tags rule the condition out."""
    if not isinstance(condition, dict):
        return True
    key, value = condition.get("ConditionKey"), condition.get("ConditionValue")
    if tags is None or type(key) is not str or type(value) is not str:
        return True
    key = key.removeprefix("aws:ResourceTag/")
    if key not in tags:
        return False
    return type(tags[key]) is not str or tags[key] == value


def _entry_may_select(entry: Any, res: Resource, resources: List[Resource]) -> bool:
    """False only when an entry in a selection's Resources cannot be this resource. A literal ARN
    of the same service counts: the template does not show the ARN the resource will get."""
    if type(entry) is str:
        parts = entry.split(":")
        return len(parts) < 3 or parts[2] in ("*", _BACKUP_SERVICES.get(res.type or ""))
    if _value_mentions(entry, res.name):
        return True
    return not any(_value_mentions(entry, r.name) for r in resources)  # a parameter or variable


def _selection_may_select(selection: Resource, res: Resource, resources: List[Resource]) -> bool:
    """False only when the scan can read the selection and it leaves this resource out.
    NotResources and conditions other than StringEquals only narrow it, so they are not read."""
    body = selection.properties.get("BackupSelection")
    if "BackupSelection" in selection.unresolved or not isinstance(body, dict):
        return True
    tags = tag_policy.effective_tags(res)
    conditions = body.get("Conditions")
    equals = conditions.get("StringEquals") if isinstance(conditions, dict) else None
    if isinstance(equals, list) and not all(_tag_may_match(tags, c) for c in equals):
        return False
    entries, tag_list = body.get("Resources") or [], body.get("ListOfTags") or []
    if not isinstance(entries, list) or not isinstance(tag_list, list) or not (entries or tag_list):
        return True
    return (any(_entry_may_select(e, res, resources) for e in entries)
            or any(_tag_may_match(tags, c) for c in tag_list))


def _vault_is_locked(vault: Resource, vaults: List[Resource], locks: List[Resource]) -> bool:
    """True when the vault is locked, or may be: a Terraform lock the scan cannot tie to a vault
    counts for all of them."""
    if "LockConfiguration" in vault.unresolved or vault.properties.get("LockConfiguration"):
        return True

    def ties(lock: Resource, target: Resource) -> bool:
        name = lock.properties.get("BackupVaultName")
        return target.name in lock.references or (
            type(name) is str and name == target.properties.get("BackupVaultName"))

    return any(ties(lock, vault) or not any(ties(lock, v) for v in vaults) for lock in locks)


def _short_lifecycle(rule: dict) -> bool:
    """True when a plan rule deletes recovery points before the minimum. Unset keeps them forever."""
    lifecycle = rule.get("Lifecycle")
    days = lifecycle.get("DeleteAfterDays") if isinstance(lifecycle, dict) else None
    if days is None or isinstance(days, bool):
        return False
    try:
        return int(days) < _MIN_BACKUP_DAYS
    except (TypeError, ValueError):
        return False


def _never_deletes(rule: dict) -> bool:
    """True when a plan rule sets no Lifecycle.DeleteAfterDays, so it keeps recovery points
    forever. MoveToColdStorageAfterDays alone is not a delete. An unreadable lifecycle is not judged."""
    lifecycle = rule.get("Lifecycle")
    if lifecycle is None:
        return True
    if not _readable(lifecycle):
        return False
    return lifecycle.get("DeleteAfterDays") is None


def _backup_findings(resources: List[Resource], template_path: Path) -> List[Finding]:
    """AWS Backup vaults, plans and coverage (CF-BAK-001..006). A value the scan cannot read is
    not judged."""
    usable = [r for r in resources if not r.malformed]
    vaults = [r for r in usable if r.type == "backup_vault"]
    locks = [r for r in usable if r.type == "backup_vault_lock"]
    plans = [r for r in usable if r.type == "backup_plan"]
    selections = [r for r in usable if r.type == "backup_selection"]
    out: List[Finding] = []

    def add(res: Resource, check_id: str, title: str, severity: Severity, category: str,
            recommendation: str) -> None:
        out.append(Finding(
            id=check_id, title=title, severity=severity, category=category,
            file=res.file or str(template_path), line=res.line,
            evidence=f"{res.name} ({res.source_type})", recommendation=recommendation,
        ))

    prod = bool(vaults) and environments.resolve(template_path, resources) == "prod"
    for vault in vaults:
        if "EncryptionKeyArn" not in vault.unresolved and not vault.properties.get("EncryptionKeyArn"):
            add(vault, "CF-BAK-001", "Backup vault has no customer managed key", "Low", "Security",
                "With no EncryptionKeyArn, the vault uses the AWS managed aws/backup key. Set a customer "
                "managed KMS key to control its policy and who can decrypt recovery points. In CDK: "
                "encryptionKey on the BackupVault.")
        if prod and not _vault_is_locked(vault, vaults, locks):
            add(vault, "CF-BAK-004", "Production backup vault has no Vault Lock", "Low", "Reliability",
                "Without Vault Lock, anyone with delete rights can remove recovery points. Set LockConfiguration (Terraform "
                "aws_backup_vault_lock_configuration) with a minimum retention. In CDK: lockConfiguration "
                "on the BackupVault.")

    region = regions.resolve(template_path, usable)
    for plan in plans:
        body = plan.properties.get("BackupPlan")
        rules = body.get("BackupPlanRule") if isinstance(body, dict) else None
        if "BackupPlan" in plan.unresolved or not isinstance(rules, list):
            continue
        rules = [r for r in rules if isinstance(r, dict)]
        named = {i: r.get("RuleName") if type(r.get("RuleName")) is str else f"rule {i + 1}"
                 for i, r in enumerate(rules)}
        no_copy = [named[i] for i, r in enumerate(rules) if isinstance(r.get("CopyActions") or [], list)
                   and not any(_copies_to_another_region(a, vaults, region) for a in r.get("CopyActions") or [])]
        short = [named[i] for i, r in enumerate(rules) if _short_lifecycle(r)]
        forever = [named[i] for i, r in enumerate(rules) if _never_deletes(r)]
        if no_copy:
            add(plan, "CF-BAK-002", "Backup plan does not copy to another Region", "Low", "Reliability",
                f"Recovery points stay in one Region under these rules: {', '.join(no_copy)}. A Regional "
                "outage reaches the backups too. Add CopyActions with a vault in another Region as "
                "DestinationBackupVaultArn. In CDK: copyActions on the BackupPlanRule.")
        if short:
            add(plan, "CF-BAK-003", "Backup plan keeps recovery points under 7 days", "Low", "Reliability",
                f"Lifecycle.DeleteAfterDays is below 7 on these rules: {', '.join(short)}. That may leave no "
                "good copy by the time a problem is found. Keep them at least 7 days. In CDK: deleteAfter on "
                "the BackupPlanRule.")
        if forever:
            add(plan, "CF-BAK-006", CF_TITLES["CF-BAK-006"], "Low", "Cost Optimization",
                f"Lifecycle.DeleteAfterDays is not set on these rules: {', '.join(forever)}, so their "
                "recovery points are kept and billed forever. Set DeleteAfterDays to the longest period "
                "you need to restore from (Terraform lifecycle.delete_after). In CDK: deleteAfter on "
                "the BackupPlanRule.")

    # An Aurora member or a replica holds no data of its own to back up.
    stateful = [r for r in usable if r.type in _BACKUP_SERVICES and not (
        r.type == "db_instance" and any(
            r.properties.get(k) or k in r.unresolved
            for k in ("DBClusterIdentifier", "SourceDBInstanceIdentifier", "SourceDBClusterIdentifier")
        ))]
    unreadable = any(r.malformed and r.type in ("backup_plan", "backup_selection") for r in resources)
    if not stateful or unreadable:
        return out
    if not plans and not selections:
        add(stateful[0], "CF-BAK-005", "Stack has stateful resources and no AWS Backup plan", "Low",
            "Reliability",
            f"This stack has {len(stateful)} stateful resource(s) and no BackupPlan. Add a plan and a "
            "BackupSelection, unless another stack or an organization backup policy covers them. In "
            "CDK: backup.BackupPlan with addSelection.")
        return out
    for res in stateful:
        if not any(_selection_may_select(s, res, usable) for s in selections):
            add(res, "CF-BAK-005", "No AWS Backup selection covers this resource", "Low", "Reliability",
                "No BackupSelection in this template selects the resource by ARN or tag, so the plan does "
                "not back it up. Add it to a selection's Resources, or give it a tag in ListOfTags. In "
                "CDK: addSelection on the BackupPlan.")
    return out


def _literal_count(value: Any) -> int | None:
    """A whole number written in the template, or None for anything else."""
    if type(value) is int:
        return value
    return int(value) if type(value) is str and value.isdigit() else None


def _enabled_unless_set(res: Resource, key: str) -> bool:
    """True when a setting that defaults to Enabled is unset or literally Enabled."""
    if key in res.unresolved:
        return False
    value = res.properties.get(key)
    return value is None or (type(value) is str and value.lower() == "enabled")


def _instance_variants(config: Resource, *keys: str) -> list[dict]:
    """The variants under these keys of an endpoint config that run on instances. A serverless
    variant, or one the scan cannot read, is left out."""
    variants: list[dict] = []
    for key in keys:
        listed = config.properties.get(key)
        if key not in config.unresolved and isinstance(listed, list):
            variants += [v for v in listed if _readable(v) and v.get("ServerlessConfig") is None
                         and v.get("InstanceType") is not None]
    return variants


# The block that holds each FSx type's settings, in CloudFormation.
_FSX_CONFIGURATION = {
    "LUSTRE": "LustreConfiguration", "WINDOWS": "WindowsConfiguration",
    "ONTAP": "OntapConfiguration", "OPENZFS": "OpenZFSConfiguration",
}
# Security Hub cites the setting for one FSx type each. ONTAP has no CopyTagsToBackups.
_FSX_COPY_TAGS_CONTROL = {"LUSTRE": " (Security Hub FSx.2)", "WINDOWS": "", "OPENZFS": " (Security Hub FSx.1)"}


def _fsx_settings(fs: Resource) -> tuple[str | None, dict | None]:
    """The file system's type and its settings block. None for what the scan cannot read."""
    kind = None if "FileSystemType" in fs.unresolved else fs.properties.get("FileSystemType")
    kind = kind.upper() if type(kind) is str else None
    key = _FSX_CONFIGURATION.get(kind or "")
    if key is None:
        return None, None
    block = {} if fs.properties.get(key) is None else fs.properties.get(key)
    return kind, block if key not in fs.unresolved and _readable(block) else None


def _fsx_is_persistent_lustre(kind: str | None, block: dict | None) -> bool:
    """True for a Lustre deployment type known to be persistent. Unset means SCRATCH_1."""
    deployment = block.get("DeploymentType") if kind == "LUSTRE" and block is not None else None
    return type(deployment) is str and deployment.upper().startswith("PERSISTENT")


def _fsx_is_linked(fs: Resource, block: dict, associations: List[Resource], systems: List[Resource]) -> bool:
    """True when a Lustre file system has, or may have, an S3 data repository. An association the
    scan cannot tie to a file system counts for all of them."""
    if block.get("ImportPath") is not None or block.get("ExportPath") is not None:
        return True

    def ties(association: Resource, target: Resource) -> bool:
        return _value_mentions(association.properties.get("FileSystemId"), target.name)

    return any(ties(a, fs) or not any(ties(a, s) for s in systems) for a in associations)


def _sagemaker_fsx_findings(resources: List[Resource], template_path: Path) -> List[Finding]:
    """SageMaker notebooks and endpoint configs (CF-SAGE-001..005) and FSx file systems
    (CF-FSX-001..003). A value the scan cannot read is not judged."""
    usable = [r for r in resources if not r.malformed]
    systems = [r for r in usable if r.type == "fsx_file_system"]
    associations = [r for r in usable if r.type == "fsx_data_repository_association"]
    unlinkable = any(r.malformed and r.type == "fsx_data_repository_association" for r in resources)
    out: List[Finding] = []

    def add(res: Resource, check_id: str, title: str, severity: Severity, category: str,
            recommendation: str) -> None:
        out.append(Finding(
            id=check_id, title=title, severity=severity, category=category,
            file=res.file or str(template_path), line=res.line,
            evidence=f"{res.name} ({res.source_type})", recommendation=recommendation,
        ))

    def no_key(res: Resource) -> bool:
        return "KmsKeyId" not in res.unresolved and not res.properties.get("KmsKeyId")

    for notebook in (r for r in usable if r.type == "sagemaker_notebook_instance"):
        if _enabled_unless_set(notebook, "DirectInternetAccess"):
            add(notebook, "CF-SAGE-001", "SageMaker notebook has direct internet access", "Medium", "Security",
                "DirectInternetAccess defaults to Enabled, so the notebook can reach the internet and data "
                "can leave through it. Set DirectInternetAccess: Disabled with a SubnetId, and reach the "
                "internet through the VPC (Security Hub SageMaker.1). This replaces the notebook. In CDK: "
                "directInternetAccess: 'Disabled' on the CfnNotebookInstance.")
        if "SubnetId" not in notebook.unresolved and not notebook.properties.get("SubnetId"):
            add(notebook, "CF-SAGE-002", "SageMaker notebook is not in a VPC", "Medium", "Security",
                "With no SubnetId, the notebook runs outside your VPC, so your security groups and network "
                "controls do not apply to it. Set SubnetId and SecurityGroupIds (Security Hub SageMaker.2). "
                "This replaces the notebook. In CDK: subnetId and securityGroupIds on the CfnNotebookInstance.")
        if _enabled_unless_set(notebook, "RootAccess"):
            add(notebook, "CF-SAGE-003", "SageMaker notebook gives users root access", "Medium", "Security",
                "RootAccess defaults to Enabled, so a notebook user can change anything on the instance. "
                "Set RootAccess: Disabled (Security Hub SageMaker.3). A lifecycle configuration still runs "
                "as root. In CDK: rootAccess: 'Disabled' on the CfnNotebookInstance.")
        if no_key(notebook):
            add(notebook, "CF-SAGE-004", "SageMaker notebook volume has no customer managed key", "Low", "Security",
                "With no KmsKeyId, SageMaker encrypts the notebook's storage volume with an AWS managed key. "
                "Set a customer managed key to control its policy and who can decrypt the data. In CDK: "
                "kmsKeyId on the CfnNotebookInstance.")

    for config in (r for r in usable if r.type == "sagemaker_endpoint_config"):
        if _instance_variants(config, "ProductionVariants", "ShadowProductionVariants") and no_key(config):
            add(config, "CF-SAGE-004", "SageMaker endpoint config volume has no customer managed key", "Low",
                "Security",
                "With no KmsKeyId, the storage volumes of this config's instance variants are not encrypted "
                "with a key you control. Set a customer managed key, unless the instance type has local "
                "storage: those types cannot take one and encrypt it in hardware. In CDK: kmsKeyId on the "
                "CfnEndpointConfig.")
        single = [v for v in _instance_variants(config, "ProductionVariants")
                  if _literal_count(v.get("InitialInstanceCount")) == 1]
        if single:
            names = [v["VariantName"] if type(v.get("VariantName")) is str else "unnamed" for v in single]
            add(config, "CF-SAGE-005", "SageMaker endpoint variant runs on one instance", "Low", "Reliability",
                f"InitialInstanceCount is 1 on these production variants: {', '.join(names)}. One instance "
                "means one Availability Zone and no redundancy. Set it to 2 or more so SageMaker spreads "
                "them across zones (Security Hub SageMaker.4). In CDK: initialInstanceCount on the "
                "production variant.")

    for fs in systems:
        kind, block = _fsx_settings(fs)
        if kind is None:
            continue
        persistent = _fsx_is_persistent_lustre(kind, block)
        restored = "BackupId" in fs.unresolved or fs.properties.get("BackupId") is not None
        if no_key(fs) and not restored and (kind != "LUSTRE" or persistent):
            add(fs, "CF-FSX-001", "FSx file system has no customer managed key", "Low", "Security",
                "With no KmsKeyId, FSx encrypts the data with the FSx service key for the account. The data "
                "is encrypted, but you do not control the key's policy. Set a customer managed key. This "
                "replaces the file system. In CDK: kmsKey on the file system.")
        if block is None:
            continue
        # Scratch Lustre and Lustre linked to S3 have no backups, so neither setting applies.
        if kind == "LUSTRE" and (not persistent or unlinkable or _fsx_is_linked(fs, block, associations, systems)):
            continue
        copy_tags = block.get("CopyTagsToBackups")
        if kind in _FSX_COPY_TAGS_CONTROL and _flag(copy_tags) is False and not (restored and copy_tags is None):
            add(fs, "CF-FSX-002", "FSx file system does not copy tags to backups", "Low", "Operational Excellence",
                "CopyTagsToBackups defaults to false, so backups lose the tags that identify their owner "
                f"and purpose. Set it to true{_FSX_COPY_TAGS_CONTROL[kind]}."
                f"{' FSx.1 also asks for CopyTagsToVolumes.' if kind == 'OPENZFS' else ''} In CDK: "
                "copyTagsToBackups in the CfnFileSystem's configuration block.")
        days = block.get("AutomaticBackupRetentionDays")
        # Only Lustre is documented to default to 0: ONTAP, Windows and OpenZFS keep backups by default.
        if _literal_count(days) == 0 or (days is None and kind == "LUSTRE" and not restored):
            add(fs, "CF-FSX-003", "FSx file system has automatic backups off", "Low", "Reliability",
                "AutomaticBackupRetentionDays is 0, so FSx takes no daily backups (on Lustre, unset means "
                "0). Set the days to keep them, up to 90, unless AWS Backup covers the file system. In CDK: "
                "automaticBackupRetentionDays in the CfnFileSystem's configuration block.")
    return out


_BEDROCK_LOGGED_TYPES = frozenset({
    "bedrock_agent", "bedrock_guardrail", "bedrock_knowledge_base", "bedrock_prompt",
    "bedrockagentcore_agent_runtime", "bedrockagentcore_gateway", "bedrockagentcore_memory",
})


def _guardrail_filters(guard: Resource) -> bool | None:
    """Whether a guardrail has a content filter, a PII entity or a regex. None when unknown."""
    lists = {"ContentPolicyConfig": ("FiltersConfig",),
             "SensitiveInformationPolicyConfig": ("PiiEntitiesConfig", "RegexesConfig")}
    for key, names in lists.items():
        if key in guard.unresolved:
            return None
        block = guard.properties.get(key)
        if block is None:
            continue
        if not _readable(block):
            return None
        for name in names:
            value = block.get(name)
            if value is None:
                continue
            if not isinstance(value, list):
                return None
            if value:
                return True
    return False


def _allows_on_every_resource(docs: list[dict], service: str, targets: tuple[str, ...]) -> list[str]:
    """The actions of an Allow statement on Resource "*" that match one of the target actions
    (lower case), not counting service:* (CF-IAM-001's finding)."""
    found: set[str] = set()
    for doc in docs:
        for stmt in iam_policy.statements(doc):
            if stmt.get("Effect") != "Allow" or "*" not in iam_policy.literals(stmt.get("Resource")):
                continue
            for action in iam_policy.literals(stmt.get("Action")):
                low = action.lower()
                # "*" and service:* are CF-IAM-001's finding; with no service, every service:*.
                if low == "*" or ":" not in low or low == f"{service}:*" or (not service and low.endswith(":*")):
                    continue
                if any(fnmatch.fnmatchcase(t, low) for t in targets):
                    found.add(action)
    return sorted(found)


def _invokes_every_endpoint(props: dict) -> bool:
    """An Allow statement with sagemaker:InvokeEndpoint (or a sagemaker:Invoke* pattern that
    covers it, not sagemaker:*, which CF-IAM-001 reports) on Resource "*"."""
    docs = [doc for _label, doc in _policy_documents(props)]
    return bool(_allows_on_every_resource(docs, "sagemaker", ("sagemaker:invokeendpoint",)))


_MODEL_INVOKE = ("bedrock:invokemodel", "bedrock:invokemodelwithresponsestream", "bedrock:converse",
                 "bedrock:conversestream")
# Read actions on the data stores a knowledge base or an agent reads.
_DATA_READS = ("s3:getobject", "s3:listbucket", "dynamodb:getitem", "dynamodb:query", "dynamodb:scan",
               "rds-data:executestatement", "aoss:apiaccessall", "es:eshttpget", "es:eshttppost",
               "secretsmanager:getsecretvalue")
_SAGEMAKER_FULL = re.compile(r":iam::aws:policy/(?:AmazonSageMakerFullAccess|AmazonS3FullAccess)(?=$|\")")


def _guardrail_entries(guard: Resource, key: str, names: tuple[str, ...]) -> list[dict] | None:
    """The entries of a guardrail policy block's lists, or None when any of them is unreadable."""
    if key in guard.unresolved:
        return None
    block = guard.properties.get(key)
    if block is None:
        return []
    if not _readable(block):
        return None
    out: list[dict] = []
    for name in names:
        value = block.get(name)
        if value is None:
            continue
        if not isinstance(value, list) or not all(_readable(e) for e in value):
            return None
        out.extend(value)
    return out


def _known_text(value: Any) -> str | None:
    """A plain string setting, upper-cased; None when it is unset or an intrinsic."""
    return value.strip().upper() if isinstance(value, str) else None


_HARM_CATEGORIES = frozenset({"HATE", "INSULTS", "SEXUAL", "VIOLENCE", "MISCONDUCT"})


def _guardrail_harm_filters_act(guard: Resource, side: str) -> bool | None:
    """Whether a harmful-content filter (HATE, INSULTS, SEXUAL, VIOLENCE, MISCONDUCT) acts on
    this side ("Input" or "Output"): its strength is not NONE and the side is not turned off.
    None when unknown."""
    entries = _guardrail_entries(guard, "ContentPolicyConfig", ("FiltersConfig",))
    if entries is None:
        return None
    unknown = False
    for entry in entries:
        kind = _known_text(entry.get("Type"))
        if kind is None:
            unknown = True
            continue
        if kind not in _HARM_CATEGORIES:
            continue
        strength = entry.get(f"{side}Strength")
        off = _turned_off(entry.get(f"{side}Enabled"))
        if (strength is not None and _known_text(strength) is None) or off is None:
            unknown = True
        elif _known_text(strength) != "NONE" and not off:
            return True
    return None if unknown else False


def _turned_off(value: Any) -> bool | None:
    """An *Enabled flag that defaults to on: True when set false, None when unknown."""
    if value is None:
        return False
    on = _flag(value)
    return None if on is None else not on


def _guardrail_blocks_prompt_attacks(guard: Resource) -> bool | None:
    """Whether a content filter of Type PROMPT_ATTACK acts on input. None when unknown."""
    entries = _guardrail_entries(guard, "ContentPolicyConfig", ("FiltersConfig",))
    if entries is None:
        return None
    unknown = False
    for entry in entries:
        kind = entry.get("Type")
        if kind is None or _known_text(kind) is None:
            unknown = True
            continue
        if _known_text(kind) != "PROMPT_ATTACK":
            continue
        strength, off = entry.get("InputStrength"), _turned_off(entry.get("InputEnabled"))
        if (strength is not None and _known_text(strength) is None) or off is None:
            unknown = True
        elif _known_text(strength) != "NONE" and not off:
            return True
    return None if unknown else False


def _guardrail_filters_output_data(guard: Resource) -> bool | None:
    """Whether a PII entity or regex filter acts on responses: OutputEnabled is not false and
    the output action (OutputAction, else Action) is not NONE. None when unknown or when the
    guardrail has no such filter (CF-BEDROCK-005 and 011 report that)."""
    entries = _guardrail_entries(
        guard, "SensitiveInformationPolicyConfig", ("PiiEntitiesConfig", "RegexesConfig"))
    if not entries:
        return None
    for entry in entries:
        off = _turned_off(entry.get("OutputEnabled"))
        action = entry.get("OutputAction", entry.get("Action"))
        if off is None or (action is not None and _known_text(action) is None):
            return None
        if not off and _known_text(action) != "NONE":
            return True
    return False


def _variants_without_max_tokens(prompt: Resource) -> list[str]:
    """Names of a prompt's model variants with no InferenceConfiguration.Text.MaxTokens. A variant
    that runs an agent (GenAiResource) takes no inference settings; an unreadable one is skipped."""
    variants = None if "Variants" in prompt.unresolved else prompt.properties.get("Variants")
    if not isinstance(variants, list):
        return []
    out: list[str] = []
    for variant in variants:
        if not _readable(variant) or variant.get("GenAiResource") is not None:
            continue
        inference = variant.get("InferenceConfiguration")
        text = inference.get("Text") if _readable(inference) else None
        if inference is not None and (not _readable(inference) or (text is not None and not _readable(text))):
            continue
        if text is None or text.get("MaxTokens") is None:
            out.append(variant["Name"] if type(variant.get("Name")) is str else "unnamed")
    return out


def _guardrail_list(guard: Resource, key: str, name: str) -> bool | None:
    """Whether a guardrail policy block has entries in this list. None when unknown."""
    if key in guard.unresolved:
        return None
    block = guard.properties.get(key)
    if block is None:
        return False
    if not _readable(block):
        return None
    value = block.get(name)
    if value is None:
        return False
    return bool(value) if isinstance(value, list) else None


def _feature_stores_without_key(group: Resource) -> list[str]:
    """The stores of a feature group with no KMS key: an enabled online store with no
    SecurityConfig.KmsKeyId, an offline store with no S3StorageConfig.KmsKeyId. What the scan
    cannot read is left out."""
    out: list[str] = []
    for key, inner, label in (("OnlineStoreConfig", "SecurityConfig", "online"),
                              ("OfflineStoreConfig", "S3StorageConfig", "offline")):
        config = None if key in group.unresolved else group.properties.get(key)
        if not _readable(config):
            continue
        if key == "OnlineStoreConfig" and _flag(config.get("EnableOnlineStore")) is not True:
            continue  # the online store is off unless EnableOnlineStore is true
        block = config.get(inner)
        if block is None or (_readable(block) and block.get("KmsKeyId") is None):
            out.append(label)
    return out


def _model_from_package(model: Resource) -> bool | None:
    """Whether a SageMaker model deploys a model package (a model registry version) in any
    container. None when a container cannot be read or the model names none."""
    containers: list[Any] = []
    for key in ("PrimaryContainer", "Containers"):
        if key in model.unresolved:
            return None
        value = model.properties.get(key)
        if value is None:
            continue
        if key == "Containers" and not isinstance(value, list):
            return None
        containers += value if isinstance(value, list) else [value]
    if not containers or not all(_readable(c) for c in containers):
        return None
    return any(c.get("ModelPackageName") is not None for c in containers)


def _scaled_sagemaker_endpoints(resources: List[Resource], endpoints: List[Resource]) -> tuple[set[str], bool]:
    """SageMaker endpoints an Application Auto Scaling target in this template scales by
    sagemaker:variant:DesiredInstanceCount, and whether a SageMaker target names something the
    scan cannot tie to an endpoint (it may scale any of them)."""
    covered: set[str] = set()
    unlinked = False
    for r in resources:
        if r.type != "scalable_target":
            continue
        if r.malformed or {"ServiceNamespace", "ScalableDimension", "ResourceId"} & r.unresolved:
            unlinked = True
            continue
        namespace = r.properties.get("ServiceNamespace")
        dimension = r.properties.get("ScalableDimension")
        if (type(namespace) is str and namespace != "sagemaker") or (
                type(dimension) is str and dimension != "sagemaker:variant:DesiredInstanceCount"):
            continue
        target = r.properties.get("ResourceId")
        text = target if type(target) is str else json.dumps(target, default=str)

        def names(endpoint: Resource, target: Any = target, text: str = text) -> bool:
            literal = endpoint.properties.get("EndpointName")
            return (endpoint.name in r.references or _value_mentions(target, endpoint.name)
                    or (type(literal) is str and f"endpoint/{literal}/" in text))

        hits = {e.name for e in endpoints if names(e)}
        covered |= hits
        unlinked = unlinked or not hits
    return covered, unlinked


def _runs_on_instances(endpoint: Resource, configs: List[Resource]) -> bool:
    """True when the endpoint's config is in the template and has an instance variant. A
    serverless endpoint scales by itself, and an endpoint whose config the scan cannot find is
    not judged."""
    if "EndpointConfigName" in endpoint.unresolved:
        return False
    name = endpoint.properties.get("EndpointConfigName")
    for config in configs:
        literal = config.properties.get("EndpointConfigName")
        if _refers_to(endpoint, config) or (type(name) is str and name == literal):
            return bool(_instance_variants(config, "ProductionVariants"))
    return False


def _ai_findings(resources: List[Resource], template_path: Path) -> List[Finding]:
    """The AI template checks, which run only for an AI workload (rules/ai_gate.py): Bedrock
    agents (CF-BEDROCK-001, 003, 006, 007), model invocation logging (CF-BEDROCK-004, an account
    control, off unless rules.org), guardrails (CF-BEDROCK-005), prompts (CF-BEDROCK-006, 008,
    009), guardrail topics, PII and grounding (CF-BEDROCK-010..012), prompt attacks and response
    filtering (CF-BEDROCK-013, 014), agent roles (CF-BEDROCK-015..017), AgentCore runtimes, gateways
    and memory (CF-AGENTCORE-001..003), SageMaker endpoint monitoring (CF-SAGE-006) and the
    SageMaker notebooks, domains, endpoints, feature groups and models of CF-SAGE-007..013. A
    value the scan cannot read is not judged. Each id answers one best practice of an AI lens
    (rules/lens_map.py)."""
    usable = [r for r in resources if not r.malformed]
    out: List[Finding] = []

    def add(res: Resource, check_id: str, severity: Severity, category: str, recommendation: str) -> None:
        out.append(Finding(
            id=check_id, title=CF_TITLES[check_id], severity=severity, category=category,
            file=res.file or str(template_path), line=res.line,
            evidence=f"{res.name} ({res.source_type})", recommendation=recommendation,
        ))

    for agent in (r for r in usable if r.type == "bedrock_agent"):
        if "GuardrailConfiguration" not in agent.unresolved and not agent.properties.get("GuardrailConfiguration"):
            add(agent, "CF-BEDROCK-001", "Medium", "Security",
                "The agent has no GuardrailConfiguration, so nothing filters harmful, off-topic or "
                "sensitive content in what it reads and says. Create an AWS::Bedrock::Guardrail with "
                "content, topic, word or sensitive-information policies and set GuardrailConfiguration "
                "(GuardrailIdentifier and GuardrailVersion) on the agent. In CDK: guardrailConfiguration "
                "on the CfnAgent.")
        if "IdleSessionTTLInSeconds" not in agent.unresolved and agent.properties.get("IdleSessionTTLInSeconds") is None:
            add(agent, "CF-BEDROCK-003", "Low", "Reliability",
                "The agent sets no IdleSessionTTLInSeconds, so it keeps a conversation open for the "
                "service default and you did not choose how long. Set a timeout that fits the use case "
                "(60 to 3600 seconds), so an abandoned session ends and its data is deleted. In CDK: "
                "idleSessionTtlInSeconds on the CfnAgent.")

    def unset(res: Resource, key: str) -> bool:
        return key not in res.unresolved and not res.properties.get(key)

    def tied(links: List[Resource], key: str, target: Resource) -> bool:
        # A link (alias, version) that names no readable target may belong to any of them.
        return any(
            link.malformed or key in link.unresolved or link.properties.get(key) is None
            or _refers_to(link, target)
            for link in links
        )

    aliases = [r for r in resources if r.type == "bedrock_agent_alias"]
    for agent in (r for r in usable if r.type == "bedrock_agent"):
        if unset(agent, "CustomerEncryptionKeyArn"):
            add(agent, "CF-BEDROCK-006", "Low", "Security",
                "The agent sets no CustomerEncryptionKeyArn, so Bedrock encrypts its instructions and "
                "session data with an AWS owned key whose policy you do not control. Set a customer "
                "managed KMS key and grant the agent's role kms:Decrypt and kms:GenerateDataKey on it. "
                "In CDK: customerEncryptionKeyArn on the CfnAgent.")
        if not tied(aliases, "AgentId", agent):
            add(agent, "CF-BEDROCK-007", "Low", "Reliability",
                "No AWS::Bedrock::AgentAlias in the template points at this agent, so callers use its "
                "working DRAFT and every change to it is live at once, with nothing to roll back to. "
                "Add an alias with AgentId set to the agent: it creates a numbered version, and callers "
                "invoke the alias, which you move to a new version or back. In CDK: CfnAgentAlias.")

    for guard in (r for r in usable if r.type == "bedrock_guardrail"):
        if _guardrail_filters(guard) is False:
            add(guard, "CF-BEDROCK-005", "Medium", "Security",
                "The guardrail has no content filter and no sensitive-information filter, so it does "
                "not block harmful content, prompt attacks or personal data in prompts and responses. "
                "Set ContentPolicyConfig.FiltersConfig (HATE, INSULTS, SEXUAL, VIOLENCE, MISCONDUCT, "
                "PROMPT_ATTACK) and SensitiveInformationPolicyConfig (PiiEntitiesConfig or "
                "RegexesConfig). In CDK: contentPolicyConfig and sensitiveInformationPolicyConfig on "
                "the CfnGuardrail.")

    knowledge_bases = [r for r in usable if r.type == "bedrock_knowledge_base"]
    for guard in (r for r in usable if r.type == "bedrock_guardrail"):
        if _guardrail_list(guard, "TopicPolicyConfig", "TopicsConfig") is False:
            add(guard, "CF-BEDROCK-010", "Low", "Security",
                "The guardrail denies no topics, so the model answers about anything a user asks, "
                "well outside the use case. Add TopicPolicyConfig.TopicsConfig entries of Type DENY, "
                "each with a Name, a Definition and Examples, for the subjects the application must "
                "not discuss (advice it is not allowed to give, competitors, unrelated domains). In "
                "CDK: topicPolicyConfig on the CfnGuardrail.")
        # A guardrail with no filter at all is CF-BEDROCK-005's finding, which asks for PII too.
        if (_guardrail_list(guard, "SensitiveInformationPolicyConfig", "PiiEntitiesConfig") is False
                and _guardrail_filters(guard) is True):
            add(guard, "CF-BEDROCK-011", "Low", "Security",
                "The guardrail has no PII entity filter, so names, emails, phone numbers, account "
                "numbers and other personal data pass through prompts and responses. Add "
                "SensitiveInformationPolicyConfig.PiiEntitiesConfig with the entity types the use "
                "case must protect and an Action of BLOCK or ANONYMIZE. In CDK: "
                "sensitiveInformationPolicyConfig.piiEntitiesConfig on the CfnGuardrail.")
        # A guardrail with no filter at all is CF-BEDROCK-005's finding, which names PROMPT_ATTACK.
        if _guardrail_filters(guard) is True and _guardrail_blocks_prompt_attacks(guard) is False:
            add(guard, "CF-BEDROCK-013", "Medium", "Security",
                "The guardrail has no PROMPT_ATTACK content filter on input, so a jailbreak or an "
                "instruction injected into a prompt, a retrieved document or a tool result reaches "
                "the model and steers the agent. Add a ContentPolicyConfig.FiltersConfig entry with "
                "Type PROMPT_ATTACK, InputStrength HIGH and OutputStrength NONE, and tag untrusted "
                "content as user input so the filter reads it. In CDK: contentPolicyConfig on the "
                "CfnGuardrail.")
        # A guardrail with no filter at all is CF-BEDROCK-005's finding.
        if _guardrail_filters(guard) is True:
            for side, check_id, where in (("Input", "CF-BEDROCK-018", "prompts"),
                                          ("Output", "CF-BEDROCK-019", "responses")):
                if _guardrail_harm_filters_act(guard, side) is False:
                    add(guard, check_id, "Low", "Security",
                        f"No HATE, INSULTS, SEXUAL, VIOLENCE or MISCONDUCT content filter on the "
                        f"guardrail acts on {where} ({side}Strength NONE, {side}Enabled false, or no "
                        f"such filter), so harmful content in {where} passes. Add those filters to "
                        f"ContentPolicyConfig.FiltersConfig with {side}Strength MEDIUM or HIGH. In "
                        f"CDK: contentPolicyConfig on the CfnGuardrail.")
        if _guardrail_filters_output_data(guard) is False:
            add(guard, "CF-BEDROCK-014", "Low", "Security",
                "Every PII entity and regex filter on the guardrail is off for responses (OutputEnabled "
                "false or an output action of NONE), so personal or secret data the model or a tool "
                "returns reaches the user. Set OutputAction to ANONYMIZE or BLOCK, and OutputEnabled "
                "true, on the entities the use case must protect. In CDK: "
                "sensitiveInformationPolicyConfig on the CfnGuardrail.")
        if knowledge_bases and _guardrail_list(guard, "ContextualGroundingPolicyConfig", "FiltersConfig") is False:
            add(guard, "CF-BEDROCK-012", "Low", "Security",
                "The template has a knowledge base, and this guardrail has no contextual grounding "
                "check, so an answer the retrieved sources do not support reaches the user. Add "
                "ContextualGroundingPolicyConfig.FiltersConfig with a GROUNDING and a RELEVANCE "
                "filter and a Threshold for each. In CDK: contextualGroundingPolicyConfig on the "
                "CfnGuardrail.")

    for holder in (r for r in usable if r.type in ("iam_role", "iam_policy", "iam_user", "iam_group")):
        if _invokes_every_endpoint(holder.properties):
            add(holder, "CF-SAGE-014", "Medium", "Security",
                "A policy allows sagemaker:InvokeEndpoint on Resource *, so the principal can call "
                "every model endpoint in the account, not only the one it serves. Name the endpoint "
                "ARNs it needs (arn:aws:sagemaker:<region>:<account>:endpoint/<name>). In CDK: "
                "grant on the endpoint's ARN, not on '*'.")

    for holder in (r for r in usable if r.type in ("iam_role", "iam_policy", "iam_user", "iam_group")):
        docs = [doc for _label, doc in _policy_documents(holder.properties)]
        wide = _allows_on_every_resource(docs, "bedrock", _MODEL_INVOKE)
        if wide:
            add(holder, "CF-BEDROCK-020", "Medium", "Security",
                f"A policy allows {', '.join(wide)} on Resource *, so the principal can call every "
                "foundation model and inference profile in the account, including the most "
                "expensive and any you have not approved. Name the model or inference profile ARNs "
                "it needs. In CDK: grant on the model's ARN, not on '*'.")

    for role in (r for r in usable if r.type == "iam_role"):
        if "AssumeRolePolicyDocument" in role.unresolved:
            continue
        doc = iam_policy.as_document(role.properties.get("AssumeRolePolicyDocument"))
        if doc and any(s.lower() == "sagemaker.amazonaws.com"
                       for st in iam_policy.statements(doc)
                       for s in iam_policy.literals((st.get("Principal") or {}).get("Service")
                                                    if isinstance(st.get("Principal"), dict) else None)):
            broad = sorted({a for d in _role_documents(role, resources) for b in iam_policy.broadest(d)
                            for a in b.actions})
            arns = role.properties.get("ManagedPolicyArns")
            full = [a.rsplit("/", 1)[-1] for a in (arns if isinstance(arns, list) else [])
                    if type(a) is str and _SAGEMAKER_FULL.search(a)]
            if _managed_admin(role.properties):
                full.append("AdministratorAccess")
            if broad or full:
                add(role, "CF-SAGE-016", "Medium", "Security",
                    f"The SageMaker execution role grants {', '.join((full + broad)[:5])}, so every "
                    "notebook, training job and endpoint that uses it can read and change far more "
                    "data than its task needs. Give each job a role scoped to its own buckets, "
                    "prefixes and keys. In CDK: grantRead on the bucket instead of full-access policies.")
        agent_service, people = iam_policy.agent_trust(doc) if doc else (False, False)
        if not agent_service:
            continue
        reads = _allows_on_every_resource(_role_documents(role, resources), "", _DATA_READS)
        if reads:
            add(role, "CF-BEDROCK-021", "Medium", "Security",
                f"The role a Bedrock service assumes allows {', '.join(reads[:5])} on Resource *, so "
                "a knowledge base or agent using it can read every bucket, table or collection in the "
                "account, not only its own data source. Name the bucket, prefix, table or collection "
                "ARNs. In CDK: grantRead on the data source.")
        if people:
            add(role, "CF-BEDROCK-015", "Medium", "Security",
                "The role's trust policy lets an agent service (bedrock or bedrock-agentcore) and "
                "an IAM principal or federated user assume it, so people and the agent share one "
                "set of permissions and what either did cannot be told apart. Give the agent a "
                "role only its service may assume, and give people their own roles. In CDK: one "
                "Role per principal, with the ServicePrincipal alone on the agent's role.")
        if unset(role, "PermissionsBoundary"):
            add(role, "CF-BEDROCK-016", "Low", "Security",
                "The agent's role has no PermissionsBoundary, so a policy added to it later, by "
                "a person or by the agent through a tool, can grant it anything. Attach a "
                "permissions boundary that caps the actions and resources the agent may ever "
                "have. In CDK: permissionsBoundary on the Role, or PermissionsBoundary.of(scope).")
        broad = sorted({
            action for doc in _role_documents(role, resources)
            for b in iam_policy.broadest(doc) for action in b.actions
        } | ({"AdministratorAccess"} if _managed_admin(role.properties) else set()))
        if broad:
            add(role, "CF-BEDROCK-017", "Medium", "Security",
                f"The agent's role grants {', '.join(broad[:5])}"
                f"{' and more' if len(broad) > 5 else ''}, so a prompt that steers the agent can "
                "make it do far more than its task needs. Grant only the actions its tools call, "
                "on the resources they use (one model ARN, one function, one table). In CDK: "
                "grant methods or a PolicyStatement with named actions and resources.")

    versions = [r for r in resources if r.type == "bedrock_prompt_version"]
    for prompt in (r for r in usable if r.type == "bedrock_prompt"):
        if unset(prompt, "CustomerEncryptionKeyArn"):
            add(prompt, "CF-BEDROCK-006", "Low", "Security",
                "The prompt sets no CustomerEncryptionKeyArn, so Bedrock encrypts the prompt text "
                "with an AWS owned key whose policy you do not control. Set a customer managed KMS key "
                "for the prompts in the catalog. In CDK: customerEncryptionKeyArn on the CfnPrompt.")
        # Only a CloudFormation prompt: the Terraform AWS provider has no prompt version resource.
        if prompt.source_type == "AWS::Bedrock::Prompt" and not tied(versions, "PromptArn", prompt):
            add(prompt, "CF-BEDROCK-008", "Low", "Reliability",
                "No AWS::Bedrock::PromptVersion in the template points at this prompt, so the app can "
                "only call its working draft and a change to the text is live at once. Add a prompt "
                "version with PromptArn set to the prompt, and call the version ARN, so each change is "
                "a new version you can compare and roll back. In CDK: CfnPromptVersion.")
        unbounded = _variants_without_max_tokens(prompt)
        if unbounded:
            add(prompt, "CF-BEDROCK-009", "Low", "Cost Optimization",
                f"These prompt variants set no maximum tokens: {', '.join(unbounded)}. With no bound "
                "the model writes up to its own limit, and output tokens are the costly ones. Set "
                "InferenceConfiguration.Text.MaxTokens on each variant to the longest answer the use "
                "case needs. In CDK: inferenceConfiguration.text.maxTokens on the variant.")

    for runtime in (r for r in usable if r.type == "bedrockagentcore_agent_runtime"):
        network = None if "NetworkConfiguration" in runtime.unresolved else runtime.properties.get("NetworkConfiguration")
        mode = network.get("NetworkMode") if _readable(network) else None
        if type(mode) is str and mode.upper() == "PUBLIC":
            add(runtime, "CF-AGENTCORE-001", "Medium", "Security",
                "NetworkMode is PUBLIC, so the agent runtime reaches the models, tools and data it "
                "calls over the internet and not through your VPC. Set NetworkConfiguration.NetworkMode "
                "to VPC with NetworkModeConfig (Subnets and SecurityGroups), and reach Bedrock and the "
                "other services through VPC endpoints. In CDK: networkConfiguration on the CfnRuntime.")

    for gateway in (r for r in usable if r.type == "bedrockagentcore_gateway"):
        if _literal_upper(gateway, "AuthorizerType") == "NONE":
            add(gateway, "CF-AGENTCORE-002", "Medium", "Security",
                "AuthorizerType is NONE, so anyone who reaches the gateway can list and call the tools "
                "behind it. Set AuthorizerType to CUSTOM_JWT (with AuthorizerConfiguration naming your "
                "identity provider) or AWS_IAM, so every tool call is made by an authorised caller. In "
                "CDK: authorizerType on the CfnGateway.")

    for memory in (r for r in usable if r.type == "bedrockagentcore_memory"):
        if unset(memory, "EncryptionKeyArn"):
            add(memory, "CF-AGENTCORE-003", "Low", "Security",
                "The memory sets no EncryptionKeyArn, so AgentCore encrypts the conversations and "
                "long-term memories it keeps with an AWS owned key whose policy you do not control. Set "
                "a customer managed KMS key, so its policy decides who can read the agent's memory. "
                "In CDK: encryptionKeyArn on the CfnMemory.")

    bedrock = [r for r in usable if r.type in _BEDROCK_LOGGED_TYPES]
    if bedrock and ai_gate.account_checks_on() and not any(
        r.type == "bedrock_model_invocation_logging" for r in resources
    ):
        add(bedrock[0], "CF-BEDROCK-004", "Low", "Operational Excellence",
            "The template builds Bedrock resources and sets up no model invocation logging. Logging is "
            "an account and Region setting with no CloudFormation resource type, so this reads the "
            "template only and runs with rules.org. Turn it on with PutModelInvocationLoggingConfiguration, "
            "or Terraform aws_bedrock_model_invocation_logging_configuration, so prompts and responses are "
            "recorded to CloudWatch Logs or S3 for audit.")

    endpoints = [r for r in usable if r.type == "sagemaker_endpoint"]
    schedules = [r for r in resources if r.type == "sagemaker_monitoring_schedule"]
    for endpoint in endpoints:
        def covers(schedule: Resource) -> bool:
            # A schedule that names no readable endpoint (Terraform ties it through a job definition)
            # may belong to any of them.
            name = schedule.properties.get("EndpointName")
            if schedule.malformed or "EndpointName" in schedule.unresolved or name is None:
                return True
            if type(name) is str and name == endpoint.properties.get("EndpointName"):
                return True  # the endpoint's own literal name
            return _value_mentions(name, endpoint.name)

        if not any(covers(s) for s in schedules):
            add(endpoint, "CF-SAGE-006", "Low", "Operational Excellence",
                "No AWS::SageMaker::MonitoringSchedule in the template watches this endpoint, so drift in "
                "its data or predictions goes unseen. Add a monitoring schedule (Model Monitor data "
                "quality, model quality, bias or explainability) with EndpointName set to the endpoint. "
                "In CDK: CfnMonitoringSchedule.")

    for notebook in (r for r in usable if r.type == "sagemaker_notebook_instance"):
        if unset(notebook, "LifecycleConfigName"):
            add(notebook, "CF-SAGE-007", "Low", "Cost Optimization",
                "The notebook has no LifecycleConfigName, so nothing stops it when it sits idle and it "
                "bills for every hour it runs. Attach an AWS::SageMaker::NotebookInstanceLifecycleConfig "
                "whose OnStart script runs the idle auto-stop check. In CDK: lifecycleConfigName on the "
                "CfnNotebookInstance.")

    for domain in (r for r in usable if r.type == "sagemaker_domain"):
        if _unset_or_is(domain, "AppNetworkAccessType", "PublicInternetOnly"):
            add(domain, "CF-SAGE-008", "Medium", "Security",
                "AppNetworkAccessType is PublicInternetOnly (the default), so Studio apps reach the "
                "internet through a SageMaker managed network and not your VPC, and data can leave "
                "outside your controls. Set AppNetworkAccessType: VpcOnly, with SubnetIds and the "
                "VPC endpoints the apps need. This replaces the domain. In CDK: appNetworkAccessType "
                "on the CfnDomain.")
        if unset(domain, "KmsKeyId"):
            add(domain, "CF-SAGE-009", "Low", "Security",
                "The domain sets no KmsKeyId, so the Amazon EFS volume that holds the users' "
                "notebooks and data is encrypted with an AWS managed key whose policy you do not "
                "control. Set a customer managed KMS key. This replaces the domain. In CDK: kmsKeyId "
                "on the CfnDomain.")

    configs = [r for r in usable if r.type == "sagemaker_endpoint_config"]
    for config in configs:
        if not _instance_variants(config, "ProductionVariants") or "DataCaptureConfig" in config.unresolved:
            continue
        capture = config.properties.get("DataCaptureConfig")
        enable = capture.get("EnableCapture") if _readable(capture) else None
        if _readable(capture) and (enable is None or _flag(enable) is True) and "KmsKeyId" not in capture:
            add(config, "CF-SAGE-015", "Low", "Security",
                "The endpoint config captures requests and responses with no "
                "DataCaptureConfig.KmsKeyId, so the captured production data, which can hold "
                "personal data, is encrypted with a key whose policy you do not control. Set a "
                "customer managed KMS key on the capture and limit who may decrypt it. In CDK: "
                "dataCaptureConfig.kmsKeyId on the CfnEndpointConfig.")
        if capture is None or (enable is not None and _flag(enable) is False):
            add(config, "CF-SAGE-010", "Low", "Operational Excellence",
                "The endpoint config captures no requests and responses, so you cannot see what the "
                "model receives and predicts, and Model Monitor has no data to check. Set "
                "DataCaptureConfig with EnableCapture: true, a DestinationS3Uri, CaptureOptions "
                "(Input and Output) and an InitialSamplingPercentage. In CDK: dataCaptureConfig on "
                "the CfnEndpointConfig.")

    scaled, unlinked = _scaled_sagemaker_endpoints(resources, endpoints)
    if not unlinked and not _may_be_out_of_sight(resources, ("aws_appautoscaling_target",)):
        for endpoint in endpoints:
            if endpoint.name not in scaled and _runs_on_instances(endpoint, configs):
                add(endpoint, "CF-SAGE-011", "Low", "Reliability",
                    "No Application Auto Scaling target in the template scales this endpoint, so it "
                    "keeps its initial instance count when traffic rises or falls. Add an "
                    "AWS::ApplicationAutoScaling::ScalableTarget with ServiceNamespace sagemaker, "
                    "ScalableDimension sagemaker:variant:DesiredInstanceCount and ResourceId "
                    "endpoint/<name>/variant/<variant>, and a target tracking policy on "
                    "SageMakerVariantInvocationsPerInstance. In CDK: CfnScalableTarget.")

    for group in (r for r in usable if r.type == "sagemaker_feature_group"):
        stores = _feature_stores_without_key(group)
        if stores:
            add(group, "CF-SAGE-012", "Low", "Security",
                f"These stores of the feature group have no customer managed key: {', '.join(stores)}. "
                "Set OnlineStoreConfig.SecurityConfig.KmsKeyId and OfflineStoreConfig.S3StorageConfig."
                "KmsKeyId, so the key's policy decides who can read the features. This replaces the "
                "feature group. In CDK: securityConfig and s3StorageConfig on the CfnFeatureGroup.")

    for model in (r for r in usable if r.type == "sagemaker_model"):
        if _model_from_package(model) is False:
            add(model, "CF-SAGE-013", "Low", "Reliability",
                "The model's containers name an image and model artifacts but no ModelPackageName, "
                "so what runs is not a version in the SageMaker Model Registry, and there is no "
                "approved earlier version to roll back to. Register each trained model as a version "
                "of an AWS::SageMaker::ModelPackageGroup and deploy it with ModelPackageName on the "
                "container. In CDK: modelPackageName on the CfnModel container.")
    return out


def _unset_or_is(res: Resource, key: str, expected: str) -> bool:
    """True when a setting is unset, or literally this value in any case. Unknown is not judged."""
    if key in res.unresolved:
        return False
    value = res.properties.get(key)
    return value is None or (type(value) is str and value.upper() == expected.upper())


def _appsync_only_api_key(api: Resource) -> bool:
    """True when an API key is the only way to call the API. An unknown provider is not judged."""
    if "AdditionalAuthenticationProviders" in api.unresolved or _literal_upper(api, "AuthenticationType") != "API_KEY":
        return False
    others = api.properties.get("AdditionalAuthenticationProviders")
    if others is None:
        return True
    return isinstance(others, list) and all(
        _readable(p) and type(p.get("AuthenticationType")) is str and p["AuthenticationType"].upper() == "API_KEY"
        for p in others
    )


def _literal_upper(res: Resource, key: str) -> str | None:
    """A literal string setting in upper case, or None when it is unset or unknown."""
    value = None if key in res.unresolved else res.properties.get(key)
    return value.upper() if type(value) is str else None


def _appsync_has_cache(api: Resource, apis: List[Resource], caches: List[Resource]) -> bool:
    """True when a cache points at this API. A cache the scan cannot tie to an API counts for all."""

    def ties(cache: Resource, target: Resource) -> bool:
        return _value_mentions(cache.properties.get("ApiId"), target.name)

    return any(ties(c, api) or not any(ties(c, a) for a in apis) for c in caches)


_BEANSTALK_HEALTH = ("aws:elasticbeanstalk:healthreporting:system", "systemtype")
_BEANSTALK_UPDATES = ("aws:elasticbeanstalk:managedactions", "managedactionsenabled")
_BEANSTALK_LOGS = ("aws:elasticbeanstalk:cloudwatch:logs", "streamlogs")


def _beanstalk_options(res: Resource) -> dict[tuple[str, str], Any] | None:
    """Option values by lower-case namespace and name. None when the scan cannot read the settings:
    an unreadable entry may set anything."""
    if "OptionSettings" in res.unresolved:
        return None
    listed = res.properties.get("OptionSettings")
    if listed is None:
        return {}
    if not isinstance(listed, list):
        return None
    options: dict[tuple[str, str], Any] = {}
    for item in listed:
        if not _readable(item):
            return None
        namespace, name = item.get("Namespace"), item.get("OptionName")
        if type(namespace) is not str or type(name) is not str:
            return None
        if item.get("Value") is not None:
            options[(namespace.lower(), name.lower())] = item["Value"]
    return options


def _beanstalk_template_is(template: Resource, name: Any) -> bool:
    """True when an environment's TemplateName is this template. A literal matches only the template's
    literal name: a CloudFormation template's generated name is never its logical id."""
    if type(name) is str:
        return name == template.properties.get("Name")
    return _value_mentions(name, template.name)


def _beanstalk_settings(env: Resource, templates: List[Resource]) -> dict[tuple[str, str], Any] | None:
    """An environment's options, over those of a configuration template in this scan. None when the
    scan cannot read them all, which includes a template outside this scan."""
    own = _beanstalk_options(env)
    if own is None or "TemplateName" in env.unresolved:
        return None
    name = env.properties.get("TemplateName")
    if name is None:
        return own
    template = next((t for t in templates if _beanstalk_template_is(t, name)), None)
    if template is None or template.malformed:
        return None
    # A template that copies another template or an environment holds settings the scan cannot read.
    if any(k in template.unresolved or template.properties.get(k) is not None
           for k in ("SourceConfiguration", "EnvironmentId")):
        return None
    inherited = _beanstalk_options(template)
    return None if inherited is None else {**inherited, **own}


def _app_services_findings(resources: List[Resource], template_path: Path) -> List[Finding]:
    """AppSync (CF-APPSYNC-001..004), Transfer Family (CF-TRANSFER-001..003), App Runner
    (CF-APPRUNNER-001) and Elastic Beanstalk (CF-BEANSTALK-001..003). A value the scan cannot read is
    not judged."""
    usable = [r for r in resources if not r.malformed]
    apis = [r for r in usable if r.type == "appsync_graphql_api"]
    caches = [r for r in usable if r.type == "appsync_api_cache"]
    cache_malformed = any(r.malformed and r.type == "appsync_api_cache" for r in resources)
    waf_covered, waf_unlinked = _waf_coverage(resources, "appsync_graphql_api")
    templates = [r for r in resources if r.type == "elastic_beanstalk_configuration_template"]
    out: List[Finding] = []

    def add(res: Resource, check_id: str, title: str, severity: Severity, category: str,
            recommendation: str) -> None:
        out.append(Finding(
            id=check_id, title=title, severity=severity, category=category,
            file=res.file or str(template_path), line=res.line,
            evidence=f"{res.name} ({res.source_type})", recommendation=recommendation,
        ))

    for api in apis:
        log = None if "LogConfig" in api.unresolved else api.properties.get("LogConfig")
        level = log.get("FieldLogLevel") if _readable(log) else None
        if ("LogConfig" not in api.unresolved and log is None) or (type(level) is str and level.upper() == "NONE"):
            add(api, "CF-APPSYNC-001", "AppSync API has no field-level logging", "Low", "Security",
                "With no LogConfig, or FieldLogLevel: NONE, AppSync writes no resolver logs, so errors and "
                "abuse leave no trace. Set LogConfig with FieldLogLevel: ERROR or ALL and a "
                "CloudWatchLogsRoleArn (Security Hub AppSync.2). In CDK: logConfig: { fieldLogLevel: "
                "appsync.FieldLogLevel.ERROR }.")
        if _appsync_only_api_key(api):
            add(api, "CF-APPSYNC-002", "AppSync API is authenticated only with an API key", "Medium", "Security",
                "An API key is a shared value that sits in the client and identifies no caller, so anyone "
                "who finds it can call the API until it expires. Use AWS_IAM, AMAZON_COGNITO_USER_POOLS, "
                "OPENID_CONNECT or AWS_LAMBDA, unless the API is meant to be public (Security Hub "
                "AppSync.5). In CDK: authorizationConfig with a defaultAuthorization other than "
                "appsync.AuthorizationType.API_KEY.")
        standard = _unset_or_is(api, "ApiType", "GRAPHQL")
        if (standard and _unset_or_is(api, "Visibility", "GLOBAL") and not waf_unlinked
                and api.name not in waf_covered):
            add(api, "CF-APPSYNC-003", "AppSync API has no WAF web ACL in this template", "Medium", "Security",
                "No AWS::WAFv2::WebACLAssociation (Terraform aws_wafv2_web_acl_association) in this template "
                "points at this public API, so AWS WAF rules do not filter abuse or injection attempts. "
                "Associate a web ACL with the API's ARN, or exclude this check if the association is in "
                "another stack. In CDK: new wafv2.CfnWebACLAssociation(this, 'Waf', { resourceArn: "
                "api.arn, webAclArn }).")
        if standard and not cache_malformed and not _appsync_has_cache(api, apis, caches):
            add(api, "CF-APPSYNC-004", "AppSync API has no cache in this template", "Low", "Performance Efficiency",
                "No AWS::AppSync::ApiCache (Terraform aws_appsync_api_cache) in this template points at this "
                "API. If the API serves repeated reads, a cache lowers latency and load on its data "
                "sources. It adds an hourly cost and suits data that can be slightly stale, so exclude "
                "this check when neither applies. In CDK: new appsync.CfnApiCache(this, 'Cache', { apiId: "
                "api.apiId, apiCachingBehavior: 'PER_RESOLVER_CACHING', ttl: 300, type: 'SMALL' }).")

    for server in (r for r in usable if r.type == "transfer_server"):
        protocols = None if "Protocols" in server.unresolved else server.properties.get("Protocols")
        if isinstance(protocols, list) and any(type(p) is str and p.upper() == "FTP" for p in protocols):
            add(server, "CF-TRANSFER-001", "Transfer Family server allows FTP", "Medium", "Security",
                "FTP sends credentials and data unencrypted, so anyone on the path can read or change them. "
                "Remove FTP from Protocols and use SFTP, FTPS or AS2 (Security Hub Transfer.2). In CDK: "
                "protocols: ['SFTP'] on the CfnServer.")
        if not any(k in server.unresolved or server.properties.get(k)
                   for k in ("LoggingRole", "StructuredLogDestinations")):
            add(server, "CF-TRANSFER-002", "Transfer Family server has no logging", "Low", "Security",
                "With neither LoggingRole nor StructuredLogDestinations, the server keeps no record of "
                "who transferred which files. Set StructuredLogDestinations to a CloudWatch log group, or "
                "LoggingRole to a role that can write logs. In CDK: structuredLogDestinations or "
                "loggingRole on the CfnServer.")
        if _literal_upper(server, "EndpointType") == "PUBLIC":
            add(server, "CF-TRANSFER-003", "Transfer Family server has a public endpoint", "Low", "Security",
                "A PUBLIC endpoint takes connections from anywhere, and security groups cannot limit it. "
                "AWS recommends EndpointType: VPC with EndpointDetails: keep it internal, or attach Elastic "
                "IP addresses and limit clients with security groups. Changing the type interrupts the "
                "server. In CDK: endpointType: 'VPC' and endpointDetails on the CfnServer.")

    for service in (r for r in usable if r.type == "apprunner_service"):
        if "ObservabilityConfiguration" in service.unresolved:
            continue
        block = service.properties.get("ObservabilityConfiguration")
        if block is None or (_readable(block) and _flag(block.get("ObservabilityEnabled")) is False):
            add(service, "CF-APPRUNNER-001", "App Runner service has observability off", "Low",
                "Operational Excellence",
                "With ObservabilityConfiguration.ObservabilityEnabled not true, the App Runner service sends "
                "no X-Ray traces, so slow or failing requests are harder to follow. Set it to true with an "
                "ObservabilityConfigurationArn. In CDK: observabilityConfiguration on the CfnService.")

    for env in (r for r in usable if r.type == "elastic_beanstalk_environment"):
        settings = _beanstalk_settings(env, templates)
        if settings is None:
            continue
        health = settings.get(_BEANSTALK_HEALTH)
        if health is None or (type(health) is str and health.lower() != "enhanced"):
            add(env, "CF-BEANSTALK-001", "Elastic Beanstalk environment does not use enhanced health", "Low",
                "Operational Excellence",
                "SystemType in aws:elasticbeanstalk:healthreporting:system defaults to basic, which sees "
                "far less of what is wrong with an instance. Set it to enhanced, with a service role and a "
                "version 2 or newer platform (Security Hub ElasticBeanstalk.1). A value set in .ebextensions "
                "is not read. In CDK: optionSettings on the CfnEnvironment.")
        if _flag(settings.get(_BEANSTALK_UPDATES)) is False:
            add(env, "CF-BEANSTALK-002", "Elastic Beanstalk environment has managed updates off", "Low", "Security",
                "ManagedActionsEnabled in aws:elasticbeanstalk:managedactions defaults to false, so the "
                "platform gets no fixes until someone applies them. Set it to true, with PreferredStartTime, "
                "and UpdateLevel in aws:elasticbeanstalk:managedactions:platformupdate (Security Hub "
                "ElasticBeanstalk.2). A value set in .ebextensions is not read. In CDK: optionSettings on "
                "the CfnEnvironment.")
        if _flag(settings.get(_BEANSTALK_LOGS)) is False:
            add(env, "CF-BEANSTALK-003", "Elastic Beanstalk environment does not stream logs to CloudWatch", "Low",
                "Operational Excellence",
                "StreamLogs in aws:elasticbeanstalk:cloudwatch:logs defaults to false, so logs stay on "
                "instances and are lost when one is replaced. Set it to true, and set RetentionInDays "
                "(Security Hub ElasticBeanstalk.3). A value set in .ebextensions is not read. In CDK: "
                "optionSettings on the CfnEnvironment.")
    return out


def _zone_is_linked(zone: Resource, zones: List[Resource], links: List[Resource]) -> bool:
    """True when a query log, DNSSEC or KSK resource names this zone in HostedZoneId. One the scan
    cannot read or tie to a zone in this template counts for all of them."""

    def ties(link: Resource, target: Resource) -> bool:
        return _value_mentions(link.properties.get("HostedZoneId"), target.name)

    return any(link.malformed or ties(link, zone) or not any(ties(link, z) for z in zones) for link in links)


def _record_lacks_health_signal(record: dict, unknown: frozenset[str] = frozenset()) -> bool:
    """True for a primary failover or a weighted record with no health check, and no alias target
    health to go by. A secondary failover record may go without one: Route 53 documents that it then
    always answers with the secondary when the primary is unhealthy. SetIdentifier alone is not read:
    latency, geolocation and multivalue records have it too."""
    if unknown & {"Failover", "Weight", "HealthCheckId", "AliasTarget"}:
        return False
    failover = record.get("Failover")
    primary = type(failover) is str and failover.upper() == "PRIMARY"
    if not (primary or type(record.get("Weight")) in (int, str)) or record.get("HealthCheckId"):
        return False
    alias = record.get("AliasTarget")
    return alias is None or (_readable(alias) and _flag(alias.get("EvaluateTargetHealth")) is False)


def _ga_group_uses_own_health_check(group: Resource, targets: List[Resource]) -> bool:
    """True when an endpoint is an EC2 instance or an Elastic IP address. Global Accelerator takes a
    load balancer's health from its target groups, so these settings do nothing for one. An endpoint
    the scan cannot read is not judged."""
    if "EndpointConfigurations" in group.unresolved:
        return False
    endpoints = group.properties.get("EndpointConfigurations")
    if not isinstance(endpoints, list):
        return False

    def own(endpoint_id: Any) -> bool:
        if type(endpoint_id) is str and endpoint_id.startswith(("i-", "eipalloc-")):
            return True
        return any(_value_mentions(endpoint_id, target.name) for target in targets)

    return any(_readable(e) and own(e.get("EndpointId")) for e in endpoints)


def _dns_certificate_findings(resources: List[Resource], template_path: Path) -> List[Finding]:
    """Route 53 (CF-R53-001..003), ACM (CF-ACM-001..003) and Global Accelerator (CF-GA-001). A value
    the scan cannot read is not judged."""
    usable = [r for r in resources if not r.malformed]
    zones = [r for r in resources if r.type == "route53_hosted_zone"]
    query_logs = [r for r in resources if r.type == "route53_query_log"]
    signing = [r for r in resources if r.type in ("route53_dnssec", "route53_key_signing_key")]
    out: List[Finding] = []

    def add(res: Resource, check_id: str, title: str, severity: Severity, category: str,
            recommendation: str) -> None:
        out.append(Finding(
            id=check_id, title=title, severity=severity, category=category,
            file=res.file or str(template_path), line=res.line,
            evidence=f"{res.name} ({res.source_type})", recommendation=recommendation,
        ))

    for zone in (r for r in zones if not r.malformed):
        if "VPCs" in zone.unresolved or zone.properties.get("VPCs"):
            continue  # a private zone, or one that may be
        if ("QueryLoggingConfig" not in zone.unresolved and zone.properties.get("QueryLoggingConfig") is None
                and not _zone_is_linked(zone, zones, query_logs)):
            add(zone, "CF-R53-001", "Public hosted zone does not log DNS queries", "Low", "Security",
                "With no QueryLoggingConfig on the zone (Terraform aws_route53_query_log), nothing records "
                "which names were queried, when, or the response, which DNS abuse and incident work rely "
                "on. Point it at a CloudWatch Logs group in us-east-1 (Security Hub Route53.2). In CDK: "
                "queryLogsLogGroupArn on the PublicHostedZone.")
        if not _zone_is_linked(zone, zones, signing):
            add(zone, "CF-R53-002", "Public hosted zone has no DNSSEC in this template", "Low", "Security",
                "No AWS::Route53::DNSSEC or AWS::Route53::KeySigningKey (Terraform "
                "aws_route53_hosted_zone_dnssec, aws_route53_key_signing_key) in this template points at "
                "this zone, so resolvers cannot verify its answers are genuine. Add a key-signing key and "
                "enable signing, then add the DS record at the parent, or exclude this check if it is "
                "managed in another stack. In CDK: new route53.CfnKeySigningKey and new "
                "route53.CfnDNSSEC.")

    for res in usable:
        if res.type == "route53_record_set":
            flagged = _record_lacks_health_signal(res.properties, res.unresolved)
        elif res.type == "route53_record_set_group":
            records = None if "RecordSets" in res.unresolved else res.properties.get("RecordSets")
            flagged = isinstance(records, list) and any(
                _readable(record) and _record_lacks_health_signal(record) for record in records)
        else:
            continue
        if flagged:
            add(res, "CF-R53-003", "Failover or weighted DNS record has no health check", "Medium", "Reliability",
                "With no HealthCheckId (and, on an alias record, no EvaluateTargetHealth: true), Route 53 "
                "treats this record as always healthy, so it keeps sending traffic to a failed endpoint. "
                "Add an AWS::Route53::HealthCheck and set HealthCheckId, or exclude this check for a plain "
                "traffic split that needs none. In CDK: healthCheck on the record.")

    for cert in (r for r in usable if r.type == "acm_certificate"):
        imported = any(k in cert.unresolved or cert.properties.get(k) for k in ("PrivateKey", "CertificateBody"))
        if imported:
            continue  # no validation method, no logging choice, and the key is not visible
        private = "CertificateAuthorityArn" in cert.unresolved or cert.properties.get("CertificateAuthorityArn")
        if not private:
            # CloudFormation documents email as the default. Terraform requires the argument.
            method_is_email = (_unset_or_is(cert, "ValidationMethod", "EMAIL")
                               if cert.source_type.startswith("AWS::")
                               else _literal_upper(cert, "ValidationMethod") == "EMAIL")
            if method_is_email:
                add(cert, "CF-ACM-001", "ACM certificate does not use DNS validation", "Low", "Reliability",
                    "ValidationMethod is EMAIL, which is also what CloudFormation uses when it is unset. Each "
                    "renewal then waits for someone to answer an email, and an unanswered one lets the "
                    "certificate expire. Set ValidationMethod: DNS, so ACM renews it by itself. In CDK: "
                    "validation: acm.CertificateValidation.fromDns().")
            if _literal_upper(cert, "CertificateTransparencyLoggingPreference") == "DISABLED":
                add(cert, "CF-ACM-003", "ACM certificate opts out of certificate transparency logging", "Low",
                    "Security",
                    "With CertificateTransparencyLoggingPreference: DISABLED, the certificate is not in the "
                    "public logs that domain owners watch for wrongly issued certificates, and browsers may "
                    "refuse it. Set it to ENABLED, unless the host names must stay out of public logs. In "
                    "CDK: transparencyLoggingEnabled: true.")
        if _literal_upper(cert, "KeyAlgorithm") == "RSA_1024":
            add(cert, "CF-ACM-002", "ACM certificate uses an RSA key shorter than 2,048 bits", "Medium", "Security",
                "KeyAlgorithm: RSA_1024 is too short to protect traffic against today's computing power. Use "
                "RSA_2048 or an EC_ algorithm (Security Hub ACM.2). The key length cannot change after "
                "issue, so request a new certificate. In CDK: keyAlgorithm: "
                "acm.KeyAlgorithm.RSA_2048.")

    health_targets = [r for r in resources if r.type in ("instance", "eip")]
    for group in (r for r in usable if r.type == "globalaccelerator_endpoint_group"):
        settings = ("HealthCheckProtocol", "HealthCheckPath", "HealthCheckPort")
        if (_ga_group_uses_own_health_check(group, health_targets)
                and not any(k in group.unresolved or group.properties.get(k) is not None for k in settings)):
            add(group, "CF-GA-001", "Global Accelerator endpoint group has no health check settings", "Low",
                "Reliability",
                "This group sends traffic to an EC2 instance or Elastic IP address and sets none of "
                "HealthCheckProtocol, HealthCheckPath or HealthCheckPort. AWS then uses a TCP check on the "
                "listener's port, which can pass while the application is failing. Consider an HTTP or "
                "HTTPS check on a path that shows it works. In CDK: healthCheckProtocol and healthCheckPath "
                "on the endpoint group.")
    return out


DEFAULT_DASHBOARD_MIN_RESOURCES = 20
_dashboard_min_resources = DEFAULT_DASHBOARD_MIN_RESOURCES


@contextmanager
def use_dashboard_min_resources(limit: int | None) -> Iterator[None]:
    """The resource count a stack may reach with no dashboard, for a scan."""
    global _dashboard_min_resources
    previous, _dashboard_min_resources = _dashboard_min_resources, limit or DEFAULT_DASHBOARD_MIN_RESOURCES
    try:
        yield
    finally:
        _dashboard_min_resources = previous


# What an alarm can watch for CF-ALARM-001: type -> (the dimension that names one, the property
# holding its name).
_ALARM_TARGETS: dict[str, tuple[str, str]] = {
    "db_instance": ("DBInstanceIdentifier", "DBInstanceIdentifier"),
    "rds_cluster": ("DBClusterIdentifier", "DBClusterIdentifier"),
    "dynamodb_table": ("TableName", "TableName"),
    "lambda_function": ("FunctionName", "FunctionName"),
    "ecs_service": ("ServiceName", "ServiceName"),
    "lb": ("LoadBalancer", "Name"),
    "sqs_queue": ("QueueName", "QueueName"),
}
_ALARM_NAMESPACES: dict[str, tuple[str, ...]] = {
    "AWS/RDS": ("db_instance", "rds_cluster"),
    "AWS/DynamoDB": ("dynamodb_table",),
    "AWS/Lambda": ("lambda_function",),
    "AWS/ECS": ("ecs_service",),
    "ECS/ContainerInsights": ("ecs_service",),
    "AWS/ApplicationELB": ("lb",),
    "AWS/SQS": ("sqs_queue",),
}
# CDK's own helper functions have a fixed UUID or CustomResourceProvider in their logical id:
# LogRetention<uuid>, AWS679f53fa..., CustomS3AutoDeleteObjectsCustomResourceProviderHandler.
_CDK_HELPER_FUNCTION = re.compile(r"[0-9a-fA-F]{32}|CustomResourceProvider")
# Other stacks this one creates: what they hold cannot be read from here.
_CHILD_STACK_TYPES = ("AWS::CloudFormation::Stack", "AWS::Serverless::Application")
# A word that marks a bucket sensitive, not "insensitive", "non-sensitive" or "pii-free".
_SENSITIVE_WORD = re.compile(
    r"(?<![a-z0-9])(?<!non[-_ ])(?<!not[-_ ])(?<!no[-_ ])"
    r"(?:sensitive|pii|phi|confidential|secrets?)(?![a-z0-9])(?![-_ ]free)")
# A data event selector value for every bucket.
_ALL_S3_OBJECTS = re.compile(r"^arn:[a-z-]+:s3(?::::)?/?$")


def _may_be_out_of_sight(resources: List[Resource], tf_types: tuple[str, ...]) -> bool:
    """True when a child stack or Terraform module may define one of these types. A local module
    is read, a remote one is not."""
    for res in resources:
        if res.source_type in _CHILD_STACK_TYPES:
            return True
        if res.source_type == TF_MODULE_CALL and (
                "ResourceTypes" in res.unresolved or set(tf_types) & set(res.properties.get("ResourceTypes", ()))):
            return True
    return False


def _literal(res: Resource, key: str) -> str | None:
    """A string property the scan can read, else None."""
    if key in res.unresolved:
        return None
    value = res.properties.get(key)
    return value if type(value) is str and value else None


def _eks_log_types(props: dict) -> bool | None:
    """Whether an EKS cluster enables a control-plane log type. CloudFormation writes
    ClusterLogging.EnabledTypes, the Terraform model a list of {Type, Enabled}. None when unknown."""
    logging = props.get("Logging")
    if logging is None:
        return False
    if not _readable(logging):
        return None
    cluster = logging.get("ClusterLogging")
    if cluster is None:
        return False
    if isinstance(cluster, list):
        return any(isinstance(c, dict) and _flag(c.get("Enabled")) is True for c in cluster)
    if not _readable(cluster):
        return None
    types = cluster.get("EnabledTypes")
    if types is None:
        return False
    return bool(types) if isinstance(types, list) else None


def _implicit_log_groups(res: Resource) -> list[str] | None:
    """The CloudWatch log groups a resource makes a service create at deploy time, by name.
    None when the resource writes logs but a name cannot be read."""
    props = res.properties
    if res.type == "lambda_function":
        if _CDK_HELPER_FUNCTION.search(res.name):
            return []
        logging = props.get("LoggingConfig")
        if "LoggingConfig" in res.unresolved or (logging is not None and not _readable(logging)):
            return None  # it may name its own log group
        if _readable(logging) and logging.get("LogGroup") is not None:
            return []  # logs go to the group it names, not to /aws/lambda/<name>
        name = _literal(res, "FunctionName")
        return [f"/aws/lambda/{name}"] if name else None
    if res.type == "ecs_task_definition":
        containers = props.get("ContainerDefinitions")
        if not isinstance(containers, list):
            return None if containers is not None else []
        names: list[str] = []
        for container in containers:
            config = container.get("LogConfiguration") if isinstance(container, dict) else None
            if not _readable(config) or config.get("LogDriver") != "awslogs":
                continue
            options = config.get("Options")
            group = options.get("awslogs-group") if _readable(options) else None
            if type(group) is not str:
                return None
            names.append(group)
        return names
    if res.type == "flow_log":
        kind = props.get("LogDestinationType", "cloud-watch-logs")
        if "LogDestinationType" in res.unresolved or type(kind) is not str:
            return None
        if kind != "cloud-watch-logs" or props.get("LogDestination") is not None:
            return []
        if props.get("LogGroupName") is None and "LogGroupName" not in res.unresolved:
            return []
        name = _literal(res, "LogGroupName")
        return [name] if name else None
    if res.type in ("db_instance", "rds_cluster"):
        exports = props.get("EnableCloudwatchLogsExports")
        if "EnableCloudwatchLogsExports" in res.unresolved or (
                exports is not None and not isinstance(exports, list)):
            return None
        if not exports:
            return []
        if res.type == "db_instance" and props.get("DBClusterIdentifier") is not None:
            return []  # an Aurora member: the cluster exports the logs
        kind, key = ("instance", "DBInstanceIdentifier") if res.type == "db_instance" else (
            "cluster", "DBClusterIdentifier")
        ident = _literal(res, key)
        if not ident or not all(type(log) is str for log in exports):
            return None
        return [f"/aws/rds/{kind}/{ident.lower()}/{log}" for log in exports]
    if res.type == "eks_cluster":
        if "Logging" in res.unresolved:
            return None
        enabled = _eks_log_types(props)
        if enabled is None:
            return None
        if not enabled:
            return []
        name = _literal(res, "Name")
        return [f"/aws/eks/{name}/cluster"] if name else None
    if res.type == "codebuild_project":
        if "LogsConfig" in res.unresolved:
            return None
        logs = props.get("LogsConfig")
        cloudwatch = logs.get("CloudWatchLogs") if _readable(logs) else None
        if not _readable(cloudwatch):
            return None if cloudwatch is not None else []
        status = cloudwatch.get("Status", "ENABLED")
        if status != "ENABLED":
            return [] if type(status) is str else None
        group = cloudwatch.get("GroupName")
        if group is None:
            return []  # the default /aws/codebuild/<project> group; the name is not shown
        return [group] if type(group) is str else None
    return []


_LOG_SOURCE_TYPES = ("lambda_function", "ecs_task_definition", "flow_log", "db_instance", "rds_cluster",
                     "eks_cluster", "codebuild_project")
_TF_LOG_GROUP_TYPES = ("aws_cloudwatch_log_group",)


def _implicit_log_group_findings(resources: List[Resource], template_path: Path) -> List[Finding]:
    """CF-CW-003: a log group a service creates at deploy time (Lambda, the awslogs driver, a VPC
    flow log, RDS log exports, EKS control-plane logs, CodeBuild) that no declared log group and no
    CDK LogRetention covers, so it keeps logs forever. A declared group with no retention is
    CF-CW-001's finding. A name the scan cannot read is not judged."""
    usable = [r for r in resources if not r.malformed]
    if not any(r.type in _LOG_SOURCE_TYPES for r in usable):
        return []
    if _may_be_out_of_sight(resources, _TF_LOG_GROUP_TYPES):
        return []
    declared: set[str] = set()
    for res in usable:
        is_retention = res.source_type == "Custom::LogRetention" or (
            res.source_type.startswith("Custom::") and "LogRetention" in res.name)
        if res.type != "cloudwatch_log_group" and not is_retention:
            continue
        if "LogGroupName" in res.unresolved or (
                res.properties.get("LogGroupName") is not None and _literal(res, "LogGroupName") is None):
            return []  # a group whose name the scan cannot read may cover any of them
        name = _literal(res, "LogGroupName")
        if name:
            declared.add(name)
    out: List[Finding] = []
    for res in usable:
        names = _implicit_log_groups(res) if res.type in _LOG_SOURCE_TYPES else []
        missing = [n for n in names or () if n not in declared]
        if not missing:
            continue
        out.append(Finding(
            id="CF-CW-003", title=CF_TITLES["CF-CW-003"], severity="Low", category="Cost Optimization",
            file=res.file or str(template_path), line=res.line,
            evidence=f"{res.name} ({res.source_type}) writes to {', '.join(missing)}",
            recommendation=(
                "The service creates this log group the first time it writes, with no retention, so "
                "the logs are kept and billed forever. Declare the log group in the template with "
                "that name and RetentionInDays (Terraform aws_cloudwatch_log_group with "
                "retention_in_days). In CDK: logRetention on the function, or a LogGroup passed to "
                "logGroup."),
        ))
    return out


def _retention_findings(resources: List[Resource], template_path: Path) -> List[Finding]:
    """A MemoryDB cluster with no snapshots (CF-MDB-001) and an EventBridge archive that keeps
    events forever (CF-EB-003). A value the scan cannot read is not judged."""
    out: List[Finding] = []

    def add(res: Resource, check_id: str, category: str, recommendation: str) -> None:
        out.append(Finding(
            id=check_id, title=CF_TITLES[check_id], severity="Low", category=category,
            file=res.file or str(template_path), line=res.line,
            evidence=f"{res.name} ({res.source_type})", recommendation=recommendation,
        ))

    for res in resources:
        if res.malformed:
            continue
        if res.type == "memorydb_cluster" and _days(res, "SnapshotRetentionLimit", 0) == 0:
            add(res, "CF-MDB-001", "Reliability",
                "SnapshotRetentionLimit is 0 or unset, so the cluster keeps no automatic snapshots to "
                "restore from. Set it to at least 1 day (Terraform snapshot_retention_limit). In CDK: "
                "snapshotRetentionLimit on the CfnCluster.")
        if res.type == "event_archive" and _days(res, "RetentionDays", 0) == 0:
            add(res, "CF-EB-003", "Cost Optimization",
                "RetentionDays is unset or 0, so the archive keeps every event forever and its storage "
                "grows without bound. Set RetentionDays to how far back you replay events (Terraform "
                "retention_days). In CDK: retention on the Archive.")
    return out


def _is_alarm_target(res: Resource) -> bool:
    """A resource CF-ALARM-001 asks an alarm for. Only an ALB of the load balancers, known to be
    one, and not CDK's helper functions."""
    if res.type not in _ALARM_TARGETS:
        return False
    if res.type == "lb":
        return "Type" not in res.unresolved and res.properties.get("Type", "application") == "application"
    return res.type != "lambda_function" or not _CDK_HELPER_FUNCTION.search(res.name)


def _metric_may_watch(namespace: Any, dimensions: Any, targets: List[Resource], names: List[str]) -> bool:
    """True when a metric may be about one of the targets. A dimension that cannot be tied to a
    resource counts for all of them, and a literal counts for a target whose name is not known.
    A namespace with no dimension naming another resource covers that service's targets."""
    if (namespace is not None and type(namespace) is not str) or (
            dimensions is not None and not isinstance(dimensions, list)):
        return True
    naming = {key for key, _prop in _ALARM_TARGETS.values()}
    named_other = False
    for dimension in dimensions or []:
        if not isinstance(dimension, dict) or _is_intrinsic(dimension):
            return True
        key, value = dimension.get("Name"), dimension.get("Value")
        if type(key) is not str:
            return True
        if type(value) is str:
            for target in targets:
                dimension_key, name_key = _ALARM_TARGETS[str(target.type)]
                literal = target.properties.get(name_key)
                if key == dimension_key and (type(literal) is not str or literal in value):
                    return True
            named_other = named_other or key in naming
        elif (key in naming or any(_value_mentions(value, t.name) for t in targets)
              or not any(_value_mentions(value, name) for name in names)):
            return True
    covered = _ALARM_NAMESPACES.get(namespace, ()) if namespace else ()
    return not named_other and any(t.type in covered for t in targets)


def _alarm_may_watch(alarm: Resource, targets: List[Resource], names: List[str]) -> bool:
    """True when an alarm's metric, or any metric of its math, may be about one of the targets."""
    if alarm.malformed or {"Namespace", "Dimensions", "Metrics"} & alarm.unresolved:
        return True
    metrics = alarm.properties.get("Metrics")
    if metrics is None:
        return _metric_may_watch(alarm.properties.get("Namespace"), alarm.properties.get("Dimensions"),
                                 targets, names)
    if not isinstance(metrics, list):
        return True
    for item in metrics:
        if not isinstance(item, dict) or _is_intrinsic(item):
            return True
        stat = item.get("MetricStat")
        if stat is None:
            expression = item.get("Expression")
            # Math over the other metrics adds nothing. A query reads metrics of its own.
            if type(expression) is not str or "select" in expression.lower():
                return True
            continue
        metric = stat.get("Metric") if isinstance(stat, dict) and not _is_intrinsic(stat) else None
        if not isinstance(metric, dict) or _is_intrinsic(metric):
            return True
        if _metric_may_watch(metric.get("Namespace"), metric.get("Dimensions"), targets, names):
            return True
    return False


def _alarm_is_read(alarm: Resource, resources: List[Resource]) -> bool:
    """True when something in the template may act on this alarm with no action of its own: a
    composite alarm, an EventBridge rule on alarm state, or any resource or module that refers to
    it, such as a CodeDeploy group, a Route 53 health check or an ECS deployment."""
    literal = alarm.properties.get("AlarmName")
    for other in resources:
        if other is alarm:
            continue
        if other.malformed and other.type in ("cloudwatch_composite_alarm", "events_rule"):
            return True
        if other.type == "cloudwatch_composite_alarm":
            rule = other.properties.get("AlarmRule")
            if "AlarmRule" in other.unresolved or type(rule) is not str:
                return True  # built from values the scan cannot read in full
            if type(literal) is not str or literal in rule:
                return True
        if other.type == "events_rule":
            pattern = other.properties.get("EventPattern")
            if "EventPattern" in other.unresolved or (isinstance(pattern, dict) and _is_intrinsic(pattern)):
                return True
            text = json.dumps(pattern, default=str)
            if "aws.cloudwatch" in text or "CloudWatch Alarm State Change" in text:
                return True
        if _refers_to(other, alarm):
            return True
    return False


def _arns_may_reach(values: Any, bucket: Resource, buckets: List[Resource]) -> bool:
    """True when selector values may cover this bucket. A value that cannot be tied to a bucket
    counts, and so does a literal when the bucket's name is not known."""
    if not isinstance(values, list):
        return True
    literal = bucket.properties.get("BucketName")
    for value in values:
        if type(value) is str:
            if _ALL_S3_OBJECTS.match(value) or type(literal) is not str or literal in value:
                return True
        elif (_value_mentions(value, bucket.name)
              or not any(_value_mentions(value, other.name) for other in buckets)):
            return True
    return False


def _advanced_selector_may_reach(selector: Any, bucket: Resource, buckets: List[Resource]) -> bool:
    """True unless an advanced selector is readable and leaves this bucket's objects out."""
    fields = selector.get("FieldSelectors") if isinstance(selector, dict) and not _is_intrinsic(selector) else None
    if not isinstance(fields, list):
        return True
    arn_values: list[Any] = []
    arns_limited = False
    for field in fields:
        if not isinstance(field, dict) or _is_intrinsic(field) or type(field.get("Field")) is not str:
            return True
        equals = field.get("Equals")
        wanted = {"eventCategory": "Data", "resources.type": "AWS::S3::Object"}.get(field["Field"])
        if wanted is not None and isinstance(equals, list) and wanted not in equals and all(
                type(v) is str for v in equals):
            return False
        if field["Field"] == "resources.ARN":
            operators = set(field) - {"Field"}
            if operators - {"Equals", "StartsWith"}:
                return True  # an exclusion or suffix: not judged
            for key in operators:
                if not isinstance(field[key], list):
                    return True
                arn_values.extend(field[key])
            arns_limited = True
    return not arns_limited or _arns_may_reach(arn_values, bucket, buckets)


def _trail_may_reach(trail: Resource, bucket: Resource, buckets: List[Resource]) -> bool:
    """True when a trail may record S3 data events on this bucket. What cannot be read counts."""
    if trail.malformed or {"EventSelectors", "AdvancedEventSelectors"} & trail.unresolved:
        return True
    basic = trail.properties.get("EventSelectors")
    advanced = trail.properties.get("AdvancedEventSelectors")
    if (basic is not None and not isinstance(basic, list)) or (
            advanced is not None and not isinstance(advanced, list)):
        return True
    for selector in basic or []:
        if not isinstance(selector, dict) or _is_intrinsic(selector):
            return True
        data = selector.get("DataResources")
        if data is not None and not isinstance(data, list):
            return True
        for item in data or []:
            if not isinstance(item, dict) or _is_intrinsic(item) or type(item.get("Type")) is not str:
                return True
            if item["Type"] == "AWS::S3::Object" and _arns_may_reach(item.get("Values"), bucket, buckets):
                return True
    return any(_advanced_selector_may_reach(selector, bucket, buckets) for selector in advanced or [])


def _alarm_actions(alarm: Resource) -> Any:
    """The alarm's actions: a list, None when they cannot be read, [] when it has none or
    ActionsEnabled is false."""
    if "AlarmActions" in alarm.unresolved:
        return None
    enabled = alarm.properties.get("ActionsEnabled", True)
    if "ActionsEnabled" not in alarm.unresolved and (
            enabled is False or (type(enabled) is str and enabled.lower() == "false")):
        return []
    actions = alarm.properties.get("AlarmActions", [])
    return actions if isinstance(actions, list) else None


_ESCALATION_TF_TYPES = (
    "aws_ssmincidents_response_plan", "aws_ssmcontacts_contact", "aws_ssmcontacts_plan",
)
_ESCALATION_RECOMMENDATION = (
    "The alarms here notify, and nothing in this template escalates when nobody responds: no "
    "Incident Manager response plan that engages contacts (AWS::SSMIncidents::ResponsePlan "
    "Engagements, Terraform aws_ssmincidents_response_plan engagements), no escalation contact "
    "or plan of two or more stages (AWS::SSMContacts::Contact, Terraform aws_ssmcontacts_plan), "
    "and no alarm action that starts an incident. Add a response plan whose engagements "
    "include an escalation plan, and point the alarm action at its ARN. Exclude this check if "
    "another stack or an on-call tool outside AWS escalates. In CDK: new "
    "ssmincidents.CfnResponsePlan() and alarm.addAlarmAction(new SsmIncidentAction(plan))."
)
_WHOLE_INTERPOLATION = re.compile(r"\$\{([^${}]+)\}")
_TF_ADDRESS = re.compile(r"^(aws_[a-z0-9_]+)\.[A-Za-z0-9_-]+(?:\[[^\]]*\])?\.")


def _arn_text_may_page(text: str, by_name: dict[str, Resource]) -> bool:
    """True when an action string may be an Incident Manager response plan. A literal ARN of
    another service, or a reference to another resource in the template, is not one."""
    whole = _WHOLE_INTERPOLATION.fullmatch(text)
    if whole:
        text = whole.group(1)
    if "ssm-incidents" in text and "response-plan" in text:
        return True
    if text.startswith("arn:"):
        return False
    address = _TF_ADDRESS.match(text)
    if address:
        return address.group(1) == "aws_ssmincidents_response_plan"
    target = by_name.get(text.split(".", 1)[0])
    if target is not None:
        return target.type == "ssm_incidents_response_plan"
    return True  # a data source, module output or function: not known


def _action_may_page(action: Any, by_name: dict[str, Resource]) -> bool:
    """True when one alarm action may target a response plan. What cannot be read counts."""
    return _action_text_may(action, by_name, _arn_text_may_page)


def _action_text_may(action: Any, by_name: dict[str, Resource], check: Callable[[str, dict[str, Resource]], bool]) -> bool:
    """True when check holds for the ARN text or reference an action resolves to. What cannot be
    read counts."""
    if isinstance(action, str):
        return check(action, by_name)
    if not isinstance(action, dict) or len(action) != 1:
        return True
    (fn, arg), = action.items()
    if fn == "Ref" and isinstance(arg, str):
        return check(arg, by_name)
    if fn == "Fn::GetAtt":
        name = arg[0] if isinstance(arg, list) and arg else arg
        return check(name, by_name) if isinstance(name, str) else True
    if fn == "Fn::Join" and isinstance(arg, list) and len(arg) == 2 and isinstance(arg[1], list):
        # CDK writes ARNs as joins of the partition, region and account with literal parts.
        text = "".join(p if isinstance(p, str) else "${?}" for p in arg[1])
        return check(text, by_name) if text.startswith("arn:") else True
    if fn == "Fn::Sub":
        text = arg[0] if isinstance(arg, list) and arg else arg
        return check(text, by_name) if isinstance(text, str) else True
    return True


def _listed_or_unread(res: Resource, key: str, at_least: int) -> bool:
    """True when res lists at least this many items under key, or the value cannot be read."""
    if res.malformed or key in res.unresolved:
        return True
    value = res.properties.get(key)
    if value is None:
        return False
    return not isinstance(value, list) or len(value) >= at_least


def _escalation_defined(resources: List[Resource], alarms: List[Resource]) -> bool:
    """A response plan that engages contacts, an escalation contact or plan of two or more
    stages, or an alarm that starts an incident. A value the scan cannot read counts."""
    for r in resources:
        if r.type == "ssm_incidents_response_plan" and _listed_or_unread(r, "Engagements", 1):
            return True
        if r.type == "ssm_contacts_plan" and _listed_or_unread(r, "Stages", 2):
            return True
        if r.type == "ssm_contacts_contact":
            kind = r.properties.get("Type")
            if (r.malformed or "Type" in r.unresolved or (kind is not None and type(kind) is not str)
                    or kind == "ESCALATION" or _listed_or_unread(r, "Plan", 2)):
                return True
    by_name = {r.name: r for r in resources}
    for alarm in alarms:
        actions = _alarm_actions(alarm)
        if actions is None or any(_action_may_page(a, by_name) for a in actions):
            return True
    return False


def _monitoring_findings(resources: List[Resource], template_path: Path) -> List[Finding]:
    """CloudWatch alarms (CF-ALARM-001..002), a dashboard (CF-DASH-001) and S3 data events on a
    trail (CF-CT-005). A value the scan cannot read is not judged."""
    usable = [r for r in resources if not r.malformed]
    out: List[Finding] = []

    def add(res: Resource, check_id: str, title: str, category: str, recommendation: str) -> None:
        out.append(Finding(
            id=check_id, title=title, severity="Low", category=category,
            file=res.file or str(template_path), line=res.line,
            evidence=f"{res.name} ({res.source_type})", recommendation=recommendation,
        ))

    targets = [r for r in usable if _is_alarm_target(r)]
    metric_alarms = [r for r in resources if r.type == "cloudwatch_alarm"]
    names = [r.name for r in usable]
    if (targets and not _may_be_out_of_sight(resources, ("aws_cloudwatch_metric_alarm",))
            and not any(_alarm_may_watch(a, targets, names) for a in metric_alarms)):
        add(targets[0], "CF-ALARM-001", "Stack has no CloudWatch alarm on its main resources",
            "Operational Excellence",
            "This stack defines RDS, DynamoDB, Lambda, ECS service, ALB or SQS resources, and no "
            "AWS::CloudWatch::Alarm (Terraform aws_cloudwatch_metric_alarm) in it refers to any of them, so "
            "errors, latency or backlog raise no signal. Add alarms on the metrics that show users are "
            "affected. Another stack or a central monitoring setup may cover it: if so, exclude this check. "
            "In CDK: metric.createAlarm() on each resource.")

    alarms = [r for r in usable if r.type in ("cloudwatch_alarm", "cloudwatch_composite_alarm")]
    for alarm in alarms:
        if _alarm_actions(alarm) == [] and not _alarm_is_read(alarm, resources):
            add(alarm, "CF-ALARM-002", "CloudWatch alarm has no action", "Operational Excellence",
                "This alarm has no AlarmActions, and nothing in this template reads its state, so when it "
                "fires nobody is told. Point AlarmActions at an SNS topic, or exclude this check if a "
                "composite alarm or EventBridge rule in another stack reads it. In CDK: "
                "alarm.addAlarmAction(new SnsAction(topic)).")

    notifying = [a for a in alarms if _alarm_actions(a) != []]
    if (notifying and not _escalation_defined(resources, notifying)
            and not _may_be_out_of_sight(resources, _ESCALATION_TF_TYPES)):
        add(notifying[0], "CF-ALARM-003", CF_TITLES["CF-ALARM-003"], "Operational Excellence",
            _ESCALATION_RECOMMENDATION)

    # Wiring such as a security group rule or a permission does not make a stack large.
    counted = [r for r in resources if r.type is not None and r.type not in ai_gate.UNCOUNTED_TYPES
               and not r.malformed and not stack_cost.is_free(r.source_type)]
    if (len(counted) > _dashboard_min_resources
            and not any(r.type == "cloudwatch_dashboard" for r in resources)
            and not _may_be_out_of_sight(resources, ("aws_cloudwatch_dashboard",))):
        add(counted[0], "CF-DASH-001", "Large stack has no CloudWatch dashboard", "Operational Excellence",
            f"This stack defines {len(counted)} resources and no AWS::CloudWatch::Dashboard (Terraform "
            "aws_cloudwatch_dashboard), so nothing shows its health in one place. Add a dashboard for its "
            "key metrics. Set dashboards.min_resources to change the limit "
            f"({_dashboard_min_resources}), or exclude this check if another stack or a central monitoring "
            "setup has one. In CDK: new cloudwatch.Dashboard().")

    trails = [r for r in resources if r.type == "cloudtrail"]
    buckets = [r for r in usable if r.type == "s3_bucket"]
    # A bucket a trail logs to takes no data events of its own: they would log their own delivery.
    sensitive = [b for b in buckets if _s3_marked(b, _SENSITIVE_WORD) and not any(
        _names_bucket(t.properties.get("S3BucketName"), b) for t in trails)]
    missed = [b.name for b in sensitive if not any(_trail_may_reach(t, b, buckets) for t in trails)]
    if missed:
        for trail in (t for t in trails if not t.malformed):
            add(trail, "CF-CT-005", "No trail records S3 data events on a sensitive bucket", "Security",
                f"No trail in this template has an S3 data event selector that reaches {', '.join(missed)}, "
                "whose name or tags mark it sensitive, so object reads and writes leave no audit record. Add "
                "EventSelectors with DataResources of type AWS::S3::Object, or AdvancedEventSelectors for "
                "those objects, on one trail. Data events are charged per event, so limit them to these "
                "buckets. A trail in another stack may already hold them. In CDK: trail.addS3EventSelector().")
    return out


# Telemetry on dependencies, workload alarms and trace analysis (OPS 4, OPS 8): CF-OBS-001..003.
# REPO-020, REPO-027 and REPO-029 read the same facts from the whole repo and stay as the backstop.
_DEPENDENCY_TYPES = frozenset({
    "dynamodb_table", "db_instance", "rds_cluster", "elasticache_cluster", "elasticache_replication_group",
    "sqs_queue", "sns_topic", "kinesis_stream", "opensearch_domain",
})
_DEPENDENCY_SOURCE_TYPES = frozenset({
    "AWS::DynamoDB::GlobalTable", "AWS::ElastiCache::ServerlessCache", "aws_elasticache_serverless_cache",
    "AWS::Elasticsearch::Domain", "aws_elasticsearch_domain",
})
_COMPUTE_TYPES = frozenset({"lambda_function", "ecs_service", "eks_cluster", "instance", "autoscaling_group"})
_COMPUTE_SOURCE_TYPES = frozenset({"AWS::AppRunner::Service", "aws_apprunner_service"})
_TRACE_ANALYSIS_TYPES = frozenset({
    "AWS::XRay::Group", "AWS::XRay::SamplingRule", "aws_xray_group", "aws_xray_sampling_rule",
    "AWS::ApplicationSignals::ServiceLevelObjective", "AWS::ApplicationSignals::Discovery",
})
_ALARM_TF_TYPES = ("aws_cloudwatch_metric_alarm",)
_TRACE_TF_TYPES = ("aws_xray_group", "aws_xray_sampling_rule", "aws_cloudwatch_metric_alarm")


def _alarm_metrics(alarm: Resource) -> list[tuple[str, Any]] | None:
    """(namespace, metric name) of the alarm's metric and of each metric its math reads, or None
    when the scan cannot read them all. A SEARCH or SELECT expression reads metrics of its own."""
    props = alarm.properties
    if alarm.malformed or {"Namespace", "Metrics"} & alarm.unresolved:
        return None
    metrics = props.get("Metrics")
    if metrics is None:
        namespace = props.get("Namespace")
        return [(namespace, props.get("MetricName"))] if type(namespace) is str else None
    if not isinstance(metrics, list):
        return None
    out: list[tuple[str, Any]] = []
    for item in metrics:
        if not isinstance(item, dict) or _is_intrinsic(item):
            return None
        stat = item.get("MetricStat")
        if stat is None:
            expression = item.get("Expression")
            if type(expression) is not str or re.search(r"(?i)\b(?:search|select)\b", expression):
                return None
            if _ANOMALY_BAND.search(expression):
                out.append(("ANOMALY_DETECTION_BAND", None))  # a workload signal of its own
            continue
        metric = stat.get("Metric") if isinstance(stat, dict) and not _is_intrinsic(stat) else None
        if not isinstance(metric, dict) or _is_intrinsic(metric) or type(metric.get("Namespace")) is not str:
            return None
        out.append((metric["Namespace"], metric.get("MetricName")))
    return out


def _is_workload_metric(namespace: str, name: Any) -> bool:
    """A metric that says whether the workload serves its users, as REPO-027 reads it: outside
    AWS/, an edge latency or 5xx metric, a datastore or queue metric, or a trace metric. An edge
    metric whose name cannot be read counts."""
    if not namespace.startswith("AWS/") or _DEPENDENCY_NAMESPACE.search(namespace) or _TRACE_NAMESPACE.search(namespace):
        return True
    return bool(_EDGE_NAMESPACE.search(namespace)) and (type(name) is not str or bool(_EDGE_METRIC.search(name)))


def _telemetry_findings(resources: List[Resource], template_path: Path) -> List[Finding]:
    """Alarms on the datastores and queues (CF-OBS-001), alarms on workload metrics (CF-OBS-002) and
    trace analysis (CF-OBS-003), once per stack each. An alarm the scan cannot read counts for all."""
    usable = [r for r in resources if not r.malformed]
    alarms = [r for r in resources if r.type == "cloudwatch_alarm"]
    read = [_alarm_metrics(a) for a in alarms]
    out: List[Finding] = []

    def add(res: Resource, check_id: str, recommendation: str) -> None:
        out.append(Finding(
            id=check_id, title=CF_TITLES[check_id], severity="Low", category="Operational Excellence",
            file=res.file or str(template_path), line=res.line,
            evidence=f"{res.name} ({res.source_type})", recommendation=recommendation,
        ))

    dependencies = [r for r in usable if r.type in _DEPENDENCY_TYPES or r.source_type in _DEPENDENCY_SOURCE_TYPES]
    if (dependencies and not _may_be_out_of_sight(resources, _ALARM_TF_TYPES)
            and not any(m is None or any(_DEPENDENCY_NAMESPACE.search(ns) for ns, _ in m) for m in read)):
        add(dependencies[0], "CF-OBS-001",
            "This stack declares a datastore or a queue (RDS, DynamoDB, ElastiCache, OpenSearch, SQS, SNS or "
            "Kinesis) and no AWS::CloudWatch::Alarm (Terraform aws_cloudwatch_metric_alarm) on a metric in its "
            "namespace (AWS/RDS, AWS/DynamoDB, AWS/ElastiCache, AWS/ES, AWS/SQS, AWS/SNS, AWS/Kinesis), so "
            "throttles, connection limits or a growing backlog in a dependency raise no signal. Alarm on the "
            "dependency metrics (DynamoDB ThrottledRequests, RDS DatabaseConnections, SQS "
            "ApproximateAgeOfOldestMessage). Exclude this check if another stack holds the alarms. In CDK: "
            "table.metricThrottledRequestsForOperations().createAlarm() or queue.metricApproximateAgeOfOldestMessage().")

    compute = [r for r in usable if (r.type in _COMPUTE_TYPES or r.source_type in _COMPUTE_SOURCE_TYPES)
               and not (r.type == "lambda_function" and _CDK_HELPER_FUNCTION.search(r.name))]
    if (compute and alarms and not _may_be_out_of_sight(resources, _ALARM_TF_TYPES)
            and all(m is not None and not any(_is_workload_metric(ns, name) for ns, name in m) for m in read)):
        add(alarms[0], "CF-OBS-002",
            "Every CloudWatch alarm in this stack watches an AWS/ infrastructure metric (CPU, memory, invocations, "
            "errors), and none watches a metric that says whether the workload serves its users: a metric in "
            "your own namespace (from code or an AWS::Logs::MetricFilter, Terraform "
            "aws_cloudwatch_log_metric_filter), an API Gateway, ALB or CloudFront latency or 5xx metric, a "
            "datastore or queue metric, or an anomaly detection band. Add an alarm on the application KPI. "
            "Exclude this check if another stack holds the workload alarms. In CDK: new cloudwatch.Metric({ "
            "namespace: 'MyApp', metricName: 'OrdersFailed' }).createAlarm().")

    if (compute and not any(r.source_type in _TRACE_ANALYSIS_TYPES for r in resources)
            and not any(m is None or any(_TRACE_NAMESPACE.search(ns) for ns, _ in m) for m in read)
            and not _may_be_out_of_sight(resources, _TRACE_TF_TYPES)):
        add(compute[0], "CF-OBS-003",
            "This stack runs compute and defines no AWS::XRay::Group or AWS::XRay::SamplingRule (Terraform "
            "aws_xray_group, aws_xray_sampling_rule), no CloudWatch Application Signals service level objective, "
            "and no alarm on an AWS/X-Ray or ApplicationSignals metric, so traces may be collected but nobody "
            "analyzes them. Define an X-Ray group with insights for the main paths, sampling rules for what "
            "matters, or Application Signals SLOs, and alarm on their metrics. Exclude this check if another "
            "stack or account-wide setup holds them. In CDK: new xray.CfnGroup() or new xray.CfnSamplingRule().")
    return out


# An alarm that starts automation (OPS 10): CF-ALARM-004. REPO-112 reads the same facts from the
# whole repo and stays as the backstop. A scaling policy as the only action does not count.
_AUTOMATION_SERVICES = ("automate", "lambda", "ssm", "ssm-incidents")
_AUTOMATION_TYPES = frozenset({"lambda_function", "lambda_alias", "ssm_incidents_response_plan"})
_AUTOMATION_TF_TYPES = ("aws_lambda_function", "aws_lambda_alias", "aws_ssmincidents_response_plan")
_SSM_DOCUMENT_TYPES = frozenset({"AWS::SSM::Document", "aws_ssm_document"})
_AUTOMATION_OUT_OF_SIGHT = ("aws_cloudwatch_event_rule", "aws_cloudwatch_event_target", "aws_ssm_document",
                            "aws_ssmincidents_response_plan", "aws_cloudwatch_metric_alarm",
                            "aws_cloudwatch_composite_alarm")


def _arn_text_may_automate(text: str, by_name: dict[str, Resource]) -> bool:
    """True when an alarm action string may run automation, as REPO-112 reads it: an EC2 action
    (arn:aws:automate), a Lambda function, an SSM OpsItem or automation, or an Incident Manager
    response plan. A literal ARN of another service (SNS, Auto Scaling) is not one."""
    whole = _WHOLE_INTERPOLATION.fullmatch(text)
    if whole:
        text = whole.group(1)
    if text.startswith("arn:"):
        parts = re.sub(r"\$\{[^}]*\}", "${?}", text).split(":")  # ${AWS::Partition} holds colons
        return len(parts) < 3 or parts[2] in _AUTOMATION_SERVICES or parts[2].startswith("${")
    address = _TF_ADDRESS.match(text)
    if address:
        return address.group(1) in _AUTOMATION_TF_TYPES
    target = by_name.get(text.split(".", 1)[0])
    if target is not None:
        return target.type in _AUTOMATION_TYPES
    return True  # a data source, module output or function: not known


def _automation_target(res: Resource, by_name: dict[str, Resource]) -> bool:
    """True when an EventBridge target (a rule's Targets entry, or a Terraform event target) runs
    an SSM Automation document."""
    targets = [res.properties] if res.type == "events_target" else res.properties.get("Targets")
    for target in targets if isinstance(targets, list) else []:
        arn = target.get("Arn") if isinstance(target, dict) else None
        if "automation-definition" in json.dumps(arn, default=str) or any(
                _value_mentions(arn, d.name) for d in by_name.values() if d.source_type in _SSM_DOCUMENT_TYPES):
            return True
    return any(by_name[n].source_type in _SSM_DOCUMENT_TYPES for n in res.references if n in by_name)


def _alarm_rule_with_target(rule: Resource, resources: List[Resource]) -> bool:
    """True when an EventBridge rule may match alarm state changes and has a target. A pattern or a
    target the scan cannot read counts."""
    pattern = rule.properties.get("EventPattern")
    if "EventPattern" in rule.unresolved or (isinstance(pattern, dict) and _is_intrinsic(pattern)):
        matches = True
    else:
        text = json.dumps(pattern, default=str)
        matches = "aws.cloudwatch" in text or "CloudWatch Alarm State Change" in text
    if not matches:
        return False
    if rule.source_type == "AWS::Events::Rule":
        return bool(rule.properties.get("Targets")) or "Targets" in rule.unresolved
    targets = [t for t in resources if t.type == "events_target"]
    return any(rule.name in t.references for t in targets) or any(
        not any(r.name in t.references for r in resources if r.type == "events_rule") for t in targets)


def _automation_findings(resources: List[Resource], template_path: Path) -> List[Finding]:
    """CF-ALARM-004, once per stack: alarms whose actions only notify or scale, with no EventBridge
    rule on alarm state and no SSM Automation target or response plan action. What the scan cannot
    read counts as automation."""
    alarms = [r for r in resources if r.type in ("cloudwatch_alarm", "cloudwatch_composite_alarm")]
    if not alarms or _may_be_out_of_sight(resources, _AUTOMATION_OUT_OF_SIGHT):
        return []
    by_name = {r.name: r for r in resources}
    for alarm in alarms:
        actions = _alarm_actions(alarm)
        if alarm.malformed or actions is None or any(_action_text_may(a, by_name, _arn_text_may_automate)
                                                     for a in actions):
            return []
    for res in resources:
        if res.malformed and res.type in ("events_rule", "events_target", "ssm_incidents_response_plan"):
            return []
        if res.type == "events_rule" and _alarm_rule_with_target(res, resources):
            return []
        if res.type in ("events_rule", "events_target") and _automation_target(res, by_name):
            return []
        if res.type == "ssm_incidents_response_plan" and (
                "Actions" in res.unresolved or _RESPONSE_AUTOMATION.search(json.dumps(res.properties.get("Actions"), default=str))):
            return []
    alarm = alarms[0]
    return [Finding(
        id="CF-ALARM-004", title=CF_TITLES["CF-ALARM-004"], severity="Low", category="Operational Excellence",
        file=alarm.file or str(template_path), line=alarm.line, evidence=f"{alarm.name} ({alarm.source_type})",
        recommendation=(
            "The alarms in this stack only notify (or scale): no AlarmActions entry runs automation (a Lambda "
            "function, an EC2 action arn:aws:automate:<region>:ec2:recover|reboot|stop|terminate, an SSM OpsItem "
            "or an Incident Manager response plan), no AWS::Events::Rule (Terraform aws_cloudwatch_event_rule) "
            "on \"CloudWatch Alarm State Change\" has a target, and no EventBridge target or response plan "
            "runs an SSM Automation document. Automate the first response: route alarm state changes to an SSM "
            "Automation runbook or a Lambda function, or point an alarm action at one. A scaling policy alone "
            "does not count. Exclude this check if another stack or account-wide rule automates the response. "
            "In CDK: alarm.addAlarmAction(new LambdaAction(fn)) or an events.Rule with targets.SsmAutomation."
        ),
    )]


# Demand with nothing to throttle or buffer it (COST 9, SUS 2): one detection, reported as
# CF-DEMAND-001 (COST09-BP02) and CF-DEMAND-002 (SUS02-BP06), as REPO-097 and REPO-102 share
# unbuffered_demand. They stay as the repo-wide backstop.
_PROVISIONED_SOURCE_TYPES = frozenset({"AWS::Lambda::Alias", "AWS::Lambda::Version",
                                       "aws_lambda_provisioned_concurrency_config"})
_INTEGRATION_SOURCE_TYPES = frozenset({"AWS::ApiGateway::Method", "AWS::ApiGatewayV2::Integration",
                                       "aws_api_gateway_integration", "aws_apigatewayv2_integration"})
_API_THROTTLE_TF_TYPES = ("aws_api_gateway_stage", "aws_api_gateway_method_settings", "aws_api_gateway_usage_plan",
                          "aws_apigatewayv2_stage", "aws_wafv2_web_acl", "aws_wafv2_web_acl_association",
                          "aws_api_gateway_integration", "aws_apigatewayv2_integration", "aws_lambda_function")
_CAP_TF_TYPES = ("aws_lambda_provisioned_concurrency_config",)
_DEMAND_RECOMMENDATION = (
    "Throttle the API (a stage throttle in MethodSettings or DefaultRouteSettings, a usage plan "
    "Throttle, or an AWS::WAFv2::WebACL rate-based rule associated with the stage; Terraform "
    "aws_api_gateway_method_settings, aws_api_gateway_usage_plan throttle_settings, aws_wafv2_web_acl "
    "rate_based_statement), cap the Lambda function with ReservedConcurrentExecutions (Terraform "
    "reserved_concurrent_executions) or provisioned concurrency, or put an SQS queue, Kinesis stream or "
    "EventBridge bus between an SNS topic or S3 bucket and the function. Exclude this check if the limit "
    "lives in another stack. In CDK: deployOptions throttling, reservedConcurrentExecutions, or an "
    "SqsEventSource behind an SqsSubscription."
)


def _function_capped(fn: Resource, resources: List[Resource]) -> bool:
    """True when a function has reserved concurrency, or provisioned concurrency on a version or
    alias. A value the scan cannot read counts."""
    if "ReservedConcurrentExecutions" in fn.unresolved or fn.properties.get("ReservedConcurrentExecutions") is not None:
        return True
    return any(r.source_type in _PROVISIONED_SOURCE_TYPES and _refers_to(r, fn) and (
        r.properties.get("ProvisionedConcurrencyConfig") or "ProvisionedConcurrencyConfig" in r.unresolved
        or r.malformed) for r in resources)


def _rate_limited_by_waf(api: Resource, stages: List[Resource], resources: List[Resource]) -> bool:
    """True when a web ACL with a rate-based rule may be associated with the API or one of its
    stages. A web ACL or an association the scan cannot tie counts."""
    acls = [r for r in resources if r.source_type in ("AWS::WAFv2::WebACL", "aws_wafv2_web_acl")]
    rated = [a for a in acls if a.malformed or "Rules" in a.unresolved
             or "RateBasedStatement" in json.dumps(a.properties.get("Rules"), default=str)]
    if not rated:
        return False
    associations = [r for r in resources if r.type == "waf_association"]
    for acl in rated:
        tied = [x for x in associations if _refers_to(x, acl)]
        if not tied:
            return True  # associated from elsewhere, or not tied
        apis = [r for r in resources if r.type in ("api_gateway_rest_api", "api_gateway_stage")]
        if any(any(_refers_to(x, t) for t in (api, *stages)) or not any(_refers_to(x, t) for t in apis)
               for x in tied):
            return True
    return False


def _unbuffered_demand(resources: List[Resource]) -> List[tuple[Resource, str]]:
    """APIs with no throttle, WAF rate rule or capped integration function, and functions an SNS
    topic or S3 bucket invokes directly with no concurrency cap: (resource, what is missing)."""
    usable = [r for r in resources if not r.malformed]
    functions = [r for r in usable if r.type == "lambda_function"]
    found: List[tuple[Resource, str]] = []

    rest_apis = [r for r in usable if r.type == "api_gateway_rest_api"]
    plans = _throttling_plans([r for r in usable if r.type == "api_gateway_usage_plan"])
    if not _may_be_out_of_sight(resources, _API_THROTTLE_TF_TYPES):
        for api in rest_apis + [r for r in usable if r.type == "apigatewayv2_api"]:
            rest = api.type == "api_gateway_rest_api"
            key, stage_type = ("RestApiId", "api_gateway_stage") if rest else ("ApiId", "apigatewayv2_stage")
            all_stages = [r for r in resources if r.type == stage_type]
            stages = [s for s in all_stages if _points_at(s, key, api)]
            untied = [s for s in all_stages if not any(_points_at(s, key, a) for a in usable if a.type == api.type)]
            if not stages or untied or any(s.malformed for s in stages):
                continue  # no stage in sight, or one the scan cannot tie: not judged
            if any(_rest_stage_may_throttle(s, api, rest_apis, plans) if rest else _v2_stage_may_throttle(s)
                   for s in stages):
                continue
            if _rate_limited_by_waf(api, stages, resources):
                continue
            integrations = [r for r in resources if r.source_type in _INTEGRATION_SOURCE_TYPES and _refers_to(r, api)]
            targets = [f for f in functions if any(_refers_to(i, f) for i in integrations)]
            if targets and all(_function_capped(f, resources) for f in targets):
                continue
            found.append((api, "no stage or usage plan throttle, WAF rate-based rule or capped integration function"))

    if _may_be_out_of_sight(resources, _CAP_TF_TYPES):
        return found
    triggered: dict[str, str] = {}
    for res in resources:
        entries: Any = None
        if res.source_type == "AWS::SNS::Topic":
            entries = res.properties.get("Subscription")
        elif res.source_type in ("AWS::SNS::Subscription", "aws_sns_topic_subscription"):
            entries = [res.properties]
        if entries is not None:
            for entry in entries if isinstance(entries, list) else []:
                protocol = entry.get("Protocol") if isinstance(entry, dict) else None
                if type(protocol) is str and protocol.lower() == "lambda":
                    for fn in functions:
                        if _value_mentions(entry.get("Endpoint"), fn.name):
                            triggered.setdefault(fn.name, "an SNS topic invokes it directly")
        configs: Any = None
        if res.type == "s3_bucket":
            configs = _dig(res.properties, "NotificationConfiguration", "LambdaConfigurations")
        elif res.source_type == "aws_s3_bucket_notification":
            configs = res.properties.get("LambdaConfigurations")
        for entry in configs if isinstance(configs, list) else []:
            for fn in functions:
                if isinstance(entry, dict) and _value_mentions(entry.get("Function"), fn.name):
                    triggered.setdefault(fn.name, "an S3 bucket notification invokes it directly")
    for fn in functions:
        if fn.name in triggered and not _function_capped(fn, resources):
            found.append((fn, f"{triggered[fn.name]}, with no queue, stream or bus between and no concurrency cap"))
    return found


def _demand_findings(resources: List[Resource], template_path: Path) -> List[Finding]:
    """CF-DEMAND-001 (cost) and CF-DEMAND-002 (sustainability) for each gap _unbuffered_demand finds."""
    out: List[Finding] = []
    for res, detail in _unbuffered_demand(resources):
        for check_id, category, other, why in (
                ("CF-DEMAND-001", "Cost Optimization", "CF-DEMAND-002",
                 "A spike then sets the bill: every request runs and is paid for."),
                ("CF-DEMAND-002", "Sustainability", "CF-DEMAND-001",
                 "Unflattened spikes make you provision for the peak, which then sits idle.")):
            out.append(Finding(
                id=check_id, title=CF_TITLES[check_id], severity="Low", category=category,
                file=res.file or str(template_path), line=res.line,
                evidence=f"{res.name} ({res.source_type}): {detail}",
                recommendation=(f"Demand reaches this resource with nothing to absorb or limit it. {why} "
                                + _DEMAND_RECOMMENDATION
                                + f" {other} reports the same gap for the other pillar: one fix clears both."),
            ))
    return out


def _is_literal_false(value: Any) -> bool:
    """True only when the template says false. Unset, an intrinsic and an expression are not."""
    return value is False or (type(value) is str and value.lower() == "false")


# Sustainability of hardware and data (SUS 4, SUS 5): CF-SUST-004..007. REPO-150, REPO-152,
# REPO-155 and REPO-156 read the same facts from the whole repo and stay as the backstop.
_EC2_HOSTS = ("instance", "launch_template", "launch_configuration")
# Resources that run capacity on a schedule (a batch window), as REPO-150's _BATCH_WINDOW.
_BATCH_WINDOW_TYPES = frozenset({
    "AWS::AutoScaling::ScheduledAction", "aws_autoscaling_schedule", "AWS::Scheduler::Schedule",
    "aws_scheduler_schedule", "aws_appautoscaling_scheduled_action",
})
_ACCELERATOR_OUT_OF_SIGHT = ("aws_cloudwatch_metric_alarm", "aws_autoscaling_schedule",
                             "aws_scheduler_schedule", "aws_appautoscaling_scheduled_action")
_FSX_TF_TYPES = ("aws_fsx_lustre_file_system", "aws_fsx_windows_file_system",
                 "aws_fsx_ontap_file_system", "aws_fsx_openzfs_file_system")
_SHARED_STORE_TYPES = frozenset({"efs_file_system", "fsx_file_system", "s3_bucket"})
_SHARED_STORE_TF_TYPES = ("aws_efs_file_system", "aws_s3_bucket", *_FSX_TF_TYPES)
# Durable stores, as REPO-152's _PERSISTENT_STORE.
_DURABLE_STORE_TYPES = _SHARED_STORE_TYPES | {"ebs_volume", "dynamodb_table", "db_instance", "rds_cluster"}
_DURABLE_STORE_TF_TYPES = (*_SHARED_STORE_TF_TYPES, "aws_ebs_volume", "aws_dynamodb_table",
                           "aws_db_instance", "aws_rds_cluster")
_ELASTICACHE_TYPES = frozenset({"elasticache_cluster", "elasticache_replication_group"})
_ELASTICACHE_SOURCE_TYPES = frozenset({"AWS::ElastiCache::ServerlessCache", "aws_elasticache_serverless_cache"})
# A bucket named for data that is cheap to recreate, as REPO-156's _RECREATABLE.
_RECREATABLE_NAME = re.compile(r"(?<![a-z])(?:tmp|temp|scratch|cache)(?![a-z])")


def _instance_types(res: Resource) -> list[str]:
    """The literal instance types an EC2 instance, launch template or configuration, or an Auto
    Scaling group's overrides set. A value the scan cannot read is left out."""
    props = res.properties
    found = [props.get("InstanceType"), _dig(props, "LaunchTemplateData", "InstanceType")]
    if res.type == "autoscaling_group":
        overrides = _dig(props, "MixedInstancesPolicy", "LaunchTemplate", "Overrides")
        found += [o.get("InstanceType") for o in overrides if isinstance(o, dict)] \
            if isinstance(overrides, list) else []
    return [t for t in found if type(t) is str]


def _block_device_mappings(res: Resource) -> list[Any]:
    mappings = res.properties.get("BlockDeviceMappings")  # Terraform keeps them apart
    if mappings is None:
        mappings = _dig(res.properties, "LaunchTemplateData", "BlockDeviceMappings")
    return mappings if isinstance(mappings, list) else []


def _instance_store(res: Resource) -> str | None:
    """What gives this host an instance store: an ephemeral device mapping, or a storage
    optimized or NVMe instance type."""
    for item in _block_device_mappings(res):
        name = item.get("VirtualName") if isinstance(item, dict) else None
        if type(name) is str and name.startswith("ephemeral"):
            return f"device {name}"
    for kind in _instance_types(res):
        if _INSTANCE_STORE.search(kind):
            return kind
    return None


def _watches_accelerator(alarm: Resource) -> bool:
    """True when the alarm is on a GPU or Neuron core utilization metric, or may be: a metric
    name the scan cannot read counts."""
    if alarm.unresolved & {"MetricName", "Metrics"}:
        return True
    text = json.dumps(alarm.properties, default=str)
    return bool(_ACCELERATOR_ALARM_METRIC.search(text))


def _runs_on_schedule(res: Resource) -> bool:
    if res.source_type in _BATCH_WINDOW_TYPES:
        return True
    if res.type == "scalable_target" and (res.properties.get("ScheduledActions") or "ScheduledActions" in res.unresolved):
        return True
    return bool(res.properties.get("ScheduleExpression")) or "ScheduleExpression" in res.unresolved


def _recreatable_name(res: Resource) -> str | None:
    """The bucket name, or its logical id or Terraform label when unnamed, if it marks the data as
    temporary, scratch or cache. A name the scan cannot read is not judged."""
    if "BucketName" in res.unresolved:
        return None
    name = res.properties.get("BucketName")
    if name is None:
        name = res.name.rsplit(".", 1)[-1]
    if type(name) is not str:
        return None
    words = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "-", name).lower()
    return name if _RECREATABLE_NAME.search(words) else None


def _selected_recreatable(selection: Resource, usable: List[Resource]) -> str | None:
    """What cheap-to-recreate data the backup selection names in its Resources: an ElastiCache
    resource or ARN, or a bucket named for temporary data. Tags are not read."""
    body = selection.properties.get("BackupSelection")
    entries = body.get("Resources") if isinstance(body, dict) else None
    if "BackupSelection" in selection.unresolved or not isinstance(entries, list):
        return None
    recreatable = [r for r in usable if r.type in _ELASTICACHE_TYPES or r.source_type in _ELASTICACHE_SOURCE_TYPES
                   or (r.type == "s3_bucket" and _recreatable_name(r))]
    for entry in entries:
        if type(entry) is str:
            parts = entry.split(":")
            if entry == "*" and recreatable:
                return recreatable[0].name
            if len(parts) > 2 and parts[2] == "elasticache":
                return entry
            if len(parts) > 5 and parts[2] == "s3" and _RECREATABLE_NAME.search(parts[5].split("/")[0].lower()):
                return entry
            continue
        for res in recreatable:
            if _value_mentions(entry, res.name):
                return res.name
    return None


def _sustainability_findings(resources: List[Resource], template_path: Path) -> List[Finding]:
    """Accelerators with nothing to show they are busy (CF-SUST-004), instance store with no
    durable store (CF-SUST-005), EBS volumes with no shared store (CF-SUST-006) and a backup of
    data that is cheap to recreate (CF-SUST-007). Once per stack, except CF-SUST-007 per selection.
    A value the scan cannot read is not judged."""
    usable = [r for r in resources if not r.malformed]
    out: List[Finding] = []

    def add(res: Resource, check_id: str, detail: str, recommendation: str) -> None:
        out.append(Finding(
            id=check_id, title=CF_TITLES[check_id], severity="Low", category="Sustainability",
            file=res.file or str(template_path), line=res.line,
            evidence=f"{res.name} ({res.source_type}){detail}", recommendation=recommendation,
        ))

    hosts = [r for r in usable if r.type in (*_EC2_HOSTS, "autoscaling_group")]
    accelerated = [(r, t) for r in hosts for t in _instance_types(r) if _ACCELERATOR_TYPE.search(t)]
    if (accelerated and not any(_watches_accelerator(r) for r in resources if r.type == "cloudwatch_alarm")
            and not any(_runs_on_schedule(r) for r in resources)
            and not _may_be_out_of_sight(resources, _ACCELERATOR_OUT_OF_SIGHT)):
        add(accelerated[0][0], "CF-SUST-004", f": {accelerated[0][1]}",
            "This stack runs an accelerated instance type (GPU, Inferentia, Trainium, Gaudi, FPGA or video "
            "transcoding) and has no AWS::CloudWatch::Alarm (Terraform aws_cloudwatch_metric_alarm) on a GPU or "
            "Neuron core utilization metric and no scheduled scaling (AWS::AutoScaling::ScheduledAction, Terraform "
            "aws_autoscaling_schedule, or an EventBridge Scheduler schedule), so idle accelerators keep running. "
            "Alarm on utilization (CloudWatch agent nvidia_gpu or DCGM metrics, neuroncore_utilization) and scale "
            "in when it is low, or run the capacity only in the batch window. Exclude this check if another stack "
            "holds the alarm or the schedule. In CDK: metric.createAlarm() on the GPU metric, or "
            "autoScalingGroup.scaleOnSchedule().")

    stores = [(r, s) for r in usable if r.type in _EC2_HOSTS for s in [_instance_store(r)] if s]
    if (stores and not any(r.type in _DURABLE_STORE_TYPES for r in resources)
            and not _may_be_out_of_sight(resources, _DURABLE_STORE_TF_TYPES)):
        add(stores[0][0], "CF-SUST-005", f": {stores[0][1]}",
            "This stack gives instances an instance store (an ephemeral BlockDeviceMappings VirtualName, or a "
            "storage optimized or NVMe instance type) and declares no S3 bucket, EFS or FSx file system, EBS "
            "volume (AWS::EC2::Volume, Terraform aws_ebs_volume), DynamoDB table or database, so data may live "
            "only on disks that are lost when the instance stops. Keep data that must last on a durable store and "
            "use instance store only as scratch space. Exclude this check if another stack holds the durable "
            "store. In CDK: s3.Bucket, efs.FileSystem or ec2.Volume.")

    volumes = [r for r in usable if r.type == "ebs_volume"]
    if (sum(r.count for r in volumes) >= 2 and not any(r.type in _SHARED_STORE_TYPES for r in resources)
            and not _may_be_out_of_sight(resources, _SHARED_STORE_TF_TYPES)):
        add(volumes[0], "CF-SUST-006", f": {sum(r.count for r in volumes)} EBS volumes",
            "This stack declares two or more EBS volumes (AWS::EC2::Volume, Terraform aws_ebs_volume) and no "
            "shared store: no AWS::EFS::FileSystem, AWS::FSx::FileSystem or AWS::S3::Bucket (Terraform "
            "aws_efs_file_system, aws_fsx_*_file_system, aws_s3_bucket). Data several instances read is then "
            "copied to each volume. Store common data once on EFS, FSx or S3 and mount or fetch it. Exclude this "
            "check if each volume holds data only its instance uses, or another stack holds the shared store. "
            "In CDK: efs.FileSystem or s3.Bucket.")

    for selection in (r for r in usable if r.type == "backup_selection"):
        what = _selected_recreatable(selection, usable)
        if what:
            add(selection, "CF-SUST-007", f": selects {what}",
                "This AWS::Backup::BackupSelection (Terraform aws_backup_selection) selects an ElastiCache "
                "resource or a bucket named for temporary, scratch or cache data, which is cheap to recreate, so "
                "backing it up stores data nobody needs to restore. Take it out of Resources, or select by a tag "
                "that only durable data carries. Exclude this check if the data cannot be rebuilt. In CDK: "
                "plan.addSelection() with BackupResource.fromTag().")
    return out


def _dig(value: Any, *keys: str) -> Any:
    """The value at this path of nested dicts, or None when any step is missing."""
    for key in keys:
        value = value.get(key) if isinstance(value, dict) else None
    return value


# (Features name, what to call it, path under DataSources, Security Hub control)
_GUARDDUTY_FEATURES: tuple[tuple[str, str, tuple[str, ...], str], ...] = (
    ("S3_DATA_EVENTS", "S3 Protection", ("S3Logs", "Enable"), "GuardDuty.10"),
    ("EKS_AUDIT_LOGS", "EKS Audit Log Monitoring", ("Kubernetes", "AuditLogs", "Enable"), "GuardDuty.5"),
    ("EBS_MALWARE_PROTECTION", "Malware Protection for EC2",
     ("MalwareProtection", "ScanEc2InstanceWithFindings", "EbsVolumes"), "GuardDuty.8"),
)


def _guardduty_features_off(detector: Resource, detectors: List[Resource], features: List[Resource]) -> list[str]:
    """The features the template sets off on this detector, with their control. Unset is not off:
    a feature may be on by default. Anything that may turn the same feature on wins, including a
    Terraform feature resource the scan cannot tie to a detector. Such a resource never counts as off."""
    sources, entries = detector.properties.get("DataSources"), detector.properties.get("Features", [])
    if ("DataSources" in detector.unresolved or "Features" in detector.unresolved
            or not isinstance(entries, list) or (isinstance(sources, dict) and _is_intrinsic(sources))):
        return []
    states = [(e.get("Name"), e.get("Status"), True) if isinstance(e, dict) else (None, None, True)
              for e in entries]
    for feature in features:
        tied = detector.name in feature.references
        if tied or not any(d.name in feature.references for d in detectors):
            states.append((feature.properties.get("Name"), feature.properties.get("Status"), tied))
    off: list[str] = []
    for name, label, path, control in _GUARDDUTY_FEATURES:
        legacy = _dig(sources, *path)
        said_off = _is_literal_false(legacy)
        may_be_on = legacy is not None and not said_off
        for state_name, status, tied in states:
            literal_name = state_name.upper() if type(state_name) is str else None
            if literal_name not in (None, name):
                continue
            if type(status) is str and status.upper() == "DISABLED":
                said_off = said_off or (tied and literal_name == name)
            else:
                may_be_on = True
        if said_off and not may_be_on:
            off.append(f"{label} (Security Hub {control})")
    return off


def _may_be_fsbp(standard: Resource) -> bool:
    """False only when the standard's ARN is a literal that names another standard."""
    arn = standard.properties.get("StandardsArn")
    return type(arn) is not str or "aws-foundational-security-best-practices" in arn.lower()


def _account_baseline_findings(resources: List[Resource], template_path: Path) -> List[Finding]:
    """GuardDuty (CF-GD-001), Security Hub (CF-SH-001), AWS Config (CF-CFG-001), Macie (CF-MACIE-001)
    and Budgets (CF-BUDGET-001) when the template defines them. They never report a missing service.
    A value the scan cannot read is not judged."""
    usable = [r for r in resources if not r.malformed]
    out: List[Finding] = []

    def add(res: Resource, check_id: str, title: str, severity: Severity, category: str,
            recommendation: str) -> None:
        out.append(Finding(
            id=check_id, title=title, severity=severity, category=category,
            file=res.file or str(template_path), line=res.line,
            evidence=f"{res.name} ({res.source_type})", recommendation=recommendation,
        ))

    detectors = [r for r in usable if r.type == "guardduty_detector"]
    # A malformed feature resource may turn a feature on, so nothing is judged from the features then.
    features_readable = not any(r.malformed and r.type == "guardduty_detector_feature" for r in resources)
    features_in_sight = not _may_be_out_of_sight(resources, ("aws_guardduty_detector_feature",))
    features = [r for r in usable if r.type == "guardduty_detector_feature"]
    for detector in detectors:
        # One finding per detector: findings with the same id and evidence are merged.
        if _is_literal_false(detector.properties.get("Enable")):
            add(detector, "CF-GD-001", "GuardDuty detector is turned off", "Medium", "Security",
                "Enable is false, so GuardDuty produces no findings in this account and Region (Security Hub "
                "GuardDuty.1). Set Enable: true. In CDK: enable: true on the CfnDetector.")
            continue
        off = (_guardduty_features_off(detector, detectors, features)
               if features_readable and features_in_sight else [])
        if off:
            add(detector, "CF-GD-001", "GuardDuty detector has protection features turned off", "Medium",
                "Security",
                f"The template turns these off: {', '.join(off)}. GuardDuty then misses threats in those "
                "sources. Turn them on in Features with Status: ENABLED (Terraform "
                "aws_guardduty_detector_feature). In CDK: features on the CfnDetector.")

    standards = [r for r in resources if r.type == "securityhub_standard"]
    policy = any(r.type == "securityhub_configuration_policy" for r in resources)
    hubs = [r for r in usable if r.type == "securityhub_hub"]
    if hubs and not policy and not any(_may_be_fsbp(s) for s in standards) and not _may_be_out_of_sight(
            resources, ("aws_securityhub_standards_subscription", "aws_securityhub_configuration_policy")):
        for hub in hubs:
            if _is_literal_false(hub.properties.get("EnableDefaultStandards")):
                add(hub, "CF-SH-001", "Security Hub hub leaves out the FSBP standard", "Low", "Security",
                    "EnableDefaultStandards is false and no AWS::SecurityHub::Standard in this template (Terraform "
                    "aws_securityhub_standards_subscription) turns on AWS Foundational Security Best Practices, "
                    "so its controls are not evaluated. Add that standard, unless another stack or a central "
                    "configuration policy turns it on. In CDK: securityhub.CfnStandard.")

    for recorder in (r for r in usable if r.type == "config_configuration_recorder"):
        group = recorder.properties.get("RecordingGroup")
        if ("RecordingGroup" not in recorder.unresolved and isinstance(group, dict) and not _is_intrinsic(group)
                and _is_literal_false(group.get("AllSupported"))
                and not any(group.get(k) for k in ("ResourceTypes", "ExclusionByResourceTypes", "RecordingStrategy"))):
            add(recorder, "CF-CFG-001", "Config recorder does not record all resources", "Medium",
                "Operational Excellence",
                "RecordingGroup.AllSupported is false and no resource types are listed, so AWS Config has "
                "nothing to record and Security Hub controls lack the data they read (Security Hub Config.1, in "
                "part). Set AllSupported: true, or list the types. In CDK: recordingGroup on the "
                "CfnConfigurationRecorder.")

    for session in (r for r in usable if r.type == "macie_session"):
        status = session.properties.get("Status")
        if type(status) is str and status.upper() == "PAUSED":
            add(session, "CF-MACIE-001", "Macie session is paused", "Low", "Security",
                "Status is PAUSED, so Macie runs no sensitive data discovery on S3 (Security Hub Macie.1). Set "
                "Status: ENABLED. In CDK: status on the CfnSession.")

    budgets = [r for r in usable if r.type == "budgets_budget"]
    # A budget action has subscribers of its own, and the scan does not tie it to one budget.
    if budgets and not any(r.type == "budgets_action" for r in resources) and not _may_be_out_of_sight(
            resources, ("aws_budgets_budget_action",)):
        for budget in budgets:
            if ("NotificationsWithSubscribers" not in budget.unresolved
                    and not budget.properties.get("NotificationsWithSubscribers")):
                add(budget, "CF-BUDGET-001", "Budget sends no notifications", "Low", "Cost Optimization",
                    "This AWS Budgets budget has no NotificationsWithSubscribers (Terraform notification), so "
                    "nobody is told when spend passes it. Add a notification with a subscriber. In CDK: "
                    "notificationsWithSubscribers on the CfnBudget.")
    return out


_LOG_ANALYSIS_TYPES = ("cloudwatch_log_metric_filter", "cloudwatch_log_subscription_filter",
                       "cloudwatch_log_anomaly_detector", "cloudwatch_query_definition")
_LOG_ANALYSIS_TF_TYPES = ("aws_cloudwatch_log_metric_filter", "aws_cloudwatch_log_subscription_filter",
                          "aws_cloudwatch_log_anomaly_detector", "aws_cloudwatch_query_definition")
_USER_TELEMETRY_TF_TYPES = ("aws_synthetics_canary", "aws_rum_app_monitor")


def _public_entry_point(res: Resource) -> bool:
    """A CloudFront distribution, an HTTP or WebSocket API, a REST API that is not PRIVATE, or an
    internet-facing load balancer. A value the scan cannot read is not judged."""
    if res.type in ("cloudfront_distribution", "apigatewayv2_api"):
        return True
    if res.type == "api_gateway_rest_api":
        if "EndpointConfiguration" in res.unresolved:
            return False
        endpoint = res.properties.get("EndpointConfiguration")
        types = endpoint.get("Types") if isinstance(endpoint, dict) else None
        return not (isinstance(types, list) and "PRIVATE" in types) and not _unread(endpoint) \
            and not _unread(types)
    if res.type == "lb":
        scheme = res.properties.get("Scheme", "internet-facing")
        return "Scheme" not in res.unresolved and scheme == "internet-facing"
    return False


def _expires_noncurrent_versions(lifecycle: Any) -> bool | None:
    """True when an enabled lifecycle rule expires noncurrent versions; None when unreadable."""
    if lifecycle is None:
        return False
    if not isinstance(lifecycle, dict) or _is_intrinsic(lifecycle):
        return None
    rules = lifecycle.get("Rules")
    if not isinstance(rules, list) or any(not isinstance(r, dict) or _is_intrinsic(r) for r in rules):
        return None
    if any(type(r.get("Status", "Enabled")) is not str for r in rules):
        return None  # a status from a parameter or Fn::If: not judged
    return any(
        rule.get("Status") != "Disabled"
        and (rule.get("NoncurrentVersionExpiration") or rule.get("NoncurrentVersionExpirationInDays"))
        for rule in rules
    )


_CACHE_TF_TYPES = ("aws_cloudfront_distribution", "aws_elasticache_cluster",
                   "aws_elasticache_replication_group", "aws_dax_cluster")


def _is_application_lb(lb: Resource) -> bool:
    """An Application Load Balancer: Type application, or unset (the default). Unknown is not judged."""
    return "Type" not in lb.unresolved and lb.properties.get("Type", "application") == "application"


def _rds_storage_is_fixed(db: Resource) -> bool:
    """A standalone RDS instance (not Aurora, not a read replica) with no MaxAllocatedStorage."""
    props = db.properties
    if db.type != "db_instance" or {"MaxAllocatedStorage", "Engine", "DBClusterIdentifier"} & db.unresolved:
        return False
    engine = props.get("Engine")
    if props.get("DBClusterIdentifier") or props.get("SourceDBInstanceIdentifier") or type(engine) is not str:
        return False
    return not engine.lower().startswith("aurora") and props.get("MaxAllocatedStorage") is None


def _aurora_members(cluster: Resource, resources: List[Resource]) -> int | None:
    """DB instances in this template that join the cluster; None when a count cannot be read."""
    total = 0
    for db in (r for r in resources if r.type == "db_instance"):
        if "DBClusterIdentifier" in db.unresolved:
            return None
        if not _points_at(db, "DBClusterIdentifier", cluster):
            continue
        if "InstanceCount" in db.unresolved:
            return None
        count = db.properties.get("InstanceCount", 1)
        total += count if type(count) is int else 1
    return total


def _scaled_ecs_services(resources: List[Resource]) -> tuple[set[str], bool]:
    """ECS services an Application Auto Scaling target in this template scales, and whether an
    ECS target names something the scan cannot tie to a service (it may scale any of them)."""
    services = [r for r in resources if r.type == "ecs_service"]
    covered: set[str] = set()
    unlinked = False
    for r in resources:
        if r.type != "scalable_target":
            continue
        namespace = r.properties.get("ServiceNamespace")
        if type(namespace) is str and namespace != "ecs":
            continue
        target = r.properties.get("ResourceId")
        text = target if type(target) is str else json.dumps(target, default=str)
        hits = {s.name for s in services if _references(text, s.name) or s.name in r.references
                or (type(s.properties.get("ServiceName")) is str
                    and text.endswith(f"/{s.properties['ServiceName']}"))}
        covered |= hits
        unlinked = unlinked or not hits
    return covered, unlinked


def _cdk_parity_findings(resources: List[Resource], template_path: Path) -> List[Finding]:
    """The halves of CDK rules that the per-resource template checks skipped, so a template scan
    reports the condition the CDK rule reports: a VPC with no custom network ACL (CF-NACL-001,
    SEC-055), an Aurora cluster with one instance (CF-RDS-003, REL-001) and an ECS service that
    nothing scales (CF-ECS-013, COST-002). A value the scan cannot read is not judged."""
    usable = [r for r in resources if not r.malformed]
    present = {r.type for r in resources}
    out: List[Finding] = []

    def add(res: Resource, check_id: str, title: str, severity: Severity, category: str,
            recommendation: str) -> None:
        out.append(Finding(
            id=check_id, title=title, severity=severity, category=category,
            file=res.file or str(template_path), line=res.line,
            evidence=f"{res.name} ({res.source_type})", recommendation=recommendation,
        ))

    if (not {"network_acl", "network_acl_entry"} & present
            and not _may_be_out_of_sight(resources, ("aws_network_acl", "aws_network_acl_rule"))):
        for vpc in (r for r in usable if r.type == "vpc"):
            add(vpc, "CF-NACL-001", "VPC has no custom network ACL", "Low", "Security",
                "Every subnet in this VPC uses the default network ACL, which allows all traffic in and out, "
                "so security groups are the only network filter. Add an AWS::EC2::NetworkAcl (Terraform "
                "aws_network_acl) with entries that deny what no subnet needs, such as SSH and RDP from the "
                "internet, as a second layer. In CDK: new ec2.NetworkAcl() with subnetSelection.")

    for cluster in (r for r in usable if r.type == "rds_cluster"):
        engine = cluster.properties.get("Engine")
        mode = cluster.properties.get("EngineMode")
        if ({"Engine", "EngineMode"} & cluster.unresolved or type(engine) is not str
                or not engine.lower().startswith("aurora") or (mode is not None and mode != "provisioned")):
            continue  # Multi-AZ DB clusters span three AZs by design; Serverless v1 has no instances
        if (_aurora_members(cluster, resources) == 1
                and not _may_be_out_of_sight(resources, ("aws_rds_cluster_instance",))):
            add(cluster, "CF-RDS-003", "Aurora cluster has one DB instance (no Multi-AZ)", "Medium",
                "Reliability",
                "The cluster has a single DB instance in this template, so a failure of that instance or its "
                "Availability Zone stops the database until Aurora creates a new one. Add a reader in another "
                "AZ: Aurora promotes it in about a minute. In CDK: readers: [rds.ClusterInstance.provisioned()] "
                "or serverlessV2().")

    services = [r for r in usable if r.type == "ecs_service"]
    if services and not _may_be_out_of_sight(resources, ("aws_appautoscaling_target",)):
        scaled, unlinked = _scaled_ecs_services(resources)
        if not unlinked:
            for service in services:
                if service.name not in scaled and service.properties.get("SchedulingStrategy") != "DAEMON":
                    add(service, "CF-ECS-013", CF_TITLES["CF-ECS-013"], "Low", "Cost Optimization",
                        "No AWS::ApplicationAutoScaling::ScalableTarget (Terraform aws_appautoscaling_target) "
                        "in this template scales this service, so it runs DesiredCount tasks for its peak "
                        "all day. Register a scalable target with a target-tracking policy on CPU, memory or "
                        "request count. In CDK: service.autoScaleTaskCount({ maxCapacity }).scaleOnCpuUtilization().")
    return out


_PRIVATE_DATA_STORES = ("db_instance", "rds_cluster", "elasticache_cluster", "elasticache_replication_group")


def _snapstart_java(runtime: str) -> bool:
    """True for a Java runtime that supports SnapStart: Java 11 and later, not java8."""
    match = re.match(r"java(\d+)", runtime.lower())
    return match is not None and int(match.group(1)) >= 11


def _lambda_property_findings(resources: List[Resource], template_path: Path) -> List[Finding]:
    """Two CDK advice rules that a template can answer from properties: a Java function with no
    SnapStart (CF-LAM-010, PERF-015) and a function outside a VPC that refers to an RDS database
    or ElastiCache cluster (CF-LAM-011, REL-010). A value the scan cannot read is not judged."""
    out: List[Finding] = []
    stores = [r for r in resources if r.type in _PRIVATE_DATA_STORES and not r.malformed
              and "PubliclyAccessible" not in r.unresolved
              and _flag(r.properties.get("PubliclyAccessible")) is False]
    for fn in (r for r in resources if r.type == "lambda_function" and not r.malformed):
        props = fn.properties

        def add(check_id: str, severity: Severity, category: str, recommendation: str) -> None:
            out.append(Finding(
                id=check_id, title=CF_TITLES[check_id], severity=severity, category=category,
                file=fn.file or str(template_path), line=fn.line,
                evidence=f"{fn.name} ({fn.source_type})", recommendation=recommendation,
            ))

        runtime = props.get("Runtime")
        snap = props.get("SnapStart")
        if (not {"Runtime", "SnapStart"} & fn.unresolved and type(runtime) is str
                and _snapstart_java(runtime)
                and not (isinstance(snap, dict) and snap.get("ApplyOn") == "PublishedVersions")
                and not (isinstance(snap, dict) and _is_intrinsic(snap))):
            add("CF-LAM-010", "Low", "Performance Efficiency",
                f"The function runs {runtime} and SnapStart is off, so every cold start initialises the JVM "
                "and the application from scratch. Set SnapStart.ApplyOn to PublishedVersions and invoke a "
                "published version or alias; SnapStart for Java costs nothing extra. Check that "
                "initialisation code does not cache unique values or open connections it reuses. "
                "In CDK: snapStart: lambda.SnapStartConf.ON_PUBLISHED_VERSIONS.")

        if "VpcConfig" in fn.unresolved or props.get("VpcConfig"):
            continue
        if fn.source_type.startswith("AWS::"):
            text = json.dumps(props, default=str)
            reached = [s.name for s in stores if _references(text, s.name)]
        else:
            reached = [s.name for s in stores if s.name in fn.references]
        if reached:
            add("CF-LAM-011", "Medium", "Security",
                f"The function refers to {', '.join(reached)}, which is not publicly accessible, and has no "
                "VpcConfig, so it runs outside the VPC and cannot reach the database or cache. Making the "
                "store public to fix that would expose it. Set VpcConfig with private subnets and a security "
                "group the store allows. In CDK: vpc and vpcSubnets on the function.")
    return out


def _practice_findings(resources: List[Resource], template_path: Path) -> List[Finding]:
    """Best practices that were answered only from the repo tree, read from resources:
    user experience telemetry (CF-SYN-001), log analysis (CF-LOGS-001), cost anomaly alerts
    (CF-CE-001), unattached volumes (CF-EBS-003), RDS storage autoscaling (CF-RDS-015) and
    noncurrent S3 versions (CF-S3-013). A value the scan cannot read is not judged."""
    usable = [r for r in resources if not r.malformed]
    of = {t: [r for r in usable if r.type == t] for t in (
        "cloudwatch_log_group", "ce_anomaly_monitor", "ebs_volume", "db_instance", "s3_bucket")}
    present = {r.type for r in resources}
    out: List[Finding] = []

    def add(res: Resource, check_id: str, category: str, recommendation: str) -> None:
        out.append(Finding(
            id=check_id, title=CF_TITLES[check_id], severity="Low", category=category,
            file=res.file or str(template_path), line=res.line,
            evidence=f"{res.name} ({res.source_type})", recommendation=recommendation,
        ))

    entry_points = [r for r in usable if _public_entry_point(r)]
    if (entry_points and not {"synthetics_canary", "rum_app_monitor"} & present
            and not _may_be_out_of_sight(resources, _USER_TELEMETRY_TF_TYPES)):
        add(entry_points[0], "CF-SYN-001", "Operational Excellence",
            "This stack serves users through a CloudFront distribution, a public API or an internet-facing "
            "load balancer, and defines no AWS::Synthetics::Canary or AWS::RUM::AppMonitor (Terraform "
            "aws_synthetics_canary, aws_rum_app_monitor). Server metrics then say nothing about what a user "
            "sees: a broken page or a slow sign-in raises no signal. Add a canary that runs the main user "
            "path, or a RUM app monitor on the web front end. Another stack or a third-party monitor may "
            "cover it: if so, exclude this check. In CDK: new synthetics.Canary().")

    if (of["cloudwatch_log_group"] and not set(_LOG_ANALYSIS_TYPES) & present
            and not _may_be_out_of_sight(resources, _LOG_ANALYSIS_TF_TYPES)):
        add(of["cloudwatch_log_group"][0], "CF-LOGS-001", "Operational Excellence",
            f"This stack defines {len(of['cloudwatch_log_group'])} log group(s) and no metric filter, "
            "subscription filter, log anomaly detector or saved Logs Insights query, so the logs are kept "
            "but nothing reads them. Add a metric filter for errors (and an alarm on it), a log anomaly "
            "detector, or a subscription that sends them to your log analysis tool. A central log account "
            "may already read them: if so, exclude this check. In CDK: logGroup.addMetricFilter().")

    if (of["ce_anomaly_monitor"] and "ce_anomaly_subscription" not in present
            and not _may_be_out_of_sight(resources, ("aws_ce_anomaly_subscription",))):
        for monitor in of["ce_anomaly_monitor"]:
            add(monitor, "CF-CE-001", "Cost Optimization",
                "This Cost Anomaly Detection monitor has no AWS::CE::AnomalySubscription (Terraform "
                "aws_ce_anomaly_subscription) in the template, so anomalies are found but nobody is told. "
                "Add a subscription with an email or SNS subscriber and a threshold. In CDK: "
                "new ce.CfnAnomalySubscription().")

    volumes = of["ebs_volume"]
    if volumes and not _may_be_out_of_sight(resources, ("aws_volume_attachment",)):
        attached: set[str] = set()
        for r in resources:
            if r.type == "ebs_volume":
                continue
            if r.source_type.startswith("AWS::"):
                text = json.dumps(r.properties, default=str)
                attached |= {v.name for v in volumes if _references(text, v.name)}
            else:
                attached |= {v.name for v in volumes if v.name in r.references}
        for volume in volumes:
            if volume.name not in attached:
                add(volume, "CF-EBS-003", "Sustainability",
                    "No instance Volumes entry or AWS::EC2::VolumeAttachment (Terraform aws_volume_attachment) "
                    "in this template attaches this volume, so it is stored, billed and replicated for "
                    "nothing. Attach it, or delete it after taking a snapshot if the data is needed. If a "
                    "script or another stack attaches it, exclude this check.")

    for db in of["db_instance"]:
        if _rds_storage_is_fixed(db):
            add(db, "CF-RDS-015", "Sustainability",
                "MaxAllocatedStorage is not set, so the storage cannot grow by itself: it has to be "
                "allocated for the peak up front, and that capacity sits idle until it is needed. Set "
                "MaxAllocatedStorage above AllocatedStorage so RDS storage autoscaling adds space as the "
                "data grows, and start from a smaller AllocatedStorage. In CDK: maxAllocatedStorage.")

    for bucket in of["s3_bucket"]:
        if {"VersioningConfiguration", "LifecycleConfiguration"} & bucket.unresolved:
            continue
        versioning = bucket.properties.get("VersioningConfiguration")
        status = versioning.get("Status") if isinstance(versioning, dict) else None
        if status == "Enabled" and _expires_noncurrent_versions(
                bucket.properties.get("LifecycleConfiguration")) is False:
            add(bucket, "CF-S3-013", "Sustainability",
                "Versioning is on and no enabled lifecycle rule has NoncurrentVersionExpiration, so every "
                "overwritten or deleted object is kept as a noncurrent version for ever. Add a lifecycle rule "
                "that expires noncurrent versions after the time you need to recover from a mistake "
                "(for example 30 days). In CDK: lifecycleRules: [{ noncurrentVersionExpiration: "
                "Duration.days(30) }].")
    return out


def _is_off(res: Resource, key: str) -> bool:
    """True when a boolean setting that defaults to off is unset or false. Unknown is not judged."""
    return key not in res.unresolved and _flag(res.properties.get(key)) is False


def _cache_engine(res: Resource) -> str | None:
    """The cache engine in lower case, or None when unknown. A replication group defaults to redis."""
    default = "redis" if res.type == "elasticache_replication_group" else None
    engine = None if "Engine" in res.unresolved else res.properties.get("Engine", default)
    return engine.lower() if type(engine) is str else None


def _efs_backup_off(fs: Resource, systems: List[Resource], policies: List[Resource]) -> bool:
    """True when automatic backups are off. An aws_efs_backup_policy the scan cannot tie to a file
    system counts for all of them, and One Zone file systems turn backups on by default."""
    if "BackupPolicy" in fs.unresolved:
        return False
    policy = fs.properties.get("BackupPolicy")
    if policy is None:
        if any(not any(s.name in p.references for s in systems) for p in policies):
            return False
        tied = next((p for p in policies if fs.name in p.references), None)
        if tied is None:
            one_zone = "AvailabilityZoneName" in fs.unresolved or fs.properties.get("AvailabilityZoneName")
            return not one_zone
        if "BackupPolicy" in tied.unresolved:
            return False
        policy = tied.properties.get("BackupPolicy")
    status = policy.get("Status") if isinstance(policy, dict) else None
    return type(status) is str and status.upper() != "ENABLED"


def _at_file_system_root(access_point: Resource) -> bool:
    """True when an access point's root directory is /, set or by default."""
    if "RootDirectory" in access_point.unresolved:
        return False
    root = access_point.properties.get("RootDirectory")
    if root is None:
        return True
    if not isinstance(root, dict) or _is_intrinsic(root):
        return False
    path = root.get("Path", "/")
    return type(path) is str and not path.rstrip("/")


def _data_store_findings(resources: List[Resource], template_path: Path) -> List[Finding]:
    """DynamoDB (CF-DDB-004/005), ElastiCache (CF-EC-003..007) and EFS (CF-EFS-002..005) resilience
    and access. A value the scan cannot read is not judged."""
    usable = [r for r in resources if not r.malformed]
    selections = [r for r in usable if r.type == "backup_selection"]
    selections_readable = not any(r.malformed and r.type == "backup_selection" for r in resources)
    systems = [r for r in usable if r.type == "efs_file_system"]
    policies = [r for r in usable if r.type == "efs_backup_policy"]
    out: List[Finding] = []

    def add(res: Resource, check_id: str, title: str, severity: Severity, category: str,
            recommendation: str) -> None:
        out.append(Finding(
            id=check_id, title=title, severity=severity, category=category,
            file=res.file or str(template_path), line=res.line,
            evidence=f"{res.name} ({res.source_type})", recommendation=recommendation,
        ))

    for table in (r for r in usable if r.type == "dynamodb_table"):
        if _is_off(table, "DeletionProtectionEnabled"):
            add(table, "CF-DDB-004", "DynamoDB table has no deletion protection", "Low", "Reliability",
                "Set DeletionProtectionEnabled: true so the table cannot be deleted by accident (Security "
                "Hub DynamoDB.6). In CDK: deletionProtection: true on the Table.")
        no_pitr = ("PointInTimeRecoverySpecification" not in table.unresolved and _flag_off(
            table.properties.get("PointInTimeRecoverySpecification"), "PointInTimeRecoveryEnabled"))
        if no_pitr and selections_readable and not any(
                _selection_may_select(s, table, usable) for s in selections):
            add(table, "CF-DDB-005", "DynamoDB table has no point-in-time recovery or AWS Backup", "Low",
                "Reliability",
                "Neither point-in-time recovery nor a BackupSelection in this template protects the table. "
                "Turn on one of them, unless another stack or an organization backup policy covers it. In "
                "CDK: pointInTimeRecoverySpecification on the Table, or addSelection on a BackupPlan.")

    for cache in (r for r in usable if r.type in ("elasticache_replication_group", "elasticache_cluster")):
        props = cache.properties
        # A cluster that joins a replication group is judged with the group. On the group
        # itself, ReplicationGroupId is only its name.
        if cache.type == "elasticache_cluster" and (
                props.get("ReplicationGroupId") or "ReplicationGroupId" in cache.unresolved):
            continue
        is_group = cache.type == "elasticache_replication_group"
        engine = _cache_engine(cache)
        if is_group:
            off = [k for k in ("AutomaticFailoverEnabled", "MultiAZEnabled") if _is_off(cache, k)]
            if off:
                add(cache, "CF-EC-003", "ElastiCache replication group has no failover across zones", "Medium",
                    "Reliability",
                    f"{' and '.join(off)} not true. With both on, a replica in another zone takes over when "
                    "the primary fails (Security Hub ElastiCache.3). In CDK: automaticFailoverEnabled and "
                    "multiAzEnabled on the CfnReplicationGroup.")
        if is_group and (props.get("PrimaryClusterId") or "PrimaryClusterId" in cache.unresolved):
            continue  # built on an existing cluster: the template does not show what it already has
        if engine in ("redis", "valkey"):
            if _days(cache, "SnapshotRetentionLimit", 0) == 0:
                add(cache, "CF-EC-004", "ElastiCache has no automatic backups", "Low", "Reliability",
                    "SnapshotRetentionLimit is 0 or unset, which turns automatic backups off. Set it to at "
                    "least 1 day (Security Hub ElastiCache.1). In CDK: snapshotRetentionLimit.")
            if props.get("AutoMinorVersionUpgrade") is not None and _is_off(cache, "AutoMinorVersionUpgrade"):
                add(cache, "CF-EC-005", "ElastiCache minor version upgrades are off", "Low", "Security",
                    "AutoMinorVersionUpgrade is false, so security patches are not applied automatically. Set "
                    "it to true (Security Hub ElastiCache.2). In CDK: autoMinorVersionUpgrade: true.")
        version = _major_version(props.get("EngineVersion"))
        if (is_group and engine == "redis" and version is not None and version < 6
                and not props.get("AuthToken") and "AuthToken" not in cache.unresolved):
            add(cache, "CF-EC-006", "Redis below version 6 has no AUTH token", "Medium", "Security",
                "Redis OSS before version 6 has no role-based access control, so with no AuthToken any client "
                "that can reach it can run commands. Set AuthToken from a secret, or upgrade and use RBAC "
                "(Security Hub ElastiCache.6). In CDK: authToken on the CfnReplicationGroup.")
        subnet_group = props.get("CacheSubnetGroupName")
        if "CacheSubnetGroupName" not in cache.unresolved and (not subnet_group or subnet_group == "default"):
            add(cache, "CF-EC-007", "ElastiCache uses the default subnet group", "Low", "Security",
                "The default subnet group uses subnets of the default VPC. Set CacheSubnetGroupName to a group "
                "of private subnets (Security Hub ElastiCache.7). In CDK: cacheSubnetGroupName.")

    for fs in systems:
        if _efs_backup_off(fs, systems, policies):
            add(fs, "CF-EFS-002", "EFS file system has automatic backups off", "Low", "Reliability",
                "Set BackupPolicy.Status to ENABLED (Terraform aws_efs_backup_policy) (Security Hub EFS.7). "
                "In CDK: enableAutomaticBackups: true on the FileSystem.")
        if "LifecyclePolicies" not in fs.unresolved and not fs.properties.get("LifecyclePolicies"):
            add(fs, "CF-EFS-003", "EFS file system has no lifecycle policy", "Low", "Cost Optimization",
                "Set LifecyclePolicies to move files that are not read to a cheaper storage class. In CDK: "
                "lifecyclePolicy on the FileSystem.")

    for point in (r for r in usable if r.type == "efs_access_point"):
        if _at_file_system_root(point):
            add(point, "CF-EFS-004", "EFS access point root directory is the file system root", "Medium", "Security",
                "Clients of this access point can reach the whole file system. Set RootDirectory.Path to an "
                "application's directory (Security Hub EFS.3). In CDK: path on the AccessPoint.")
        if "PosixUser" not in point.unresolved and not point.properties.get("PosixUser"):
            add(point, "CF-EFS-005", "EFS access point does not enforce a user identity", "Medium", "Security",
                "Without PosixUser, clients choose their own user and group IDs. Set PosixUser so every request "
                "uses one identity (Security Hub EFS.4). In CDK: posixUser on the AccessPoint.")
    return out


def _exports_audit_logs(res: Resource) -> bool | None:
    """Whether audit is in EnableCloudwatchLogsExports: None when the list cannot be read."""
    exports = res.properties.get("EnableCloudwatchLogsExports")
    if "EnableCloudwatchLogsExports" in res.unresolved:
        return None
    if exports is None:
        return False
    if not isinstance(exports, list):
        return None
    if any(isinstance(e, str) and e.lower() == "audit" for e in exports):
        return True
    # A Terraform expression is a str subclass, and may name audit once it is resolved.
    return False if all(type(e) is str for e in exports) else None


def _redshift_logs(cluster: Resource, clusters: List[Resource], logging: List[Resource]) -> bool:
    """True when the cluster logs, or may: an aws_redshift_logging the scan cannot tie to a
    cluster counts for all of them."""
    if "LoggingProperties" in cluster.unresolved or cluster.properties.get("LoggingProperties"):
        return True
    return any(cluster.name in r.references or not any(c.name in r.references for c in clusters)
               for r in logging)


# TCP listeners on these ports are read as TLS passed through to the targets.
_TLS_PASSTHROUGH_PORTS = frozenset({443, 8443, 636, 993, 995, 465, 5671, 9094})


def _warehouse_findings(resources: List[Resource], template_path: Path) -> List[Finding]:
    """Redshift (CF-RS-002..007), DocumentDB (CF-DOCDB-002..004) and Neptune (CF-NEP-002..005)
    beyond encryption. A value the scan cannot read is not judged."""
    usable = [r for r in resources if not r.malformed]
    clusters = [r for r in usable if r.type == "redshift_cluster"]
    logging = [r for r in usable if r.source_type == "aws_redshift_logging"]
    out: List[Finding] = []

    def add(res: Resource, check_id: str, title: str, severity: Severity, category: str,
            recommendation: str) -> None:
        out.append(Finding(
            id=check_id, title=title, severity=severity, category=category,
            file=res.file or str(template_path), line=res.line,
            evidence=f"{res.name} ({res.source_type})", recommendation=recommendation,
        ))

    for cluster in clusters:
        props = cluster.properties
        if _is_true(props.get("PubliclyAccessible")):
            add(cluster, "CF-RS-002", "Redshift cluster is publicly accessible", "High", "Security",
                "PubliclyAccessible gives the cluster an internet-facing address. Set it to false and "
                "connect from inside the VPC (Security Hub Redshift.1). In CDK: publiclyAccessible: false.")
        if _days(cluster, "AutomatedSnapshotRetentionPeriod", 1) == 0:
            add(cluster, "CF-RS-003", "Redshift cluster has no automated snapshots", "Medium", "Reliability",
                "AutomatedSnapshotRetentionPeriod is 0, which turns automated snapshots off. Set it to at "
                "least 7 days, the minimum Security Hub Redshift.3 expects. In CDK: "
                "automatedSnapshotRetentionPeriod on a CfnCluster.")
        if not _redshift_logs(cluster, clusters, logging):
            add(cluster, "CF-RS-004", "Redshift cluster has no audit logging", "Low", "Operational Excellence",
                "Set LoggingProperties (Terraform aws_redshift_logging) to send connection and user logs "
                "to S3 or CloudWatch Logs (Security Hub Redshift.4). In CDK: loggingProperties.")
        upgrade = props.get("AllowVersionUpgrade")
        if upgrade is not None and _flag(upgrade) is False:  # unset: on
            add(cluster, "CF-RS-005", "Redshift cluster does not take major version upgrades", "Low", "Security",
                "AllowVersionUpgrade is false, so the cluster misses major version updates, which can "
                "include security patches. Set it to true (Security Hub Redshift.6). In CDK: "
                "allowVersionUpgrade: true.")
        if "EnhancedVpcRouting" not in cluster.unresolved and _flag(props.get("EnhancedVpcRouting")) is False:
            add(cluster, "CF-RS-006", "Redshift cluster does not use enhanced VPC routing", "Low", "Security",
                "COPY and UNLOAD traffic can leave the VPC, out of reach of its security groups and flow "
                "logs. Set EnhancedVpcRouting: true (Security Hub Redshift.7). In CDK: enhancedVpcRouting: true.")
        if "ClusterParameterGroupName" not in cluster.unresolved \
                and not props.get("ClusterParameterGroupName"):
            add(cluster, "CF-RS-008", "Redshift cluster does not require SSL", "Medium", "Security",
                "The cluster uses the default parameter group, where require_ssl is false, so clients "
                "can connect in clear text. Attach a parameter group that sets require_ssl to true "
                "(Security Hub Redshift.2). In CDK: parameterGroup with require_ssl: 'true'.")
        # A cluster restored from a snapshot keeps the snapshot's names.
        if props.get("SnapshotIdentifier") is None:
            defaults = []
            for key, default, label in (("MasterUsername", "awsuser", "admin user"), ("DBName", "dev", "database")):
                value = props.get(key)
                if isinstance(value, str) and value.lower() == default:
                    defaults.append(f"{label} {default}")
            if defaults:
                add(cluster, "CF-RS-007", "Redshift cluster uses a default name", "Low", "Security",
                    f"This cluster uses the default {' and '.join(defaults)}, which anyone can guess. Choose "
                    "other names (Security Hub Redshift.8 covers the admin user). The admin user cannot be "
                    "changed later: create a new cluster. In CDK: masterUser and defaultDatabaseName.")

    for docdb in (r for r in usable if r.type == "docdb_cluster"):
        days = _short_backups(docdb)
        if days is not None:
            add(docdb, "CF-DOCDB-002", "DocumentDB cluster keeps backups for under 7 days", "Low", "Reliability",
                f"BackupRetentionPeriod is {days}. Set it to at least 7 (Security Hub DocumentDB.2). In "
                "CDK: backup: { retention: Duration.days(7) }.")
        if _exports_audit_logs(docdb) is False:
            add(docdb, "CF-DOCDB-003", "DocumentDB cluster does not export audit logs", "Low", "Operational Excellence",
                "Add audit to EnableCloudwatchLogsExports (Security Hub DocumentDB.4), and set audit_logs in "
                "the cluster parameter group, or no events are logged. In CDK: "
                "exportAuditLogsToCloudWatch: true.")
        if "DeletionProtection" not in docdb.unresolved and _flag(docdb.properties.get("DeletionProtection")) is False:
            add(docdb, "CF-DOCDB-004", "DocumentDB cluster has no deletion protection", "Low", "Reliability",
                "Set DeletionProtection: true, so the cluster cannot be deleted by mistake (Security Hub "
                "DocumentDB.5). In CDK: deletionProtection: true.")

    for neptune in (r for r in usable if r.type == "neptune_cluster"):
        if _exports_audit_logs(neptune) is False:
            add(neptune, "CF-NEP-002", "Neptune cluster does not export audit logs", "Low", "Operational Excellence",
                "Add audit to EnableCloudwatchLogsExports (Security Hub Neptune.2), and set "
                "neptune_enable_audit_log to 1 in the cluster parameter group, or no events are logged. In "
                "CDK: cloudwatchLogsExports: [neptune.LogType.AUDIT].")
        if "DeletionProtection" not in neptune.unresolved and _flag(neptune.properties.get("DeletionProtection")) is False:
            add(neptune, "CF-NEP-003", "Neptune cluster has no deletion protection", "Low", "Reliability",
                "Set DeletionProtection: true, so the cluster cannot be deleted by mistake (Security Hub "
                "Neptune.4). In CDK: deletionProtection: true.")
        days = _short_backups(neptune)
        if days is not None:
            add(neptune, "CF-NEP-004", "Neptune cluster keeps backups for under 7 days", "Low", "Reliability",
                f"BackupRetentionPeriod is {days}. Set it to at least 7 (Security Hub Neptune.5). In CDK: "
                "backupRetention: Duration.days(7).")
        if "IamAuthEnabled" not in neptune.unresolved and _flag(neptune.properties.get("IamAuthEnabled")) is False:
            add(neptune, "CF-NEP-005", "Neptune cluster does not use IAM authentication", "Low", "Security",
                "Set IamAuthEnabled: true, so connections are signed with IAM credentials (Security Hub "
                "Neptune.7). In CDK: iamAuthentication: true.")
    return out


_DEFINITION_MAX_BYTES = 1_000_000


def _definition_text(value: Any) -> str | None:
    """A DefinitionString as text. Fn::Join parts that are not text become a placeholder: inside
    a JSON string that is harmless, and anywhere else the text no longer parses, so it is not judged."""
    if isinstance(value, str):
        return value
    if not isinstance(value, dict) or len(value) != 1:
        return None
    sub = value.get("Fn::Sub")
    if isinstance(sub, list) and sub:
        sub = sub[0]
    if isinstance(sub, str):
        return sub
    join = value.get("Fn::Join")
    if isinstance(join, list) and len(join) == 2 and isinstance(join[0], str) and isinstance(join[1], list):
        return join[0].join(p if isinstance(p, str) else "x" for p in join[1])
    return None


def _local_definition(location: str, res: Resource, template_path: Path) -> dict | None:
    """A DefinitionS3Location that is a local path, as `aws cloudformation package` takes it.
    Only a file under the template's own folder is read."""
    try:
        base = Path(res.file or template_path).parent.resolve()
        path = (base / location).resolve()
        if not path.is_relative_to(base) or not path.is_file() or path.stat().st_size > _DEFINITION_MAX_BYTES:
            return None
    except (OSError, ValueError):
        return None
    doc, error = _read_template(path)
    return None if error else doc


def _state_machine_definition(res: Resource, template_path: Path) -> dict | None:
    """The definition as data, or None when the scan cannot read it."""
    props = res.properties
    definition = props.get("Definition")
    if definition is not None:
        return definition if isinstance(definition, dict) and not _is_intrinsic(definition) else None
    if props.get("DefinitionString") is not None:
        text = _definition_text(props["DefinitionString"])
        try:
            parsed = json.loads(text) if text is not None else None
        except ValueError:
            return None
        return parsed if isinstance(parsed, dict) else None
    location = props.get("DefinitionS3Location")
    return _local_definition(location, res, template_path) if isinstance(location, str) else None


def _states(definition: Any) -> dict[str, dict]:
    states = definition.get("States") if isinstance(definition, dict) else None
    if not isinstance(states, dict):
        return {}
    return {str(name): state for name, state in states.items() if isinstance(state, dict)}


def _task_states(definition: Any) -> list[tuple[str, dict]]:
    """Every Task state, including those inside Parallel branches and Map states."""
    out: list[tuple[str, dict]] = []
    for name, state in _states(definition).items():
        if state.get("Type") == "Task":
            out.append((name, state))
        branches = state.get("Branches")
        nested = list(branches) if isinstance(branches, list) else []
        nested += [state.get("ItemProcessor"), state.get("Iterator")]
        for inner in nested:
            out.extend(_task_states(inner))
    return out


def _last_tasks(definition: Any) -> list[tuple[str, dict]]:
    """Top-level Task states that end the workflow. A failure inside a Parallel or Map state
    reaches the state around it, so nested tasks are not asked for a Catch."""
    states = _states(definition)
    return [
        (name, state) for name, state in states.items()
        if state.get("Type") == "Task" and (
            state.get("End") is True or states.get(str(state.get("Next")), {}).get("Type") == "Succeed")
    ]


def _shown(names: List[str]) -> str:
    return ", ".join(names[:5]) + (" ..." if len(names) > 5 else "")


def _no_retry_or_catch(definition: dict) -> str | None:
    """What CF-SFN-001 reports for a definition, or None."""
    parts = []
    no_retry = [name for name, state in _task_states(definition) if not state.get("Retry")]
    if no_retry:
        parts.append(f"Task states with no Retry: {_shown(no_retry)}.")
    no_catch = [name for name, state in _last_tasks(definition) if not state.get("Catch")]
    if no_catch:
        parts.append(f"Last tasks with no Catch: {_shown(no_catch)}.")
    return " ".join(parts) or None


def _tracing_off(res: Resource) -> bool:
    config = res.properties.get("TracingConfiguration")
    if "TracingConfiguration" in res.unresolved:
        return False
    if config is None:
        return True
    if not isinstance(config, dict) or _is_intrinsic(config):
        return False
    return _flag(config.get("Enabled")) is False


def _logging_off(res: Resource) -> bool:
    config = res.properties.get("LoggingConfiguration")
    if "LoggingConfiguration" in res.unresolved:
        return False
    if config is None:
        return True
    if not isinstance(config, dict) or (config and _is_intrinsic(config)):
        return False
    level = config.get("Level", "OFF")  # the service default
    return isinstance(level, str) and level.upper() == "OFF"


def _no_dead_letter(target: dict, res: Resource) -> bool:
    if "DeadLetterConfig" in res.unresolved:
        return False
    config = target.get("DeadLetterConfig")
    if not config:
        return True
    return isinstance(config, dict) and not _is_intrinsic(config) and not config.get("Arn")


def _no_retries(target: dict, res: Resource) -> bool:
    if "RetryPolicy" in res.unresolved:
        return False
    policy = target.get("RetryPolicy")
    if policy is None:
        return True
    return isinstance(policy, dict) and not _is_intrinsic(policy) \
        and policy.get("MaximumRetryAttempts") in (0, "0")


def _rule_targets(res: Resource) -> list[tuple[str, dict]]:
    """(label, target) for a Terraform target, or for each target of a CloudFormation rule."""
    if res.type == "events_target":
        return [(res.name, res.properties)]
    targets = res.properties.get("Targets")
    if not isinstance(targets, list):
        return []
    return [(str(t.get("Id", "unnamed")), t) for t in targets if isinstance(t, dict) and not _is_intrinsic(t)]


def _error_handling_findings(resources: List[Resource], template_path: Path) -> List[Finding]:
    """Step Functions (CF-SFN-001..003), EventBridge targets (CF-EB-001/002) and SQS visibility
    against its Lambda consumer (CF-SQS-003). A value the scan cannot read is not judged."""
    usable = [r for r in resources if not r.malformed]
    out: List[Finding] = []

    def add(res: Resource, check_id: str, title: str, severity: Severity, category: str,
            recommendation: str) -> None:
        out.append(Finding(
            id=check_id, title=title, severity=severity, category=category,
            file=res.file or str(template_path), line=res.line,
            evidence=f"{res.name} ({res.source_type})", recommendation=recommendation,
        ))

    for machine in (r for r in usable if r.type == "sfn_state_machine"):
        definition = _state_machine_definition(machine, template_path)
        gaps = _no_retry_or_catch(definition) if definition is not None else None
        if gaps:
            add(machine, "CF-SFN-001", "Step Functions tasks have no retry or catch", "Low", "Reliability",
                f"{gaps} A short failure then fails the whole execution, with no handling. Add Retry for "
                "errors that pass, and Catch on the last task. In CDK: addRetry() and addCatch().")
        if _tracing_off(machine):
            add(machine, "CF-SFN-002", "Step Functions state machine has no X-Ray tracing", "Low",
                "Operational Excellence",
                "Set TracingConfiguration.Enabled: true to trace executions across services. In CDK: "
                "tracingEnabled: true.")
        if _logging_off(machine):
            add(machine, "CF-SFN-003", "Step Functions state machine has no logging", "Medium",
                "Operational Excellence",
                "Set LoggingConfiguration with Level ERROR or ALL and a CloudWatch Logs destination, or "
                "failed executions leave no log (Security Hub StepFunctions.1). In CDK: logs: { destination, "
                "level: sfn.LogLevel.ERROR }.")

    for res in (r for r in usable if r.type in ("events_rule", "events_target")):
        targets = _rule_targets(res)
        no_dlq = [label for label, target in targets if _no_dead_letter(target, res)]
        no_retry = [label for label, target in targets if _no_retries(target, res)]
        if no_dlq:
            add(res, "CF-EB-001", "EventBridge rule target has no dead-letter queue", "Low",
                "Operational Excellence",
                f"Targets: {_shown(no_dlq)}. An event that cannot be delivered is lost when retries run out. "
                "Set DeadLetterConfig.Arn to an SQS queue. In CDK: deadLetterQueue on the target.")
        if no_retry:
            add(res, "CF-EB-002", "EventBridge rule target has no retry policy", "Low", "Reliability",
                f"Targets: {_shown(no_retry)}. With no RetryPolicy, a failing target is retried on the "
                "default of 185 attempts over 24 hours; with MaximumRetryAttempts 0, it is not retried. Set "
                "RetryPolicy to what the target can take. In CDK: retryAttempts and maxEventAge on the target.")

    functions = [r for r in usable if r.type == "lambda_function"]
    mappings = [r for r in usable if r.type == "lambda_event_source_mapping"]
    for queue in (r for r in usable if r.type == "sqs_queue"):
        visibility = _days(queue, "VisibilityTimeout", 30)
        if visibility is None:
            continue
        consumers = {
            fn.name: timeout for m in mappings if _points_at(m, "EventSourceArn", queue)
            for fn in functions if _points_at(m, "FunctionName", fn)
            for timeout in [_days(fn, "Timeout", 3)]
            if timeout is not None and timeout > visibility
        }
        if consumers:
            name, timeout = max(consumers.items(), key=lambda item: item[1])
            add(queue, "CF-SQS-003", "SQS visibility timeout is shorter than its Lambda timeout", "Medium",
                "Reliability",
                f"VisibilityTimeout is {visibility} seconds and {name} can run for {timeout}, so a message "
                "becomes visible again while it is still being handled and runs twice. Set VisibilityTimeout "
                "to at least 6 times the function timeout, as AWS advises. In CDK: visibilityTimeout.")
    return out


_WORLD_V4, _WORLD_V6 = "0.0.0.0/0", "::/0"
_ALL_PROTOCOLS = ("-1", -1, "all")


def _open_to_world(rule: dict, v4: str = "CidrIp", v6: str = "CidrIpv6") -> bool:
    """True when a rule's literal CIDR is the whole IPv4 or IPv6 internet."""
    cidr, cidr6 = rule.get(v4), rule.get(v6)
    return (type(cidr) is str and cidr.strip() == _WORLD_V4) or (
        type(cidr6) is str and cidr6.strip() == _WORLD_V6)


def _all_ports(rule: dict) -> bool:
    """True for protocol -1, or a port range that spans every port. An intrinsic is not."""
    if rule.get("IpProtocol") in _ALL_PROTOCOLS:
        return True
    low, high = rule.get("FromPort"), rule.get("ToPort")
    if low is None and high is None:
        return rule.get("IpProtocol") is None  # Terraform protocol -1 drops both ports
    return low in (0, "0") and high in (65535, "65535")


def _has_ports(rule: dict) -> bool:
    """False for a literal protocol without ports, such as icmp, gre or 50 (ESP). An
    intrinsic or missing protocol may be TCP or UDP, so it counts."""
    protocol = rule.get("IpProtocol")
    if type(protocol) is int:
        protocol = str(protocol)
    if type(protocol) is not str:
        return True
    return protocol.strip().lower() in ("tcp", "udp", "6", "17")


def _sg_rules_of(res: Resource, key: str) -> list[dict]:
    """The rules of a security group (inline list) or of one standalone rule resource."""
    if res.type == "security_group":
        rules = res.properties.get(key)
        return [r for r in rules if isinstance(r, dict)] if isinstance(rules, list) else []
    return [res.properties]


def _security_group_findings(
    res: Resource, template_path: Path, default_egress_open: bool
) -> List[Finding]:
    """CF-SG-001 (sensitive port), CF-SG-002 (all ports) and CF-SG-003 (all egress) on a
    security group or a standalone ingress or egress rule.

    A rule open on every port is reported as CF-SG-002 only, not also as CF-SG-001. A
    CloudFormation group created with no SecurityGroupEgress gets the AWS default rule,
    which allows all outbound traffic; a standalone AWS::EC2::SecurityGroupEgress is added
    after creation and does not remove it. Terraform removes that default.
    """
    out: List[Finding] = []

    def finding(check_id: str, title: str, severity: Severity, recommendation: str) -> Finding:
        return Finding(
            id=check_id, title=title, severity=severity, category="Security",
            file=res.file or str(template_path), line=res.line,
            evidence=f"{res.name} ({res.source_type})", recommendation=recommendation,
        )

    if res.type != "security_group_egress_rule":
        open_in = [r for r in _sg_rules_of(res, "SecurityGroupIngress") if _open_to_world(r)]
        if any(_all_ports(r) for r in open_in):
            out.append(finding(
                "CF-SG-002", "Security group allows all inbound traffic from 0.0.0.0/0 or ::/0", "High",
                (
                    "Remove the rule that opens every port to the internet, and allow only the "
                    "ports the service needs, usually 80 and 443 (Security Hub EC2.18). "
                    "Reach admin ports through Session Manager or a VPN instead."
                ),
            ))
        elif any(_has_ports(r) and _port_in_sensitive(r.get("FromPort"), r.get("ToPort"))
                 for r in open_in):
            out.append(finding(
                "CF-SG-001", "Security group allows 0.0.0.0/0 or ::/0 on sensitive port", "High",
                (
                    "Restrict ingress to specific CIDRs or security groups. Do not open SSH (22), "
                    "RDP (3389), database ports or other high-risk ports such as 21, 23, 445 or "
                    "8080 to the internet (Security Hub EC2.13, EC2.14, EC2.19)."
                ),
            ))
    if res.type != "security_group_ingress_rule":
        egress = _sg_rules_of(res, "SecurityGroupEgress")
        default_open = default_egress_open and "SecurityGroupEgress" not in res.properties
        if default_open or any(_open_to_world(r) and _all_ports(r) for r in egress):
            out.append(finding(
                "CF-SG-003", "Security group allows all outbound traffic to 0.0.0.0/0", "Low",
                (
                    ("No SecurityGroupEgress is set, so AWS keeps its default rule that allows all "
                     "outbound traffic. " if default_open else "")
                    + "Allow egress only to the ports and destinations the workload calls, such as "
                    "443 to a VPC endpoint or prefix list. In CDK: allowAllOutbound: false, then "
                    "connections.allowTo(...)."
                ),
            ))
    return out


_NACL_PORTS = (22, 3389)


def _nacl_entry_opens_admin_port(entry: dict) -> bool | None:
    """True when an inbound allow entry opens 22 or 3389 to the internet. None when a value
    it needs is not a literal."""
    egress = entry.get("Egress")
    if not (egress is None or egress is False or (isinstance(egress, str) and egress.lower() == "false")):
        return False
    action = entry.get("RuleAction")
    if type(action) is not str:
        return None
    if action.lower() != "allow" or not _open_to_world(entry, "CidrBlock", "Ipv6CidrBlock"):
        return False
    protocol = entry.get("Protocol")
    if protocol in _ALL_PROTOCOLS:
        return True
    if str(protocol).lower() not in ("6", "17", "tcp", "udp"):
        return None if isinstance(protocol, dict) else False
    ports = entry.get("PortRange")
    if not isinstance(ports, dict) or _is_intrinsic(ports):
        return None
    low, high = ports.get("From"), ports.get("To")
    if low is None or high is None:
        return None
    try:
        return any(int(low) <= p <= int(high) for p in _NACL_PORTS)
    except (TypeError, ValueError):
        return None


def _nacl_findings(res: Resource, template_path: Path) -> List[Finding]:
    """CF-NACL-001: a network ACL entry, or a Terraform aws_network_acl ingress block, that
    allows 22 or 3389 from the internet. Rule order is not read: a lower-numbered deny
    entry may still block the traffic."""
    if res.type == "network_acl":
        entries = res.properties.get("Entries")
        entries = [e for e in entries if isinstance(e, dict)] if isinstance(entries, list) else []
    else:
        entries = [res.properties]
    if not any(_nacl_entry_opens_admin_port(e) for e in entries):
        return []
    return [Finding(
        id="CF-NACL-001",
        title="Network ACL allows SSH or RDP from 0.0.0.0/0 or ::/0",
        severity="Medium",
        category="Security",
        file=res.file or str(template_path),
        line=res.line,
        evidence=f"{res.name} ({res.source_type})",
        recommendation=(
            "Allow port 22 and 3389 only from known CIDRs, or deny them, in the network ACL "
            "(Security Hub EC2.21). Security groups still apply, but the ACL is the subnet-wide "
            "layer."
        ),
    )]


def _az_key(subnet: Resource) -> str | None:
    """The subnet's Availability Zone as a comparable key, or None when it is not set or
    cannot be read. CDK writes {"Fn::Select": [i, {"Fn::GetAZs": ""}]}, one i per AZ."""
    for key in ("AvailabilityZone", "AvailabilityZoneId"):
        if key in subnet.unresolved:
            return None
        value = subnet.properties.get(key)
        if value is not None:
            return json.dumps(value, sort_keys=True, default=str)
    return None


def _nat_single_az_findings(
    resources: List[Resource], template_path: Path,
    at: Callable[[Resource | None], tuple[str, int | None, str]],
) -> List[Finding]:
    """CF-NAT-001: one NAT gateway that private subnets in more than one AZ route through.

    The route tables that send traffic to the NAT gateway are found from AWS::EC2::Route
    (or Terraform inline routes), and their subnets from the route table associations. A
    subnet whose AZ cannot be read is not counted.
    """
    nats = [r for r in resources if r.type == "nat_gateway" and not r.malformed]
    if not nats:
        return []
    routes = [r for r in resources if r.type == "route" and not r.malformed]
    tables = [r for r in resources if r.type == "route_table" and not r.malformed]
    links = [r for r in resources if r.type == "route_table_association" and not r.malformed]
    subnets = [r for r in resources if r.type == "subnet" and not r.malformed]
    out: List[Finding] = []
    for nat in nats:
        served = [t for t in tables if _points_at(t, "Routes", nat) or any(
            _points_at(route, "NatGatewayId", nat) and _points_at(route, "RouteTableId", t)
            for route in routes)]
        azs: set[str] = set()
        for table in served:
            for link in links:
                if not _points_at(link, "RouteTableId", table):
                    continue
                for subnet in subnets:
                    if _points_at(link, "SubnetId", subnet):
                        az = _az_key(subnet)
                        if az is not None:
                            azs.add(az)
        if len(azs) < 2:
            continue
        file, line, _ = at(nat)
        out.append(Finding(
            id="CF-NAT-001",
            title="One NAT gateway serves private subnets in several Availability Zones",
            severity="Medium",
            category="Reliability",
            file=file,
            line=line,
            evidence=f"{nat.name} ({nat.source_type})",
            recommendation=(
                f"Private subnets in {len(azs)} AZs route through this NAT gateway. If its AZ fails, private subnets in the other AZs lose their route "
                "to the internet. Put one NAT gateway in each AZ and route each private subnet to "
                "the one in its own AZ. In CDK: natGateways equal to maxAzs. In dev, one NAT "
                "gateway may be an accepted saving."
            ),
        ))
    return out


def _tgw_flow_log_findings(
    resources: List[Resource], template_path: Path,
    at: Callable[[Resource | None], tuple[str, int | None, str]],
) -> List[Finding]:
    """CF-TGW-002: a transit gateway that no AWS::EC2::FlowLog / aws_flow_log points at.
    A transit gateway flow log the scan cannot tie to a gateway counts for all of them."""
    gateways = [r for r in resources if r.type == "transit_gateway" and not r.malformed]
    if not gateways:
        return []
    logs = [
        r for r in resources if r.type == "flow_log" and not r.malformed
        and r.properties.get("ResourceType") in ("TransitGateway", "TransitGatewayAttachment")
    ]
    out: List[Finding] = []
    for tgw in gateways:
        tied = [log for log in logs if _points_at(log, "ResourceId", tgw)]
        # A gateway log the scan cannot tie may be this one. An attachment log is not.
        unlinked = any("ResourceId" in log.unresolved or (
            log.properties.get("ResourceType") == "TransitGateway"
            and not any(_points_at(log, "ResourceId", g) for g in gateways)) for log in logs)
        if tied or unlinked:
            continue
        file, line, _ = at(tgw)
        out.append(Finding(
            id="CF-TGW-002",
            title="Transit gateway has no flow logs",
            severity="Low",
            category="Operational Excellence",
            file=file,
            line=line,
            evidence=f"{tgw.name} ({tgw.source_type})",
            recommendation=(
                "Add an AWS::EC2::FlowLog with ResourceType: TransitGateway and ResourceId set to "
                "this gateway, so traffic between attached VPCs can be traced. In Terraform: "
                "aws_flow_log with transit_gateway_id."
            ),
        ))
    return out


_IGW_TYPES = ("AWS::EC2::InternetGateway", "aws_internet_gateway")
_VPC_CIDR_TYPES = ("AWS::EC2::VPCCidrBlock", "aws_vpc_ipv4_cidr_block_association")
_PEERING_TYPES = ("AWS::EC2::VPCPeeringConnection", "aws_vpc_peering_connection")
# A transit gateway or a Cloud WAN core network, or an attachment to one defined elsewhere.
_NETWORK_HUB_TYPES = (
    "AWS::EC2::TransitGateway", "AWS::EC2::TransitGatewayAttachment",
    "AWS::EC2::TransitGatewayVpcAttachment", "AWS::NetworkManager::CoreNetwork",
    "AWS::NetworkManager::VpcAttachment",
    "aws_ec2_transit_gateway", "aws_ec2_transit_gateway_vpc_attachment",
    "aws_networkmanager_core_network", "aws_networkmanager_vpc_attachment",
)
_MESH_PEERINGS = 3
_ONE_AZ_RECOMMENDATION = (
    "Every subnet of this tier is in one Availability Zone, so if that zone fails the tier "
    "has nowhere left to run. Add a subnet of the tier in at least one more AZ, and spread "
    "the resources that use the tier across them. In CDK: maxAzs of 2 or more on ec2.Vpc, "
    "or two or more availabilityZones."
)
_FULL_CIDR_RECOMMENDATION = (
    "The subnets take every address of the VPC CIDR, so there is no room for a subnet in a "
    "new Availability Zone or a new tier without re-addressing. Leave unallocated space when "
    "you plan the subnets, or add a secondary CIDR block (AWS::EC2::VPCCidrBlock, Terraform "
    "aws_vpc_ipv4_cidr_block_association). In CDK: a smaller cidrMask on the subnet "
    "configuration, or reservedAzs."
)
_MESH_RECOMMENDATION = (
    "Each pair of VPCs that talk needs its own peering connection and routes, and peering "
    "is not transitive, so a mesh grows with the square of the VPCs. Connect them through "
    "a transit gateway (AWS::EC2::TransitGateway, Terraform aws_ec2_transit_gateway) or an "
    "AWS Cloud WAN core network instead. In CDK: ec2.CfnTransitGateway with "
    "ec2.CfnTransitGatewayAttachment for each VPC."
)


def _ipv4_network(value: Any) -> ipaddress.IPv4Network | None:
    """A literal IPv4 CIDR, or None for anything else."""
    if type(value) is not str:
        return None
    try:
        return ipaddress.IPv4Network(value.strip(), strict=False)
    except ValueError:
        return None


def _az_label(subnet: Resource) -> str:
    """How the evidence names a subnet's AZ: the literal name, or CDK's GetAZs index."""
    value = subnet.properties.get("AvailabilityZone", subnet.properties.get("AvailabilityZoneId"))
    if type(value) is str:
        return value
    select = value.get("Fn::Select") if isinstance(value, dict) else None
    if isinstance(select, list) and select and type(select[0]) in (int, str):
        return f"Availability Zone index {select[0]}"
    return "one Availability Zone"


def _subnets_by_vpc(
    subnets: List[Resource], vpcs: List[Resource],
) -> dict[str, tuple[str, List[Resource]]]:
    """Subnets grouped by the VPC they belong to: key -> (label, subnets). A subnet in a VPC of
    this template keys on it; a CloudFormation subnet whose VpcId is a parameter or an import
    keys on that value. A Terraform subnet whose VPC is not in the module is left out."""
    out: dict[str, tuple[str, List[Resource]]] = {}
    for subnet in subnets:
        vpc = next((v for v in vpcs if _points_at(subnet, "VpcId", v)), None)
        if vpc is not None:
            key, label = vpc.name, vpc.name
        elif subnet.source_type.startswith("AWS::") and "VpcId" in subnet.properties:
            key = json.dumps(subnet.properties["VpcId"], sort_keys=True, default=str)
            label = f"VPC {key}"
        else:
            continue
        out.setdefault(key, (label, []))[1].append(subnet)
    return out


def _public_subnet_names(resources: List[Resource], subnets: List[Resource]) -> set[str]:
    """Subnets that map public IPs, or whose route table has a route to an internet gateway
    of this template."""
    igws = [r for r in resources if r.source_type in _IGW_TYPES and not r.malformed]
    routes = [r for r in resources if r.type == "route" and not r.malformed]
    tables = [r for r in resources if r.type == "route_table" and not r.malformed]
    links = [r for r in resources if r.type == "route_table_association" and not r.malformed]
    to_igw = [t for t in tables if any(
        _points_at(t, "Routes", igw) or any(
            _points_at(route, "GatewayId", igw) and _points_at(route, "RouteTableId", t)
            for route in routes)
        for igw in igws)]
    public = {s.name for s in subnets if _is_true(s.properties.get("MapPublicIpOnLaunch"))}
    for link in links:
        if any(_points_at(link, "RouteTableId", t) for t in to_igw):
            public |= {s.name for s in subnets if _points_at(link, "SubnetId", s)}
    return public


def _network_topology_findings(
    resources: List[Resource], template_path: Path,
    at: Callable[[Resource | None], tuple[str, int | None, str]],
) -> List[Finding]:
    """Network topology (REL 2).

    CF-VPC-004: a tier (public or private) of a VPC whose subnets are all in one AZ. A subnet
    is public when it maps public IPs or its route table routes to an internet gateway in this
    template; the rest are private. A VPC with a subnet whose AZ, or whether it maps public
    IPs, cannot be read is not judged.
    CF-VPC-005: the literal subnet CIDRs of a VPC take all of its literal IPv4 CIDR blocks.
    CF-VPC-006: three or more VPC peering connections and no transit gateway or Cloud WAN
    core network, here or in a child stack or module.
    """
    out: List[Finding] = []

    def add(res: Resource, check_id: str, severity: Severity, evidence: str,
            recommendation: str) -> None:
        file, line, _ = at(res)
        out.append(Finding(
            id=check_id, title=CF_TITLES[check_id], severity=severity, category="Reliability",
            file=file, line=line, evidence=evidence, recommendation=recommendation,
        ))

    vpcs = [r for r in resources if r.type == "vpc" and not r.malformed]
    subnets = [r for r in resources if r.type == "subnet" and not r.malformed]
    grouped = _subnets_by_vpc(subnets, vpcs)
    public = _public_subnet_names(resources, subnets)
    for label, members in grouped.values():
        if any(_az_key(s) is None or (
                s.name not in public and ("MapPublicIpOnLaunch" in s.unresolved
                                          or _unread(s.properties.get("MapPublicIpOnLaunch"))))
               for s in members):
            continue
        for tier in ("public", "private"):
            in_tier = [s for s in members if (s.name in public) == (tier == "public")]
            if not in_tier or len({_az_key(s) for s in in_tier}) != 1:
                continue
            names = ", ".join(s.name for s in in_tier)
            add(in_tier[0], "CF-VPC-004", "Medium",
                f"{label}: {tier} subnets {names} are all in {_az_label(in_tier[0])}",
                _ONE_AZ_RECOMMENDATION)

    blocks_for = [r for r in resources if r.source_type in _VPC_CIDR_TYPES and not r.malformed]
    ipv4_blocks = [r for r in blocks_for if "CidrBlock" in r.properties
                   or "CidrBlock" in r.unresolved or "Ipv4IpamPoolId" in r.properties]
    unlinked = any(not any(_points_at(b, "VpcId", v) for v in vpcs) for b in ipv4_blocks)
    for vpc in vpcs if not unlinked else []:
        blocks = [vpc] + [b for b in ipv4_blocks if _points_at(b, "VpcId", vpc)]
        read = [_ipv4_network(b.properties.get("CidrBlock")) for b in blocks]
        networks = [n for n in read if n is not None]
        if len(networks) != len(read):
            continue  # a block from a parameter, a variable or IPAM
        mine = grouped.get(vpc.name, ("", []))[1]
        used = [n for n in (_ipv4_network(s.properties.get("CidrBlock")) for s in mine) if n]
        full = bool(used) and all(
            sum(n.num_addresses for n in ipaddress.collapse_addresses(
                [u for u in used if u.subnet_of(network)])) >= network.num_addresses
            for network in networks)
        if full:
            shown = ", ".join(str(n) for n in networks)
            add(vpc, "CF-VPC-005", "Low",
                f"{vpc.name} ({vpc.source_type}): subnets use all of {shown}",
                _FULL_CIDR_RECOMMENDATION)

    peerings = [r for r in resources if r.source_type in _PEERING_TYPES]
    if (len(peerings) >= _MESH_PEERINGS
            and not any(r.source_type in _NETWORK_HUB_TYPES for r in resources)
            and not _may_be_out_of_sight(resources, _NETWORK_HUB_TYPES)):
        add(peerings[0], "CF-VPC-006", "Low",
            f"{len(peerings)} VPC peering connections and no transit gateway or Cloud WAN "
            f"core network ({', '.join(p.name for p in peerings)})",
            _MESH_RECOMMENDATION)
    return out


def _gateway_endpoint_findings(
    resources: List[Resource], template_path: Path,
    at: Callable[[Resource | None], tuple[str, int | None, str]],
) -> List[Finding]:
    """CF-VPC-002 / CF-VPC-003: a VPC with a NAT gateway and no gateway endpoint for S3 or
    DynamoDB. Its private subnets then reach the service through the NAT gateway, which
    bills every GB it processes; a gateway endpoint is free.

    NAT gateways and endpoints are tied to a VPC through their subnet and VpcId. One the
    scan cannot tie to a VPC is judged at template level: an endpoint then covers every
    VPC, and a NAT gateway counts for the template as a whole. An endpoint whose service
    or type cannot be read may be the missing one, so its VPC is not judged.
    """
    nats = [
        r for r in resources if r.type == "nat_gateway" and not r.malformed
        and "ConnectivityType" not in r.unresolved
        and r.properties.get("ConnectivityType", "public") == "public"  # a private NAT has no route out
    ]
    if not nats:
        return []
    vpcs = [r for r in resources if r.type == "vpc"]
    subnets = [r for r in resources if r.type == "subnet"]

    def vpc_of(res: Resource) -> Resource | None:
        return next((v for v in vpcs if _points_at(res, "VpcId", v)), None)

    def nat_vpc(nat: Resource) -> Resource | None:
        subnet = next((s for s in subnets if _points_at(nat, "SubnetId", s)), None)
        return vpc_of(subnet) if subnet is not None else None

    groups: list[tuple[Resource | None, Resource]] = []  # (VPC or None, first NAT gateway in it)
    for nat in nats:
        vpc = nat_vpc(nat)
        if all(g[0] is not vpc for g in groups):
            groups.append((vpc, nat))

    endpoints = []
    for r in resources:
        if r.type != "vpc_endpoint":
            continue
        service = None if r.malformed or "ServiceName" in r.unresolved \
            else _endpoint_service(r.properties.get("ServiceName"))
        endpoints.append((vpc_of(r), service, None if r.malformed else _endpoint_is_gateway(r)))

    per_gb = estimates.nat_processing_price()
    cost = f"NAT gateway data processing costs {per_gb}" if per_gb else "NAT gateway data processing is billed per GB"
    out: List[Finding] = []
    for vpc, nat in groups:
        for suffix, check_id, label in _GATEWAY_SERVICES:
            here = [e for e in endpoints if vpc is None or e[0] is None or e[0] is vpc]
            if any(service == suffix and gateway for _, service, gateway in here):
                continue
            if any((service is None and gateway is not False) or (service == suffix and gateway is None)
                   for _, service, gateway in here):
                continue  # an endpoint the scan cannot read may be this one
            anchor = vpc if vpc is not None else nat
            file, line, _ = at(anchor)
            where = "this VPC" if vpc is not None else "this template"
            out.append(Finding(
                id=check_id,
                title=f"{label} traffic goes through the NAT gateway",
                severity="Low",
                category="Cost Optimization",
                file=file,
                line=line,
                evidence=f"{anchor.name} ({anchor.source_type})",
                recommendation=(
                    f"{where.capitalize()} has a NAT gateway and no gateway VPC endpoint for {label}, so "
                    f"private subnets reach {label} through the NAT gateway. {cost}; a gateway endpoint "
                    f"for {label} carries no hourly or data charge. Add an AWS::EC2::VPCEndpoint with "
                    f"VpcEndpointType Gateway for {label} on the private route tables. An Interface "
                    f"endpoint for {label} is billed by the hour and GB: only the Gateway type is free. "
                    f"In CDK: vpc.addGatewayEndpoint('{label}', {{ service: "
                    f"ec2.GatewayVpcEndpointAwsService.{label.upper()} }})."
                ),
            ))
    return out


def _autoscaling_finding(res: Resource, template_path: Path) -> Finding | None:
    """CF-DDB-003: provisioned capacity that no scaling target in this template adjusts."""
    if "BillingMode" in res.unresolved or res.properties.get("BillingMode", "PROVISIONED") != "PROVISIONED":
        return None
    finding = Finding(
        id="CF-DDB-003",
        title="DynamoDB provisioned capacity has no autoscaling",
        severity="Medium",
        category="Cost Optimization",
        file=res.file or str(template_path),
        line=res.line,
        evidence=f"{res.name} ({res.source_type})",
        recommendation=(
            "BillingMode is PROVISIONED and no AWS::ApplicationAutoScaling::ScalableTarget "
            "(Terraform aws_appautoscaling_target) in this template scales the table, so it pays "
            "for its peak capacity all day and throttles above it. Add read and write scaling "
            "targets with target-tracking policies, or use PAY_PER_REQUEST for spiky traffic. "
            "In CDK: table.autoScaleReadCapacity(...).scaleOnUtilization(...)."
        ),
    )
    return estimates.apply(finding, estimates.dynamodb_provisioned(res.properties))


def _s3_storage_findings(res: Resource, template_path: Path) -> List[Finding]:
    """CF-S3-006 (no lifecycle rules) and CF-S3-007 (nothing moves to a cheaper class)."""
    props = res.properties
    lifecycle = props.get("LifecycleConfiguration")
    tiering = props.get("IntelligentTieringConfigurations")
    def make(fid: str, title: str, recommendation: str) -> Finding:
        return Finding(id=fid, title=title, severity="Low", category="Cost Optimization",
                       file=res.file or str(template_path), line=res.line,
                       evidence=f"{res.name} ({res.source_type})", recommendation=recommendation)

    if lifecycle is None:
        return [make(
            "CF-S3-006", "S3 bucket has no lifecycle rules",
            (
                "Objects stay in S3 Standard until someone deletes them. Add a "
                "LifecycleConfiguration that expires old objects and versions, and moves data "
                "read rarely to a cheaper class (Standard-IA, Glacier Instant Retrieval), or to "
                "INTELLIGENT_TIERING when access is unknown. In CDK: lifecycleRules."
            ),
        )]
    rules = lifecycle.get("Rules") if isinstance(lifecycle, dict) and not _is_intrinsic(lifecycle) else None
    if not isinstance(rules, list):
        return []
    if any(not isinstance(rule, dict) or _is_intrinsic(rule) for rule in rules):
        return []  # a rule from Fn::If: not judged
    enabled = [rule for rule in rules if rule.get("Status") != "Disabled"]
    if not enabled:
        return [make(
            "CF-S3-006", "S3 bucket has no lifecycle rules",
            "Every lifecycle rule is Disabled, so objects stay in S3 Standard until someone "
            "deletes them. Enable a rule that expires old objects and versions, and moves data "
            "read rarely to a cheaper class, or to INTELLIGENT_TIERING when access is unknown. "
            "In CDK: lifecycleRules.",
        )]
    if tiering:
        return []
    moves = any(
        rule.get("Transitions") or rule.get("NoncurrentVersionTransitions")
        or rule.get("Transition") or rule.get("NoncurrentVersionTransition")
        for rule in enabled
    )
    if moves:
        return []
    return [make(
        "CF-S3-007", "S3 bucket never moves objects to a cheaper storage class",
        (
            "The lifecycle rules only expire objects; nothing moves to a cheaper class. For data "
            "with unknown or changing access, add a transition to INTELLIGENT_TIERING (or an "
            "IntelligentTieringConfiguration); for data read rarely, to Standard-IA or Glacier "
            "Instant Retrieval. Intelligent-Tiering does not pay off for objects under 128 KB. "
            "In CDK: transitions with storageClass: s3.StorageClass.INTELLIGENT_TIERING."
        ),
    )]


def _gp2_block_devices(res: Resource, template_path: Path) -> Finding | None:
    """CF-EBS-002 on a launch template: block devices set to gp2. An unset type comes from
    the AMI's mapping, so only an explicit gp2 is reported."""
    data = res.properties.get("LaunchTemplateData")
    mappings = res.properties.get("BlockDeviceMappings")  # Terraform keeps them apart
    if mappings is None and isinstance(data, dict):
        mappings = data.get("BlockDeviceMappings")
    devices = []
    for i, item in enumerate(mappings if isinstance(mappings, list) else []):
        ebs = item.get("Ebs") if isinstance(item, dict) else None
        if isinstance(ebs, dict) and ebs.get("VolumeType") == "gp2":
            name = item.get("DeviceName")
            devices.append(name if type(name) is str else f"device {i + 1}")
    if not devices:
        return None
    return Finding(
        id="CF-EBS-002",
        title="Launch template block device uses gp2 instead of gp3",
        severity="Low",
        category="Cost Optimization",
        file=res.file or str(template_path),
        line=res.line,
        evidence=f"{res.name} ({res.source_type})",
        recommendation=(
            f"VolumeType is gp2 on {', '.join(devices)}. gp3 costs about 20% less per GB and "
            "includes 3,000 IOPS and 125 MB/s at any size. Set VolumeType to gp3 on each device "
            "(Iops over 1,000 GiB to keep the gp2 baseline). Every instance the template "
            "launches gets these volumes. In CDK: volume: ec2.BlockDeviceVolume.ebs(size, "
            "{ volumeType: ec2.EbsDeviceVolumeType.GP3 })."
        ),
    )


def _waf_finding(res: Resource, template_path: Path) -> Finding | None:
    """CF-WAF-001 for an internet-facing ALB or a REST API stage (callers check coverage)."""
    props = res.properties
    if res.type == "lb":
        lb_type, scheme = props.get("Type", "application"), props.get("Scheme", "internet-facing")
        if lb_type != "application" or scheme != "internet-facing":
            return None  # NLB/GWLB cannot have WAF; internal ALBs are out of scope
        what = "Application Load Balancer"
    else:
        what = "API Gateway REST API stage"
    return Finding(
        id="CF-WAF-001",
        title=f"{what} has no WAF web ACL in this template",
        severity="Low",
        category="Security",
        file=res.file or str(template_path),
        line=res.line,
        evidence=f"{res.name} ({res.source_type})",
        recommendation=(
            "No AWS::WAFv2::WebACLAssociation in this template points at it. If a web ACL is "
            "not attached elsewhere, associate one to filter common attacks (Security Hub "
            "ELB.16, APIGateway.4). In CDK: new wafv2.CfnWebACLAssociation."
        ),
    )


def _cdk_generated_subnet(props: dict) -> bool:
    """A public subnet that CDK ec2.Vpc creates: it maps public IPs by design."""
    tags = props.get("Tags")
    return isinstance(tags, list) and any(
        isinstance(t, dict) and t.get("Key") == "aws-cdk:subnet-type" and t.get("Value") == "Public"
        for t in tags
    )


def _public_ip_interfaces(interfaces: Any) -> list[str]:
    """Device indexes of network interfaces with AssociatePublicIpAddress true."""
    out: list[str] = []
    for i, item in enumerate(interfaces if isinstance(interfaces, list) else []):
        if isinstance(item, dict) and not _is_intrinsic(item) and _flag(item.get("AssociatePublicIpAddress")):
            index = item.get("DeviceIndex")
            out.append(str(index) if type(index) in (str, int) else str(i))
    return out


def _public_ip_findings(res: Resource, template_path: Path) -> List[Finding]:
    """CF-EC2-002 (subnet maps public IPs) and CF-EC2-003 (instance asks for one)."""
    props = res.properties
    out: List[Finding] = []

    def add(fid: str, title: str, detail: str) -> None:
        out.append(Finding(
            id=fid, title=title, severity="Medium", category="Security",
            file=res.file or str(template_path), line=res.line,
            evidence=f"{res.name} ({res.source_type})",
            recommendation=(
                f"{detail} Keep instances in private subnets and put a load balancer, NAT "
                "gateway or VPC endpoints in front of them (Security Hub EC2.15, EC2.9)."
            ),
        ))

    if res.type == "subnet":
        if _flag(props.get("MapPublicIpOnLaunch")) and not _cdk_generated_subnet(props):
            add("CF-EC2-002", "Subnet assigns public IPs automatically",
                "MapPublicIpOnLaunch is true, so every instance launched here gets a public IP. "
                "Set it to false unless the subnet only holds load balancers or NAT gateways.")
    elif res.type in ("instance", "launch_template"):
        interfaces = props.get("NetworkInterfaces")  # instance; Terraform launch templates too
        data = props.get("LaunchTemplateData")
        if interfaces is None and isinstance(data, dict):
            interfaces = data.get("NetworkInterfaces")
        devices = _public_ip_interfaces(interfaces)
        if devices:
            add("CF-EC2-003", "EC2 instance requests a public IP address",
                f"AssociatePublicIpAddress is true on network interface {', '.join(devices)}. "
                "Set it to false.")
    return out


# Stateful types whose data goes with the stack unless a policy keeps it (CF-DEL-001).
_STATEFUL_TYPES = frozenset({
    "db_instance", "rds_cluster", "dynamodb_table", "s3_bucket", "efs_file_system",
    "cloudwatch_log_group",
})
# Of those, the types CloudFormation can snapshot.
_SNAPSHOT_TYPES = frozenset({"db_instance", "rds_cluster"})


def _keeps_data(res: Resource, key: str) -> bool | None:
    """Whether DeletionPolicy / UpdateReplacePolicy keeps the data; None when not literal.

    No DeletionPolicy means Delete, except RDS clusters and standalone RDS instances,
    which CloudFormation snapshots by default. No UpdateReplacePolicy always means Delete.
    Snapshot on a type that cannot be snapshotted also means Delete. RetainExceptOnCreate
    is a DeletionPolicy value only.
    """
    value = res.policies.get(key)
    if value is None:
        is_rds = res.source_type.startswith("AWS::RDS::") and res.type in _SNAPSHOT_TYPES
        return key == "DeletionPolicy" and is_rds
    if type(value) is not str:
        return None  # Fn::If, or a Terraform expression
    if value == "Retain" or (value == "RetainExceptOnCreate" and key == "DeletionPolicy"):
        return True
    return value == "Snapshot" and res.type in _SNAPSHOT_TYPES


def _deletion_finding(res: Resource, template_path: Path) -> Finding | None:
    """CF-DEL-001: a stateful resource whose data is lost when the stack deletes or replaces it."""
    if res.type == "db_instance" and (
        res.properties.get("DBClusterIdentifier") or "DBClusterIdentifier" in res.unresolved
    ):
        return None  # an Aurora member (or maybe one): the cluster holds the data
    terraform = not res.source_type.startswith("AWS::")
    if terraform:
        keep = _keeps_data(res, "DeletionPolicy")
        if keep is None or keep:
            return None
        detail = (
            "lifecycle.prevent_destroy is not true, so terraform destroy, or a change that "
            "forces replacement, deletes it and its data. Add lifecycle { prevent_destroy = true }."
        )
    else:
        on_delete = _keeps_data(res, "DeletionPolicy")
        on_replace = _keeps_data(res, "UpdateReplacePolicy")
        # Only a policy known to delete is reported: one set with Fn::If is not judged.
        missing = [
            k for k, kept in (("DeletionPolicy", on_delete), ("UpdateReplacePolicy", on_replace))
            if kept is False
        ]
        if not missing:
            return None
        keep_value = "Snapshot or Retain" if res.type in _SNAPSHOT_TYPES else "Retain"
        when = {
            "DeletionPolicy": "the stack is deleted or the resource is removed from the template",
            "UpdateReplacePolicy": "an update replaces it",
        }
        detail = (
            f"{' and '.join(missing)} {'does' if len(missing) == 1 else 'do'} not keep the data, "
            f"so CloudFormation deletes it when {' or when '.join(when[k] for k in missing)}. "
            f"Set {' and '.join(missing)} to {keep_value}."
        )
    return Finding(
        id="CF-DEL-001",
        title="Stateful resource is deleted with the stack",
        severity="Medium",
        category="Reliability",
        file=res.file or str(template_path),
        line=res.line,
        evidence=f"{res.name} ({res.source_type})",
        recommendation=(
            f"{detail} Stacks for short-lived dev environments can exclude CF-DEL-001. "
            "In CDK: removalPolicy: RemovalPolicy.RETAIN (or SNAPSHOT for RDS), not DESTROY."
        ),
    )


def _ecr_findings(res: Resource, template_path: Path) -> List[Finding]:
    """CF-ECR-001 (scan on push), CF-ECR-002 (mutable tags), CF-ECR-003 (no lifecycle policy)."""
    props = res.properties
    out: List[Finding] = []

    def add(fid: str, title: str, recommendation: str) -> None:
        out.append(Finding(
            id=fid, title=title, severity="Low", category="Security",
            file=res.file or str(template_path), line=res.line,
            evidence=f"{res.name} ({res.source_type})", recommendation=recommendation,
        ))

    scanning = props.get("ImageScanningConfiguration")
    if scanning is None:
        scan: bool | None = False
    elif isinstance(scanning, dict) and not _is_intrinsic(scanning):
        scan = _flag(scanning.get("ScanOnPush"))
    else:
        scan = None
    if scan is False:
        add("CF-ECR-001", "ECR repository does not scan images on push",
            "Set ImageScanningConfiguration.ScanOnPush to true. If the registry uses enhanced "
            "scanning (Amazon Inspector), that setting replaces this one and this finding can be "
            "excluded. In CDK: imageScanOnPush: true.")
    mutability = props.get("ImageTagMutability", "MUTABLE")
    if mutability in ("MUTABLE", "MUTABLE_WITH_EXCLUSION"):
        add("CF-ECR-002", "ECR image tags are mutable",
            "ImageTagMutability is MUTABLE, so a push can overwrite a tag that a deployment "
            "points at. Set it to IMMUTABLE. In CDK: imageTagMutability: ecr.TagMutability.IMMUTABLE.")
    if not props.get("LifecyclePolicy"):
        add("CF-ECR-003", "ECR repository has no lifecycle policy",
            "Old and untagged images pile up and keep known vulnerabilities around. Add a "
            "LifecyclePolicy that expires them. In CDK: repository.addLifecycleRule().")
    return out


def _is_root_user(user: str) -> bool:
    """root or UID 0, with or without a group (root:root, 0:0)."""
    return user.split(":", 1)[0].strip() in ("root", "0")


def _ecs_findings(res: Resource, template_path: Path) -> List[Finding]:
    """CF-ECS-001 (privileged), CF-ECS-002 (writable root filesystem), CF-ECS-003 (root user).

    One finding per check, naming the containers. A container whose value is not literal
    (an intrinsic or a Terraform expression) is not judged for that check.
    """
    containers = res.properties.get("ContainerDefinitions")
    if not isinstance(containers, list):
        return []
    # Windows containers support neither User nor ReadonlyRootFilesystem. A family the scan
    # cannot read may be Windows, so those two checks are skipped then too.
    platform = res.properties.get("RuntimePlatform")
    if platform is None:
        family: Any = None
    elif isinstance(platform, dict) and not _is_intrinsic(platform):
        family = platform.get("OperatingSystemFamily")
    else:
        family = {"unknown": platform}
    windows = family is not None and (type(family) is not str or family.upper().startswith("WINDOWS"))
    privileged: list[str] = []
    writable: list[str] = []
    root: list[str] = []
    no_user: list[str] = []
    for i, c in enumerate(containers):
        if not isinstance(c, dict) or _is_intrinsic(c):
            continue
        name = c.get("Name")
        label = name if type(name) is str else f"#{i + 1}"
        if _flag(c.get("Privileged")) is True:
            privileged.append(label)
        if windows:
            continue
        if _flag(c.get("ReadonlyRootFilesystem")) is False:
            writable.append(label)
        user = c.get("User")
        if user is None:
            no_user.append(label)
        elif (type(user) is str and _is_root_user(user)) or (type(user) is int and user == 0):
            root.append(label)
    out: List[Finding] = []

    def add(fid: str, severity: Severity, title: str, recommendation: str) -> None:
        out.append(Finding(
            id=fid, title=title, severity=severity, category="Security",
            file=res.file or str(template_path), line=res.line,
            evidence=f"{res.name} ({res.source_type})", recommendation=recommendation,
        ))

    if privileged:
        add("CF-ECS-001", "High", "ECS container runs in privileged mode",
            f"Privileged is true on {', '.join(privileged)}: the container gets root access to "
            "the host. Remove Privileged and grant only the Linux capabilities it needs "
            "(Security Hub ECS.4). In CDK: privileged: false.")
    if writable:
        add("CF-ECS-002", "Low", "ECS container root filesystem is writable",
            f"ReadonlyRootFilesystem is not true on {', '.join(writable)}. Set it to true and "
            "mount a volume for paths the app writes to (Security Hub ECS.5). "
            "In CDK: readonlyRootFilesystem: true.")
    if root:
        add("CF-ECS-003", "Medium", "ECS container runs as root",
            f"User is root or 0 on {', '.join(root)}."
            + (f" User is not set on {', '.join(no_user)}." if no_user else "")
            + " Set User to a non-root UID, such as 1000. In CDK: user: '1000'.")
    elif no_user:
        add("CF-ECS-003", "Low", "ECS container may run as root",
            f"User is not set on {', '.join(no_user)}, so the image decides, and many images "
            "run as root. Set User to a non-root UID, such as 1000. In CDK: user: '1000'.")
    return out


# Security Hub ECS.8 names these. The shared name rules do not: *_ID points at a value.
_ECS_SECRET_NAMES = _AWS_KEY_NAMES | {"ECS_ENGINE_AUTH_DATA"}
# Below this a pin is out of date (Security Hub ECS.10: latest Linux version 1.4.0).
_LATEST_FARGATE_LINUX = (1, 4, 0)
# The only Windows platform version. A service does not say which OS it runs, so not judged.
_FARGATE_WINDOWS_VERSION = (1, 0, 0)
# Task CPU units -> memory in MiB that Fargate offers with it.
_FARGATE_SIZES: dict[int, tuple[int, ...]] = {
    256: (512, 1024, 2048),
    512: tuple(range(1024, 4097, 1024)),
    1024: tuple(range(2048, 8193, 1024)),
    2048: tuple(range(4096, 16385, 1024)),
    4096: tuple(range(8192, 30721, 1024)),
    8192: tuple(range(16384, 61441, 4096)),
    16384: tuple(range(32768, 122881, 8192)),
}


def _literal_units(value: Any) -> int | None:
    """A Cpu or Memory value as a number. "1 vCPU", "2 GB" and an expression are not read."""
    if type(value) is int:
        return value
    return int(value) if type(value) is str and value.strip().isdigit() else None


def _fargate_size_note(cpu: int, memory: int) -> str | None:
    """None for a size Fargate offers, else what to use instead."""
    if memory in _FARGATE_SIZES.get(cpu, ()):
        return None
    for size_cpu, memories in _FARGATE_SIZES.items():
        fits = [m for m in memories if size_cpu >= cpu and m >= memory]
        if fits:
            return f"The smallest pair that fits is Cpu {size_cpu} with Memory {fits[0]}."
    return "It is above the largest pair, Cpu 16384 with Memory 122880."


def _uses_fargate(service: Resource) -> bool:
    """True when a service states Fargate by LaunchType or a literal capacity provider."""
    launch = service.properties.get("LaunchType")
    if type(launch) is str and launch.upper() == "FARGATE":
        return True
    strategy = service.properties.get("CapacityProviderStrategy")
    return isinstance(strategy, list) and any(
        isinstance(s, dict) and type(s.get("CapacityProvider")) is str
        and s["CapacityProvider"].upper() in ("FARGATE", "FARGATE_SPOT")
        for s in strategy
    )


def _old_fargate_version(version: Any) -> bool:
    if type(version) is not str:
        return False
    match = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)", version.strip())
    if not match:
        return False  # LATEST, or a form this check does not read
    parts = (int(match[1]), int(match[2]), int(match[3]))
    return parts < _LATEST_FARGATE_LINUX and parts != _FARGATE_WINDOWS_VERSION


def _insights_off(cluster: Resource) -> bool:
    """True when Container Insights is unset or disabled. A value the scan cannot read is not judged."""
    if "ClusterSettings" in cluster.unresolved:
        return False
    settings = cluster.properties.get("ClusterSettings")
    if settings is None:
        return True
    if not isinstance(settings, list):
        return False
    value = None
    for item in settings:
        if not isinstance(item, dict) or _is_intrinsic(item) or type(item.get("Name")) is not str:
            return False  # may be the setting, such as an Fn::If entry
        if item["Name"] == "containerInsights":
            value = item.get("Value")
    if value is None:
        return True
    return type(value) is str and value.lower() == "disabled"


def _container_label(container: dict, index: int) -> str:
    name = container.get("Name")
    return name if type(name) is str else f"#{index + 1}"


def _literal_containers(task: Resource) -> list[tuple[str, dict]]:
    """(label, container) for each container the scan can read. A container that is an
    intrinsic is left out; ContainerDefinitions it cannot read gives none."""
    containers = task.properties.get("ContainerDefinitions")
    if not isinstance(containers, list):
        return []
    return [
        (_container_label(c, i), c)
        for i, c in enumerate(containers)
        if isinstance(c, dict) and not _is_intrinsic(c)
    ]


def _container_secret_names(container: dict) -> list[str]:
    """Names of environment variables that hold a literal secret. Never the values: they go in reports."""
    environment = container.get("Environment")
    names: list[str] = []
    for item in environment if isinstance(environment, list) else []:
        if not isinstance(item, dict) or type(item.get("Name")) is not str:
            continue
        name = item["Name"]
        if (name in _ECS_SECRET_NAMES or is_secret_name(name)) and is_literal_secret(item.get("Value")):
            names.append(name)
    return names


def _no_log_driver(container: dict) -> bool:
    config = container.get("LogConfiguration")
    if config is None:
        return True
    return isinstance(config, dict) and not _is_intrinsic(config) and config.get("LogDriver") is None


def _asg_link_names(link: Resource, group: Resource) -> bool:
    """True when a scaling policy, schedule or attachment names this group: by Ref or Terraform
    address, or by the group's literal name."""
    if _points_at(link, "AutoScalingGroupName", group):
        return True
    name = group.properties.get("AutoScalingGroupName")
    return type(name) is str and link.properties.get("AutoScalingGroupName") == name


def _asg_behind_load_balancer(group: Resource, attachments: List[Resource]) -> bool:
    """True when the group is known to have a load balancer. A list from a parameter or a variable
    may be empty, and so may an entry under Fn::If. An attachment the scan cannot tie to this group
    says nothing about it."""
    for key in ("TargetGroupARNs", "LoadBalancerNames"):
        value = group.properties.get(key)
        if isinstance(value, list) and any(not (isinstance(v, dict) and "Fn::If" in v) for v in value):
            return True
    return any(_asg_link_names(a, group) for a in attachments)


def _one_subnet(item: Any, subnets: List[Resource]) -> bool:
    """True for a VPCZoneIdentifier entry known to hold one subnet: a literal with no comma, an
    attribute or list element, or a subnet in this template. A parameter or variable may hold a
    comma-separated list, and so may an import, a join or a function call."""
    if isinstance(item, dict):
        if len(item) != 1:
            return False
        return ("Fn::GetAtt" in item or "Fn::Select" in item
                or any(s.name == item.get("Ref") for s in subnets))
    if type(item) is str:
        return "," not in item
    return (isinstance(item, str) and not any(mark in item for mark in ("(", "*", " for "))
            and "aws_subnet." in item)


def _asg_in_one_az(group: Resource, subnets: List[Resource]) -> bool:
    """True when the group's AZ count is known to be one: one literal Availability Zone, one subnet,
    or several subnets from this template that are all in one AZ (as CF-LAM-008 reads them)."""
    azs = group.properties.get("AvailabilityZones")
    if isinstance(azs, list) and len(azs) == 1 and type(azs[0]) is str:
        return True
    ids = group.properties.get("VPCZoneIdentifier")
    if not isinstance(ids, list) or not ids:
        return False
    return _one_subnet(ids[0], subnets) if len(ids) == 1 else _subnets_in_one_az(ids, subnets)


def _asg_uses_launch_configuration(group: Resource, configurations: List[Resource]) -> bool:
    """True for a literal name or a launch configuration in this template. A parameter or a variable
    may be empty, with the launch template set instead, and Fn::If may choose either."""
    value = group.properties.get("LaunchConfigurationName")
    if type(value) is str:
        return bool(value.strip())
    if value is None or (isinstance(value, dict) and "Fn::If" in value):
        return False
    text = value if isinstance(value, str) else json.dumps(value, default=str)
    return any(_references(text, c.name) for c in configurations)


def _asg_size(group: Resource, key: str) -> int | None:
    """MinSize or MaxSize, or None when the scan cannot read it. CloudFormation writes a string."""
    value = None if key in group.unresolved else group.properties.get(key)
    if type(value) is int or type(value) is str:
        try:
            return int(value)
        except ValueError:
            return None
    return None


_ASG_SCALERS = ("autoscaling_policy", "autoscaling_schedule")


def _athena_config(group: Resource) -> dict | None:
    """The workgroup's configuration, {} when unset, None when the scan cannot read it. The older
    WorkGroupConfigurationUpdates changes a workgroup on update, so it cannot be read as the whole
    configuration."""
    if "WorkGroupConfiguration" in group.unresolved or "WorkGroupConfigurationUpdates" in group.properties:
        return None
    config = group.properties.get("WorkGroupConfiguration", {})
    return config if isinstance(config, dict) and not _unread(config) else None


def _athena_results_unencrypted(config: dict) -> bool:
    """True when the configuration is known to set no encryption for query results. Athena-managed
    results are encrypted without this setting, and a Spark engine does not use it."""
    managed = config.get("ManagedQueryResultsConfiguration")
    if managed is not None and (not isinstance(managed, dict) or _unread(managed)
                                or _flag(managed.get("Enabled")) is not False):
        return False
    engine = config.get("EngineVersion")
    if engine is not None:
        if not isinstance(engine, dict) or _unread(engine):
            return False
        selected = engine.get("SelectedEngineVersion")
        if selected is not None and (type(selected) is not str or "spark" in selected.lower()):
            return False
    result = config.get("ResultConfiguration")
    if result is None:
        return True
    if not isinstance(result, dict) or _unread(result):
        return False
    encryption = result.get("EncryptionConfiguration")
    if encryption is None:
        return True
    return isinstance(encryption, dict) and not _unread(encryption) and encryption.get("EncryptionOption") is None


def _glue_arguments(job: Resource) -> list[dict] | None:
    """The job's argument maps, or None when one cannot be read: a parameter or a variable may hold
    any argument."""
    maps = []
    for key in ("DefaultArguments", "NonOverridableArguments"):
        value = job.properties.get(key)
        if key in job.unresolved or (value is not None and not isinstance(value, dict)):
            return None
        if value is not None:
            if any(isinstance(k, str) and (k == "Ref" or k.startswith("Fn::")) for k in value):
                return None
            maps.append(value)
    return maps


def _glue_mode_off(block: Any, key: str) -> bool:
    """True when one encryption block is known to be off. No block or no mode encrypts nothing."""
    if block is None:
        return True
    if not isinstance(block, dict) or _unread(block):
        return False
    mode = block.get(key)
    return mode is None or (type(mode) is str and mode.upper() == "DISABLED")


def _glue_encryption_gaps(config: Resource) -> list[str]:
    """What a security configuration is known not to encrypt."""
    encryption = config.properties.get("EncryptionConfiguration", {})
    if "EncryptionConfiguration" in config.unresolved or not isinstance(encryption, dict) or _unread(encryption):
        return []
    gaps = []
    s3 = encryption.get("S3Encryptions")
    entries = s3 if isinstance(s3, list) else [s3]
    if all(_glue_mode_off(entry, "S3EncryptionMode") for entry in entries):
        gaps.append("S3 data")
    if _glue_mode_off(encryption.get("CloudWatchEncryption"), "CloudWatchEncryptionMode"):
        gaps.append("CloudWatch logs")
    if _glue_mode_off(encryption.get("JobBookmarksEncryption"), "JobBookmarksEncryptionMode"):
        gaps.append("job bookmarks")
    return gaps


def _firehose_direct_put(stream: Resource) -> bool:
    """True when the stream is known to take direct puts. A stream with a source takes its encryption
    from that source."""
    if "DeliveryStreamType" in stream.unresolved:
        return False
    return (stream.properties.get("DeliveryStreamType", "DirectPut") == "DirectPut"
            and not any(key.endswith("SourceConfiguration") for key in stream.properties))


def _s3_ownership(bucket: Resource) -> str | None:
    """The bucket's literal ObjectOwnership, "" when unset, or None when the scan cannot read it."""
    if "OwnershipControls" in bucket.unresolved:
        return None
    controls = bucket.properties.get("OwnershipControls")
    if controls is None:
        return ""
    rules = controls.get("Rules") if isinstance(controls, dict) and not _is_intrinsic(controls) else None
    if not isinstance(rules, list) or len(rules) != 1 or not isinstance(rules[0], dict):
        return None
    ownership = rules[0].get("ObjectOwnership")
    return ownership if type(ownership) is str else None


def _s3_public_acls_apply(bucket: Resource) -> bool:
    """True when the bucket's Block Public Access settings are known not to stop a public ACL:
    BlockPublicAcls rejects one and IgnorePublicAcls makes S3 ignore it."""
    if "PublicAccessBlockConfiguration" in bucket.unresolved:
        return False
    block = bucket.properties.get("PublicAccessBlockConfiguration")
    if block is None:
        return True
    if not isinstance(block, dict) or _is_intrinsic(block):
        return False
    return all(_flag(block.get(key)) is False for key in ("BlockPublicAcls", "IgnorePublicAcls"))


def _s3_acls_in_use(acl: Any, ownership: str | None) -> bool:
    """S3.12. An unset ownership is not ACL use: new buckets default to BucketOwnerEnforced, so
    it needs an explicit ACL as well. LogDeliveryWrite only grants the S3 log delivery group,
    not user access, so it passes that control. An ACL the scan cannot read may be that one."""
    if (acl is not None and type(acl) is not str) or acl == "LogDeliveryWrite":
        return False
    if ownership in ("ObjectWriter", "BucketOwnerPreferred"):
        return True
    return ownership == "" and acl not in (None, "Private")


def _names_bucket(value: Any, bucket: Resource) -> bool:
    """True when a value names this bucket, by reference or by its literal name, ARN or domain."""
    if _value_mentions(value, bucket.name):
        return True
    literal = bucket.properties.get("BucketName")
    return (type(literal) is str and type(value) is str
            and (value == literal or value.endswith(f":::{literal}") or value.startswith(f"{literal}.s3")))


def _cloudfront_log_buckets(resources: List[Resource]) -> list[Any]:
    """The buckets CloudFront standard logs go to, as written. Those logs need ACLs on the bucket."""
    out = []
    for dist in (r for r in resources if r.type == "cloudfront_distribution"):
        config = dist.properties.get("DistributionConfig")
        logging = config.get("Logging") if isinstance(config, dict) else None
        if isinstance(logging, dict) and logging.get("Bucket") is not None:
            out.append(logging["Bucket"])
    return out


def _s3_replication_rules(bucket: Resource) -> list[dict]:
    """The replication rules the scan can read. A rule from Fn::If is left out."""
    config = bucket.properties.get("ReplicationConfiguration")
    if "ReplicationConfiguration" in bucket.unresolved or not isinstance(config, dict):
        return []
    rules = config.get("Rules")
    if _is_intrinsic(config) or not isinstance(rules, list):
        return []
    return [rule for rule in rules if isinstance(rule, dict) and not _is_intrinsic(rule)]


def _s3_rule_destination(rule: dict) -> dict | None:
    destination = rule.get("Destination")
    return destination if isinstance(destination, dict) and not _is_intrinsic(destination) else None


def _s3_replication_gaps(bucket: Resource) -> list[str]:
    """Metrics and ReplicationTime settings that are unset or not Enabled on an enabled rule whose
    destination can be read. A status the scan cannot read is not judged."""
    gaps: set[str] = set()
    for rule in _s3_replication_rules(bucket):
        destination = _s3_rule_destination(rule)
        if destination is None or rule.get("Status") != "Enabled":
            continue
        for key in ("Metrics", "ReplicationTime"):
            setting = destination.get(key)
            if setting is None:
                gaps.add(key)
            elif isinstance(setting, dict) and not _is_intrinsic(setting):
                status = setting.get("Status")
                if type(status) is str and status != "Enabled":
                    gaps.add(key)
    return sorted(gaps)


# The word critical, not noncritical, "non-critical" or "not critical".
_CRITICAL_WORD = re.compile(r"(?<![a-z0-9])(?<!non[-_ ])(?<!not[-_ ])critical(?![a-z0-9])")
# A log bucket or a replica, by its name. These have little reason to replicate.
_LOG_OR_REPLICA_WORD = re.compile(r"(?<![a-z0-9])(?:log|logs|logging|replica|replicas)(?![a-z0-9])")
# Tags holding a sentence, which can mention the word without saying the bucket is critical.
_FREE_TEXT_TAGS = frozenset({"description", "desc", "notes", "note", "comment", "comments", "summary", "purpose"})


def _name_words(text: str) -> str:
    """Lower case, with camelCase split: CriticalDataBucket -> critical data bucket."""
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", text).lower()


def _bucket_names(bucket: Resource) -> list[str]:
    """The logical id or Terraform label, and the literal bucket name if there is one."""
    literal = bucket.properties.get("BucketName")
    return [_name_words(n) for n in (bucket.name.rsplit(".", 1)[-1], literal) if type(n) is str]


def _s3_marked_critical(bucket: Resource) -> bool:
    """True when a literal name or tag says critical."""
    return _s3_marked(bucket, _CRITICAL_WORD)


def _s3_marked(bucket: Resource, word: re.Pattern[str]) -> bool:
    """True when a literal name or tag holds the word. A tag key with it needs a true value."""
    if any(word.search(name) for name in _bucket_names(bucket)):
        return True
    for key, value in (tag_policy.effective_tags(bucket) or {}).items():
        if type(value) is not str or key.lower() in _FREE_TEXT_TAGS:
            continue
        if word.search(_name_words(value)):
            return True
        if word.search(_name_words(key)) and value.lower() in ("true", "yes", "1"):
            return True
    return False


def _s3_receives_logs(bucket: Resource, buckets: List[Resource], resources: List[Resource],
                      cloudfront_logs: list[Any]) -> bool:
    """True when the template shows this bucket receiving logs."""
    if bucket.properties.get("AccessControl") == "LogDeliveryWrite":
        return True
    for other in buckets:
        logging = other.properties.get("LoggingConfiguration")
        if (other is not bucket and isinstance(logging, dict)
                and _names_bucket(logging.get("DestinationBucketName"), bucket)):
            return True
    return (any(_names_bucket(value, bucket) for value in cloudfront_logs)
            or any(_refers_to(trail, bucket) for trail in resources if trail.type == "cloudtrail"))


def _s3_needs_replication(bucket: Resource, buckets: List[Resource], resources: List[Resource],
                          cloudfront_logs: list[Any], prod: bool) -> bool:
    """A bucket marked critical or in a prod stack, with no replication, that is not itself a
    replication destination or a log bucket."""
    if "ReplicationConfiguration" in bucket.unresolved or bucket.properties.get("ReplicationConfiguration"):
        return False
    critical = _s3_marked_critical(bucket)
    if not critical and not prod:
        return False
    if _s3_receives_logs(bucket, buckets, resources, cloudfront_logs):
        return False
    for other in buckets:
        for rule in _s3_replication_rules(other):
            destination = _s3_rule_destination(rule)
            if destination is not None and _names_bucket(destination.get("Bucket"), bucket):
                return False
    # A bucket named for logs or as a replica may get them from outside this template.
    return critical or not any(_LOG_OR_REPLICA_WORD.search(name) for name in _bucket_names(bucket))


def _s3_bucket_key_off(bucket: Resource) -> bool:
    """True when a default encryption rule uses SSE-KMS with no S3 Bucket Key. DSSE-KMS does not
    support Bucket Keys, so aws:kms:dsse is not reported."""
    encryption = bucket.properties.get("BucketEncryption")
    if "BucketEncryption" in bucket.unresolved or not isinstance(encryption, dict):
        return False
    rules = encryption.get("ServerSideEncryptionConfiguration")
    if not isinstance(rules, list):
        return False
    for rule in rules:
        default = rule.get("ServerSideEncryptionByDefault") if isinstance(rule, dict) else None
        if (isinstance(default, dict) and default.get("SSEAlgorithm") == "aws:kms"
                and _flag(rule.get("BucketKeyEnabled")) is False):
            return True
    return False


def _s3_settings_findings(resources: List[Resource], template_path: Path) -> List[Finding]:
    """S3 ACLs (CF-S3-008, CF-S3-009), replication (CF-S3-010, CF-S3-011) and Bucket Keys
    (CF-S3-012). A value the scan cannot read is not judged."""
    usable = [r for r in resources if not r.malformed]
    buckets = [r for r in usable if r.type == "s3_bucket"]
    out: List[Finding] = []

    def add(res: Resource, check_id: str, title: str, severity: Severity, category: str,
            recommendation: str) -> None:
        out.append(Finding(
            id=check_id, title=title, severity=severity, category=category,
            file=res.file or str(template_path), line=res.line,
            evidence=f"{res.name} ({res.source_type})", recommendation=recommendation,
        ))

    prod = bool(buckets) and environments.resolve(template_path, resources) == "prod"
    cloudfront_logs = _cloudfront_log_buckets(usable)
    for bucket in buckets:
        acl = bucket.properties.get("AccessControl")
        ownership = _s3_ownership(bucket)
        # A CloudFront log target needs ACLs. A log target the scan cannot tie to a bucket may be this one.
        takes_cloudfront_logs = any(
            _names_bucket(value, bucket)
            or (type(value) is not str and not any(_names_bucket(value, b) for b in buckets))
            for value in cloudfront_logs
        )
        if (acl in ("PublicRead", "PublicReadWrite") and ownership not in (None, "BucketOwnerEnforced")
                and _s3_public_acls_apply(bucket)):
            add(bucket, "CF-S3-009", "S3 bucket has a public ACL", "High", "Security",
                f"AccessControl is {acl}, and Block Public Access on this bucket does not stop it, so anyone can "
                "read the bucket (Security Hub S3.2), or write to it with PublicReadWrite (Security Hub S3.3). "
                "Remove the ACL and turn on Block Public Access. To serve files publicly, use CloudFront with "
                "origin access control. In CDK: remove accessControl and set "
                "blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL.")
        elif ("AccessControl" not in bucket.unresolved and not takes_cloudfront_logs
              and _s3_acls_in_use(acl, ownership)):
            add(bucket, "CF-S3-008", "S3 bucket uses ACLs to manage access", "Medium", "Security",
                "This bucket has ACLs turned on or sets an ACL, and ACLs are a legacy way to grant access "
                "(Security Hub S3.12). Set OwnershipControls to BucketOwnerEnforced, remove AccessControl, and "
                "grant access with a bucket policy or IAM. Check first that no client still writes objects with "
                "an ACL. In CDK: objectOwnership: s3.ObjectOwnership.BUCKET_OWNER_ENFORCED.")

        if _s3_needs_replication(bucket, buckets, usable, cloudfront_logs, prod):
            add(bucket, "CF-S3-010", "Critical or production S3 bucket has no replication", "Low", "Reliability",
                "This bucket is marked critical or is in a prod stack, and has no ReplicationConfiguration, so "
                "its only copy is in one Region (Security Hub S3.7). If the data must survive a Regional failure, "
                "turn on versioning and replicate to a bucket in another Region. In CDK: replicationRules.")
        gaps = _s3_replication_gaps(bucket)
        if gaps:
            add(bucket, "CF-S3-011", "S3 replication rule has no metrics or replication time control", "Low",
                "Operational Excellence",
                f"{' and '.join(gaps)} not enabled in Destination of a replication rule, so replication lag and "
                "failures are hard to see. Set Metrics and ReplicationTime to Enabled, with a 15 minute threshold. "
                "S3 Replication Time Control has an extra charge per GB. "
                "In CDK: metrics and replicationTimeControl on the replication rule.")
        if _s3_bucket_key_off(bucket):
            add(bucket, "CF-S3-012", "S3 bucket uses SSE-KMS without an S3 Bucket Key", "Low", "Cost Optimization",
                "Without a Bucket Key, S3 calls KMS for each object, which adds request cost. Set "
                "BucketKeyEnabled to true on the encryption rule. Check first that no KMS key policy or audit "
                "relies on the object ARN in the encryption context: with a Bucket Key it is the bucket ARN. "
                "In CDK: bucketKeyEnabled: true.")
    return out


def _analytics_findings(resources: List[Resource], template_path: Path) -> List[Finding]:
    """Athena (CF-ATH-001/002), Glue (CF-GLUE-001..003) and Firehose (CF-FH-001). A value the scan
    cannot read is not judged."""
    usable = [r for r in resources if not r.malformed]
    out: List[Finding] = []

    def add(res: Resource, check_id: str, title: str, severity: Severity, category: str,
            recommendation: str) -> None:
        out.append(Finding(
            id=check_id, title=title, severity=severity, category=category,
            file=res.file or str(template_path), line=res.line,
            evidence=f"{res.name} ({res.source_type})", recommendation=recommendation,
        ))

    for group in (r for r in usable if r.type == "athena_workgroup"):
        config = _athena_config(group)
        if config is None:
            continue
        if _athena_results_unencrypted(config):
            add(group, "CF-ATH-001", "Athena workgroup does not encrypt query results", "Medium", "Security",
                "Query results can hold the data the query read. Set ResultConfiguration.EncryptionConfiguration "
                "in WorkGroupConfiguration, with SSE_KMS and a key of your own where you need to control access. "
                "In CDK: workGroupConfiguration.resultConfiguration.encryptionConfiguration.")
        enforce = config.get("EnforceWorkGroupConfiguration")
        if enforce is not None and _flag(enforce) is False:
            add(group, "CF-ATH-002", "Athena workgroup lets clients override its settings", "Low", "Security",
                "EnforceWorkGroupConfiguration is false, so a client can choose its own result location and "
                "encryption. Set it to true so the workgroup's settings apply to every query. "
                "In CDK: workGroupConfiguration.enforceWorkGroupConfiguration.")

    for job in (r for r in usable if r.type == "glue_job"):
        secured = job.properties.get("SecurityConfiguration")
        if "SecurityConfiguration" not in job.unresolved and (secured is None or secured == ""):
            add(job, "CF-GLUE-001", "Glue job or security configuration does not encrypt its data", "Medium",
                "Security",
                "The job has no SecurityConfiguration, so its S3 data, CloudWatch logs and job bookmarks are "
                "not encrypted by Glue. Create an AWS::Glue::SecurityConfiguration and name it on the job. "
                "In CDK: securityConfiguration.")
        command = job.properties.get("Command")
        kind = command.get("Name") if isinstance(command, dict) else None
        arguments = _glue_arguments(job)
        if arguments is None or "Command" in job.unresolved:
            continue
        if kind in ("glueetl", "gluestreaming") and not any("--enable-metrics" in m for m in arguments):
            add(job, "CF-GLUE-002", "Glue job does not publish CloudWatch metrics", "Low",
                "Operational Excellence",
                "Without job metrics a slow or failing run is harder to see. Add --enable-metrics to "
                "DefaultArguments. In CDK: defaultArguments.")
        # Only Spark ETL jobs have bookmarks: streaming jobs use checkpoints.
        if kind == "glueetl" and any(m.get("--job-bookmark-option") == "job-bookmark-disable" for m in arguments):
            add(job, "CF-GLUE-003", "Glue job has job bookmarks turned off", "Low", "Operational Excellence",
                "--job-bookmark-option is job-bookmark-disable, so each run processes all the data again. A "
                "full reload may be intended. If the job loads data incrementally, set it to "
                "job-bookmark-enable. In CDK: defaultArguments.")

    for security in (r for r in usable if r.type == "glue_security_configuration"):
        gaps = _glue_encryption_gaps(security)
        if gaps:
            add(security, "CF-GLUE-001", "Glue job or security configuration does not encrypt its data", "Medium",
                "Security",
                f"Encryption is off for {', '.join(gaps)}. Set S3EncryptionMode, CloudWatchEncryptionMode and "
                "JobBookmarksEncryptionMode to an encrypting mode, with a KMS key. "
                "In CDK: s3Encryption, cloudWatchEncryption and jobBookmarksEncryption.")

    for stream in (r for r in usable if r.type == "firehose_delivery_stream"):
        if (_firehose_direct_put(stream) and "DeliveryStreamEncryptionConfigurationInput" not in stream.unresolved
                and stream.properties.get("DeliveryStreamEncryptionConfigurationInput") is None):
            add(stream, "CF-FH-001", "Firehose delivery stream is not encrypted at rest", "Medium", "Security",
                "This stream takes direct puts and has no server-side encryption. Set "
                "DeliveryStreamEncryptionConfigurationInput (Security Hub DataFirehose.1). "
                "In CDK: encryption on the delivery stream.")
    return out


def _emr_in_public_subnet(cluster: Resource, subnets: List[Resource]) -> bool:
    """True when Ec2SubnetId names one subnet in this template that literally maps public IPs. A
    template shows the subnet, not the node's address. A parameter, a variable, a choice between
    subnets or a subnet outside the template is not judged."""
    instances = cluster.properties.get("Instances")
    value = instances.get("Ec2SubnetId") if isinstance(instances, dict) else None
    if isinstance(value, dict):
        attribute = value.get("Fn::GetAtt")
        name = attribute[0] if isinstance(attribute, list) and attribute[1:] == ["SubnetId"] else value.get("Ref")
        if len(value) != 1:
            return False
        chosen = [s for s in subnets if s.name == name]
    elif isinstance(value, str) and type(value) is not str:
        text = value.strip()
        text = text[2:-1] if text.startswith("${") and text.endswith("}") else text
        chosen = [s for s in subnets if re.fullmatch(rf"{re.escape(s.name)}(?:\[[^\]]*\])?\.id", text)]
    else:
        return False
    return any("MapPublicIpOnLaunch" not in s.unresolved and _flag(s.properties.get("MapPublicIpOnLaunch")) is True
               for s in chosen)


def _emr_encryption(security: Resource) -> dict | None:
    """A security configuration's EncryptionConfiguration, {} when the document has none, or None
    when the document or that part of it cannot be read."""
    if "SecurityConfiguration" in security.unresolved:
        return None
    document = security.properties.get("SecurityConfiguration")
    if type(document) is str:
        try:
            document = json.loads(document)
        except ValueError:
            return None
    if not isinstance(document, dict) or _is_intrinsic(document):
        return None
    encryption = document.get("EncryptionConfiguration", {})
    return encryption if isinstance(encryption, dict) and not _is_intrinsic(encryption) else None


# Engines the DMS guide says can use SSL through SslMode. Not Redshift, where DMS does not support
# it, nor engines with no SslMode, such as S3, DynamoDB and Kinesis.
_DMS_SSL_ENGINES = frozenset({
    "aurora", "aurora-postgresql", "db2", "docdb", "mariadb", "mysql", "oracle", "postgres", "sqlserver",
})


def _dms_ssl_off(endpoint: Resource) -> bool:
    """True when an endpoint on a known SSL engine has SslMode none, or unset, which means none. An
    unset mode is not judged when a secret, a certificate or extra attributes configure the
    connection in a way the template does not show."""
    props = endpoint.properties
    engine = None if "EngineName" in endpoint.unresolved else props.get("EngineName")
    if type(engine) is not str or engine.lower() not in _DMS_SSL_ENGINES or "SslMode" in endpoint.unresolved:
        return False
    mode = props.get("SslMode")
    if mode is not None:
        return type(mode) is str and mode.lower() == "none"
    if any(key in endpoint.unresolved or props.get(key)
           for key in ("SecretsManagerSecretId", "CertificateArn", "ExtraConnectionAttributes")):
        return False
    return not any(
        key.endswith("Settings") and (
            not isinstance(value, dict) or _is_intrinsic(value) or "SecretsManagerSecretId" in value)
        for key, value in props.items())


def _emr_dms_findings(resources: List[Resource], template_path: Path) -> List[Finding]:
    """EMR (CF-EMR-001..003) and DMS (CF-DMS-001..004). A value the scan cannot read is not judged."""
    usable = [r for r in resources if not r.malformed]
    subnets = [r for r in usable if r.type == "subnet"]
    instances = [r for r in usable if r.type == "dms_replication_instance"]
    out: List[Finding] = []

    def add(res: Resource, check_id: str, title: str, severity: Severity, category: str,
            recommendation: str) -> None:
        out.append(Finding(
            id=check_id, title=title, severity=severity, category=category,
            file=res.file or str(template_path), line=res.line,
            evidence=f"{res.name} ({res.source_type})", recommendation=recommendation,
        ))

    for cluster in (r for r in usable if r.type == "emr_cluster"):
        if _emr_in_public_subnet(cluster, subnets):
            add(cluster, "CF-EMR-001", "EMR cluster runs in a subnet that assigns public IPs", "High", "Security",
                "Ec2SubnetId is a subnet with MapPublicIpOnLaunch true, so the primary node gets a public "
                "address. A cluster cannot drop it after launch, so launch a new one in a private subnet "
                "(Security Hub EMR.1). In CDK: instances.ec2SubnetId on emr.CfnCluster.")
        secured = cluster.properties.get("SecurityConfiguration")
        if "SecurityConfiguration" not in cluster.unresolved and (secured is None or secured == ""):
            add(cluster, "CF-EMR-002", "EMR cluster or security configuration does not encrypt data at rest",
                "Medium", "Security",
                "The cluster has no SecurityConfiguration, so encryption at rest is off, and encryption in "
                "transit is off too. Create an AWS::EMR::SecurityConfiguration that enables both, and name it "
                "on the cluster. In CDK: securityConfiguration on emr.CfnCluster.")

    for security in (r for r in usable if r.type == "emr_security_configuration"):
        encryption = _emr_encryption(security)
        if encryption is None:
            continue
        if _flag(encryption.get("EnableAtRestEncryption")) is False:
            add(security, "CF-EMR-002", "EMR cluster or security configuration does not encrypt data at rest",
                "Medium", "Security",
                "EncryptionConfiguration.EnableAtRestEncryption is false or unset. Set it to true, with "
                "AtRestEncryptionConfiguration for S3 and local disks (Security Hub EMR.3). "
                "In CDK: emr.CfnSecurityConfiguration.")
        if _flag(encryption.get("EnableInTransitEncryption")) is False:
            add(security, "CF-EMR-003", "EMR security configuration does not encrypt data in transit", "Medium",
                "Security",
                "EncryptionConfiguration.EnableInTransitEncryption is false or unset. Set it to true, with "
                "InTransitEncryptionConfiguration and a TLS certificate provider (Security Hub EMR.4). "
                "In CDK: emr.CfnSecurityConfiguration.")

    prod = bool(instances) and environments.resolve(template_path, resources) == "prod"
    for instance in instances:
        # CloudFormation defaults PubliclyAccessible to true. The Terraform adapter writes the provider's false.
        if "PubliclyAccessible" not in instance.unresolved \
                and _flag(instance.properties.get("PubliclyAccessible", True)) is True:
            add(instance, "CF-DMS-001", "DMS replication instance is publicly accessible", "High", "Security",
                "PubliclyAccessible is true, or unset in CloudFormation, where it defaults to true, so the "
                "instance has a public address. The setting cannot change after creation: create it again "
                "with PubliclyAccessible: false (Security Hub DMS.1). "
                "In CDK: publiclyAccessible on dms.CfnReplicationInstance.")
        # CloudFormation defaults AutoMinorVersionUpgrade to true. The Terraform adapter writes the provider's false.
        if "AutoMinorVersionUpgrade" not in instance.unresolved \
                and _flag(instance.properties.get("AutoMinorVersionUpgrade", True)) is False:
            add(instance, "CF-DMS-002", "DMS replication instance does not apply minor version upgrades", "Low",
                "Security",
                "AutoMinorVersionUpgrade is off, so the instance misses fixes in minor engine versions. Set it "
                "to true (Security Hub DMS.6). In CDK: autoMinorVersionUpgrade on dms.CfnReplicationInstance.")
        if prod and _is_off(instance, "MultiAZ"):
            add(instance, "CF-DMS-004", "DMS replication instance in a prod stack is not Multi-AZ", "Low",
                "Reliability",
                "MultiAZ is false or unset, so a failure in one Availability Zone stops running migration "
                "tasks until the instance is back. Set MultiAZ: true (Security Hub DMS.13). "
                "In CDK: multiAz on dms.CfnReplicationInstance.")

    for endpoint in (r for r in usable if r.type == "dms_endpoint"):
        if _dms_ssl_off(endpoint):
            add(endpoint, "CF-DMS-003", "DMS endpoint does not use SSL", "Medium", "Security",
                "SslMode is none, or unset, which means none, on an engine that supports SSL, so data moves "
                "between the database and the replication instance unencrypted. Set SslMode to verify-full "
                "or verify-ca with a certificate; some engines support only some modes (Security Hub DMS.9). "
                "In CDK: sslMode on dms.CfnEndpoint.")
    return out


def _autoscaling_findings(resources: List[Resource], template_path: Path) -> List[Finding]:
    """Auto Scaling groups and launch configurations (CF-ASG-001..006). A value the scan cannot read
    is not judged."""
    usable = [r for r in resources if not r.malformed]
    groups = [r for r in usable if r.type == "autoscaling_group"]
    configurations = [r for r in usable if r.type == "launch_configuration"]
    attachments = [r for r in usable if r.type == "autoscaling_attachment"]
    subnets = [r for r in usable if r.type == "subnet"]
    scalers = [r for r in usable if r.type in _ASG_SCALERS]
    # A policy or schedule the scan cannot tie to a group may scale any of them.
    scaler_for_any = any(r.malformed and r.type in _ASG_SCALERS for r in resources) or any(
        not any(_asg_link_names(s, g) for g in groups) for s in scalers)
    out: List[Finding] = []

    def add(res: Resource, check_id: str, title: str, severity: Severity, category: str,
            recommendation: str) -> None:
        out.append(Finding(
            id=check_id, title=title, severity=severity, category=category,
            file=res.file or str(template_path), line=res.line,
            evidence=f"{res.name} ({res.source_type})", recommendation=recommendation,
        ))

    for group in groups:
        health = None if "HealthCheckType" in group.unresolved else group.properties.get("HealthCheckType", "EC2")
        if type(health) is str and "ELB" not in (part.strip().upper() for part in health.split(",")) \
                and _asg_behind_load_balancer(group, attachments):
            add(group, "CF-ASG-001", "Auto Scaling group behind a load balancer does not use ELB health checks",
                "Low", "Reliability",
                "The group only sees EC2 status checks, so it keeps an instance that the load balancer "
                "reports as unhealthy. Set HealthCheckType: ELB and a HealthCheckGracePeriod (Security Hub "
                "AutoScaling.1). In CDK: healthCheck: autoscaling.HealthCheck.elb({ grace: Duration.minutes(5) }).")
        if _asg_in_one_az(group, subnets):
            add(group, "CF-ASG-002", "Auto Scaling group uses one Availability Zone", "Medium", "Reliability",
                "The group can only launch instances in one AZ, so it cannot replace capacity if that AZ "
                "fails. Give it subnets in at least two AZs, unless one AZ is intended, as for a batch job "
                "(Security Hub AutoScaling.2). In CDK: vpcSubnets: { subnetType: "
                "ec2.SubnetType.PRIVATE_WITH_EGRESS }.")
        if _asg_uses_launch_configuration(group, configurations):
            add(group, "CF-ASG-005", "Auto Scaling group uses a launch configuration", "Low",
                "Operational Excellence",
                "Launch configurations get no new EC2 features and cannot be versioned. Use a launch "
                "template instead, and set LaunchTemplate in place of LaunchConfigurationName (Security Hub "
                "AutoScaling.9). In CDK: launchTemplate: new ec2.LaunchTemplate(...).")
        size = _asg_size(group, "MinSize")
        if size and size == _asg_size(group, "MaxSize") and not scaler_for_any \
                and not any(_asg_link_names(s, group) for s in scalers):
            add(group, "CF-ASG-006", "Auto Scaling group has a fixed size and no scaling policy", "Low",
                "Cost Optimization",
                f"MinSize and MaxSize are both {size}, and no scaling policy or schedule in the template "
                "changes them, so the group cannot follow demand. A fixed fleet can be intended. If not, "
                "raise MaxSize and add a target tracking policy. In CDK: "
                "autoScalingGroup.scaleOnCpuUtilization('Cpu', { targetUtilizationPercent: 60 }).")

    for config in configurations:
        gap = None if "MetadataOptions" in config.unresolved else _imds_gap(
            config.properties.get("MetadataOptions"), defers=False)
        if gap is not None:
            add(config, "CF-ASG-003", "Launch configuration does not require IMDSv2", "High", "Security",
                f"{gap[1]} With IMDSv1, an SSRF bug in the workload can read the instance role's "
                "credentials. Launch configurations cannot be changed, so create a new one with "
                "MetadataOptions.HttpTokens: required, or move to a launch template (Security Hub "
                "AutoScaling.3). In CDK: requireImdsv2: true on the AutoScalingGroup.")
        public_ip = None if "AssociatePublicIpAddress" in config.unresolved else config.properties.get(
            "AssociatePublicIpAddress")
        if _is_true(public_ip):
            add(config, "CF-ASG-004", "Launch configuration assigns public IP addresses", "Medium", "Security",
                "Every instance gets a public address and can be reached directly from the internet if its "
                "security group allows it. Set AssociatePublicIpAddress: false, use private subnets and put "
                "a load balancer in front (Security Hub AutoScaling.5). In CDK: associatePublicIpAddress: "
                "false on the AutoScalingGroup.")
    return out


def _ecs_x86_note(task: Resource) -> str:
    """Why a task definition runs on X86_64, or "" when it is ARM64, Windows or not readable."""
    if "RuntimePlatform" in task.unresolved:
        return ""
    platform = task.properties.get("RuntimePlatform")
    if platform is None:
        return "RuntimePlatform is not set, so the task defaults to X86_64."
    if not isinstance(platform, dict) or _is_intrinsic(platform):
        return ""
    family = platform.get("OperatingSystemFamily")
    if family is not None and (type(family) is not str or family.upper().startswith("WINDOWS")):
        return ""  # Windows has no ARM64; a family the scan cannot read may be Windows
    arch = platform.get("CpuArchitecture")
    if arch is None:
        return "CpuArchitecture is not set, so the task defaults to X86_64."
    if type(arch) is str and arch.upper() == "X86_64":
        return "CpuArchitecture is X86_64."
    return ""


def _ecs_no_rollback_note(service: Resource) -> str:
    """Why an ECS service has no automatic rollback, or "" when it has one or cannot be judged.

    Only the ECS deployment controller has a circuit breaker: CODE_DEPLOY and EXTERNAL
    services, daemon services and values the scan cannot read are not judged.
    """
    if {"DeploymentConfiguration", "DeploymentController", "SchedulingStrategy"} & service.unresolved:
        return ""
    controller = service.properties.get("DeploymentController")
    if controller is not None:
        kind = controller.get("Type") if isinstance(controller, dict) else None
        if type(kind) is not str or kind.upper() != "ECS":
            return ""
    strategy = service.properties.get("SchedulingStrategy")
    if strategy is not None and (type(strategy) is not str or strategy.upper() != "REPLICA"):
        return ""
    config = service.properties.get("DeploymentConfiguration")
    if config is None:
        return "DeploymentConfiguration is not set, so the circuit breaker is off."
    if not isinstance(config, dict) or _is_intrinsic(config):
        return ""
    breaker = config.get("DeploymentCircuitBreaker")
    if breaker is None:
        return "DeploymentCircuitBreaker is not set, so it is off."
    if not isinstance(breaker, dict) or _is_intrinsic(breaker):
        return ""
    enable, rollback = breaker.get("Enable"), breaker.get("Rollback")
    if enable is not True and enable is not False:
        return ""
    if enable is False:
        return "DeploymentCircuitBreaker.Enable is false."
    if rollback is None or rollback is False:
        return "DeploymentCircuitBreaker has Rollback off, so a failed deployment is stopped but not reverted."
    return ""


def _container_findings(resources: List[Resource], template_path: Path) -> List[Finding]:
    """ECS tasks, services and clusters (CF-ECS-004..011) and the EKS version (CF-EKS-004).
    A value the scan cannot read is not judged."""
    usable = [r for r in resources if not r.malformed]
    out: List[Finding] = []

    def add(res: Resource, check_id: str, title: str, severity: Severity, category: str,
            recommendation: str) -> None:
        out.append(Finding(
            id=check_id, title=title, severity=severity, category=category,
            file=res.file or str(template_path), line=res.line,
            evidence=f"{res.name} ({res.source_type})", recommendation=recommendation,
        ))

    for task in (r for r in usable if r.type == "ecs_task_definition"):
        props = task.properties
        containers = _literal_containers(task)
        network_mode = props.get("NetworkMode")
        if type(network_mode) is str and network_mode.lower() == "host":
            exposed = [
                label for label, c in containers
                if _flag(c.get("Privileged")) is True
                or (type(c.get("User")) is str and _is_root_user(c["User"]))
                or (type(c.get("User")) is int and c["User"] == 0)
            ]
            if exposed:
                add(task, "CF-ECS-004", "ECS container with host networking runs privileged or as root", "High",
                    "Security",
                    f"NetworkMode is host and {', '.join(exposed)} is privileged or runs as root, so a "
                    "compromised container acts on the host's network as a powerful user. Use awsvpc "
                    "networking, or set Privileged to false and User to a non-root UID (Security Hub "
                    "ECS.17 reports any host networking). In CDK: networkMode: ecs.NetworkMode.AWS_VPC.")
        pid_mode = props.get("PidMode")
        if type(pid_mode) is str and pid_mode.lower() == "host":
            add(task, "CF-ECS-006", "ECS task shares the host's process namespace", "High", "Security",
                "PidMode is host, so containers can see the processes on the host. Remove PidMode, or "
                "use task to share processes only within the task (Security Hub ECS.3). "
                "In CDK: pidMode: ecs.PidMode.TASK.")
        secrets = sorted({n for _label, c in containers for n in _container_secret_names(c)})
        if secrets:
            add(task, "CF-ECS-007", "ECS container environment variable holds a secret", "High", "Security",
                f"{', '.join(secrets)} set a literal value in Environment, in plain text in the task "
                "definition. Move it to Secrets Manager or Parameter Store and pass it with Secrets "
                "(Security Hub ECS.8). In CDK: secrets: { NAME: ecs.Secret.fromSecretsManager(secret) }.")
        no_logs = [label for label, c in containers if _no_log_driver(c)]
        if no_logs:
            add(task, "CF-ECS-008", "ECS container has no logging configuration", "Medium",
                "Operational Excellence",
                f"LogConfiguration or its LogDriver is not set on {', '.join(no_logs)}, so ECS does not "
                "send its output anywhere. Set a log driver, such as awslogs (Security Hub ECS.9). "
                "In CDK: logging: ecs.LogDrivers.awsLogs({ streamPrefix: 'app' }).")
        compatibilities = props.get("RequiresCompatibilities")
        cpu, memory = _literal_units(props.get("Cpu")), _literal_units(props.get("Memory"))
        if isinstance(compatibilities, list) and "FARGATE" in compatibilities and cpu and memory:
            note = _fargate_size_note(cpu, memory)
            if note:
                add(task, "CF-ECS-011", "Fargate task CPU and memory are not a published pair", "Low",
                    "Performance Efficiency",
                    f"Cpu {cpu} with Memory {memory} is not a size Fargate offers. {note} Set a published "
                    "pair so that the size you pay for is the size you ask for. "
                    "In CDK: cpu and memoryLimitMiB on ecs.FargateTaskDefinition.")

        arch_note = _ecs_x86_note(task)
        if arch_note:
            add(task, "CF-PERF-006", "ECS task definition runs on X86_64 (not Graviton)", "Low",
                "Performance Efficiency",
                f"{arch_note} Graviton (ARM64) tasks cost less per vCPU on Fargate and run more work per "
                "watt. Set RuntimePlatform.CpuArchitecture to ARM64 once the image and any native agent or "
                "sidecar are built for arm64. On the EC2 launch type the container instances must be arm64 "
                "too; their instance type is judged by the EC2 checks. "
                "In CDK: runtimePlatform: { cpuArchitecture: ecs.CpuArchitecture.ARM64 }.")

    for service in (r for r in usable if r.type == "ecs_service"):
        network = service.properties.get("NetworkConfiguration")
        awsvpc = network.get("AwsvpcConfiguration") if isinstance(network, dict) else None
        assign = awsvpc.get("AssignPublicIp") if isinstance(awsvpc, dict) else None
        if type(assign) is str and assign.upper() == "ENABLED":
            add(service, "CF-ECS-005", "ECS service assigns public IP addresses", "Medium", "Security",
                "AssignPublicIp is ENABLED, so each task gets an address reachable from the internet. "
                "Set it to DISABLED and run tasks in private subnets behind a load balancer "
                "(Security Hub ECS.2). In CDK: assignPublicIp: false.")
        version = service.properties.get("PlatformVersion")
        if _uses_fargate(service) and _old_fargate_version(version):
            add(service, "CF-ECS-009", "ECS Fargate service is pinned to an old platform version", "Low",
                "Security",
                f"PlatformVersion is {version}, below the latest Linux version. Set it to LATEST "
                "(Security Hub ECS.10). In CDK: platformVersion: ecs.FargatePlatformVersion.LATEST.")

        note = _ecs_no_rollback_note(service)
        if note:
            add(service, "CF-ECS-012", "ECS service has no deployment circuit breaker with rollback", "Low",
                "Operational Excellence",
                f"{note} A deployment whose tasks never become healthy keeps retrying and leaves the "
                "service on the broken revision until someone notices. Enable the circuit breaker with "
                "rollback so ECS stops the deployment and returns to the last steady state. "
                "In CDK: circuitBreaker: { rollback: true }.")

    for cluster in (r for r in usable if r.type == "ecs_cluster"):
        if _insights_off(cluster):
            add(cluster, "CF-ECS-010", "ECS cluster does not use Container Insights", "Low",
                "Operational Excellence",
                "containerInsights in ClusterSettings is unset or disabled, so the cluster has no task and "
                "service metrics unless the account default turns it on. Set it to enabled or enhanced "
                "(Security Hub ECS.12). In CDK: containerInsightsV2: ecs.ContainerInsights.ENABLED.")

    for cluster in (r for r in usable if r.type == "eks_cluster"):
        minor = _k8s_minor(cluster.properties.get("Version"))
        if minor is None:
            continue
        past, ended = eks_versions.past_standard_support(minor)
        if past:
            since = f"ended on {ended.isoformat()}" if ended else "has ended"
            add(cluster, "CF-EKS-004", "EKS cluster runs a Kubernetes version past standard support", "Medium",
                "Security",
                f"Standard support for Kubernetes 1.{minor} {since}, so the cluster is on extended support "
                "at extra cost, or unsupported. Upgrade to a version in standard support "
                "(Security Hub EKS.2). In CDK: version: a newer eks.KubernetesVersion.")
    return out


def _runtime_finding(res: Resource, template_path: Path) -> Finding | None:
    """CF-LAM-003: a deprecated (High) or soon-deprecated (Low) Lambda runtime.

    Container-image functions have no runtime. Only a literal identifier is judged.
    """
    runtime = res.properties.get("Runtime")
    if res.properties.get("PackageType") == "Image" or type(runtime) is not str:
        return None
    found = lambda_runtimes.status(runtime)
    if found is None:
        return None
    state, when = found
    target = lambda_runtimes.replacement(runtime)
    move = f" Move to {target}." if target else ""
    if state == "deprecated":
        severity: Severity = "High"
        title = "Lambda function uses a deprecated runtime"
        detail = (f"{runtime} was deprecated on {when.isoformat()}: it gets no security patches, "
                  "and AWS then blocks creating and updating functions on it (Security Hub Lambda.2).")
    else:
        severity = "Low"
        title = "Lambda function runtime is deprecated within 6 months"
        detail = f"{runtime} is deprecated on {when.isoformat()}. Plan the upgrade now."
    return Finding(
        id="CF-LAM-003",
        title=title,
        severity=severity,
        category="Security",
        file=res.file or str(template_path),
        line=res.line,
        evidence=f"{res.name} ({res.source_type})",
        recommendation=f"{detail}{move} In CDK: set runtime to the current lambda.Runtime constant.",
    )


def _flag(value: Any) -> bool | None:
    """A literal boolean setting: True, False when unset or false, None when unknown."""
    if value is None or value is False:
        return False
    if value is True:
        return True
    if type(value) is str and value.lower() in ("true", "false"):
        return value.lower() == "true"
    return None  # an intrinsic or a Terraform expression


# check id -> (severity, title, recommendation)
_ENCRYPTION: dict[str, tuple[Severity, str, str]] = {
    "CF-SNS-001": (
        "Low",
        "SNS topic has no KMS server-side encryption",
        "Set KmsMasterKeyId (alias/aws/sns or a customer managed key). Without it SNS keeps "
        "messages with its own disk encryption only (Security Hub SNS.1). "
        "In CDK: pass masterKey to sns.Topic.",
    ),
    "CF-EBS-001": (
        "Medium",
        "EBS volume is not encrypted",
        "Set Encrypted: true. The volume is then encrypted only if EBS encryption by default "
        "is turned on in the account and Region (Security Hub EC2.3, EC2.7). "
        "In CDK: set encrypted: true on the volume or block device.",
    ),
    "CF-EFS-001": (
        "Medium",
        "EFS file system is not encrypted at rest",
        "Set Encrypted: true. Encryption cannot be turned on for an existing file system "
        "(Security Hub EFS.1). In CDK: efs.FileSystem encrypts by default; do not set encrypted: false.",
    ),
    "CF-KIN-001": (
        "Medium",
        "Kinesis stream is not encrypted at rest",
        "Set StreamEncryption with EncryptionType KMS (alias/aws/kinesis or a customer managed "
        "key) (Security Hub Kinesis.1). In CDK: kinesis.Stream encrypts by default; do not set "
        "encryption: StreamEncryption.UNENCRYPTED.",
    ),
    "CF-EC-001": (
        "Medium",
        "ElastiCache replication group is not encrypted at rest",
        "Set AtRestEncryptionEnabled: true. Redis OSS defaults to false (Valkey to true), and "
        "the setting cannot be changed after the group is created (Security Hub ElastiCache.4).",
    ),
    "CF-EC-002": (
        "Medium",
        "ElastiCache replication group is not encrypted in transit",
        "Set TransitEncryptionEnabled: true so clients connect with TLS (Security Hub ElastiCache.5).",
    ),
    "CF-OS-001": (
        "Medium",
        "OpenSearch domain is not encrypted at rest",
        "Set EncryptionAtRestOptions.Enabled: true. It is off by default (Security Hub Opensearch.1). "
        "In CDK: set encryptionAtRest: { enabled: true } on the Domain.",
    ),
    "CF-OS-002": (
        "Medium",
        "OpenSearch domain does not encrypt node-to-node traffic",
        "Set NodeToNodeEncryptionOptions.Enabled: true. It is off by default (Security Hub "
        "Opensearch.3). In CDK: set nodeToNodeEncryption: true on the Domain.",
    ),
    "CF-RS-001": (
        "Low",
        "Redshift cluster sets Encrypted to false",
        "Remove Encrypted: false or set it to true. New provisioned clusters are encrypted by "
        "default since 2025; an explicit false asks for an unencrypted cluster (Security Hub Redshift.10).",
    ),
    "CF-DOCDB-001": (
        "Medium",
        "DocumentDB cluster is not encrypted at rest",
        "Set StorageEncrypted: true. It defaults to false in CloudFormation and cannot be "
        "changed after the cluster is created (Security Hub DocumentDB.1).",
    ),
    "CF-NEP-001": (
        "Medium",
        "Neptune cluster is not encrypted at rest",
        "Set StorageEncrypted: true. It cannot be changed after the cluster is created "
        "(Security Hub Neptune.1).",
    ),
    "CF-MSK-001": (
        "Medium",
        "MSK cluster allows unencrypted traffic",
        "Set EncryptionInfo.EncryptionInTransit.ClientBroker to TLS and InCluster to true "
        "(both are the default). Data at rest is always encrypted (Security Hub MSK.1).",
    ),
}


def _msk_plaintext(info: Any) -> str | None:
    """What an MSK EncryptionInfo leaves unencrypted, or None when nothing (or unknown).

    ClientBroker defaults to TLS and InCluster to true.
    """
    if info is None:
        return None
    if not isinstance(info, dict) or _is_intrinsic(info):
        return None
    transit = info.get("EncryptionInTransit")
    if transit is None:
        return None
    if not isinstance(transit, dict) or _is_intrinsic(transit):
        return None
    problems = []
    broker = transit.get("ClientBroker")
    if type(broker) is str and broker.upper() in ("PLAINTEXT", "TLS_PLAINTEXT"):
        problems.append(f"ClientBroker is {broker}")
    in_cluster = transit.get("InCluster")
    if in_cluster is not None and _flag(in_cluster) is False:
        problems.append("InCluster is false")
    return ("; ".join(problems) + ". ") if problems else None


def _unencrypted_block_devices(mappings: Any) -> list[str] | None:
    """Device names of launch template EBS mappings without Encrypted, or None when unknown.

    A mapping from a snapshot takes the snapshot's encryption, so it is not judged.
    """
    if mappings is None:
        return []
    if not isinstance(mappings, list):
        return None
    names: list[str] = []
    for item in mappings:
        ebs = item.get("Ebs") if isinstance(item, dict) else None
        if not isinstance(ebs, dict) or ebs.get("SnapshotId") is not None:
            continue
        encrypted = _flag(ebs.get("Encrypted"))
        if encrypted is False:
            name = item.get("DeviceName")
            names.append(name if type(name) is str else "a block device")
    return names


def _encryption_findings(res: Resource, template_path: Path) -> List[Finding]:
    """Encryption checks (see _ENCRYPTION) for one resource.

    Only literal settings are judged: an intrinsic or variable gives no finding.
    """
    props = res.properties
    ctype = res.type
    failed: list[tuple[str, str]] = []  # (check id, detail)
    if ctype == "sns_topic" and not props.get("KmsMasterKeyId"):
        failed.append(("CF-SNS-001", ""))
    elif ctype == "ebs_volume" and props.get("SnapshotId") is None:
        if _flag(props.get("Encrypted")) is False:
            failed.append(("CF-EBS-001", ""))
    elif ctype == "launch_template":
        data = props.get("LaunchTemplateData")
        mappings = props.get("BlockDeviceMappings")  # Terraform keeps them out of the data
        if mappings is None and isinstance(data, dict):
            mappings = data.get("BlockDeviceMappings")
        devices = _unencrypted_block_devices(mappings)
        if devices:
            failed.append(("CF-EBS-001", f"Unencrypted: {', '.join(devices)}. "))
    elif ctype == "efs_file_system" and _flag(props.get("Encrypted")) is False:
        failed.append(("CF-EFS-001", ""))
    elif ctype == "kinesis_stream" and props.get("StreamEncryption") is None:
        failed.append(("CF-KIN-001", ""))
    elif ctype == "elasticache_replication_group":
        at_rest = props.get("AtRestEncryptionEnabled")
        engine = props.get("Engine", "redis")
        if at_rest is not None:
            if _flag(at_rest) is False:
                failed.append(("CF-EC-001", ""))
        elif type(engine) is str and engine.lower() != "valkey":  # Valkey encrypts by default
            failed.append(("CF-EC-001", ""))
        if _flag(props.get("TransitEncryptionEnabled")) is False:
            failed.append(("CF-EC-002", ""))
    elif ctype == "opensearch_domain":
        for fid, key in (("CF-OS-001", "EncryptionAtRestOptions"), ("CF-OS-002", "NodeToNodeEncryptionOptions")):
            options = props.get(key)
            if options is None or (isinstance(options, dict) and not _is_intrinsic(options)):
                if _flag((options or {}).get("Enabled")) is False:
                    failed.append((fid, ""))
    elif ctype == "redshift_cluster":
        encrypted = props.get("Encrypted")
        restored = props.get("SnapshotIdentifier") is not None  # inherits the snapshot's setting
        if not restored and encrypted is not None and _flag(encrypted) is False:  # unset: encrypted
            failed.append(("CF-RS-001", ""))
    elif ctype in ("docdb_cluster", "neptune_cluster"):
        # A cluster restored from a snapshot or another cluster inherits its encryption.
        restored = any(props.get(k) is not None for k in ("SnapshotIdentifier", "SourceDBClusterIdentifier"))
        if not restored and _flag(props.get("StorageEncrypted")) is False:
            failed.append(("CF-DOCDB-001" if ctype == "docdb_cluster" else "CF-NEP-001", ""))
    elif ctype == "msk_cluster":
        detail = _msk_plaintext(props.get("EncryptionInfo"))
        if detail:
            failed.append(("CF-MSK-001", detail))
    out: List[Finding] = []
    for fid, detail in failed:
        severity, title, recommendation = _ENCRYPTION[fid]
        out.append(Finding(
            id=fid,
            title=title,
            severity=severity,
            category="Security",
            file=res.file or str(template_path),
            line=res.line,
            evidence=f"{res.name} ({res.source_type})",
            recommendation=detail + recommendation,
        ))
    return out


_RP_RECOMMENDATION = (
    "Name the accounts, roles or services that need access, or add a condition such as "
    "aws:SourceArn, aws:SourceAccount, aws:PrincipalOrgID or aws:SourceVpce."
)


def _event_bus_policy_document(res: Resource) -> dict | None:
    """AWS::Events::EventBusPolicy as a document: its one Statement, or the older Principal,
    Action and Condition properties (also aws_cloudwatch_event_permission)."""
    props = res.properties
    statement = props.get("Statement")
    if isinstance(statement, str):
        try:
            statement = json.loads(statement)
        except ValueError:
            return None
    if isinstance(statement, (dict, list)):
        return {"Statement": statement}
    if statement is None and props.get("Principal") == "*" and props.get("Condition") is None:
        action = props.get("Action", "events:PutEvents")
        return {"Statement": [{"Effect": "Allow", "Principal": "*", "Action": action}]}
    return None


def _public_policy_finding(res: Resource, template_path: Path) -> Finding | None:
    """CF-RP-001 for a queue, topic, bucket, event bus or ECR repository policy, or CF-KMS-001 for
    a key policy, when an Allow statement is open to Principal "*" with no limiting condition."""
    if res.type == "event_bus_policy":
        doc = _event_bus_policy_document(res)
    else:
        key = {"ecr_repository": "RepositoryPolicyText", "kms_key": "KeyPolicy", "event_bus": "Policy"}.get(
            res.type or "", "PolicyDocument")
        doc = iam_policy.as_document(res.properties.get(key))
    actions = iam_policy.public_actions(doc) if doc is not None else None
    if actions is None:
        return None
    shown = ", ".join(actions[:5]) + (" ..." if len(actions) > 5 else "")
    allowed = f"Allowed to anyone: {shown}. " if shown else ""
    kms = res.type == "kms_key"
    return Finding(
        id="CF-KMS-001" if kms else "CF-RP-001",
        title="KMS key policy allows any principal" if kms else "Resource policy allows any principal",
        severity="High",
        category="Security",
        file=res.file or str(template_path),
        line=res.line,
        evidence=f"{res.name} ({res.source_type})",
        recommendation=(
            f"{allowed}A statement allows Principal '*' with no condition that limits the "
            f"caller, so anyone can use this resource. {_RP_RECOMMENDATION}"
            + (" In CDK: grant to a specific principal with key.grantDecrypt(role)." if kms else "")
        ),
    )


def _public_lambda_permission(res: Resource, template_path: Path) -> Finding | None:
    """CF-RP-001 for AWS::Lambda::Permission with Principal "*" and no source condition.

    A function URL permission with FunctionUrlAuthType AWS_IAM still needs IAM auth.
    """
    props = res.properties
    if props.get("Principal") != "*" or props.get("FunctionUrlAuthType") == "AWS_IAM":
        return None
    if any(props.get(k) is not None for k in ("SourceArn", "SourceAccount", "PrincipalOrgID")):
        return None
    return Finding(
        id="CF-RP-001",
        title="Lambda permission allows any principal",
        severity="High",
        category="Security",
        file=res.file or str(template_path),
        line=res.line,
        evidence=f"{res.name} ({res.source_type})",
        recommendation=(
            "Principal '*' with no SourceArn, SourceAccount or PrincipalOrgID lets anyone "
            "invoke the function. Set SourceArn to the calling resource (an API, bucket or "
            "rule), or name the principal. In CDK: fn.grantInvoke with a specific principal, "
            "or addPermission with sourceArn."
        ),
    )

_IAM_CDK_HINT = (
    " In CDK: use grant methods such as bucket.grantRead(role), or a PolicyStatement "
    "with specific actions and resources."
)

_IAM_FINDINGS: dict[str, tuple[str, Severity, str, str]] = {
    # kind -> (id, severity, title, recommendation)
    "admin": (
        "CF-IAM-008",
        "High",
        "IAM principal has full admin access",
        "AdministratorAccess, or Allow with Action '*' on Resource '*', lets this principal "
        "do anything in the account, so a leaked credential or a bug has no limit "
        "(Security Hub IAM.1). Grant only the actions and resources it needs. "
        "IAM Access Analyzer can generate a policy from CloudTrail activity.",
    ),
    "all_actions": (
        "CF-IAM-001",
        "High",
        "IAM policy allows all actions",
        "Replace Action '*' with the specific actions this principal needs. "
        "IAM Access Analyzer can generate a policy from CloudTrail activity.",
    ),
    "service_actions": (
        "CF-IAM-002",
        "Medium",
        "IAM policy allows every action of a service",
        "Replace '<service>:*' with the specific actions this principal needs, "
        "and scope Resource to the ARNs it uses.",
    ),
    "write_on_all_resources": (
        "CF-IAM-003",
        "Medium",
        "IAM policy allows write actions on all resources",
        "Scope Resource to the specific ARNs instead of '*'. Read-only actions and "
        "actions without resource-level permissions are not reported.",
    ),
}


def _policy_documents(props: dict) -> list[tuple[str, dict]]:
    """(label, document) pairs from PolicyDocument and inline Policies."""
    out: list[tuple[str, dict]] = []
    doc = iam_policy.as_document(props.get("PolicyDocument"))
    if doc is not None:
        out.append(("", doc))
    inline = props.get("Policies")
    for item in inline if isinstance(inline, list) else []:
        if not isinstance(item, dict):
            continue
        doc = iam_policy.as_document(item.get("PolicyDocument"))
        if doc is None:
            continue
        name = item.get("PolicyName")
        out.append((f" policy {name}" if type(name) is str else " inline policy", doc))
    return out


_TRUST_FINDINGS: dict[str, tuple[str, Severity, str, str]] = {
    # kind -> (id, severity, title, recommendation)
    "anyone": (
        "CF-IAM-004",
        "High",
        "IAM role can be assumed by any AWS account",
        "The trust policy allows sts:AssumeRole to Principal '*' with no condition. "
        "Name the accounts or roles that need it, or add a condition such as aws:PrincipalOrgID. "
        "In CDK: use iam.AccountPrincipal or iam.ArnPrincipal instead of iam.AnyPrincipal.",
    ),
    "github_oidc": (
        "CF-IAM-007",
        "High",
        "IAM role trusts GitHub Actions OIDC without restricting the repository",
        "With no condition on token.actions.githubusercontent.com:sub, a workflow in any "
        "GitHub repository can assume this role. Add a StringLike condition on sub, "
        "for example repo:<org>/<repo>:ref:refs/heads/main. "
        "In CDK: give the OpenIdConnectPrincipal a StringLike condition on the sub key.",
    ),
    "cross_account": (
        "CF-IAM-005",
        "Medium",
        "IAM role trusts another account without an external ID",
        "If this account is a third party, require an sts:ExternalId condition so it cannot "
        "be tricked into acting for someone else (the confused deputy problem). "
        "In CDK: pass externalIds to the Role.",
    ),
    "service": (
        "CF-IAM-006",
        "Low",
        "IAM service role trust has no aws:SourceAccount or aws:SourceArn",
        "Add an aws:SourceAccount or aws:SourceArn condition so the service can only "
        "assume this role for your resources (cross-service confused deputy). "
        "In CDK: add the condition with principal.withConditions on the ServicePrincipal.",
    ),
}


def _trust_findings(res: Resource, template_path: Path) -> List[Finding]:
    doc = iam_policy.as_document(res.properties.get("AssumeRolePolicyDocument"))
    if doc is None:
        return []
    out: List[Finding] = []
    for trust in iam_policy.trust_problems(doc):
        fid, severity, title, recommendation = _TRUST_FINDINGS[trust.kind]
        shown = ", ".join(trust.principals[:5]) + (" ..." if len(trust.principals) > 5 else "")
        out.append(Finding(
            id=fid,
            title=title,
            severity=severity,
            category="Security",
            file=res.file or str(template_path),
            line=res.line,
            evidence=f"{res.name} ({res.source_type})",
            recommendation=f"Trusted: {shown}. {recommendation}",
        ))
    return out


def _managed_admin(props: dict) -> bool:
    """ManagedPolicyArns (roles, users, groups; Terraform attachments) holds AdministratorAccess."""
    arns = props.get("ManagedPolicyArns")
    return isinstance(arns, list) and any(iam_policy.is_admin_policy_arn(a) for a in arns)


def _iam_findings(res: Resource, template_path: Path) -> List[Finding]:
    """One finding per kind per resource, naming the actions and the inline policy."""
    by_kind: dict[str, tuple[set[str], list[str]]] = {}
    if _managed_admin(res.properties):
        by_kind["admin"] = ({"*"}, [f" managed policy {iam_policy.ADMIN_POLICY}"])
    for label, doc in _policy_documents(res.properties):
        for broad in iam_policy.broadest(doc):
            actions, labels = by_kind.setdefault(broad.kind, (set(), []))
            actions.update(broad.actions)
            if label and label not in labels:
                labels.append(label)
    if "admin" in by_kind:  # Action "*" is reported once per resource, as admin
        by_kind.pop("all_actions", None)
    out: List[Finding] = []
    for kind, (actions, labels) in by_kind.items():
        fid, severity, title, recommendation = _IAM_FINDINGS[kind]
        shown = ", ".join(sorted(actions)[:5]) + (" ..." if len(actions) > 5 else "")
        where = f" (in{','.join(labels)})" if labels else ""
        out.append(Finding(
            id=fid,
            title=title,
            severity=severity,
            category="Security",
            file=res.file or str(template_path),
            line=res.line,
            # Evidence stays "name (type)": fix snippets read the resource from it.
            evidence=f"{res.name} ({res.source_type})",
            recommendation=f"Flagged: {shown}{where}. {recommendation}{_IAM_CDK_HINT}",
        ))
    return out


_CONSOLE_PASSWORD_RECOMMENDATION = (
    "This IAM user has a console password, so a person signs in with a long-lived IAM user "
    "instead of a central identity. Give people access through IAM Identity Center or a "
    "federated identity provider (SAML 2.0 or OIDC) and roles, so joiners and leavers are "
    "handled in one place and sessions use temporary credentials. Exclude this check for a "
    "break-glass user. In CDK: drop password from iam.User; use sso.CfnPermissionSet and "
    "sso.CfnAssignment, or iam.SamlProvider with a role."
)
_ACCESS_KEY_RECOMMENDATION = (
    "AWS::IAM::AccessKey (Terraform aws_iam_access_key) creates a long-lived access key, and "
    "its secret ends up in stack outputs or Terraform state. Use roles with temporary "
    "credentials instead: an IAM role for AWS compute, IAM Roles Anywhere for workloads "
    "outside AWS, and OIDC federation for CI. If a key cannot be avoided, keep it in Secrets "
    "Manager and rotate it. In CDK: remove iam.AccessKey and grant to a role."
)
_USER_POLICY_RECOMMENDATION = (
    "Permissions attached to the user itself are managed one person at a time (Security Hub "
    "IAM.2). Attach the policy to an IAM group for the job function and add the user to it "
    "(AWS::IAM::Group with Groups on the user or AWS::IAM::UserToGroupAddition; Terraform "
    "aws_iam_group_membership or aws_iam_user_group_membership). In CDK: group.addUser(user) "
    "and grant to the group."
)
# Always a policy on one user, whatever their properties say.
_USER_POLICY_TYPES = (
    "AWS::IAM::UserPolicy", "aws_iam_user_policy", "aws_iam_user_policy_attachment",
)


def _listed(res: Resource, key: str) -> bool:
    """True when key holds a value other than an empty list. Unknown is not judged."""
    if res.malformed or key in res.unresolved:
        return False
    value = res.properties.get(key)
    return value is not None and value != [] and value != {}


def _attaches_to_user(res: Resource) -> bool:
    """CF-IAM-011: the resource puts a policy on an IAM user, not on a group or role."""
    if res.source_type in _USER_POLICY_TYPES:
        return True
    if res.source_type == "aws_iam_user_policy_attachments_exclusive":
        return _listed(res, "ManagedPolicyArns")
    if res.source_type == "AWS::IAM::User":
        return _listed(res, "Policies") or _listed(res, "ManagedPolicyArns")
    if res.source_type in (
            "AWS::IAM::Policy", "AWS::IAM::ManagedPolicy", "aws_iam_policy_attachment"):
        return _listed(res, "Users")
    return False


def _identity_findings(resources: List[Resource], template_path: Path) -> List[Finding]:
    """People and machines with long-lived IAM credentials (SEC 2): a console password on an
    IAM user (CF-IAM-009), an access key (CF-IAM-010), and policies attached to a user rather
    than a group (CF-IAM-011). A value the scan cannot read is not judged."""
    out: List[Finding] = []

    def add(res: Resource, check_id: str, severity: Severity, recommendation: str) -> None:
        out.append(Finding(
            id=check_id, title=CF_TITLES[check_id], severity=severity, category="Security",
            file=res.file or str(template_path), line=res.line,
            evidence=f"{res.name} ({res.source_type})", recommendation=recommendation,
        ))

    for res in resources:
        if (res.source_type == "aws_iam_user_login_profile"
                or (res.source_type == "AWS::IAM::User" and _listed(res, "LoginProfile"))):
            add(res, "CF-IAM-009", "Medium", _CONSOLE_PASSWORD_RECOMMENDATION)
        if res.type == "iam_access_key" and "Status" not in res.unresolved:
            status = res.properties.get("Status")
            if not (type(status) is str and status.lower() == "inactive"):
                add(res, "CF-IAM-010", "Medium", _ACCESS_KEY_RECOMMENDATION)
        if _attaches_to_user(res):
            add(res, "CF-IAM-011", "Low", _USER_POLICY_RECOMMENDATION)
    return out
def _k8s_minor(version: Any) -> int | None:
    """Minor version of an EKS `Version` ("1.27" -> 27), or None when unknown.

    Unquoted YAML turns 1.30 into the float 1.3. EKS has no 1.3, so a one-digit
    minor read from a number is a dropped trailing zero.
    """
    if isinstance(version, bool) or not isinstance(version, (str, int, float)):
        return None
    if isinstance(version, str) and type(version) is not str:
        return None  # a Terraform expression, not a literal
    major, _, minor = str(version).strip().partition(".")
    if major != "1" or not minor.isdigit():
        return None
    if not isinstance(version, str) and len(minor) == 1:
        return int(minor) * 10
    return int(minor)


def _eks_public_endpoint(vpc_config: Any) -> list[str] | None:
    """Open CIDRs when the API endpoint is public to them, else None.

    EndpointPublicAccess defaults to true and PublicAccessCidrs to 0.0.0.0/0.
    """
    if not isinstance(vpc_config, dict) or _is_intrinsic(vpc_config):
        return None
    public = vpc_config.get("EndpointPublicAccess", True)
    if public is not True and public != "true":
        return None
    cidrs = vpc_config.get("PublicAccessCidrs")
    if cidrs is None:
        return ["0.0.0.0/0"]
    if not isinstance(cidrs, list):
        return None
    open_cidrs = [c for c in cidrs if type(c) is str and c in ("0.0.0.0/0", "::/0")]
    return open_cidrs or None


def _eks_encrypts_secrets(encryption: Any) -> bool | None:
    """True when a KMS key encrypts secrets, False when no EncryptionConfig, None when unknown."""
    if encryption is None:
        return False
    if not isinstance(encryption, list):
        return None
    for item in encryption:
        if not isinstance(item, dict) or _is_intrinsic(item):
            return None
        resources = item.get("Resources")
        if not isinstance(resources, list):
            return None
        if "secrets" in resources:
            return True
    return False


def _cf_bucket_policies(resources: List[Resource]) -> tuple[dict[str, Any], bool]:
    """PolicyDocument of each AWS::S3::BucketPolicy, keyed by the bucket's logical id.

    The second value is True when a policy names its bucket through an expression the
    scan cannot follow: it may then belong to any bucket in the template.
    """
    by_name = {
        r.properties.get("BucketName"): r.name
        for r in resources
        if r.source_type == "AWS::S3::Bucket" and type(r.properties.get("BucketName")) is str
    }
    policies: dict[str, Any] = {}
    unlinked = False
    for r in resources:
        if r.source_type != "AWS::S3::BucketPolicy":
            continue
        if r.malformed:  # its bucket is unknown
            unlinked = True
            continue
        bucket = r.properties.get("Bucket")
        if isinstance(bucket, dict) and set(bucket) == {"Ref"} and isinstance(bucket["Ref"], str):
            target: str | None = bucket["Ref"]
        elif isinstance(bucket, str):
            target = by_name.get(bucket)  # a name not in the template is another bucket
            if target is None:
                continue
        else:
            unlinked = True
            continue
        if target is not None:
            policies[target] = r.properties.get("PolicyDocument", {})  # missing: unknown, not absent
    return policies, unlinked


def _denies_plain_http(statement: dict) -> bool:
    """True for the TLS-only statement: Deny s3:* to everyone when aws:SecureTransport is false."""
    if statement.get("Effect") != "Deny":
        return False
    actions = statement.get("Action")
    actions = actions if isinstance(actions, list) else [actions]
    if not any(a in ("s3:*", "*") for a in actions):
        return False
    principal = statement.get("Principal")
    if isinstance(principal, dict):  # {"AWS": "*"}, or {"*": ["*"]} from aws_iam_policy_document
        principal = principal.get("AWS", principal.get("*"))
    if principal != "*" and principal != ["*"]:
        return False
    condition = statement.get("Condition")
    bool_cond = condition.get("Bool") if isinstance(condition, dict) else None
    if not isinstance(bool_cond, dict):
        return False
    for key, value in bool_cond.items():
        if isinstance(key, str) and key.lower() == "aws:securetransport":
            values = value if isinstance(value, list) else [value]
            return any(v is False or (isinstance(v, str) and v.lower() == "false") for v in values)
    return False


def _has_unknown_leaf(value: Any) -> bool:
    """True when a value holds a non-literal string (a Terraform reference or var)."""
    if isinstance(value, str):
        return type(value) is not str
    if isinstance(value, list):
        return any(_has_unknown_leaf(v) for v in value)
    if isinstance(value, dict):
        return any(_has_unknown_leaf(v) for v in value.values())
    return False


def _tls_enforced(document: Any) -> bool | None:
    """True when a bucket policy denies plain HTTP, False when it does not, None when unknown."""
    if document is None:
        return False
    if isinstance(document, str):
        if type(document) is not str:  # an expression the scan could not read
            return None
        try:
            return _tls_enforced(json.loads(document))
        except ValueError:
            return None
    if not isinstance(document, dict) or _is_intrinsic(document):
        return None
    statements = document.get("Statement")
    if isinstance(statements, dict):
        statements = [statements]
    if not isinstance(statements, list):
        return None
    unknown = False
    for statement in statements:
        if not isinstance(statement, dict) or _is_intrinsic(statement) or _has_unknown_leaf(
            [statement.get(k) for k in ("Effect", "Action", "Principal", "Condition")]
        ):
            unknown = True
        elif _denies_plain_http(statement):
            return True
    return None if unknown else False


# One size smaller, by right-sizing or by the non-production size limit.
_SIZING_IDS = ("CF-PERF-003", "CF-PERF-004", "CF-ENV-003")


def _one_saving_per_instance(resource_findings: List[Finding]) -> None:
    """Moving to a current generation (CF-GEN-001), moving to Graviton (CF-PERF-005) and one
    size smaller (CF-PERF-003/004, CF-ENV-003) are alternative fixes for one instance: their savings do
    not add up. CF-GEN-001 keeps its saving over right-sizing. Between Graviton and right-
    sizing the larger saving stays. The finding that gives up its number says so."""
    def drop(f: Finding, kept: str) -> None:
        f.monthly_savings_usd = None
        f.estimate_basis = (
            estimates._without_saving(f.estimate_basis or "")
            + f" The saving is counted on {kept} for this instance (the fixes do not add up)."
        ).strip()

    by_id = {f.id: f for f in resource_findings if f.monthly_savings_usd}
    sizing = [f for f in resource_findings if f.id in _SIZING_IDS and f.monthly_savings_usd]
    if "CF-GEN-001" in by_id:
        for f in sizing:
            drop(f, "CF-GEN-001")
        return
    arm = by_id.get("CF-PERF-005")
    if arm is None or not sizing:
        return
    best = max(sizing, key=lambda f: f.monthly_savings_usd or 0)
    if (arm.monthly_savings_usd or 0) >= (best.monthly_savings_usd or 0):
        for f in sizing:
            drop(f, "CF-PERF-005")
    else:
        drop(arm, best.id)


_PATCH_DOCUMENTS = frozenset({"AWS-RunPatchBaseline", "AWS-PatchInstanceWithRollback"})
_PATCH_RECOMMENDATION = (
    "Patch the instances with Systems Manager Patch Manager: add an AWS::SSM::PatchBaseline, "
    "or an AWS::SSM::Association (or maintenance window task) that runs AWS-RunPatchBaseline."
)


def _patching_defined(resources: List[Resource]) -> bool:
    """A patch baseline, or an association or window task that runs a patch document.

    A document name the scan cannot read counts as patching: no finding on a guess.
    """
    for r in resources:
        if r.type == "ssm_patch_baseline":
            return True
        key = {"ssm_association": "Name", "ssm_maintenance_window_task": "TaskArn"}.get(r.type or "")
        if key is None:
            continue
        value = r.properties.get(key)
        if key in r.unresolved or (value is not None and not isinstance(value, str)):
            return True
        if isinstance(value, str) and value.rsplit("/", 1)[-1] in _PATCH_DOCUMENTS:
            return True
    return False


def run_resource_checks(
    resources: List[Resource],
    template_path: Path,
    warnings: list[str] | None = None,
) -> List[Finding]:
    """Run the CF-* checks on one file's resources; return list of findings.

    Estimates are priced in the stack's region (see rules/regions.py).
    """
    with regions.for_stack(template_path, resources):
        return _run_resource_checks(resources, template_path, warnings)


def _run_resource_checks(
    resources: List[Resource],
    template_path: Path,
    warnings: list[str] | None = None,
) -> List[Finding]:
    if warnings is None:
        warnings = []
    findings: List[Finding] = []
    ai_gate.observe(resources)
    account.observe(resources)  # the compute a --live-account purchase read is for
    ai_on = ai_gate.checks_on(resources)  # the AI template checks run only for an AI workload

    def count(*types: str) -> int:
        return sum(1 for r in resources if r.type in types)

    def _at(r: Resource | None) -> tuple[str, int | None, str]:
        """File, line, and evidence suffix for a template-level finding anchored at r.

        One CloudFormation template is one file, so this is the template path and no
        suffix. A Terraform module spans files, so the finding points at the resource
        that triggered it and the evidence names it.
        """
        if r is None or not r.file:
            return str(template_path), None, ""
        label = "" if r.source_type.startswith("AWS::") else f" ({r.name})"
        return r.file, r.line, label

    def _anchor(*types: str) -> tuple[str, int | None, str]:
        return _at(next((r for r in resources if r.type in types), None))

    vpc_count = count("vpc")
    vpce_count = count("vpc_endpoint")
    flow_log_count = count("flow_log")
    nat_count = count("nat_gateway")
    # The workloads and caches PERF-002 counts: APIs and ALBs; CloudFront, ElastiCache, an API cache, DAX.
    cache_workloads = [r for r in resources if r.type in (
        "api_gateway_rest_api", "api_gateway_stage", "apigatewayv2_api", "apigatewayv2_stage")
        or (r.type == "lb" and _is_application_lb(r))]
    has_cache = count("cloudfront_distribution", "elasticache_cluster", "elasticache_replication_group",
                      "dax_cluster") > 0 or any(
        r.type == "api_gateway_stage" and ("CacheClusterEnabled" in r.unresolved
                                           or _is_true(r.properties.get("CacheClusterEnabled")))
        for r in resources)
    asg_count = count("autoscaling_group")
    cf_policies, cf_policy_unlinked = _cf_bucket_policies(resources)
    waf_covered, waf_unlinked = _waf_coverage(resources)
    rotated, rotation_unlinked = _rotation_coverage(resources)
    eips_in_use = _eips_in_use(resources)
    autoscaled, autoscaling_unlinked = _autoscaled_tables(resources)
    param_groups = [r for r in resources if r.type in ("db_parameter_group", "rds_cluster_parameter_group")]
    launch_templates_without_spot = 0
    first_lt_without_spot: Resource | None = None
    for r in resources:
        if r.type != "launch_template":
            continue
        if r.malformed:
            warnings.append(f"CF rules skipped resource {r.name} in {template_path.name}: {r.malformed}")
            continue
        if "LaunchTemplateData" in r.unresolved:
            continue
        ltd = r.properties.get("LaunchTemplateData") or {}
        if not isinstance(ltd, dict):
            warnings.append(
                f"CF rules skipped resource {r.name} in {template_path.name}: LaunchTemplateData is not an object"
            )
            continue
        inst_market = ltd.get("InstanceMarketOptions") or {}
        if isinstance(inst_market, dict) and inst_market.get("MarketType") != "spot":
            launch_templates_without_spot += 1
            if first_lt_without_spot is None:
                first_lt_without_spot = r

    for res in resources:
        logical_id = res.name
        if res.malformed:
            if res.type in _PER_RESOURCE_TYPES:
                warnings.append(
                    f"CF rules skipped resource {logical_id} in {template_path.name}: {res.malformed}"
                )
            continue
        first_new = len(findings)
        try:
                rtype = res.source_type
                ctype = res.type
                props = res.properties

                # --- S3 checks ---
                if ctype == "s3_bucket":
                    pab = props.get("PublicAccessBlockConfiguration")
                    if not isinstance(pab, dict) or not all(_flag(pab.get(k)) is True for k in [
                        "BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"
                    ]):
                        findings.append(Finding(
                            id="CF-S3-001",
                            title="S3 bucket may miss full PublicAccessBlock",
                            severity="High",
                            category="Security",
                            file=res.file or str(template_path),
                            line=res.line,
                            evidence=f"{logical_id} ({rtype})",
                            recommendation=(
                                "Set PublicAccessBlockConfiguration with all four flags True for buckets that should not be public. "
                                "In CDK: blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL."
                            ),
                        ))

                    enc = props.get("BucketEncryption")
                    if _s3_encryption_disabled(enc):
                        findings.append(Finding(
                            id="CF-S3-002",
                            title="S3 bucket encryption explicitly disabled",
                            severity="Medium",
                            category="Security",
                            file=res.file or str(template_path),
                            line=res.line,
                            evidence=f"{logical_id} ({rtype})",
                            recommendation=(
                                "S3 applies SSE-S3 when BucketEncryption is omitted. "
                                "Remove the explicit disable. Customer-managed KMS is not required here."
                            ),
                        ))

                    ver = props.get("VersioningConfiguration")
                    if not ver or (_readable(ver) and ver.get("Status") in (None, "Suspended")):
                        findings.append(Finding(
                            id="CF-S3-003",
                            title="S3 bucket versioning not enabled",
                            severity="Low",
                            category="Reliability",
                            file=res.file or str(template_path),
                            line=res.line,
                            evidence=f"{logical_id} ({rtype})",
                            recommendation="Consider enabling versioning for better recovery and protection against accidental deletion (especially for data buckets).",
                        ))

                    logging_cfg = props.get("LoggingConfiguration")
                    if _unset(logging_cfg, "DestinationBucketName"):
                        findings.append(Finding(
                            id="CF-S3-004",
                            title="S3 bucket server access logging not configured",
                            severity="Low",
                            category="Operational Excellence",
                            file=res.file or str(template_path),
                            line=res.line,
                            evidence=f"{logical_id} ({rtype})",
                            recommendation=(
                                "Consider enabling server access logging (LoggingConfiguration with DestinationBucketName) "
                                "for audit and security analysis. In CDK: bucket.addBucketLifecycleRule or use a logging bucket."
                            ),
                        ))

                    if "BucketPolicy" in props:  # Terraform: aws_s3_bucket_policy merged in
                        tls = _tls_enforced(props["BucketPolicy"])
                    elif cf_policy_unlinked and logical_id not in cf_policies:
                        tls = None
                    else:
                        tls = _tls_enforced(cf_policies.get(logical_id))
                    if tls is False:
                        findings.append(Finding(
                            id="CF-S3-005",
                            title="S3 bucket allows requests without TLS",
                            severity="Medium",
                            category="Security",
                            file=res.file or str(template_path),
                            line=res.line,
                            evidence=f"{logical_id} ({rtype})",
                            recommendation=(
                                "No bucket policy in this template denies s3:* when aws:SecureTransport is false, "
                                "so the bucket accepts plain HTTP (AWS Security Hub control S3.5). "
                                "Add a bucket policy statement that denies those requests. "
                                "In CDK: enforceSSL: true."
                            ),
                        ))

                # --- RDS checks ---
                if ctype in ("db_instance", "rds_cluster"):
                    cluster_member = (
                        ctype == "db_instance" and "DBClusterIdentifier" in props
                    )
                    if not cluster_member:
                        storage_enc = props.get("StorageEncrypted")
                        if _flag(storage_enc) is False:
                            findings.append(Finding(
                                id="CF-RDS-001",
                                title="RDS storage encryption not enabled",
                                severity="High",
                                category="Security",
                                file=res.file or str(template_path),
                                line=res.line,
                                evidence=f"{logical_id} ({rtype})",
                                recommendation="Enable StorageEncrypted (and KMS CMK if required) for databases.",
                            ))

                        if _backup_retention_missing(props.get("BackupRetentionPeriod")):
                            findings.append(Finding(
                                id="CF-RDS-002",
                                title="RDS backup retention not set",
                                severity="Medium",
                                category="Reliability",
                                file=res.file or str(template_path),
                                line=res.line,
                                evidence=f"{logical_id} ({rtype})",
                                recommendation="Set BackupRetentionPeriod per RPO/RTO (e.g. 7–35 days).",
                            ))

                        maz = props.get("MultiAZ")
                        if ctype == "db_instance" and _flag(maz) is False:
                            findings.append(Finding(
                                id="CF-RDS-003",
                                title="RDS Multi-AZ not enabled",
                                severity="Medium",
                                category="Reliability",
                                file=res.file or str(template_path),
                                line=res.line,
                                evidence=f"{logical_id} ({rtype})",
                                recommendation="Enable MultiAZ for production workloads where high availability is required.",
                            ))

                        if _flag(props.get("DeletionProtection")) is False:
                            findings.append(Finding(
                                id="CF-RDS-005",
                                title="RDS deletion protection not enabled",
                                severity="Medium",
                                category="Reliability",
                                file=res.file or str(template_path),
                                line=res.line,
                                evidence=f"{logical_id} ({rtype})",
                                recommendation="Enable DeletionProtection for production databases to prevent accidental deletion.",
                            ))

                    if _flag(props.get("PubliclyAccessible")) is True:
                        findings.append(Finding(
                            id="CF-RDS-004",
                            title="RDS instance is publicly accessible",
                            severity="High",
                            category="Security",
                            file=res.file or str(template_path),
                            line=res.line,
                            evidence=f"{logical_id} ({rtype})",
                            recommendation="Set PubliclyAccessible to false unless the database must be reachable from the internet.",
                        ))

                    if ctype == "db_instance" and _is_large_instance_class(props.get("DBInstanceClass")):
                        findings.append(Finding(
                            id="CF-PERF-003",
                            title="RDS instance class is large — verify right-sizing",
                            severity="Low",
                            category="Performance Efficiency",
                            file=res.file or str(template_path),
                            line=res.line,
                            evidence=f"{logical_id} ({rtype})",
                            recommendation="Review DBInstanceClass against actual workload; consider right-sizing to reduce cost and improve efficiency.",
                        ))
                        estimates.apply(findings[-1], estimates.rds_instance(props))

                # --- EC2 instance metadata: IMDSv2 required ---
                if ctype == "instance":
                    imds = _imds_finding(
                        res, template_path, props.get("MetadataOptions"),
                        defers="LaunchTemplate" in props,
                    )
                    if imds is not None:
                        findings.append(imds)
                if ctype == "launch_template":
                    ltd = props.get("LaunchTemplateData")
                    if isinstance(ltd, dict) and not _is_intrinsic(ltd):
                        imds = _imds_finding(res, template_path, ltd.get("MetadataOptions"), defers=False)
                        if imds is not None:
                            findings.append(imds)

                # --- EC2 Instance: large instance right-sizing (Performance Efficiency) ---
                if ctype == "instance":
                    if _is_large_instance_class(props.get("InstanceType")):
                        findings.append(Finding(
                            id="CF-PERF-004",
                            title="EC2 instance type is large — verify right-sizing",
                            severity="Low",
                            category="Performance Efficiency",
                            file=res.file or str(template_path),
                            line=res.line,
                            evidence=f"{logical_id} ({rtype})",
                            recommendation="Review InstanceType against actual workload; consider right-sizing or autoscaling to match load.",
                        ))
                        estimates.apply(findings[-1], estimates.ec2_instance(props.get("InstanceType")))

                # --- RDS and Aurora settings beyond CF-RDS-001..005 ---
                if ctype in ("db_instance", "rds_cluster"):
                    findings.extend(_rds_settings_findings(res, template_path, param_groups))

                # --- Load balancers: ELBv2 attributes, listeners, target groups, Classic ---
                if ctype in ("lb", "lb_listener", "lb_target_group", "elb"):
                    findings.extend(_load_balancer_findings(res, template_path))

                # --- CloudTrail ---
                if ctype == "cloudtrail":
                    log = props.get("EnableLogFileValidation")
                    if _flag(log) is False:
                        findings.append(Finding(
                            id="CF-CT-001",
                            title="CloudTrail log file validation not enabled",
                            severity="Medium",
                            category="Operational Excellence",
                            file=res.file or str(template_path),
                            line=res.line,
                            evidence=f"{logical_id} ({rtype})",
                            recommendation="Enable log file validation for CloudTrail to detect tampering.",
                        ))
                    if _flag(props.get("IsMultiRegionTrail")) is False:
                        findings.append(Finding(
                            id="CF-CT-002",
                            title="CloudTrail is not multi-region",
                            severity="Low",
                            category="Operational Excellence",
                            file=res.file or str(template_path),
                            line=res.line,
                            evidence=f"{logical_id} ({rtype})",
                            recommendation="Consider enabling IsMultiRegionTrail for organization-wide audit coverage.",
                        ))
                    if not props.get("KmsKeyId"):
                        findings.append(Finding(
                            id="CF-CT-003",
                            title="CloudTrail log files not encrypted with KMS",
                            severity="Low",
                            category="Security",
                            file=res.file or str(template_path),
                            line=res.line,
                            evidence=f"{logical_id} ({rtype})",
                            recommendation="Use KmsKeyId to encrypt CloudTrail log files for integrity and compliance.",
                        ))
                    if not props.get("CloudWatchLogsLogGroupArn"):
                        findings.append(Finding(
                            id="CF-CT-004",
                            title="CloudTrail does not send events to CloudWatch Logs",
                            severity="Low",
                            category="Operational Excellence",
                            file=res.file or str(template_path),
                            line=res.line,
                            evidence=f"{logical_id} ({rtype})",
                            recommendation=(
                                "With no CloudWatchLogsLogGroupArn, trail events reach only S3, so nothing can alarm "
                                "on them as they happen. Set CloudWatchLogsLogGroupArn and CloudWatchLogsRoleArn "
                                "(Security Hub CloudTrail.5). In CDK: sendToCloudWatchLogs: true on the Trail."),
                        ))

                # --- VPC Flow Logs ---
                if ctype == "flow_log":
                    # Flow log exists; optional: check destination (CloudWatch Logs or S3)
                    pass  # Presence is good; no extra check for now

                # --- IAM policies (managed, inline, and on roles/users/groups) ---
                if ctype in _IAM_TYPES:
                    findings.extend(_iam_findings(res, template_path))
                if ctype == "iam_role":
                    findings.extend(_trust_findings(res, template_path))

                # --- gp2 volumes and unused Elastic IPs (cost estimates) ---
                if ctype == "ebs_volume":
                    gp2 = _gp2_finding(res, template_path)
                    if gp2 is not None:
                        findings.append(gp2)
                if ctype == "eip" and logical_id not in eips_in_use:
                    eip = _eip_finding(res, template_path)
                    if eip is not None:
                        findings.append(eip)

                # --- Secrets Manager rotation and Cognito user pools ---
                if ctype == "secretsmanager_secret" and not rotation_unlinked and logical_id not in rotated:
                    findings.append(_rotation_finding(res, template_path))
                if ctype == "cognito_user_pool":
                    findings.extend(_cognito_findings(res, template_path))

                # --- ECR repositories and ECS task definitions ---
                if ctype == "ecr_repository":
                    findings.extend(_ecr_findings(res, template_path))
                if ctype == "ecs_task_definition":
                    findings.extend(_ecs_findings(res, template_path))

                # --- S3 storage classes, DynamoDB autoscaling, launch template gp2 ---
                if ctype == "s3_bucket":
                    findings.extend(_s3_storage_findings(res, template_path))
                if ctype == "dynamodb_table" and not autoscaling_unlinked and logical_id not in autoscaled:
                    ddb = _autoscaling_finding(res, template_path)
                    if ddb is not None:
                        findings.append(ddb)
                if ctype == "launch_template":
                    gp2_devices = _gp2_block_devices(res, template_path)
                    if gp2_devices is not None:
                        findings.append(gp2_devices)

                # --- Previous-generation instance families ---
                findings.extend(generations.findings(res, template_path))
                findings.extend(generations.graviton_findings(res, template_path))

                # --- Stateful resources deleted with the stack ---
                if ctype in _STATEFUL_TYPES:
                    deletion = _deletion_finding(res, template_path)
                    if deletion is not None:
                        findings.append(deletion)

                # --- Public IPs on subnets and instances ---
                if ctype in ("subnet", "instance", "launch_template"):
                    findings.extend(_public_ip_findings(res, template_path))

                # --- CloudFront and WAF ---
                if ctype == "cloudfront_distribution":
                    findings.extend(_cloudfront_findings(res, template_path))
                if ctype in ("lb", "api_gateway_stage") and not waf_unlinked and logical_id not in waf_covered:
                    waf = _waf_finding(res, template_path)
                    if waf is not None:
                        findings.append(waf)

                # --- Encryption at rest / in transit for more data stores ---
                findings.extend(_encryption_findings(res, template_path))

                # --- Resource policies open to any principal (and KMS key policies) ---
                if ctype in ("resource_policy", "ecr_repository", "kms_key", "event_bus", "event_bus_policy"):
                    public = _public_policy_finding(res, template_path)
                    if public is not None:
                        findings.append(public)
                if ctype == "lambda_permission":
                    public = _public_lambda_permission(res, template_path)
                    if public is not None:
                        findings.append(public)

                # --- Lambda ---
                if ctype in ("lambda_function", "lambda_url"):
                    findings.extend(_lambda_access_findings(res, template_path))
                if ctype == "lambda_function":
                    deprecated = _runtime_finding(res, template_path)
                    if deprecated is not None:
                        findings.append(deprecated)
                    if _unset(props.get("DeadLetterConfig"), "TargetArn"):
                        findings.append(Finding(
                            id="CF-LAM-001",
                            title="Lambda function has no dead-letter configuration",
                            severity="Medium",
                            category="Reliability",
                            file=res.file or str(template_path),
                            line=res.line,
                            evidence=f"{logical_id} ({rtype})",
                            recommendation="Configure DeadLetterConfig (SQS or SNS) for async invocations to capture failed events.",
                        ))
                    tracing = props.get("TracingConfig")
                    if tracing is None or (_readable(tracing) and tracing.get("Mode") in (None, "PassThrough")):
                        findings.append(Finding(
                            id="CF-LAM-002",
                            title="Lambda active tracing (X-Ray) not enabled",
                            severity="Low",
                            category="Observability",
                            file=res.file or str(template_path),
                            line=res.line,
                            evidence=f"{logical_id} ({rtype})",
                            recommendation="Set TracingConfig.Mode to Active for X-Ray tracing.",
                        ))
                    archs = props.get("Architectures") or []
                    if isinstance(archs, str):
                        archs = [archs]
                    # An intrinsic (!If, !Ref) decides the arch at deploy time: no finding.
                    arch_known = isinstance(archs, list) and all(isinstance(a, str) for a in archs)
                    if arch_known and "arm64" not in [a.lower() for a in archs]:
                        findings.append(Finding(
                            id="CF-PERF-001",
                            title="Lambda function does not use ARM64 (Graviton)",
                            severity="Low",
                            category="Performance Efficiency",
                            file=res.file or str(template_path),
                            line=res.line,
                            evidence=f"{logical_id} ({rtype})",
                            recommendation="Consider Architectures: [arm64] for better price-performance. In CDK: architecture: lambda.Architecture.ARM_64.",
                        ))

                # --- DynamoDB ---
                if ctype == "dynamodb_table":
                    if _flag_off(props.get("PointInTimeRecoverySpecification"), "PointInTimeRecoveryEnabled"):
                        findings.append(Finding(
                            id="CF-DDB-001",
                            title="DynamoDB point-in-time recovery not enabled",
                            severity="Medium",
                            category="Reliability",
                            file=res.file or str(template_path),
                            line=res.line,
                            evidence=f"{logical_id} ({rtype})",
                            recommendation="Enable PointInTimeRecoverySpecification.PointInTimeRecoveryEnabled for backup.",
                        ))
                    sse = props.get("SSESpecification")
                    if _flag_off(sse, "SSEEnabled") and not (isinstance(sse, dict) and sse.get("SSEType")):
                        findings.append(Finding(
                            id="CF-DDB-002",
                            title="DynamoDB server-side encryption not explicitly enabled",
                            severity="Medium",
                            category="Security",
                            file=res.file or str(template_path),
                            line=res.line,
                            evidence=f"{logical_id} ({rtype})",
                            recommendation="Enable SSESpecification (SSEEnabled or SSEType: KMS) for encryption at rest.",
                        ))

                # --- Security groups, network ACLs and transit gateways ---
                if ctype in ("security_group", "security_group_ingress_rule", "security_group_egress_rule"):
                    findings.extend(_security_group_findings(
                        res, template_path, default_egress_open=(
                            ctype == "security_group" and res.source_type.startswith("AWS::"))))
                if ctype in ("network_acl_entry", "network_acl"):
                    findings.extend(_nacl_findings(res, template_path))
                if ctype == "transit_gateway" and props.get("AutoAcceptSharedAttachments") == "enable":
                    findings.append(Finding(
                        id="CF-TGW-001",
                        title="Transit gateway accepts shared attachments automatically",
                        severity="Medium",
                        category="Security",
                        file=res.file or str(template_path),
                        line=res.line,
                        evidence=f"{logical_id} ({rtype})",
                        recommendation=(
                            "Set AutoAcceptSharedAttachments: disable, so a VPC from an account the "
                            "gateway is shared with is attached only once you accept it "
                            "(Security Hub EC2.23). In Terraform: auto_accept_shared_attachments = \"disable\"."
                        ),
                    ))

                # --- CloudWatch Logs ---
                if ctype == "cloudwatch_log_group":
                    if props.get("RetentionInDays") is None:
                        findings.append(Finding(
                            id="CF-CW-001",
                            title="Log group has no retention period (infinite retention)",
                            severity="Low",
                            category="Cost Optimization",
                            file=res.file or str(template_path),
                            line=res.line,
                            evidence=f"{logical_id} ({rtype})",
                            recommendation="Set RetentionInDays to limit cost and meet compliance (e.g. 30–365 days).",
                        ))
                    if not props.get("KmsKeyId"):
                        findings.append(Finding(
                            id="CF-CW-002",
                            title="Log group not encrypted with KMS",
                            severity="Low",
                            category="Security",
                            file=res.file or str(template_path),
                            line=res.line,
                            evidence=f"{logical_id} ({rtype})",
                            recommendation="Set KmsKeyId for encryption at rest where required by compliance.",
                        ))

                # --- SQS ---
                if ctype == "sqs_queue":
                    if _flag(props.get("SqsManagedSseEnabled")) is False and not props.get("KmsMasterKeyId"):
                        findings.append(Finding(
                            id="CF-SQS-001",
                            title="SQS queue server-side encryption not explicitly configured",
                            severity="Low",
                            category="Security",
                            file=res.file or str(template_path),
                            line=res.line,
                            evidence=f"{logical_id} ({rtype})",
                            recommendation="Enable SqsManagedSseEnabled or set KmsMasterKeyId for encryption.",
                        ))
                    redrive = props.get("RedrivePolicy")
                    has_dlq = False if redrive is None else _redrive_has_dlq(redrive)
                    if has_dlq is False:
                        findings.append(Finding(
                            id="CF-SQS-002",
                            title="SQS queue has no redrive policy (dead-letter queue)",
                            severity="Low",
                            category="Reliability",
                            file=res.file or str(template_path),
                            line=res.line,
                            evidence=f"{logical_id} ({rtype})",
                            recommendation="Consider RedrivePolicy with deadLetterTargetArn for failed messages.",
                        ))

                # --- API Gateway Stage (REST and V2) ---
                if ctype == "api_gateway_stage":
                    if _unset(props.get("AccessLogSetting"), "DestinationArn"):
                        findings.append(Finding(
                            id="CF-APIGW-001",
                            title="API Gateway REST stage access logging not enabled",
                            severity="Low",
                            category="Observability",
                            file=res.file or str(template_path),
                            line=res.line,
                            evidence=f"{logical_id} ({rtype})",
                            recommendation="Set AccessLogSetting with DestinationArn (e.g. CloudWatch Logs) for audit.",
                        ))
                    if _flag(props.get("TracingEnabled")) is False:
                        findings.append(Finding(
                            id="CF-APIGW-002",
                            title="API Gateway stage X-Ray tracing not enabled",
                            severity="Low",
                            category="Observability",
                            file=res.file or str(template_path),
                            line=res.line,
                            evidence=f"{logical_id} ({rtype})",
                            recommendation="Set TracingEnabled to true for X-Ray. DataTraceEnabled logs full bodies and is not tracing.",
                        ))
                if ctype == "apigatewayv2_stage":
                    if _unset(props.get("AccessLogSettings"), "DestinationArn"):
                        findings.append(Finding(
                            id="CF-APIGW-V2-001",
                            title="API Gateway V2 stage access logging not enabled",
                            severity="Low",
                            category="Observability",
                            file=res.file or str(template_path),
                            line=res.line,
                            evidence=f"{logical_id} ({rtype})",
                            recommendation="Set AccessLogSettings.DestinationArn for access logs.",
                        ))
                    if _flag(props.get("TracingEnabled")) is False:
                        findings.append(Finding(
                            id="CF-APIGW-V2-002",
                            title="API Gateway V2 stage X-Ray tracing not enabled",
                            severity="Low",
                            category="Observability",
                            file=res.file or str(template_path),
                            line=res.line,
                            evidence=f"{logical_id} ({rtype})",
                            recommendation="Set TracingEnabled to true for X-Ray. DataTraceEnabled logs full bodies and is not tracing.",
                        ))

                # --- Auto Scaling Group: Spot / mixed instances (Sustainability) ---
                if ctype == "autoscaling_group":
                    mixed = props.get("MixedInstancesPolicy") or {}
                    inst_dist = (mixed.get("InstancesDistribution") if _readable(mixed) else None) or {}
                    spot_max = inst_dist.get("SpotMaxPrice") if _readable(inst_dist) else None
                    spot_strategy = inst_dist.get("SpotAllocationStrategy") if _readable(inst_dist) else None
                    has_spot = spot_max is not None or spot_strategy is not None
                    unread = (mixed and not _readable(mixed)) or (inst_dist and not _readable(inst_dist))
                    if not has_spot and not unread:
                        findings.append(Finding(
                            id="CF-SUST-001",
                            title="Auto Scaling Group does not use Spot or mixed instances",
                            severity="Low",
                            category="Sustainability",
                            file=res.file or str(template_path),
                            line=res.line,
                            evidence=f"{logical_id} ({rtype})",
                            recommendation=(
                                "Consider MixedInstancesPolicy with Spot (InstancesDistribution.SpotMaxPrice or SpotAllocationStrategy) "
                                "for fault-tolerant workloads to reduce cost and improve sustainability. In CDK: use mixedInstancesPolicy."
                            ),
                        ))

                # --- ECS Service: Fargate Spot (Sustainability) ---
                if ctype == "ecs_service":
                    strat = props.get("CapacityProviderStrategy") or []
                    if isinstance(strat, dict):
                        strat = [strat]
                    provider_names = [s.get("CapacityProvider") or s.get("capacityProvider") for s in strat if s]
                    has_fargate_spot = any(
                        p and ("SPOT" in str(p).upper() or "FARGATE_SPOT" in str(p))
                        for p in provider_names
                    )
                    launch = props.get("LaunchType")
                    launch_type = launch.upper() if type(launch) is str else ""
                    uses_fargate = launch_type == "FARGATE" or any(
                        p and "FARGATE" in str(p).upper() for p in provider_names
                    )
                    if uses_fargate and not has_fargate_spot:
                        findings.append(Finding(
                            id="CF-SUST-002",
                            title="ECS Fargate service does not use FARGATE_SPOT",
                            severity="Low",
                            category="Sustainability",
                            file=res.file or str(template_path),
                            line=res.line,
                            evidence=f"{logical_id} ({rtype})",
                            recommendation=(
                                "Consider CapacityProviderStrategy including FARGATE_SPOT for interruptible tasks "
                                "to reduce cost and improve sustainability. In CDK: capacityProviderStrategies with FARGATE_SPOT."
                            ),
                        ))

                # --- EKS ---
                if ctype == "eks_cluster":
                    if _eks_log_types(props) is False:
                        findings.append(Finding(
                            id="CF-EKS-001",
                            title="EKS cluster control plane logging not enabled",
                            severity="Low",
                            category="Operational Excellence",
                            file=res.file or str(template_path),
                            line=res.line,
                            evidence=f"{logical_id} ({rtype})",
                            recommendation="Enable Logging.ClusterLogging for api, audit, or authenticator log types.",
                        ))
                    open_cidrs = _eks_public_endpoint(props.get("ResourcesVpcConfig", {}))
                    if open_cidrs:
                        findings.append(Finding(
                            id="CF-EKS-002",
                            title="EKS cluster API endpoint is public to the internet",
                            severity="High",
                            category="Security",
                            file=res.file or str(template_path),
                            line=res.line,
                            evidence=f"{logical_id} ({rtype})",
                            recommendation=(
                                f"The Kubernetes API endpoint accepts requests from {', '.join(open_cidrs)}. "
                                "EndpointPublicAccess defaults to true and PublicAccessCidrs to 0.0.0.0/0. "
                                "Set EndpointPrivateAccess: true and EndpointPublicAccess: false, or limit "
                                "PublicAccessCidrs to known ranges. "
                                "In CDK: set endpointAccess to eks.EndpointAccess.PRIVATE, or restrict PUBLIC_AND_PRIVATE with onlyFrom."
                            ),
                        ))
                    encrypted = _eks_encrypts_secrets(props.get("EncryptionConfig"))
                    if encrypted is False:
                        minor = _k8s_minor(props.get("Version"))
                        old = minor is not None and minor < 28
                        version_note = (
                            f"This cluster runs Kubernetes 1.{minor}, before the default envelope "
                            "encryption of Kubernetes API data that EKS applies from 1.28. "
                            if old else
                            "From Kubernetes 1.28, EKS encrypts Kubernetes API data with an AWS-owned "
                            "key by default. A customer-managed key adds key policy control, rotation, "
                            "and CloudTrail records of its use. "
                        )
                        findings.append(Finding(
                            id="CF-EKS-003",
                            title="EKS secrets are not encrypted with a customer-managed KMS key",
                            severity="Medium" if old else "Low",
                            category="Security",
                            file=res.file or str(template_path),
                            line=res.line,
                            evidence=f"{logical_id} ({rtype})",
                            recommendation=(
                                version_note
                                + "Add EncryptionConfig with Provider.KeyArn set to a KMS key and Resources: [secrets]. "
                                "In CDK: secretsEncryptionKey: kmsKey."
                            ),
                        ))

        except Exception as exc:
            warnings.append(
                f"CF rules skipped resource {logical_id} in {template_path.name}: {exc}"
            )
        if res.unresolved:
            findings[first_new:] = [
                f for f in findings[first_new:]
                if not (CHECK_PROPERTIES.get(f.id, frozenset()) & res.unresolved)
            ]
        _one_saving_per_instance(findings[first_new:])

    # --- Required tag policy (config tags.required; off without one) ---
    findings.extend(tag_policy.findings(resources, template_path))
    findings.extend(tag_policy.lifetime_findings(resources, template_path))

    # --- Production-grade spend in dev and staging stacks ---
    stack_env = environments.resolve(template_path, resources)
    if stack_env in ("dev", "staging"):
        findings.extend(nonprod.findings(resources, template_path, stack_env))

    # --- Stack cost: price every resource live pricing covers (report cost section) ---
    stack_cost.record(template_path, resources)

    # --- VPC endpoints (template-level: VPC present but no endpoints) ---
    if vpc_count > 0 and vpce_count == 0:
        findings.append(Finding(
            id="CF-VPC-001",
            title="VPC has no VPC endpoints in this template",
            severity="Low",
            category="Best Practices",
            file=_anchor("vpc")[0],
            line=_anchor("vpc")[1],
            evidence=f"Template has {vpc_count} VPC(s) and 0 VPCEndpoint(s)" + _anchor("vpc")[2],
            recommendation=(
                "Consider adding VPC endpoints (gateway for S3/DynamoDB, or interface for AWS APIs) "
                "to keep traffic within the network and reduce NAT costs."
            ),
        ))

    # --- VPC Flow Logs (template-level: VPC present but no flow log) ---
    if vpc_count > 0 and flow_log_count == 0:
        findings.append(Finding(
            id="CF-FL-001",
            title="VPC has no flow logs in this template",
            severity="Low",
            category="Operational Excellence",
            file=_anchor("vpc")[0],
            line=_anchor("vpc")[1],
            evidence=f"Template has {vpc_count} VPC(s) and 0 FlowLog(s)" + _anchor("vpc")[2],
            recommendation="Add AWS::EC2::FlowLog for network troubleshooting and security analysis.",
        ))

    # --- Patching (template-level: EC2 compute but no patch baseline or patch run) ---
    if count("instance", "autoscaling_group", "launch_template") and not _patching_defined(resources):
        file, line, label = _anchor("instance", "autoscaling_group", "launch_template")
        findings.append(Finding(
            id="CF-PATCH-001",
            title=CF_TITLES["CF-PATCH-001"],
            severity="Medium",
            category="Operational Excellence",
            file=file,
            line=line,
            evidence=(
                "Template has EC2 instances, Auto Scaling groups or launch templates and no "
                "SSM patch baseline, AWS-RunPatchBaseline association or maintenance window "
                "task" + label
            ),
            recommendation=_PATCH_RECOMMENDATION,
        ))

    # --- Caching (template-level: an API or ALB with no cache layer in front or behind) ---
    if cache_workloads and not has_cache and not _may_be_out_of_sight(resources, _CACHE_TF_TYPES):
        file, line, label = _at(cache_workloads[0])
        findings.append(Finding(
            id="CF-PERF-002",
            title="Consider CloudFront or ElastiCache for caching",
            severity="Low",
            category="Performance Efficiency",
            file=file,
            line=line,
            evidence="Template has an API Gateway API or an Application Load Balancer and no CloudFront, "
                     "ElastiCache, API cache or DAX" + label,
            recommendation="Consider CloudFront (for APIs/static content), an API Gateway cache, ElastiCache "
                           "or DAX (for data) to improve latency and efficiency.",
        ))

    # --- NAT Gateway cost (template-level) ---
    if nat_count > 0:
        findings.append(Finding(
            id="CF-COST-002",
            title="NAT Gateway incurs data processing cost",
            severity="Low",
            category="Cost Optimization",
            file=_anchor("nat_gateway")[0],
            line=_anchor("nat_gateway")[1],
            evidence=f"Template has {nat_count} NAT Gateway(s)" + _anchor("nat_gateway")[2],
            recommendation="Consider VPC endpoints (S3, DynamoDB, or interface endpoints) to reduce NAT data processing costs.",
        ))
        estimates.apply(findings[-1], estimates.nat_gateways(nat_count))

    # --- Gateway endpoints: S3 and DynamoDB through a NAT gateway (CF-VPC-002/003) ---
    findings.extend(_gateway_endpoint_findings(resources, template_path, _at))

    # --- Step Functions, EventBridge and SQS error handling ---
    findings.extend(_error_handling_findings(resources, template_path))

    # --- Redshift, DocumentDB and Neptune beyond encryption ---
    findings.extend(_warehouse_findings(resources, template_path))

    # --- OpenSearch, MSK and Kinesis access and resilience ---
    findings.extend(_search_streaming_findings(resources, template_path))

    # --- KMS key rotation and deletion window, SSM parameters ---
    findings.extend(_kms_ssm_findings(resources, template_path))

    # --- CodeBuild and CodePipeline ---
    findings.extend(_ci_cd_findings(resources, template_path))

    # --- DynamoDB, ElastiCache and EFS resilience and access ---
    findings.extend(_data_store_findings(resources, template_path))

    # --- IAM users: console passwords, access keys, policies attached directly ---
    findings.extend(_identity_findings(resources, template_path))

    # --- GuardDuty, Security Hub, AWS Config, Macie and Budgets a repo defines ---
    findings.extend(_account_baseline_findings(resources, template_path))

    # --- Telemetry, log analysis, cost alerts and storage that grows or expires ---
    findings.extend(_practice_findings(resources, template_path))

    # --- The parts of CDK rules the per-resource checks skip: NACLs, Aurora members, ECS scaling ---
    findings.extend(_cdk_parity_findings(resources, template_path))

    # --- Lambda: SnapStart for Java, a VPC for functions that reach a private store ---
    findings.extend(_lambda_property_findings(resources, template_path))

    # --- ECS network, secrets, logging, platform, insights and sizing; EKS version ---
    findings.extend(_container_findings(resources, template_path))

    # --- Auto Scaling groups and launch configurations ---
    findings.extend(_autoscaling_findings(resources, template_path))

    # --- Athena workgroups, Glue jobs and security configurations, Firehose delivery streams ---
    findings.extend(_analytics_findings(resources, template_path))

    # --- CloudFront logging, price class, compression, origins, certificates, caching ---
    findings.extend(_cloudfront_settings_findings(resources, template_path))

    # --- S3 bucket ACLs and ownership, replication, S3 Bucket Keys ---
    findings.extend(_s3_settings_findings(resources, template_path))

    # --- EMR clusters and security configurations, DMS replication instances and endpoints ---
    findings.extend(_emr_dms_findings(resources, template_path))

    # --- SageMaker notebooks and endpoint configs, FSx file systems ---
    findings.extend(_sagemaker_fsx_findings(resources, template_path))

    # --- MemoryDB snapshots and EventBridge archive retention ---
    findings.extend(_retention_findings(resources, template_path))

    # --- Log groups a service creates at deploy time, with no retention ---
    findings.extend(_implicit_log_group_findings(resources, template_path))

    # --- Bedrock agents and logging, SageMaker endpoint monitoring: an AI workload only ---
    if ai_on:
        findings.extend(_ai_findings(resources, template_path))

    # --- AppSync, Transfer Family, App Runner and Elastic Beanstalk ---
    findings.extend(_app_services_findings(resources, template_path))

    # --- Route 53, ACM and Global Accelerator ---
    findings.extend(_dns_certificate_findings(resources, template_path))

    # --- CloudWatch alarms and dashboards; S3 data events on a trail ---
    findings.extend(_monitoring_findings(resources, template_path))
    findings.extend(_telemetry_findings(resources, template_path))
    findings.extend(_automation_findings(resources, template_path))
    findings.extend(_demand_findings(resources, template_path))

    # --- Accelerators, instance store, EBS copies and backups of recreatable data (SUS 4, SUS 5) ---
    findings.extend(_sustainability_findings(resources, template_path))

    # --- AWS Backup vaults, plans and which resources they select ---
    findings.extend(_backup_findings(resources, template_path))

    # --- API Gateway auth, TLS, throttling, validation and caching ---
    findings.extend(_api_gateway_findings(resources, template_path))

    # --- Lambda timeouts against their triggers, and VPC functions in one AZ ---
    findings.extend(_lambda_wiring_findings(resources, template_path))

    # --- Lambda functions that call each other directly, with no queue between (REL 4) ---
    findings.extend(_lambda_chain_findings(resources, template_path))

    # --- Network: one NAT gateway for several AZs, transit gateways without flow logs ---
    findings.extend(_nat_single_az_findings(resources, template_path, _at))
    findings.extend(_tgw_flow_log_findings(resources, template_path, _at))

    # --- Network topology: tiers in one AZ, full VPC CIDRs, peering meshes (REL 2) ---
    findings.extend(_network_topology_findings(resources, template_path, _at))

    # --- Launch template Spot (template-level: LTs without Spot when no ASG) ---
    if launch_templates_without_spot > 0 and asg_count == 0:
        findings.append(Finding(
            id="CF-SUST-003",
            title="Launch template(s) do not use Spot",
            severity="Low",
            category="Sustainability",
            file=_at(first_lt_without_spot)[0],
            line=_at(first_lt_without_spot)[1],
            evidence=f"Template has {launch_templates_without_spot} LaunchTemplate(s) without Spot" + _at(first_lt_without_spot)[2],
            recommendation=(
                "Consider InstanceMarketOptions.MarketType: spot for interruptible workloads "
                "to reduce cost and improve sustainability."
            ),
        ))

    # De-dup by (id, evidence, file) for this template
    dedup = {}
    for f in findings:
        key = (f.id, f.file, f.evidence)
        dedup[key] = f
    # Record the stack's environment; some rules are skipped or softened outside prod.
    return environments.apply(list(dedup.values()), template_path, resources)


def _parameter_findings(template_path: Path, doc: dict) -> List[Finding]:
    """CF-PAR-001 (secret-named parameter without NoEcho) and CF-PAR-002 (with a Default).

    Parameters resolved from SSM (Type AWS::SSM::Parameter::Value<...>) hold no value of
    their own and are not reported.
    """
    params = doc.get("Parameters")
    out: List[Finding] = []
    for name, body in params.items() if isinstance(params, dict) else []:
        if type(name) is not str or not isinstance(body, dict):
            continue
        if not is_secret_name(name):
            continue
        ptype = body.get("Type")
        if type(ptype) is str and "AWS::SSM::Parameter" in ptype:  # incl. List<AWS::SSM::...>
            continue
        evidence = f"{name} (Parameter)"
        use_instead = (
            "Use a dynamic reference instead, such as "
            "'{{resolve:secretsmanager:my-secret:SecretString:password}}' or "
            "'{{resolve:ssm-secure:/my/parameter}}', or pass the secret's ARN. "
            "In CDK: create a secretsmanager.Secret and pass its secretValue."
        )
        default = body.get("Default")
        committed = (isinstance(default, str) and default != "") or (
            isinstance(default, (int, float)) and not isinstance(default, bool)
        )
        no_echo = _flag(body.get("NoEcho")) is True
        if committed:
            out.append(Finding(
                id="CF-PAR-002",
                title="Template parameter has a secret as its default value",
                severity="High",
                category="Security",
                file=str(template_path),
                line=None,
                evidence=evidence,
                recommendation=(
                    f"{name} looks like a secret and has a Default, so the value is committed "
                    "with the template"
                    + ("" if no_echo else ", and NoEcho is not true, so it also shows in stack events")
                    + f". Remove the Default and rotate the secret. {use_instead}"
                ),
            ))
        elif not no_echo:
            out.append(Finding(
                id="CF-PAR-001",
                title="Secret template parameter is not NoEcho",
                severity="Medium",
                category="Security",
                file=str(template_path),
                line=None,
                evidence=evidence,
                recommendation=(
                    f"{name} looks like a secret but NoEcho is not true, so its value shows in "
                    f"the console, the API and stack events. Set NoEcho: true. {use_instead}"
                ),
            ))
    return out


def _committed(default: Any) -> bool:
    """A default that puts a value in the repo: a non-empty string, a number, or a
    non-empty list or map."""
    if isinstance(default, bool) or (isinstance(default, str) and type(default) is not str):
        return False  # an expression (Terraform allows none here), not a literal value
    if isinstance(default, str):
        return default != ""
    if isinstance(default, (int, float)):
        return True
    return isinstance(default, (list, dict)) and len(default) > 0


def terraform_variable_findings(variables: List[TfVariable]) -> List[Finding]:
    """CF-PAR-001 / CF-PAR-002 for a Terraform root module's input variables.

    A variable named like a secret without sensitive = true shows its value in plan and
    apply output (Medium); one with a non-empty default commits the secret (High).
    """
    use_instead = (
        "Read the secret where it is used instead, with data "
        '"aws_secretsmanager_secret_version" or data "aws_ssm_parameter", or let the '
        "service manage it (manage_master_user_password = true for RDS)."
    )
    out: List[Finding] = []
    for var in variables:
        if not is_secret_name(var.name):
            continue
        sensitive_flag = _flag(var.sensitive)
        sensitive = sensitive_flag is True
        evidence = f"var.{var.name} (variable)"
        if _committed(var.default):
            out.append(Finding(
                id="CF-PAR-002",
                title="Terraform variable has a secret as its default value",
                severity="High",
                category="Security",
                file=var.file,
                line=var.line,
                evidence=evidence,
                recommendation=(
                    f"{var.name} looks like a secret and has a default, so the value is committed "
                    "with the code"
                    + ("" if sensitive else ", and sensitive is not true, so it also shows in plan output")
                    + f". Remove the default and rotate the secret. {use_instead}"
                ),
            ))
        elif sensitive_flag is False:  # unset or false; an expression is not judged
            out.append(Finding(
                id="CF-PAR-001",
                title="Secret Terraform variable is not sensitive",
                severity="Medium",
                category="Security",
                file=var.file,
                line=var.line,
                evidence=evidence,
                recommendation=(
                    f"{var.name} looks like a secret but sensitive is not true, so its value shows "
                    f"in plan and apply output. Set sensitive = true. {use_instead}"
                ),
            ))
    return out


def _run_cf_rules_on_template(
    template_path: Path,
    doc: dict,
    warnings: list[str] | None = None,
    lines: dict[str, int] | None = None,
) -> List[Finding]:
    """Parse one CloudFormation template into resources and run the CF-* checks on them."""
    if warnings is None:
        warnings = []
    resources = resources_from_cf_template(template_path, doc, warnings, lines)
    parameters = environments.apply(_parameter_findings(template_path, doc), template_path, resources)
    return run_resource_checks(resources, template_path, warnings) + parameters


def _store_repo_relative(findings: List[Finding], repo_path: Path | None) -> None:
    if repo_path is None:
        return
    for finding in findings:
        if finding.file:
            finding.file = to_repo_relative(finding.file, repo_path)


def drop_static_covered_by_cf(findings: List[Finding]) -> List[Finding]:
    """Drop a static finding when a CloudFormation finding already covers that control and
    answers the same Well-Architected question. When the two answer different questions, both
    stay, so each question shows its finding."""
    from aws_arch_agent.rules.well_architected import question_of

    findings = usage_signals.drop_sized(findings)
    covered = {
        sid for f in findings for sid in CF_COVERS_STATIC.get(f.id, ())
        if question_of(sid) == question_of(f.id)
    }
    if environments.only_nonprod():
        # Every stack is dev or staging: the CDK source Multi-AZ advice is prod-only.
        covered |= set(environments.PROD_ONLY_STATIC)
    if tag_policy.policy_checked():
        # Templates were checked against the tag policy, which replaces the repo-wide guesses.
        # A guess on another question stays when the policy check reports, so that question
        # still shows the missing tags.
        tag_questions = {question_of(f.id) for f in findings if f.id == "CF-TAG-001"}
        covered |= {
            sid for sid in tag_policy.REPLACED_STATIC_RULES
            if not tag_questions or question_of(sid) in tag_questions
        }
    if not covered:
        return findings
    return [f for f in findings if f.id not in covered]


def run_cf_rules_from_paths(
    template_paths: List[Path],
    repo_path: Path | None = None,
    warnings: list[str] | None = None,
) -> List[Finding]:
    """Run template-level checks on a list of template paths (JSON or YAML); return list of findings."""
    if warnings is None:
        warnings = []
    findings: List[Finding] = []
    total = len(template_paths)
    for index, p in enumerate(template_paths, start=1):
        report(f"Template {p.name} ({index}/{total})")
        doc, lines, error = _read_template_with_lines(p)
        if error:
            warnings.append(error)
            continue
        try:
            findings.extend(_run_cf_rules_on_template(p, doc, warnings, lines))
        except Exception as exc:
            warnings.append(f"CF rules failed on {p.name}: {exc}")
    dedup = {}
    for f in findings:
        key = (f.id, f.file, f.evidence)
        dedup[key] = f
    result = list(dedup.values())
    _store_repo_relative(result, repo_path)
    return result


def run_cf_rules(
    cdk_out: Path,
    repo_path: Path | None = None,
    warnings: list[str] | None = None,
) -> List[Finding]:
    """Run template-level checks on all *.template.json under cdk_out; return list of findings."""
    templates = list_cf_templates(cdk_out)
    root = repo_path if repo_path is not None else cdk_out.parent
    return run_cf_rules_from_paths(templates, repo_path=root, warnings=warnings)
