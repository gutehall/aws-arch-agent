"""Suggested fixes for CF-* findings, written in the language of the source they came from.

A raw CloudFormation template gets a CloudFormation snippet and a Terraform root module
gets an HCL snippet, so the reader edits the file the finding points at. Findings on
`cdk synth` output are left alone: the fix belongs in the CDK app, and their
recommendations already carry the CDK hint.
"""
from __future__ import annotations

import re
from string import Template
from typing import Literal

from aws_arch_agent.models import Finding
from aws_arch_agent.rules import eks_versions

FixLanguage = Literal["cloudformation", "terraform"]

# "Logical (AWS::Type)" or "aws_type.name (aws_type)"; template-level evidence ends "(aws_type.name)".
_RESOURCE_EVIDENCE = re.compile(r"^(?P<name>\S+) \((?P<type>[^)]+)\)$")
_ANCHOR_EVIDENCE = re.compile(r"\((?P<address>aws_[a-z0-9_]+\.[A-Za-z0-9_-]+)\)$")
# CF-LAM-003 names the runtime to move to in its recommendation ("Move to nodejs24.x.").
_MOVE_TO = re.compile(r"Move to (?P<runtime>[a-z0-9.-]+)\.")
_CDK_HINT = re.compile(r"\s*In CDK:[^.]*(?:\.[A-Za-z_][^.]*)*\.?\s*$")

# $name: CloudFormation logical id; $tf_type / $tf_name: Terraform resource address parts.
_CLOUDFORMATION: dict[str, str] = {
    "CF-S3-001": """$name:
  Type: AWS::S3::Bucket
  Properties:
    PublicAccessBlockConfiguration:
      BlockPublicAcls: true
      IgnorePublicAcls: true
      BlockPublicPolicy: true
      RestrictPublicBuckets: true""",
    "CF-S3-002": """$name:
  Type: AWS::S3::Bucket
  Properties:
    BucketEncryption:
      ServerSideEncryptionConfiguration:
        - ServerSideEncryptionByDefault:
            SSEAlgorithm: AES256""",
    "CF-S3-003": """$name:
  Type: AWS::S3::Bucket
  Properties:
    VersioningConfiguration:
      Status: Enabled""",
    "CF-S3-004": """$name:
  Type: AWS::S3::Bucket
  Properties:
    LoggingConfiguration:
      DestinationBucketName: !Ref AccessLogBucket
      LogFilePrefix: $name/""",
    "CF-S3-005": """${name}Policy:
  Type: AWS::S3::BucketPolicy
  Properties:
    Bucket: !Ref $name
    PolicyDocument:
      Version: "2012-10-17"
      Statement:
        - Sid: DenyInsecureTransport
          Effect: Deny
          Principal: "*"
          Action: s3:*
          Resource:
            - !GetAtt $name.Arn
            - !Sub "$${$name.Arn}/*"
          Condition:
            Bool:
              aws:SecureTransport: "false\"""",
    "CF-RDS-001": """$name:
  Type: $type
  Properties:
    StorageEncrypted: true""",
    "CF-RDS-002": """$name:
  Type: $type
  Properties:
    BackupRetentionPeriod: 7""",
    "CF-RDS-003": """$name:
  Type: AWS::RDS::DBInstance
  Properties:
    MultiAZ: true""",
    "CF-RDS-003:AWS::RDS::DBCluster": """# Aurora fails over to a replica: add a second instance to $name.
${name}Reader:
  Type: AWS::RDS::DBInstance
  Properties:
    DBClusterIdentifier: !Ref $name
    Engine: aurora-postgresql # the cluster's engine
    DBInstanceClass: db.r6g.large # the writer's class""",
    "CF-RDS-004": """$name:
  Type: $type
  Properties:
    PubliclyAccessible: false""",
    "CF-RDS-005": """$name:
  Type: $type
  Properties:
    DeletionProtection: true""",
    "CF-PERF-003": """$name:
  Type: AWS::RDS::DBInstance
  Properties:
    DBInstanceClass: db.m6g.large  # size to measured load""",
    "CF-EC2-001": """$name:
  Type: AWS::EC2::Instance
  Properties:
    MetadataOptions:
      HttpTokens: required
      HttpEndpoint: enabled""",
    "CF-EC2-001:AWS::EC2::LaunchTemplate": """$name:
  Type: AWS::EC2::LaunchTemplate
  Properties:
    LaunchTemplateData:
      MetadataOptions:
        HttpTokens: required
        HttpEndpoint: enabled""",
    "CF-PERF-004": """$name:
  Type: AWS::EC2::Instance
  Properties:
    InstanceType: m7g.large  # size to measured load""",
    "CF-ALB-001": """$name:
  Type: AWS::ElasticLoadBalancingV2::LoadBalancer
  Properties:
    LoadBalancerAttributes:
      - Key: access_logs.s3.enabled
        Value: "true"
      - Key: access_logs.s3.bucket
        Value: !Ref AccessLogBucket""",
    "CF-CT-001": """$name:
  Type: AWS::CloudTrail::Trail
  Properties:
    EnableLogFileValidation: true""",
    "CF-CT-002": """$name:
  Type: AWS::CloudTrail::Trail
  Properties:
    IsMultiRegionTrail: true""",
    "CF-CT-003": """$name:
  Type: AWS::CloudTrail::Trail
  Properties:
    KmsKeyId: !Ref TrailKey""",
    "CF-CT-004": """$name:
  Type: AWS::CloudTrail::Trail
  Properties:
    CloudWatchLogsLogGroupArn: !GetAtt TrailLogGroup.Arn
    CloudWatchLogsRoleArn: !GetAtt TrailLogsRole.Arn""",
    "CF-CT-005": """$name:
  Type: AWS::CloudTrail::Trail
  Properties:
    EventSelectors:
      - ReadWriteType: All
        DataResources:
          - Type: AWS::S3::Object
            Values:
              - !Sub '$${SensitiveBucket.Arn}/'""",
    "CF-ALARM-001": """# For a Lambda function. Use the metric and dimension of the resource you watch.
${name}ErrorsAlarm:
  Type: AWS::CloudWatch::Alarm
  Properties:
    Namespace: AWS/Lambda
    MetricName: Errors
    Dimensions:
      - Name: FunctionName
        Value: !Ref $name
    Statistic: Sum
    Period: 300
    EvaluationPeriods: 1
    Threshold: 1
    ComparisonOperator: GreaterThanOrEqualToThreshold
    AlarmActions:
      - !Ref AlarmTopic""",
    "CF-ALARM-002": """$name:
  Type: AWS::CloudWatch::Alarm
  Properties:
    AlarmActions:
      - !Ref AlarmTopic""",
    "CF-ALARM-003": """# Point the alarm's AlarmActions at !Ref IncidentResponsePlan (Ref is the plan ARN).
IncidentResponsePlan:
  Type: AWS::SSMIncidents::ResponsePlan
  Properties:
    Name: critical-alarms
    IncidentTemplate:
      Title: Critical alarm
      Impact: 2
    Engagements:
      - !Sub arn:$${AWS::Partition}:ssm-contacts:$${AWS::Region}:$${AWS::AccountId}:contact/escalation""",
    "CF-DASH-001": """StackDashboard:
  Type: AWS::CloudWatch::Dashboard
  Properties:
    DashboardBody: '{"widgets": []}'""",
    "CF-GD-001": """$name:
  Type: AWS::GuardDuty::Detector
  Properties:
    Enable: true
    Features:
      - Name: S3_DATA_EVENTS
        Status: ENABLED
      - Name: EKS_AUDIT_LOGS
        Status: ENABLED
      - Name: EBS_MALWARE_PROTECTION
        Status: ENABLED""",
    "CF-SH-001": """FsbpStandard:
  Type: AWS::SecurityHub::Standard
  DependsOn: $name
  Properties:
    StandardsArn: !Sub arn:$${AWS::Partition}:securityhub:$${AWS::Region}::standards/aws-foundational-security-best-practices/v/1.0.0""",
    "CF-CFG-001": """$name:
  Type: AWS::Config::ConfigurationRecorder
  Properties:
    RoleARN: !Sub arn:$${AWS::Partition}:iam::$${AWS::AccountId}:role/aws-service-role/config.amazonaws.com/AWSServiceRoleForConfig
    RecordingGroup:
      AllSupported: true
      IncludeGlobalResourceTypes: true""",
    "CF-MACIE-001": """$name:
  Type: AWS::Macie::Session
  Properties:
    Status: ENABLED""",
    "CF-BUDGET-001": """$name:
  Type: AWS::Budgets::Budget
  Properties:
    Budget:
      BudgetType: COST
      TimeUnit: MONTHLY
      BudgetLimit:
        Amount: 1000
        Unit: USD
    NotificationsWithSubscribers:
      - Notification:
          NotificationType: ACTUAL
          ComparisonOperator: GREATER_THAN
          Threshold: 80
        Subscribers:
          - SubscriptionType: EMAIL
            Address: ops@example.com""",
    "CF-KMS-001": """$name:
  Type: AWS::KMS::Key
  Properties:
    KeyPolicy:
      Version: "2012-10-17"
      Statement:
        - Effect: Allow
          Principal:
            AWS: !Sub "arn:$${AWS::Partition}:iam::$${AWS::AccountId}:root"
          Action: kms:*
          Resource: "*\"""",
    "CF-LAM-001": """$name:
  Type: AWS::Lambda::Function
  Properties:
    DeadLetterConfig:
      TargetArn: !GetAtt DeadLetterQueue.Arn""",
    "CF-LAM-002": """$name:
  Type: AWS::Lambda::Function
  Properties:
    TracingConfig:
      Mode: Active""",
    "CF-PERF-001": """$name:
  Type: AWS::Lambda::Function
  Properties:
    Architectures:
      - arm64""",
    "CF-DDB-001": """$name:
  Type: AWS::DynamoDB::Table
  Properties:
    PointInTimeRecoverySpecification:
      PointInTimeRecoveryEnabled: true""",
    "CF-DDB-002": """$name:
  Type: AWS::DynamoDB::Table
  Properties:
    SSESpecification:
      SSEEnabled: true""",
    "CF-SG-001": """$name:
  Type: AWS::EC2::SecurityGroup
  Properties:
    # Replace the 0.0.0.0/0 (or ::/0) entry on the flagged port with a known range.
    SecurityGroupIngress:
      - IpProtocol: tcp
        FromPort: 22  # the flagged port
        ToPort: 22
        CidrIp: 10.0.0.0/16""",
    "CF-SG-001:AWS::EC2::SecurityGroupIngress": """$name:
  Type: AWS::EC2::SecurityGroupIngress
  Properties:
    GroupId: !Ref SecurityGroup
    IpProtocol: tcp
    FromPort: 22  # the flagged port
    ToPort: 22
    CidrIp: 10.0.0.0/16  # a known range, not 0.0.0.0/0 or ::/0""",
    "CF-CW-001": """$name:
  Type: AWS::Logs::LogGroup
  Properties:
    RetentionInDays: 30""",
    "CF-CW-002": """$name:
  Type: AWS::Logs::LogGroup
  Properties:
    # The key policy must allow the logs.<region>.amazonaws.com service principal.
    KmsKeyId: !GetAtt LogsKey.Arn""",
    "CF-SQS-001": """$name:
  Type: AWS::SQS::Queue
  Properties:
    SqsManagedSseEnabled: true""",
    "CF-SQS-002": """$name:
  Type: AWS::SQS::Queue
  Properties:
    RedrivePolicy:
      deadLetterTargetArn: !GetAtt DeadLetterQueue.Arn
      maxReceiveCount: 5""",
    "CF-APIGW-001": """$name:
  Type: AWS::ApiGateway::Stage
  Properties:
    AccessLogSetting:
      DestinationArn: !GetAtt AccessLogGroup.Arn""",
    "CF-APIGW-002": """$name:
  Type: AWS::ApiGateway::Stage
  Properties:
    TracingEnabled: true""",
    "CF-APIGW-V2-001": """$name:
  Type: AWS::ApiGatewayV2::Stage
  Properties:
    AccessLogSettings:
      DestinationArn: !GetAtt AccessLogGroup.Arn
      Format: '$$context.requestId $$context.status'""",
    "CF-SUST-001": """$name:
  Type: AWS::AutoScaling::AutoScalingGroup
  Properties:
    # Move the top-level LaunchTemplate into the policy.
    MixedInstancesPolicy:
      LaunchTemplate:
        LaunchTemplateSpecification:
          LaunchTemplateId: !Ref LaunchTemplate
          Version: !GetAtt LaunchTemplate.LatestVersionNumber
      InstancesDistribution:
        SpotAllocationStrategy: price-capacity-optimized""",
    "CF-SUST-002": """$name:
  Type: AWS::ECS::Service
  Properties:
    # Drop LaunchType: it cannot be set together with CapacityProviderStrategy.
    CapacityProviderStrategy:
      - CapacityProvider: FARGATE_SPOT
        Weight: 1""",
    "CF-EKS-001": """$name:
  Type: AWS::EKS::Cluster
  Properties:
    Logging:
      ClusterLogging:
        EnabledTypes:
          - Type: api
          - Type: audit""",
    "CF-EKS-002": """$name:
  Type: AWS::EKS::Cluster
  Properties:
    ResourcesVpcConfig:
      EndpointPrivateAccess: true
      EndpointPublicAccess: false  # or true with PublicAccessCidrs limited to known ranges""",
    "CF-EKS-003": """$name:
  Type: AWS::EKS::Cluster
  Properties:
    EncryptionConfig:
      - Provider:
          KeyArn: !GetAtt EksSecretsKey.Arn
        Resources:
          - secrets""",
    "CF-VPC-001": """S3Endpoint:
  Type: AWS::EC2::VPCEndpoint
  Properties:
    VpcId: !Ref Vpc
    ServiceName: !Sub com.amazonaws.$${AWS::Region}.s3
    VpcEndpointType: Gateway
    RouteTableIds:
      - !Ref PrivateRouteTable""",
    "CF-VPC-002": """S3GatewayEndpoint:
  Type: AWS::EC2::VPCEndpoint
  Properties:
    VpcId: !Ref $name
    ServiceName: !Sub com.amazonaws.$${AWS::Region}.s3
    VpcEndpointType: Gateway
    RouteTableIds:
      - !Ref PrivateRouteTable""",
    "CF-VPC-002:AWS::EC2::NatGateway": """S3GatewayEndpoint:
  Type: AWS::EC2::VPCEndpoint
  Properties:
    VpcId: !Ref Vpc  # the VPC of the NAT gateway
    ServiceName: !Sub com.amazonaws.$${AWS::Region}.s3
    VpcEndpointType: Gateway
    RouteTableIds:
      - !Ref PrivateRouteTable""",
    "CF-VPC-003": """DynamoDBGatewayEndpoint:
  Type: AWS::EC2::VPCEndpoint
  Properties:
    VpcId: !Ref $name
    ServiceName: !Sub com.amazonaws.$${AWS::Region}.dynamodb
    VpcEndpointType: Gateway
    RouteTableIds:
      - !Ref PrivateRouteTable""",
    "CF-VPC-003:AWS::EC2::NatGateway": """DynamoDBGatewayEndpoint:
  Type: AWS::EC2::VPCEndpoint
  Properties:
    VpcId: !Ref Vpc  # the VPC of the NAT gateway
    ServiceName: !Sub com.amazonaws.$${AWS::Region}.dynamodb
    VpcEndpointType: Gateway
    RouteTableIds:
      - !Ref PrivateRouteTable""",
    "CF-FL-001": """VpcFlowLog:
  Type: AWS::EC2::FlowLog
  Properties:
    ResourceId: !Ref Vpc
    ResourceType: VPC
    TrafficType: ALL
    LogDestinationType: cloud-watch-logs
    LogGroupName: /vpc/flow-logs
    DeliverLogsPermissionArn: !GetAtt FlowLogRole.Arn""",
    "CF-PATCH-001": """PatchAssociation:
  Type: AWS::SSM::Association
  Properties:
    Name: AWS-RunPatchBaseline
    ScheduleExpression: cron(0 3 ? * SUN *)
    Parameters:
      Operation: [Install]
    Targets:
      - Key: tag:Patch Group
        Values: [default]""",
    "CF-SUST-003": """$name:
  Type: AWS::EC2::LaunchTemplate
  Properties:
    LaunchTemplateData:
      InstanceMarketOptions:
        MarketType: spot""",
}

_TERRAFORM: dict[str, str] = {
    "CF-S3-001": """resource "aws_s3_bucket_public_access_block" "$tf_name" {
  bucket                  = aws_s3_bucket.$tf_name.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}""",
    "CF-S3-002": """resource "aws_s3_bucket_server_side_encryption_configuration" "$tf_name" {
  bucket = aws_s3_bucket.$tf_name.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}""",
    "CF-S3-003": """resource "aws_s3_bucket_versioning" "$tf_name" {
  bucket = aws_s3_bucket.$tf_name.id
  versioning_configuration {
    status = "Enabled"
  }
}""",
    "CF-S3-004": """resource "aws_s3_bucket_logging" "$tf_name" {
  bucket        = aws_s3_bucket.$tf_name.id
  target_bucket = aws_s3_bucket.access_logs.id
  target_prefix = "$tf_name/"
}""",
    "CF-S3-005": """# merge into the bucket's existing policy: a bucket has only one
resource "aws_s3_bucket_policy" "$tf_name" {
  bucket = aws_s3_bucket.$tf_name.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "DenyInsecureTransport"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = [aws_s3_bucket.$tf_name.arn, "$${aws_s3_bucket.$tf_name.arn}/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })
}""",
    "CF-RDS-001": """resource "$tf_type" "$tf_name" {
  storage_encrypted = true
}""",
    "CF-RDS-002": """resource "$tf_type" "$tf_name" {
  backup_retention_period = 7
}""",
    "CF-RDS-003": """resource "aws_db_instance" "$tf_name" {
  multi_az = true
}""",
    "CF-RDS-003:aws_rds_cluster": """# Aurora fails over to a replica: add a second instance to the cluster.
resource "aws_rds_cluster_instance" "${tf_name}_reader" {
  cluster_identifier = aws_rds_cluster.$tf_name.id
  engine             = aws_rds_cluster.$tf_name.engine
  instance_class     = "db.r6g.large" # the writer's class
}""",
    "CF-RDS-004": """resource "$tf_type" "$tf_name" {
  publicly_accessible = false
}""",
    "CF-RDS-005": """resource "$tf_type" "$tf_name" {
  deletion_protection = true
}""",
    "CF-PERF-003": """resource "aws_db_instance" "$tf_name" {
  instance_class = "db.m6g.large" # size to measured load
}""",
    "CF-EC2-001": """resource "aws_instance" "$tf_name" {
  # keep the other arguments as they are
  metadata_options {
    http_tokens   = "required"
    http_endpoint = "enabled"
  }
}""",
    "CF-EC2-001:aws_launch_template": """resource "aws_launch_template" "$tf_name" {
  # keep the other arguments as they are
  metadata_options {
    http_tokens   = "required"
    http_endpoint = "enabled"
  }
}""",
    "CF-PERF-004": """resource "aws_instance" "$tf_name" {
  instance_type = "m7g.large" # size to measured load
}""",
    "CF-ALB-001": """resource "$tf_type" "$tf_name" {
  access_logs {
    bucket  = aws_s3_bucket.access_logs.id
    enabled = true
  }
}""",
    "CF-CT-001": """resource "aws_cloudtrail" "$tf_name" {
  enable_log_file_validation = true
}""",
    "CF-CT-002": """resource "aws_cloudtrail" "$tf_name" {
  is_multi_region_trail = true
}""",
    "CF-CT-003": """resource "aws_cloudtrail" "$tf_name" {
  kms_key_id = aws_kms_key.trail.arn
}""",
    "CF-CT-004": """resource "aws_cloudtrail" "$tf_name" {
  cloud_watch_logs_group_arn = "$${aws_cloudwatch_log_group.trail.arn}:*"
  cloud_watch_logs_role_arn  = aws_iam_role.trail_logs.arn
}""",
    "CF-CT-005": """resource "aws_cloudtrail" "$tf_name" {
  event_selector {
    read_write_type = "All"
    data_resource {
      type   = "AWS::S3::Object"
      values = ["$${aws_s3_bucket.sensitive.arn}/"]
    }
  }
}""",
    "CF-ALARM-001": """# For a Lambda function. Use the metric and dimension of the resource you watch.
resource "aws_cloudwatch_metric_alarm" "${tf_name}_errors" {
  alarm_name          = "$tf_name-errors"
  namespace           = "AWS/Lambda"
  metric_name         = "Errors"
  dimensions          = { FunctionName = aws_lambda_function.$tf_name.function_name }
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  alarm_actions       = [aws_sns_topic.alarms.arn]
}""",
    "CF-ALARM-002": """resource "aws_cloudwatch_metric_alarm" "$tf_name" {
  alarm_actions = [aws_sns_topic.alarms.arn]
}""",
    "CF-ALARM-003": """# Point the alarm's alarm_actions at aws_ssmincidents_response_plan.critical.arn.
resource "aws_ssmcontacts_contact" "escalation" {
  alias = "escalation"
  type  = "ESCALATION"
}

resource "aws_ssmincidents_response_plan" "critical" {
  name        = "critical-alarms"
  engagements = [aws_ssmcontacts_contact.escalation.arn]
  incident_template {
    title  = "Critical alarm"
    impact = 2
  }
}""",
    "CF-DASH-001": """resource "aws_cloudwatch_dashboard" "stack" {
  dashboard_name = "stack"
  dashboard_body = jsonencode({ widgets = [] })
}""",
    "CF-GD-001": """resource "aws_guardduty_detector" "$tf_name" {
  enable = true
}

resource "aws_guardduty_detector_feature" "s3" {
  detector_id = aws_guardduty_detector.$tf_name.id
  name        = "S3_DATA_EVENTS"
  status      = "ENABLED"
}

resource "aws_guardduty_detector_feature" "eks_audit" {
  detector_id = aws_guardduty_detector.$tf_name.id
  name        = "EKS_AUDIT_LOGS"
  status      = "ENABLED"
}

resource "aws_guardduty_detector_feature" "malware" {
  detector_id = aws_guardduty_detector.$tf_name.id
  name        = "EBS_MALWARE_PROTECTION"
  status      = "ENABLED"
}""",
    "CF-SH-001": """data "aws_region" "current" {}
data "aws_partition" "current" {}

resource "aws_securityhub_standards_subscription" "fsbp" {
  depends_on    = [aws_securityhub_account.$tf_name]
  standards_arn = "arn:$${data.aws_partition.current.partition}:securityhub:$${data.aws_region.current.name}::standards/aws-foundational-security-best-practices/v/1.0.0"
}""",
    "CF-CFG-001": """resource "aws_config_configuration_recorder" "$tf_name" {
  role_arn = aws_iam_service_linked_role.config.arn

  recording_group {
    all_supported                 = true
    include_global_resource_types = true
  }
}""",
    "CF-MACIE-001": """resource "aws_macie2_account" "$tf_name" {
  status = "ENABLED"
}""",
    "CF-BUDGET-001": """resource "aws_budgets_budget" "$tf_name" {
  budget_type  = "COST"
  limit_amount = "1000"
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 80
    threshold_type             = "PERCENTAGE"
    notification_type          = "ACTUAL"
    subscriber_email_addresses = ["ops@example.com"]
  }
}""",
    "CF-KMS-001": """data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

resource "aws_kms_key" "$tf_name" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = "arn:$${data.aws_partition.current.partition}:iam::$${data.aws_caller_identity.current.account_id}:root" }
      Action    = "kms:*"
      Resource  = "*"
    }]
  })
}""",
    "CF-LAM-001": """resource "aws_lambda_function" "$tf_name" {
  dead_letter_config {
    target_arn = aws_sqs_queue.dead_letter.arn
  }
}""",
    "CF-LAM-002": """resource "aws_lambda_function" "$tf_name" {
  tracing_config {
    mode = "Active"
  }
}""",
    "CF-PERF-001": """resource "aws_lambda_function" "$tf_name" {
  architectures = ["arm64"]
}""",
    "CF-DDB-001": """resource "aws_dynamodb_table" "$tf_name" {
  point_in_time_recovery {
    enabled = true
  }
}""",
    "CF-DDB-002": """resource "aws_dynamodb_table" "$tf_name" {
  server_side_encryption {
    enabled = true
  }
}""",
    "CF-SG-001": """# Replace the 0.0.0.0/0 (or ::/0) ingress on the flagged port with a known range.
resource "aws_security_group" "$tf_name" {
  ingress {
    protocol    = "tcp"
    from_port   = 22 # the flagged port
    to_port     = 22
    cidr_blocks = ["10.0.0.0/16"]
  }
}""",
    "CF-SG-001:aws_security_group_rule": """resource "aws_security_group_rule" "$tf_name" {
  type              = "ingress"
  security_group_id = aws_security_group.example.id
  protocol          = "tcp"
  from_port         = 22 # the flagged port
  to_port           = 22
  cidr_blocks       = ["10.0.0.0/16"] # a known range, not 0.0.0.0/0 or ::/0
}""",
    "CF-SG-001:aws_vpc_security_group_ingress_rule": """resource "aws_vpc_security_group_ingress_rule" "$tf_name" {
  security_group_id = aws_security_group.example.id
  ip_protocol       = "tcp"
  from_port         = 22 # the flagged port
  to_port           = 22
  cidr_ipv4         = "10.0.0.0/16" # a known range, not 0.0.0.0/0 or ::/0
}""",
    "CF-CW-001": """resource "aws_cloudwatch_log_group" "$tf_name" {
  retention_in_days = 30
}""",
    "CF-CW-002": """resource "aws_cloudwatch_log_group" "$tf_name" {
  # The key policy must allow the logs.<region>.amazonaws.com service principal.
  kms_key_id = aws_kms_key.logs.arn
}""",
    "CF-SQS-001": """resource "aws_sqs_queue" "$tf_name" {
  sqs_managed_sse_enabled = true
}""",
    "CF-SQS-002": """resource "aws_sqs_queue" "$tf_name" {
  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.dead_letter.arn
    maxReceiveCount     = 5
  })
}""",
    "CF-APIGW-001": """resource "aws_api_gateway_stage" "$tf_name" {
  access_log_settings {
    destination_arn = aws_cloudwatch_log_group.api_access.arn
    format          = "$$context.requestId $$context.status"
  }
}""",
    "CF-APIGW-002": """resource "aws_api_gateway_stage" "$tf_name" {
  xray_tracing_enabled = true
}""",
    "CF-APIGW-V2-001": """resource "aws_apigatewayv2_stage" "$tf_name" {
  access_log_settings {
    destination_arn = aws_cloudwatch_log_group.api_access.arn
    format          = "$$context.requestId $$context.status"
  }
}""",
    "CF-SUST-001": """resource "aws_autoscaling_group" "$tf_name" {
  mixed_instances_policy {
    instances_distribution {
      spot_allocation_strategy = "price-capacity-optimized"
    }
    # Move the top-level launch_template block in here.
    launch_template {
      launch_template_specification {
        launch_template_id = aws_launch_template.example.id
        version            = "$$Latest"
      }
    }
  }
}""",
    "CF-SUST-002": """resource "aws_ecs_service" "$tf_name" {
  # Drop launch_type: it cannot be set together with capacity_provider_strategy.
  capacity_provider_strategy {
    capacity_provider = "FARGATE_SPOT"
    weight            = 1
  }
}""",
    "CF-EKS-001": """resource "aws_eks_cluster" "$tf_name" {
  enabled_cluster_log_types = ["api", "audit"]
}""",
    "CF-EKS-002": """resource "aws_eks_cluster" "$tf_name" {
  # keep the other arguments as they are
  vpc_config {
    endpoint_private_access = true
    endpoint_public_access  = false # or true with public_access_cidrs limited to known ranges
  }
}""",
    "CF-EKS-003": """resource "aws_eks_cluster" "$tf_name" {
  # keep the other arguments as they are
  encryption_config {
    provider {
      key_arn = aws_kms_key.eks_secrets.arn
    }
    resources = ["secrets"]
  }
}""",
    "CF-VPC-001": """data "aws_region" "current" {}

resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.$tf_name.id
  service_name      = "com.amazonaws.$${data.aws_region.current.name}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.private.id]
}""",
    "CF-VPC-002": """data "aws_region" "current" {}

resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.$tf_name.id
  service_name      = "com.amazonaws.$${data.aws_region.current.name}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.private.id]
}""",
    "CF-VPC-002:aws_nat_gateway": """data "aws_region" "current" {}

resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.main.id # the VPC of the NAT gateway
  service_name      = "com.amazonaws.$${data.aws_region.current.name}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.private.id]
}""",
    "CF-VPC-003": """data "aws_region" "current" {}

resource "aws_vpc_endpoint" "dynamodb" {
  vpc_id            = aws_vpc.$tf_name.id
  service_name      = "com.amazonaws.$${data.aws_region.current.name}.dynamodb"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.private.id]
}""",
    "CF-VPC-003:aws_nat_gateway": """data "aws_region" "current" {}

resource "aws_vpc_endpoint" "dynamodb" {
  vpc_id            = aws_vpc.main.id # the VPC of the NAT gateway
  service_name      = "com.amazonaws.$${data.aws_region.current.name}.dynamodb"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.private.id]
}""",
    "CF-FL-001": """resource "aws_flow_log" "$tf_name" {
  vpc_id          = aws_vpc.$tf_name.id
  traffic_type    = "ALL"
  log_destination = aws_cloudwatch_log_group.flow_logs.arn
  iam_role_arn    = aws_iam_role.flow_logs.arn
}""",
    "CF-PATCH-001": """resource "aws_ssm_association" "patch" {
  name                = "AWS-RunPatchBaseline"
  schedule_expression = "cron(0 3 ? * SUN *)"
  parameters = {
    Operation = "Install"
  }
  targets {
    key    = "tag:Patch Group"
    values = ["default"]
  }
}""",
    "CF-SUST-003": """resource "aws_launch_template" "$tf_name" {
  instance_market_options {
    market_type = "spot"
  }
}""",
}

# IAM (CF-IAM-001..003): the fix is the same shape whichever kind of wildcard was found.
_CF_IAM_POLICY = """$name:
  Type: $type
  Properties:
    PolicyDocument:
      Version: "2012-10-17"
      Statement:
        - Effect: Allow
          Action:
            - s3:GetObject  # only the actions this principal calls
          Resource:
            - arn:aws:s3:::my-bucket/*  # only the resources it calls them on"""
_CF_IAM_PRINCIPAL = """$name:
  Type: $type
  Properties:
    Policies:
      - PolicyName: least-privilege
        PolicyDocument:
          Version: "2012-10-17"
          Statement:
            - Effect: Allow
              Action:
                - s3:GetObject  # only the actions this principal calls
              Resource:
                - arn:aws:s3:::my-bucket/*  # only the resources it calls them on"""
_TF_IAM_DOCUMENT = """data "aws_iam_policy_document" "$tf_name" {
  statement {
    actions   = ["s3:GetObject"]              # only the actions this principal calls
    resources = ["arn:aws:s3:::my-bucket/*"]  # only the resources it calls them on
  }
}
"""
_TF_IAM_POLICY = _TF_IAM_DOCUMENT + """
resource "$tf_type" "$tf_name" {
  # keep the other arguments as they are
  policy = data.aws_iam_policy_document.$tf_name.json
}"""
_TF_IAM_ROLE = _TF_IAM_DOCUMENT + """
resource "aws_iam_role" "$tf_name" {
  # keep the other arguments as they are
  inline_policy {
    name   = "least-privilege"
    policy = data.aws_iam_policy_document.$tf_name.json
  }
}"""
for _check in ("CF-IAM-001", "CF-IAM-002", "CF-IAM-003"):
    _CLOUDFORMATION[_check] = _CF_IAM_POLICY
    for _principal in ("AWS::IAM::Role", "AWS::IAM::User", "AWS::IAM::Group"):
        _CLOUDFORMATION[f"{_check}:{_principal}"] = _CF_IAM_PRINCIPAL
    _TERRAFORM[_check] = _TF_IAM_POLICY
    _TERRAFORM[f"{_check}:aws_iam_role"] = _TF_IAM_ROLE

# Full admin access (CF-IAM-008): drop AdministratorAccess and grant a scoped policy.
_NO_ADMIN_CF = "    # remove arn:aws:iam::aws:policy/AdministratorAccess from ManagedPolicyArns\n"
_CLOUDFORMATION["CF-IAM-008"] = _CF_IAM_POLICY
for _principal in ("AWS::IAM::Role", "AWS::IAM::User", "AWS::IAM::Group"):
    _CLOUDFORMATION[f"CF-IAM-008:{_principal}"] = _CF_IAM_PRINCIPAL.replace(
        "  Properties:\n", "  Properties:\n" + _NO_ADMIN_CF, 1
    )
_TERRAFORM["CF-IAM-008"] = _TF_IAM_POLICY
_TERRAFORM["CF-IAM-008:aws_iam_role"] = _TF_IAM_ROLE.replace(
    "  # keep the other arguments as they are\n",
    "  # keep the other arguments as they are; drop AdministratorAccess from managed_policy_arns\n",
    1,
)

# IAM users for people, access keys, and user policies (CF-IAM-009 to CF-IAM-011).
_CLOUDFORMATION["CF-IAM-009"] = """# Remove LoginProfile from $name; give people access through IAM Identity Center.
${name}PermissionSet:
  Type: AWS::SSO::PermissionSet
  Properties:
    InstanceArn: arn:aws:sso:::instance/ssoins-1234567890abcdef
    Name: ReadOnly
    ManagedPolicies:
      - arn:aws:iam::aws:policy/ReadOnlyAccess"""
_TERRAFORM["CF-IAM-009"] = """# Remove $tf_type.$tf_name; give people access through IAM Identity Center.
data "aws_ssoadmin_instances" "this" {}

resource "aws_ssoadmin_permission_set" "read_only" {
  name         = "ReadOnly"
  instance_arn = tolist(data.aws_ssoadmin_instances.this.arns)[0]
}"""
_CLOUDFORMATION["CF-IAM-010"] = """# Delete $name; let the workload assume a role with temporary credentials.
${name}Role:
  Type: AWS::IAM::Role
  Properties:
    AssumeRolePolicyDocument:
      Version: "2012-10-17"
      Statement:
        - Effect: Allow
          Principal:
            Service: ec2.amazonaws.com
          Action: sts:AssumeRole"""
_TERRAFORM["CF-IAM-010"] = """# Delete $tf_type.$tf_name; let the workload assume a role with temporary credentials.
resource "aws_iam_role" "workload" {
  name = "workload"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}"""
_CLOUDFORMATION["CF-IAM-011"] = """# Attach the policy to a group, not to the user ($name); add Groups: [!Ref ${name}Group].
${name}Group:
  Type: AWS::IAM::Group
  Properties:
    ManagedPolicyArns:
      - arn:aws:iam::aws:policy/ReadOnlyAccess"""
_TERRAFORM["CF-IAM-011"] = """# Attach the policy to a group, not to the user ($tf_type.$tf_name).
resource "aws_iam_group" "readers" {
  name = "readers"
}

resource "aws_iam_group_policy_attachment" "readers" {
  group      = aws_iam_group.readers.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}

resource "aws_iam_user_group_membership" "member" {
  user   = "user-name"
  groups = [aws_iam_group.readers.name]
}"""
_TF_IAM_ATTACHMENT = _TF_IAM_DOCUMENT + """
resource "aws_iam_policy" "$tf_name" {
  policy = data.aws_iam_policy_document.$tf_name.json
}

resource "$tf_type" "$tf_name" {
  # keep the other arguments as they are
  policy_arn = aws_iam_policy.$tf_name.arn # instead of AdministratorAccess
}"""
for _attachment in (
    "aws_iam_role_policy_attachment", "aws_iam_user_policy_attachment",
    "aws_iam_group_policy_attachment", "aws_iam_policy_attachment",
):
    _TERRAFORM[f"CF-IAM-008:{_attachment}"] = _TF_IAM_ATTACHMENT
_TF_IAM_EXCLUSIVE = _TF_IAM_DOCUMENT + """
resource "aws_iam_policy" "$tf_name" {
  policy = data.aws_iam_policy_document.$tf_name.json
}

resource "$tf_type" "$tf_name" {
  # keep the other arguments as they are
  policy_arns = [aws_iam_policy.$tf_name.arn] # instead of AdministratorAccess
}"""
for _principal in ("role", "user", "group"):
    _TERRAFORM[f"CF-IAM-008:aws_iam_{_principal}_policy_attachments_exclusive"] = _TF_IAM_EXCLUSIVE

# Resource policies open to any principal (CF-RP-001).
_CLOUDFORMATION["CF-RP-001"] = """$name:
  Type: $type
  Properties:
    # keep the other properties as they are
    PolicyDocument:
      Version: "2012-10-17"
      Statement:
        - Effect: Allow
          Principal:
            Service: events.amazonaws.com  # or AWS: the account or role that needs it
          Action: sqs:SendMessage  # the actions it needs
          Resource: !GetAtt MyQueue.Arn  # the resource this policy is on
          Condition:
            ArnEquals:
              aws:SourceArn: !GetAtt MyRule.Arn  # only for this caller"""
for _type, _action, _resource in (
    ("AWS::SNS::TopicPolicy", "sns:Publish", "!Ref MyTopic"),
    ("AWS::S3::BucketPolicy", "s3:GetObject", '!Sub "$${MyBucket.Arn}/*"'),
):
    _CLOUDFORMATION[f"CF-RP-001:{_type}"] = _CLOUDFORMATION["CF-RP-001"].replace(
        "sqs:SendMessage", _action).replace("!GetAtt MyQueue.Arn", _resource)
_CLOUDFORMATION["CF-RP-001:AWS::ECR::Repository"] = """$name:
  Type: AWS::ECR::Repository
  Properties:
    RepositoryPolicyText:
      Version: "2012-10-17"
      Statement:
        - Effect: Allow
          Principal:
            AWS: arn:aws:iam::111122223333:root  # the account that pulls
          Action:
            - ecr:BatchGetImage
            - ecr:GetDownloadUrlForLayer"""
_CLOUDFORMATION["CF-RP-001:AWS::Lambda::Permission"] = """$name:
  Type: AWS::Lambda::Permission
  Properties:
    # keep the other properties as they are
    Principal: s3.amazonaws.com  # the service or account that invokes
    SourceArn: !GetAtt MyBucket.Arn  # only this caller
    SourceAccount: !Ref AWS::AccountId"""
_TERRAFORM["CF-RP-001"] = """data "aws_iam_policy_document" "$tf_name" {
  statement {
    actions   = ["sqs:SendMessage"]          # the actions it needs
    resources = [aws_sqs_queue.my_queue.arn] # the resource this policy is on
    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"] # or "AWS" with the account or role
    }
    condition {
      test     = "ArnEquals"
      variable = "aws:SourceArn"
      values   = [aws_cloudwatch_event_rule.my_rule.arn] # only for this caller
    }
  }
}

resource "$tf_type" "$tf_name" {
  # keep the other arguments as they are
  policy = data.aws_iam_policy_document.$tf_name.json
}"""
for _type, _action, _resource in (
    ("aws_sns_topic_policy", "sns:Publish", "aws_sns_topic.my_topic.arn"),
    ("aws_s3_bucket_policy", "s3:GetObject", '"$${aws_s3_bucket.my_bucket.arn}/*"'),
):
    _TERRAFORM[f"CF-RP-001:{_type}"] = _TERRAFORM["CF-RP-001"].replace(
        '"sqs:SendMessage"]         ', f'"{_action}"]').replace("aws_sqs_queue.my_queue.arn", _resource)
# A repository policy has no Resource: the policy is on the repository.
_TERRAFORM["CF-RP-001:aws_ecr_repository_policy"] = "\n".join(
    line for line in _TERRAFORM["CF-RP-001"].replace(
        '"sqs:SendMessage"]         ', '"ecr:BatchGetImage"]').splitlines()
    if "aws_sqs_queue.my_queue.arn" not in line
).replace("events.amazonaws.com", "codebuild.amazonaws.com").replace(
    "aws_cloudwatch_event_rule.my_rule.arn", "aws_codebuild_project.my_project.arn")
_TERRAFORM["CF-RP-001:aws_lambda_permission"] = """resource "aws_lambda_permission" "$tf_name" {
  # keep the other arguments as they are
  principal      = "s3.amazonaws.com"            # the service or account that invokes
  source_arn     = aws_s3_bucket.my_bucket.arn   # only this caller
  source_account = data.aws_caller_identity.current.account_id
}"""

# Encryption at rest / in transit.
_CLOUDFORMATION.update({
    "CF-SNS-001": """$name:
  Type: AWS::SNS::Topic
  Properties:
    KmsMasterKeyId: alias/aws/sns  # or a customer managed key""",
    "CF-EBS-001": """$name:
  Type: AWS::EC2::Volume
  Properties:
    Encrypted: true
    KmsKeyId: alias/aws/ebs  # optional: a customer managed key""",
    "CF-EBS-001:AWS::EC2::LaunchTemplate": """$name:
  Type: AWS::EC2::LaunchTemplate
  Properties:
    LaunchTemplateData:
      BlockDeviceMappings:
        - DeviceName: /dev/xvda
          Ebs:
            Encrypted: true""",
    "CF-EFS-001": """$name:
  Type: AWS::EFS::FileSystem
  Properties:
    Encrypted: true  # set at creation; it cannot be changed later""",
    "CF-KIN-001": """$name:
  Type: AWS::Kinesis::Stream
  Properties:
    StreamEncryption:
      EncryptionType: KMS
      KeyId: alias/aws/kinesis  # or a customer managed key""",
    "CF-EC-001": """$name:
  Type: AWS::ElastiCache::ReplicationGroup
  Properties:
    AtRestEncryptionEnabled: true  # set at creation; it cannot be changed later""",
    "CF-EC-002": """$name:
  Type: AWS::ElastiCache::ReplicationGroup
  Properties:
    TransitEncryptionEnabled: true""",
})
_TERRAFORM.update({
    "CF-SNS-001": """resource "aws_sns_topic" "$tf_name" {
  kms_master_key_id = "alias/aws/sns" # or a customer managed key
}""",
    "CF-EBS-001": """resource "aws_ebs_volume" "$tf_name" {
  # keep the other arguments as they are
  encrypted = true
}""",
    "CF-EBS-001:aws_launch_template": """resource "aws_launch_template" "$tf_name" {
  # keep the other arguments as they are
  block_device_mappings {
    device_name = "/dev/xvda"
    ebs {
      encrypted = true
    }
  }
}""",
    "CF-EFS-001": """resource "aws_efs_file_system" "$tf_name" {
  encrypted = true # set at creation; it cannot be changed later
}""",
    "CF-KIN-001": """resource "aws_kinesis_stream" "$tf_name" {
  # keep the other arguments as they are
  encryption_type = "KMS"
  kms_key_id      = "alias/aws/kinesis" # or a customer managed key
}""",
    "CF-EC-001": """resource "aws_elasticache_replication_group" "$tf_name" {
  # keep the other arguments as they are
  at_rest_encryption_enabled = true # set at creation; it cannot be changed later
}""",
    "CF-EC-002": """resource "aws_elasticache_replication_group" "$tf_name" {
  # keep the other arguments as they are
  transit_encryption_enabled = true
}""",
})

# Encryption, part 2.
_CLOUDFORMATION.update({
    "CF-OS-001": """$name:
  Type: AWS::OpenSearchService::Domain
  Properties:
    EncryptionAtRestOptions:
      Enabled: true  # changing it later replaces the domain""",
    "CF-OS-002": """$name:
  Type: AWS::OpenSearchService::Domain
  Properties:
    NodeToNodeEncryptionOptions:
      Enabled: true""",
    "CF-RS-001": """$name:
  Type: AWS::Redshift::Cluster
  Properties:
    Encrypted: true""",
    "CF-DOCDB-001": """$name:
  Type: AWS::DocDB::DBCluster
  Properties:
    StorageEncrypted: true  # set at creation; it cannot be changed later""",
    "CF-NEP-001": """$name:
  Type: AWS::Neptune::DBCluster
  Properties:
    StorageEncrypted: true  # set at creation; it cannot be changed later""",
    "CF-MSK-001": """$name:
  Type: AWS::MSK::Cluster
  Properties:
    EncryptionInfo:
      EncryptionInTransit:
        ClientBroker: TLS
        InCluster: true""",
})
_TERRAFORM.update({
    "CF-OS-001": """resource "aws_opensearch_domain" "$tf_name" {
  # keep the other arguments as they are
  encrypt_at_rest {
    enabled = true
  }
}""",
    "CF-OS-002": """resource "aws_opensearch_domain" "$tf_name" {
  # keep the other arguments as they are
  node_to_node_encryption {
    enabled = true
  }
}""",
    "CF-RS-001": """resource "aws_redshift_cluster" "$tf_name" {
  # keep the other arguments as they are
  encrypted = true
}""",
    "CF-DOCDB-001": """resource "aws_docdb_cluster" "$tf_name" {
  # keep the other arguments as they are
  storage_encrypted = true # set at creation; it cannot be changed later
}""",
    "CF-NEP-001": """resource "aws_neptune_cluster" "$tf_name" {
  # keep the other arguments as they are
  storage_encrypted = true # set at creation; it cannot be changed later
}""",
    "CF-MSK-001": """resource "aws_msk_cluster" "$tf_name" {
  # keep the other arguments as they are
  encryption_info {
    encryption_in_transit {
      client_broker = "TLS"
      in_cluster    = true
    }
  }
}""",
})

# Secret template parameters: resolve the secret where it is used.
_CF_SECRET_REFERENCE = """MyResource:
  Type: AWS::Service::Resource  # the resource that uses $name
  Properties:
    # instead of !Ref $name, resolve the secret where it is used
    TheSecretProperty: "{{resolve:secretsmanager:my-secret:SecretString:my-key}}"
    # or "{{resolve:ssm-secure:/my/parameter}}" where the property supports it"""
_CLOUDFORMATION["CF-PAR-001"] = _CF_SECRET_REFERENCE
_CLOUDFORMATION["CF-PAR-002"] = _CF_SECRET_REFERENCE
_TF_SECRET_REFERENCE = """data "aws_secretsmanager_secret_version" "db" {
  secret_id = "my-db-secret"
}

resource "aws_db_instance" "db" {
  # keep the other arguments as they are
  password = jsondecode(data.aws_secretsmanager_secret_version.db.secret_string)["password"]
  # or let RDS keep it: manage_master_user_password = true
}"""
_TERRAFORM["CF-PAR-001"] = _TF_SECRET_REFERENCE
_TERRAFORM["CF-PAR-002"] = _TF_SECRET_REFERENCE
# Terraform variables: evidence "var.<name> (variable)".
_TERRAFORM["CF-PAR-001:variable"] = """variable "$tf_name" {
  # keep the other arguments (type, description, validation) as they are
  sensitive = true
}

# Better: no variable at all. Read the secret where it is used:
# data "aws_secretsmanager_secret_version" "$tf_name" { secret_id = "my-secret" }"""
_TERRAFORM["CF-PAR-002:variable"] = """variable "$tf_name" {
  # keep type, description and validation; remove the default
  sensitive = true
  # the value comes from the environment (TF_VAR_$tf_name) or a secret store
}

# Better: no variable at all. Read the secret where it is used:
# data "aws_secretsmanager_secret_version" "$tf_name" { secret_id = "my-secret" }"""

# Required tag policy. The keys are an example: use the ones in tags.required.
_CF_TAGS = """$name:
  Type: $type
  Properties:
    # keep the other properties as they are
    Tags:
      - Key: CostCenter # every key in tags.required
        Value: '1234'"""
_CLOUDFORMATION["CF-TAG-001"] = _CF_TAGS
# These types take Tags as a map, not a list of Key/Value.
for _map_tagged in ("AWS::MSK::Cluster", "AWS::ApiGatewayV2::Api", "AWS::EKS::Nodegroup"):
    _CLOUDFORMATION[f"CF-TAG-001:{_map_tagged}"] = """$name:
  Type: $type
  Properties:
    # keep the other properties as they are
    Tags:
      CostCenter: '1234' # every key in tags.required"""
_CLOUDFORMATION["CF-TAG-001:AWS::EFS::FileSystem"] = _CF_TAGS.replace("    Tags:", "    FileSystemTags:")
_CLOUDFORMATION["CF-TAG-001:AWS::Cognito::UserPool"] = """$name:
  Type: AWS::Cognito::UserPool
  Properties:
    # keep the other properties as they are
    UserPoolTags:
      CostCenter: "1234" # every key in tags.required"""
_TERRAFORM["CF-TAG-001"] = """resource "$tf_type" "$tf_name" {
  # keep the other arguments as they are
  tags = {
    CostCenter = "1234" # every key in tags.required
  }
}

# Or once for every resource: provider "aws" { default_tags { tags = { CostCenter = "1234" } } }"""

# S3 storage classes, DynamoDB autoscaling, launch template gp2.
_CLOUDFORMATION.update({
    "CF-S3-006": """$name:
  Type: AWS::S3::Bucket
  Properties:
    # keep the other properties as they are
    LifecycleConfiguration:
      Rules:
        - Id: tier-and-expire
          Status: Enabled
          Transitions:
            - StorageClass: INTELLIGENT_TIERING
              TransitionInDays: 30
          NoncurrentVersionExpiration:
            NoncurrentDays: 90""",
    "CF-S3-007": """$name:
  Type: AWS::S3::Bucket
  Properties:
    # keep the other properties as they are; add to the existing rule
    LifecycleConfiguration:
      Rules:
        - Id: tier
          Status: Enabled
          Transitions:
            - StorageClass: INTELLIGENT_TIERING
              TransitionInDays: 30""",
    "CF-DDB-003": """${name}ReadScaling:
  Type: AWS::ApplicationAutoScaling::ScalableTarget
  Properties:
    ServiceNamespace: dynamodb
    ScalableDimension: dynamodb:table:ReadCapacityUnits
    ResourceId: !Sub table/$${$name}
    MinCapacity: 5
    MaxCapacity: 100
    # add a matching WriteCapacityUnits target and target-tracking ScalingPolicies""",
    "CF-EBS-002:AWS::EC2::LaunchTemplate": """$name:
  Type: AWS::EC2::LaunchTemplate
  Properties:
    LaunchTemplateData:
      # keep the other settings as they are
      BlockDeviceMappings:
        - DeviceName: /dev/xvda # each gp2 device
          Ebs:
            VolumeType: gp3""",
})
_TERRAFORM.update({
    "CF-S3-006": """resource "aws_s3_bucket_lifecycle_configuration" "$tf_name" {
  bucket = aws_s3_bucket.$tf_name.id
  rule {
    id     = "tier-and-expire"
    status = "Enabled"
    filter {}
    transition {
      days          = 30
      storage_class = "INTELLIGENT_TIERING"
    }
    noncurrent_version_expiration {
      noncurrent_days = 90
    }
  }
}""",
    "CF-S3-007": """resource "aws_s3_bucket_lifecycle_configuration" "$tf_name" {
  bucket = aws_s3_bucket.$tf_name.id
  # Add this rule to the bucket's existing aws_s3_bucket_lifecycle_configuration
  # (one per bucket), next to its expiration rules.
  rule {
    id     = "tier"
    status = "Enabled"
    filter {}
    transition {
      days          = 30
      storage_class = "INTELLIGENT_TIERING"
    }
  }
}""",
    "CF-DDB-003": """resource "aws_appautoscaling_target" "${tf_name}_read" {
  service_namespace  = "dynamodb"
  scalable_dimension = "dynamodb:table:ReadCapacityUnits"
  resource_id        = "table/$${aws_dynamodb_table.$tf_name.name}"
  min_capacity       = 5
  max_capacity       = 100
}
# add a matching WriteCapacityUnits target and aws_appautoscaling_policy resources""",
    "CF-EBS-002:aws_launch_template": """resource "aws_launch_template" "$tf_name" {
  # keep the other arguments as they are
  block_device_mappings {
    device_name = "/dev/xvda" # each gp2 device
    ebs {
      volume_type = "gp3"
    }
  }
}""",
})

# Previous-generation instance families. The finding names the type to use.
_CLOUDFORMATION.update({
    "CF-GEN-001": """$name:
  Type: $type
  Properties:
    # keep the other properties as they are
    InstanceType: m7i.large # the type the finding suggests""",
    "CF-PERF-005": """$name:
  Type: $type
  Properties:
    # keep the other properties as they are; the AMI must be built for arm64
    InstanceType: m7g.large # the type the finding suggests""",
    "CF-GEN-001:AWS::RDS::DBInstance": """$name:
  Type: AWS::RDS::DBInstance
  Properties:
    # keep the other properties as they are
    DBInstanceClass: db.m6i.large # the class the finding suggests""",
    "CF-GEN-001:AWS::ElastiCache::ReplicationGroup": """$name:
  Type: AWS::ElastiCache::ReplicationGroup
  Properties:
    # keep the other properties as they are
    CacheNodeType: cache.m7g.large # the type the finding suggests""",
})
_TERRAFORM.update({
    "CF-GEN-001": """resource "$tf_type" "$tf_name" {
  # keep the other arguments as they are
  instance_type = "m7i.large" # the type the finding suggests
}""",
    "CF-PERF-005": """resource "$tf_type" "$tf_name" {
  # keep the other arguments as they are; the AMI must be built for arm64
  instance_type = "m7g.large" # the type the finding suggests
}""",
    "CF-GEN-001:aws_db_instance": """resource "aws_db_instance" "$tf_name" {
  # keep the other arguments as they are
  instance_class = "db.m6i.large" # the class the finding suggests
}""",
    "CF-GEN-001:aws_elasticache_replication_group": """resource "aws_elasticache_replication_group" "$tf_name" {
  # keep the other arguments as they are
  node_type = "cache.m7g.large" # the type the finding suggests
}""",
})

# Production-grade spend in non-production stacks.
_CLOUDFORMATION.update({
    "CF-ENV-001": """$name:
  Type: AWS::RDS::DBInstance
  Properties:
    # keep the other properties as they are
    MultiAZ: false""",
    "CF-ENV-001:AWS::ElastiCache::ReplicationGroup": """$name:
  Type: AWS::ElastiCache::ReplicationGroup
  Properties:
    # keep the other properties as they are
    MultiAZEnabled: false""",
    "CF-ENV-005": """$name:
  Type: AWS::Logs::LogGroup
  Properties:
    # keep the other properties as they are
    RetentionInDays: 30""",
    "CF-ENV-006": """$name:
  Type: AWS::DynamoDB::Table
  Properties:
    # keep the other properties as they are; remove ProvisionedThroughput
    BillingMode: PAY_PER_REQUEST""",
})
_TERRAFORM.update({
    "CF-ENV-001": """resource "aws_db_instance" "$tf_name" {
  # keep the other arguments as they are
  multi_az = false
}""",
    "CF-ENV-001:aws_elasticache_replication_group": """resource "aws_elasticache_replication_group" "$tf_name" {
  # keep the other arguments as they are
  multi_az_enabled = false
}""",
    "CF-ENV-005": """resource "aws_cloudwatch_log_group" "$tf_name" {
  # keep the other arguments as they are
  retention_in_days = 30
}""",
    "CF-ENV-006": """resource "aws_dynamodb_table" "$tf_name" {
  # keep the other arguments as they are; remove read_capacity and write_capacity
  billing_mode = "PAY_PER_REQUEST"
}""",
})

# gp2 volumes.
_CLOUDFORMATION["CF-EBS-002"] = """$name:
  Type: AWS::EC2::Volume
  Properties:
    # keep the other properties as they are
    VolumeType: gp3
    # over 1,000 GiB: Iops: <3 x size in GiB> to keep the gp2 baseline"""
# Unused Elastic IPs: delete the resource to release it, or attach it.
# Step Functions, EventBridge and SQS error handling.
_CLOUDFORMATION["CF-SFN-001"] = """$name:
  Type: AWS::StepFunctions::StateMachine
  Properties:
    Definition:
      StartAt: Work
      States:
        Work:
          Type: Task
          Resource: arn:aws:states:::lambda:invoke
          Retry:
            - ErrorEquals: ["States.TaskFailed"]
              MaxAttempts: 3
              BackoffRate: 2
          Catch:
            - ErrorEquals: ["States.ALL"]
              Next: Failed
          End: true
        Failed:
          Type: Fail"""
_CLOUDFORMATION["CF-SFN-002"] = """$name:
  Type: AWS::StepFunctions::StateMachine
  Properties:
    TracingConfiguration:
      Enabled: true"""
_CLOUDFORMATION["CF-SFN-003"] = """$name:
  Type: AWS::StepFunctions::StateMachine
  Properties:
    LoggingConfiguration:
      Level: ERROR
      Destinations:
        - CloudWatchLogsLogGroup:
            LogGroupArn: !GetAtt MyLogGroup.Arn"""
_CLOUDFORMATION["CF-EB-001"] = """$name:
  Type: AWS::Events::Rule
  Properties:
    Targets:
      - Id: my-target
        Arn: !GetAtt MyFunction.Arn
        DeadLetterConfig:
          Arn: !GetAtt MyDeadLetterQueue.Arn"""
_CLOUDFORMATION["CF-EB-002"] = """$name:
  Type: AWS::Events::Rule
  Properties:
    Targets:
      - Id: my-target
        Arn: !GetAtt MyFunction.Arn
        RetryPolicy:
          MaximumRetryAttempts: 3
          MaximumEventAgeInSeconds: 3600"""
_CLOUDFORMATION["CF-SQS-003"] = """$name:
  Type: AWS::SQS::Queue
  Properties:
    VisibilityTimeout: 180 # at least 6 times the function timeout"""
_CLOUDFORMATION["CF-RP-001:AWS::Events::EventBus"] = """$name:
  Type: AWS::Events::EventBus
  Properties:
    Name: my-bus
    Policy:
      Version: "2012-10-17"
      Statement:
        - Effect: Allow
          Principal:
            AWS: arn:aws:iam::111122223333:root # the account that sends events
          Action: events:PutEvents
          Resource: !Sub arn:aws:events:$${AWS::Region}:$${AWS::AccountId}:event-bus/my-bus"""
_CLOUDFORMATION["CF-RP-001:AWS::Events::EventBusPolicy"] = """$name:
  Type: AWS::Events::EventBusPolicy
  Properties:
    StatementId: allow-sender
    Statement:
      Effect: Allow
      Principal:
        AWS: arn:aws:iam::111122223333:root # the account that sends events
      Action: events:PutEvents
      Resource: !Sub arn:aws:events:$${AWS::Region}:$${AWS::AccountId}:event-bus/my-bus"""
_TERRAFORM["CF-SFN-001"] = """resource "aws_sfn_state_machine" "$tf_name" {
  definition = jsonencode({
    StartAt = "Work"
    States = {
      Work = {
        Type     = "Task"
        Resource = "arn:aws:states:::lambda:invoke"
        Retry    = [{ ErrorEquals = ["States.TaskFailed"], MaxAttempts = 3, BackoffRate = 2 }]
        Catch    = [{ ErrorEquals = ["States.ALL"], Next = "Failed" }]
        End      = true
      }
      Failed = { Type = "Fail" }
    }
  })
}"""
_TERRAFORM["CF-SFN-002"] = """resource "aws_sfn_state_machine" "$tf_name" {
  tracing_configuration {
    enabled = true
  }
}"""
_TERRAFORM["CF-SFN-003"] = """resource "aws_sfn_state_machine" "$tf_name" {
  logging_configuration {
    level                  = "ERROR"
    include_execution_data = false
    log_destination        = "$${aws_cloudwatch_log_group.my_group.arn}:*"
  }
}"""
_TERRAFORM["CF-EB-001"] = """resource "aws_cloudwatch_event_target" "$tf_name" {
  dead_letter_config {
    arn = aws_sqs_queue.dead_letter.arn
  }
}"""
_TERRAFORM["CF-EB-002"] = """resource "aws_cloudwatch_event_target" "$tf_name" {
  retry_policy {
    maximum_retry_attempts       = 3
    maximum_event_age_in_seconds = 3600
  }
}"""
_TERRAFORM["CF-SQS-003"] = """resource "aws_sqs_queue" "$tf_name" {
  visibility_timeout_seconds = 180 # at least 6 times the function timeout
}"""
_TERRAFORM["CF-RP-001:aws_cloudwatch_event_bus_policy"] = """resource "aws_cloudwatch_event_bus_policy" "$tf_name" {
  event_bus_name = aws_cloudwatch_event_bus.my_bus.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::111122223333:root" } # the account that sends events
      Action    = "events:PutEvents"
      Resource  = aws_cloudwatch_event_bus.my_bus.arn
    }]
  })
}"""
_TERRAFORM["CF-RP-001:aws_cloudwatch_event_permission"] = """resource "aws_cloudwatch_event_permission" "$tf_name" {
  principal    = "111122223333" # the account that sends events
  statement_id = "allow-sender"
}"""

_CLOUDFORMATION["CF-RS-002"] = """$name:
  Type: AWS::Redshift::Cluster
  Properties:
    PubliclyAccessible: false"""
_CLOUDFORMATION["CF-DDB-004"] = """$name:
  Type: AWS::DynamoDB::Table
  Properties:
    DeletionProtectionEnabled: true"""
_CLOUDFORMATION["CF-DDB-005"] = """$name:
  Type: AWS::DynamoDB::Table
  Properties:
    PointInTimeRecoverySpecification:
      PointInTimeRecoveryEnabled: true"""
_CLOUDFORMATION["CF-EC-003"] = """$name:
  Type: AWS::ElastiCache::ReplicationGroup
  Properties:
    AutomaticFailoverEnabled: true
    MultiAZEnabled: true"""
_CLOUDFORMATION["CF-EC-004"] = """$name:
  Type: AWS::ElastiCache::ReplicationGroup
  Properties:
    SnapshotRetentionLimit: 7"""
_CLOUDFORMATION["CF-EC-005"] = """$name:
  Type: AWS::ElastiCache::ReplicationGroup
  Properties:
    AutoMinorVersionUpgrade: true"""
_CLOUDFORMATION["CF-EC-006"] = """$name:
  Type: AWS::ElastiCache::ReplicationGroup
  Properties:
    TransitEncryptionEnabled: true
    AuthToken: '{{resolve:secretsmanager:cache-auth:SecretString:token}}'"""
_CLOUDFORMATION["CF-EC-007"] = """$name:
  Type: AWS::ElastiCache::ReplicationGroup
  Properties:
    CacheSubnetGroupName: !Ref CacheSubnets"""
_CLOUDFORMATION["CF-EFS-002"] = """$name:
  Type: AWS::EFS::FileSystem
  Properties:
    BackupPolicy:
      Status: ENABLED"""
_CLOUDFORMATION["CF-EFS-003"] = """$name:
  Type: AWS::EFS::FileSystem
  Properties:
    LifecyclePolicies:
      - TransitionToIA: AFTER_30_DAYS"""
_CLOUDFORMATION["CF-EFS-004"] = """$name:
  Type: AWS::EFS::AccessPoint
  Properties:
    FileSystemId: !Ref FileSystem
    RootDirectory:
      Path: /my-app"""
_CLOUDFORMATION["CF-EFS-005"] = """$name:
  Type: AWS::EFS::AccessPoint
  Properties:
    FileSystemId: !Ref FileSystem
    PosixUser:
      Uid: '1000'
      Gid: '1000'"""
_CLOUDFORMATION["CF-ATH-001"] = """$name:
  Type: AWS::Athena::WorkGroup
  Properties:
    WorkGroupConfiguration:
      ResultConfiguration:
        EncryptionConfiguration:
          EncryptionOption: SSE_KMS
          KmsKey: !GetAtt ResultsKey.Arn"""
_CLOUDFORMATION["CF-ATH-002"] = """$name:
  Type: AWS::Athena::WorkGroup
  Properties:
    WorkGroupConfiguration:
      EnforceWorkGroupConfiguration: true"""
_CLOUDFORMATION["CF-GLUE-001"] = """# Create an AWS::Glue::SecurityConfiguration with S3, CloudWatch and bookmark encryption, and name it here.
$name:
  Type: AWS::Glue::Job
  Properties:
    SecurityConfiguration: !Ref AppSecurityConfiguration"""
_CLOUDFORMATION["CF-GLUE-001:AWS::Glue::SecurityConfiguration"] = """$name:
  Type: AWS::Glue::SecurityConfiguration
  Properties:
    EncryptionConfiguration:
      S3Encryptions:
        - S3EncryptionMode: SSE-KMS
          KmsKeyArn: !GetAtt GlueKey.Arn
      CloudWatchEncryption:
        CloudWatchEncryptionMode: SSE-KMS
        KmsKeyArn: !GetAtt GlueKey.Arn
      JobBookmarksEncryption:
        JobBookmarksEncryptionMode: CSE-KMS
        KmsKeyArn: !GetAtt GlueKey.Arn"""
_CLOUDFORMATION["CF-GLUE-002"] = """$name:
  Type: AWS::Glue::Job
  Properties:
    DefaultArguments:
      --enable-metrics: 'true'"""
_CLOUDFORMATION["CF-GLUE-003"] = """# For a job that loads data incrementally.
$name:
  Type: AWS::Glue::Job
  Properties:
    DefaultArguments:
      --job-bookmark-option: job-bookmark-enable"""
_CLOUDFORMATION["CF-FH-001"] = """$name:
  Type: AWS::KinesisFirehose::DeliveryStream
  Properties:
    DeliveryStreamEncryptionConfigurationInput:
      KeyType: AWS_OWNED_CMK"""
_CLOUDFORMATION["CF-S3-008"] = """$name:
  Type: AWS::S3::Bucket
  Properties:
    # keep the other properties as they are, and remove AccessControl
    OwnershipControls:
      Rules:
        - ObjectOwnership: BucketOwnerEnforced"""

_CLOUDFORMATION["CF-S3-009"] = """$name:
  Type: AWS::S3::Bucket
  Properties:
    # keep the other properties as they are, and remove AccessControl
    OwnershipControls:
      Rules:
        - ObjectOwnership: BucketOwnerEnforced
    PublicAccessBlockConfiguration:
      BlockPublicAcls: true
      IgnorePublicAcls: true
      BlockPublicPolicy: true
      RestrictPublicBuckets: true"""

_CLOUDFORMATION["CF-S3-010"] = """$name:
  Type: AWS::S3::Bucket
  Properties:
    # keep the other properties as they are
    VersioningConfiguration:
      Status: Enabled
    ReplicationConfiguration:
      Role: !GetAtt ${name}ReplicationRole.Arn # a role S3 can assume to replicate
      Rules:
        - Id: to-other-region
          Status: Enabled
          Priority: 1
          Filter:
            Prefix: ''
          DeleteMarkerReplication:
            Status: Enabled
          Destination:
            Bucket: arn:aws:s3:::my-replica-bucket # versioned, in another Region
            Metrics:
              Status: Enabled
              EventThreshold:
                Minutes: 15
            ReplicationTime:
              Status: Enabled
              Time:
                Minutes: 15"""

_CLOUDFORMATION["CF-SAGE-001"] = """$name:
  Type: AWS::SageMaker::NotebookInstance
  Properties:
    # keep the other settings as they are; this replaces the notebook
    DirectInternetAccess: Disabled
    SubnetId: subnet-0123456789abcdef0
    SecurityGroupIds:
      - sg-0123456789abcdef0"""

_CLOUDFORMATION["CF-SAGE-002"] = """$name:
  Type: AWS::SageMaker::NotebookInstance
  Properties:
    # keep the other settings as they are; this replaces the notebook
    SubnetId: subnet-0123456789abcdef0
    SecurityGroupIds:
      - sg-0123456789abcdef0"""

_CLOUDFORMATION["CF-SAGE-003"] = """$name:
  Type: AWS::SageMaker::NotebookInstance
  Properties:
    # keep the other settings as they are
    RootAccess: Disabled"""

_CLOUDFORMATION["CF-SAGE-004"] = """$name:
  Type: AWS::SageMaker::NotebookInstance  # or AWS::SageMaker::EndpointConfig
  Properties:
    # keep the other settings as they are; this replaces the resource
    KmsKeyId: arn:aws:kms:us-east-1:111122223333:key/my-key"""

_CLOUDFORMATION["CF-SAGE-005"] = """$name:
  Type: AWS::SageMaker::EndpointConfig
  Properties:
    # keep the other settings as they are
    ProductionVariants:
      - VariantName: main
        ModelName: my-model
        InstanceType: ml.m5.large
        InitialVariantWeight: 1
        InitialInstanceCount: 2"""

_CLOUDFORMATION["CF-SAGE-006"] = """$name:
  Type: AWS::SageMaker::MonitoringSchedule
  Properties:
    MonitoringScheduleName: my-endpoint-data-quality
    EndpointName: !GetAtt MyEndpoint.EndpointName  # the endpoint this schedule watches
    MonitoringScheduleConfig:
      MonitoringJobDefinitionName: my-data-quality-job
      MonitoringType: DataQuality
      ScheduleConfig:
        ScheduleExpression: cron(0 * ? * * *)"""

_CLOUDFORMATION["CF-BEDROCK-001"] = """$name:
  Type: AWS::Bedrock::Agent
  Properties:
    # keep the other properties as they are
    GuardrailConfiguration:
      GuardrailIdentifier: !GetAtt Guardrail.GuardrailId  # an AWS::Bedrock::Guardrail with policies
      GuardrailVersion: DRAFT"""

_CLOUDFORMATION["CF-BEDROCK-003"] = """$name:
  Type: AWS::Bedrock::Agent
  Properties:
    # keep the other properties as they are
    IdleSessionTTLInSeconds: 900"""

_CLOUDFORMATION["CF-BEDROCK-005"] = """$name:
  Type: AWS::Bedrock::Guardrail
  Properties:
    # keep the other properties as they are
    ContentPolicyConfig:
      FiltersConfig:
        - Type: HATE
          InputStrength: HIGH
          OutputStrength: HIGH
        - Type: PROMPT_ATTACK
          InputStrength: HIGH
          OutputStrength: NONE
    SensitiveInformationPolicyConfig:
      PiiEntitiesConfig:
        - Type: EMAIL
          Action: ANONYMIZE"""

_CLOUDFORMATION["CF-BEDROCK-006"] = """$name:
  Type: AWS::Bedrock::Agent
  Properties:
    # keep the other properties as they are; the agent's role needs kms:Decrypt on the key
    CustomerEncryptionKeyArn: !GetAtt BedrockKey.Arn"""

_CLOUDFORMATION["CF-BEDROCK-006:AWS::Bedrock::Prompt"] = """$name:
  Type: AWS::Bedrock::Prompt
  Properties:
    # keep the other properties as they are
    CustomerEncryptionKeyArn: !GetAtt BedrockKey.Arn"""

_CLOUDFORMATION["CF-BEDROCK-007"] = """${name}Live:
  Type: AWS::Bedrock::AgentAlias
  Properties:
    AgentAliasName: live
    AgentId: !GetAtt $name.AgentId  # creates a numbered version; callers invoke the alias"""

_CLOUDFORMATION["CF-BEDROCK-008"] = """${name}Version:
  Type: AWS::Bedrock::PromptVersion
  Properties:
    PromptArn: !GetAtt $name.Arn  # the app calls this version's ARN, not the draft"""

_CLOUDFORMATION["CF-BEDROCK-009"] = """$name:
  Type: AWS::Bedrock::Prompt
  Properties:
    # keep the other properties as they are; set this on each variant
    Variants:
      - Name: main
        TemplateType: TEXT
        InferenceConfiguration:
          Text:
            MaxTokens: 512"""

_CLOUDFORMATION["CF-AGENTCORE-001"] = """$name:
  Type: AWS::BedrockAgentCore::Runtime
  Properties:
    # keep the other properties as they are
    NetworkConfiguration:
      NetworkMode: VPC
      NetworkModeConfig:
        Subnets: [!Ref PrivateSubnetA, !Ref PrivateSubnetB]
        SecurityGroups: [!Ref RuntimeSecurityGroup]"""

_CLOUDFORMATION["CF-AGENTCORE-002"] = """$name:
  Type: AWS::BedrockAgentCore::Gateway
  Properties:
    # keep the other properties as they are
    AuthorizerType: CUSTOM_JWT
    AuthorizerConfiguration:
      CustomJWTAuthorizer:
        DiscoveryUrl: https://cognito-idp.us-east-1.amazonaws.com/us-east-1_example/.well-known/openid-configuration
        AllowedClients: [my-client-id]"""

_CLOUDFORMATION["CF-AGENTCORE-003"] = """$name:
  Type: AWS::BedrockAgentCore::Memory
  Properties:
    # keep the other properties as they are
    EncryptionKeyArn: !GetAtt MemoryKey.Arn"""

_CLOUDFORMATION["CF-BEDROCK-010"] = """$name:
  Type: AWS::Bedrock::Guardrail
  Properties:
    # keep the other properties as they are; one entry per subject the app must not discuss
    TopicPolicyConfig:
      TopicsConfig:
        - Name: InvestmentAdvice
          Type: DENY
          Definition: Recommendations on which stocks, funds or other investments to buy or sell.
          Examples:
            - Which stocks should I buy this year?"""

_CLOUDFORMATION["CF-BEDROCK-011"] = """$name:
  Type: AWS::Bedrock::Guardrail
  Properties:
    # keep the other properties as they are; list the entity types the use case must protect
    SensitiveInformationPolicyConfig:
      PiiEntitiesConfig:
        - Type: EMAIL
          Action: ANONYMIZE
        - Type: PHONE
          Action: ANONYMIZE
        - Type: CREDIT_DEBIT_CARD_NUMBER
          Action: BLOCK"""

_CLOUDFORMATION["CF-BEDROCK-012"] = """$name:
  Type: AWS::Bedrock::Guardrail
  Properties:
    # keep the other properties as they are
    ContextualGroundingPolicyConfig:
      FiltersConfig:
        - Type: GROUNDING
          Threshold: 0.75
        - Type: RELEVANCE
          Threshold: 0.75"""

_CLOUDFORMATION["CF-BEDROCK-015"] = """$name:
  Type: AWS::IAM::Role
  Properties:
    # keep the other properties as they are; only the agent service assumes the agent's role
    AssumeRolePolicyDocument:
      Version: "2012-10-17"
      Statement:
        - Effect: Allow
          Principal:
            Service: bedrock.amazonaws.com
          Action: sts:AssumeRole
          Condition:
            StringEquals:
              aws:SourceAccount: !Ref AWS::AccountId"""

_CLOUDFORMATION["CF-BEDROCK-016"] = """$name:
  Type: AWS::IAM::Role
  Properties:
    # keep the other properties as they are; the boundary caps what the agent may ever be granted
    PermissionsBoundary: !Ref AgentBoundaryPolicy"""

_CLOUDFORMATION["CF-BEDROCK-017"] = """$name:
  Type: AWS::IAM::Role
  Properties:
    # keep the other properties as they are; grant only what the agent's tools call
    Policies:
      - PolicyName: agent-tools
        PolicyDocument:
          Version: "2012-10-17"
          Statement:
            - Effect: Allow
              Action: bedrock:InvokeModel
              Resource: arn:aws:bedrock:us-east-1::foundation-model/anthropic.claude-3-haiku-20240307-v1:0"""

_CLOUDFORMATION["CF-SAGE-014"] = """$name:
  Type: AWS::IAM::Policy
  Properties:
    # keep the other properties as they are; invoke only the endpoints this principal serves
    PolicyDocument:
      Version: "2012-10-17"
      Statement:
        - Effect: Allow
          Action: sagemaker:InvokeEndpoint
          Resource: !Ref ModelEndpoint"""

_CLOUDFORMATION["CF-BEDROCK-018"] = """$name:
  Type: AWS::Bedrock::Guardrail
  Properties:
    # keep the other properties as they are; list each category the use case must block
    ContentPolicyConfig:
      FiltersConfig:
        - Type: HATE
          InputStrength: HIGH
          OutputStrength: HIGH
        - Type: MISCONDUCT
          InputStrength: HIGH
          OutputStrength: HIGH"""

_CLOUDFORMATION["CF-BEDROCK-019"] = _CLOUDFORMATION["CF-BEDROCK-018"]

_CLOUDFORMATION["CF-SAGE-015"] = """$name:
  Type: AWS::SageMaker::EndpointConfig
  Properties:
    # keep the other properties as they are
    DataCaptureConfig:
      EnableCapture: true
      InitialSamplingPercentage: 20
      DestinationS3Uri: s3://my-capture-bucket/capture
      KmsKeyId: !GetAtt CaptureKey.Arn
      CaptureOptions:
        - CaptureMode: Input
        - CaptureMode: Output"""

_CLOUDFORMATION["CF-BEDROCK-020"] = """$name:
  Type: AWS::IAM::Policy
  Properties:
    # keep the other properties as they are; invoke only the approved models
    PolicyDocument:
      Version: "2012-10-17"
      Statement:
        - Effect: Allow
          Action:
            - bedrock:InvokeModel
            - bedrock:InvokeModelWithResponseStream
          Resource: arn:aws:bedrock:us-east-1::foundation-model/anthropic.claude-3-haiku-20240307-v1:0"""

_CLOUDFORMATION["CF-BEDROCK-021"] = """$name:
  Type: AWS::IAM::Role
  Properties:
    # keep the other properties as they are; read only the knowledge base's own data source
    Policies:
      - PolicyName: data-source
        PolicyDocument:
          Version: "2012-10-17"
          Statement:
            - Effect: Allow
              Action:
                - s3:GetObject
                - s3:ListBucket
              Resource:
                - !GetAtt DocsBucket.Arn
                - arn:aws:s3:::my-docs-bucket/*"""

_CLOUDFORMATION["CF-SAGE-016"] = """$name:
  Type: AWS::IAM::Role
  Properties:
    # keep the other properties as they are; drop AmazonSageMakerFullAccess and grant the job's own data
    Policies:
      - PolicyName: training-data
        PolicyDocument:
          Version: "2012-10-17"
          Statement:
            - Effect: Allow
              Action:
                - s3:GetObject
                - s3:PutObject
                - s3:ListBucket
              Resource:
                - !GetAtt TrainingBucket.Arn
                - arn:aws:s3:::my-training-bucket/*"""

_CLOUDFORMATION["CF-BEDROCK-013"] = """$name:
  Type: AWS::Bedrock::Guardrail
  Properties:
    # keep the other properties and filters as they are; add the prompt attack filter
    ContentPolicyConfig:
      FiltersConfig:
        - Type: PROMPT_ATTACK
          InputStrength: HIGH
          OutputStrength: NONE"""

_CLOUDFORMATION["CF-BEDROCK-014"] = """$name:
  Type: AWS::Bedrock::Guardrail
  Properties:
    # keep the other properties as they are; act on responses for each entity the use case protects
    SensitiveInformationPolicyConfig:
      PiiEntitiesConfig:
        - Type: EMAIL
          Action: ANONYMIZE
          OutputAction: ANONYMIZE
          OutputEnabled: true"""

_CLOUDFORMATION["CF-SAGE-007"] = """$name:
  Type: AWS::SageMaker::NotebookInstance
  Properties:
    # keep the other properties as they are; the config's OnStart script runs the idle auto-stop check
    LifecycleConfigName: !GetAtt IdleStopConfig.NotebookInstanceLifecycleConfigName"""

_CLOUDFORMATION["CF-SAGE-008"] = """$name:
  Type: AWS::SageMaker::Domain
  Properties:
    # keep the other properties as they are; this replaces the domain
    AppNetworkAccessType: VpcOnly
    SubnetIds: [!Ref PrivateSubnetA, !Ref PrivateSubnetB]"""

_CLOUDFORMATION["CF-SAGE-009"] = """$name:
  Type: AWS::SageMaker::Domain
  Properties:
    # keep the other properties as they are; this replaces the domain
    KmsKeyId: !GetAtt StudioKey.Arn"""

_CLOUDFORMATION["CF-SAGE-010"] = """$name:
  Type: AWS::SageMaker::EndpointConfig
  Properties:
    # keep the other properties as they are
    DataCaptureConfig:
      EnableCapture: true
      InitialSamplingPercentage: 20
      DestinationS3Uri: !Sub s3://$${CaptureBucket}/capture
      CaptureOptions:
        - CaptureMode: Input
        - CaptureMode: Output"""

_CLOUDFORMATION["CF-SAGE-011"] = """${name}Scaling:
  Type: AWS::ApplicationAutoScaling::ScalableTarget
  Properties:
    ServiceNamespace: sagemaker
    ScalableDimension: sagemaker:variant:DesiredInstanceCount
    ResourceId: !Sub endpoint/$${$name.EndpointName}/variant/AllTraffic
    MinCapacity: 2
    MaxCapacity: 6  # add a target tracking policy on SageMakerVariantInvocationsPerInstance"""

_CLOUDFORMATION["CF-SAGE-012"] = """$name:
  Type: AWS::SageMaker::FeatureGroup
  Properties:
    # keep the other properties as they are; this replaces the feature group
    OnlineStoreConfig:
      EnableOnlineStore: true
      SecurityConfig:
        KmsKeyId: !GetAtt FeatureKey.Arn
    OfflineStoreConfig:
      S3StorageConfig:
        S3Uri: !Sub s3://$${FeatureBucket}/offline
        KmsKeyId: !GetAtt FeatureKey.Arn"""

_CLOUDFORMATION["CF-SAGE-013"] = """$name:
  Type: AWS::SageMaker::Model
  Properties:
    # keep the other properties as they are; deploy an approved version from the registry
    PrimaryContainer:
      ModelPackageName: !Sub arn:aws:sagemaker:$${AWS::Region}:$${AWS::AccountId}:model-package/my-model-group/3"""

_CLOUDFORMATION["CF-FSX-001"] = """$name:
  Type: AWS::FSx::FileSystem
  Properties:
    # keep the other settings as they are; this replaces the file system
    KmsKeyId: arn:aws:kms:us-east-1:111122223333:key/my-key"""

_CLOUDFORMATION["CF-FSX-002"] = """$name:
  Type: AWS::FSx::FileSystem
  Properties:
    # keep the other settings as they are; use the block for your FileSystemType
    OpenZFSConfiguration:
      CopyTagsToBackups: true
      CopyTagsToVolumes: true"""

_CLOUDFORMATION["CF-FSX-003"] = """$name:
  Type: AWS::FSx::FileSystem
  Properties:
    # keep the other settings as they are; use the block for your FileSystemType
    LustreConfiguration:
      AutomaticBackupRetentionDays: 7"""

_CLOUDFORMATION["CF-R53-001"] = """$name:
  Type: AWS::Route53::HostedZone
  Properties:
    # keep the other settings as they are
    QueryLoggingConfig:
      CloudWatchLogsLogGroupArn: arn:aws:logs:us-east-1:111122223333:log-group:/aws/route53/example"""

_CLOUDFORMATION["CF-R53-002"] = """${name}Dnssec:
  Type: AWS::Route53::DNSSEC
  # needs an active AWS::Route53::KeySigningKey for this zone first (DependsOn it)
  Properties:
    HostedZoneId: !Ref $name"""

_CLOUDFORMATION["CF-R53-003"] = """$name:
  Type: AWS::Route53::RecordSet
  Properties:
    # keep the other settings as they are
    HealthCheckId: !Ref MyHealthCheck  # an AWS::Route53::HealthCheck"""

_CLOUDFORMATION["CF-R53-003:AWS::Route53::RecordSetGroup"] = """$name:
  Type: AWS::Route53::RecordSetGroup
  Properties:
    # keep the other settings as they are
    RecordSets:
      - Name: app.example.com
        Type: A
        SetIdentifier: primary
        Failover: PRIMARY
        HealthCheckId: !Ref MyHealthCheck  # an AWS::Route53::HealthCheck"""

_CLOUDFORMATION["CF-ACM-001"] = """$name:
  Type: AWS::CertificateManager::Certificate
  Properties:
    # keep the other settings as they are
    ValidationMethod: DNS"""

_CLOUDFORMATION["CF-ACM-002"] = """$name:
  Type: AWS::CertificateManager::Certificate
  Properties:
    # keep the other settings as they are; a new key means a new certificate
    KeyAlgorithm: RSA_2048"""

_CLOUDFORMATION["CF-ACM-003"] = """$name:
  Type: AWS::CertificateManager::Certificate
  Properties:
    # keep the other settings as they are
    CertificateTransparencyLoggingPreference: ENABLED"""

_CLOUDFORMATION["CF-GA-001"] = """$name:
  Type: AWS::GlobalAccelerator::EndpointGroup
  Properties:
    # keep the other settings as they are
    HealthCheckProtocol: HTTPS
    HealthCheckPort: 443
    HealthCheckPath: /health"""

_CLOUDFORMATION["CF-APPSYNC-001"] = """$name:
  Type: AWS::AppSync::GraphQLApi
  Properties:
    # keep the other settings as they are
    LogConfig:
      FieldLogLevel: ERROR
      CloudWatchLogsRoleArn: arn:aws:iam::111122223333:role/appsync-logs"""

_CLOUDFORMATION["CF-APPSYNC-002"] = """$name:
  Type: AWS::AppSync::GraphQLApi
  Properties:
    # keep the other settings as they are
    AuthenticationType: AWS_IAM"""

_CLOUDFORMATION["CF-APPSYNC-003"] = """${name}WebAcl:
  Type: AWS::WAFv2::WebACLAssociation
  Properties:
    ResourceArn: !GetAtt $name.Arn
    WebACLArn: arn:aws:wafv2:us-east-1:111122223333:regional/webacl/my-acl/0123"""

_CLOUDFORMATION["CF-APPSYNC-004"] = """${name}Cache:
  Type: AWS::AppSync::ApiCache
  Properties:
    ApiId: !GetAtt $name.ApiId
    ApiCachingBehavior: PER_RESOLVER_CACHING
    Ttl: 300
    Type: SMALL"""

_CLOUDFORMATION["CF-TRANSFER-001"] = """$name:
  Type: AWS::Transfer::Server
  Properties:
    # keep the other settings as they are
    Protocols:
      - SFTP"""

_CLOUDFORMATION["CF-TRANSFER-002"] = """$name:
  Type: AWS::Transfer::Server
  Properties:
    # keep the other settings as they are
    StructuredLogDestinations:
      - arn:aws:logs:us-east-1:111122223333:log-group:/aws/transfer/server:*"""

_CLOUDFORMATION["CF-TRANSFER-003"] = """$name:
  Type: AWS::Transfer::Server
  Properties:
    # keep the other settings as they are; this interrupts the server
    EndpointType: VPC
    EndpointDetails:
      VpcId: vpc-0123456789abcdef0
      SubnetIds:
        - subnet-0123456789abcdef0
      SecurityGroupIds:
        - sg-0123456789abcdef0"""

_CLOUDFORMATION["CF-APPRUNNER-001"] = """$name:
  Type: AWS::AppRunner::Service
  Properties:
    # keep the other settings as they are
    ObservabilityConfiguration:
      ObservabilityEnabled: true
      ObservabilityConfigurationArn: arn:aws:apprunner:us-east-1:111122223333:observabilityconfiguration/xray/1/0123"""

_CLOUDFORMATION["CF-BEANSTALK-001"] = """$name:
  Type: AWS::ElasticBeanstalk::Environment
  Properties:
    # keep the other settings as they are; enhanced health needs a service role
    OptionSettings:
      - Namespace: aws:elasticbeanstalk:healthreporting:system
        OptionName: SystemType
        Value: enhanced"""

_CLOUDFORMATION["CF-BEANSTALK-002"] = """$name:
  Type: AWS::ElasticBeanstalk::Environment
  Properties:
    # keep the other settings as they are
    OptionSettings:
      - Namespace: aws:elasticbeanstalk:managedactions
        OptionName: ManagedActionsEnabled
        Value: 'true'
      - Namespace: aws:elasticbeanstalk:managedactions
        OptionName: PreferredStartTime
        Value: 'Sun:02:00'
      - Namespace: aws:elasticbeanstalk:managedactions:platformupdate
        OptionName: UpdateLevel
        Value: minor"""

_CLOUDFORMATION["CF-BEANSTALK-003"] = """$name:
  Type: AWS::ElasticBeanstalk::Environment
  Properties:
    # keep the other settings as they are
    OptionSettings:
      - Namespace: aws:elasticbeanstalk:cloudwatch:logs
        OptionName: StreamLogs
        Value: 'true'
      - Namespace: aws:elasticbeanstalk:cloudwatch:logs
        OptionName: RetentionInDays
        Value: '30'"""

_CLOUDFORMATION["CF-CF-005"] = """$name:
  Type: AWS::CloudFront::Distribution
  Properties:
    DistributionConfig:
      # keep the other settings as they are
      Logging:
        Bucket: my-log-bucket.s3.amazonaws.com  # the bucket must allow ACLs
        IncludeCookies: false"""

_CLOUDFORMATION["CF-CF-006"] = """$name:
  Type: AWS::CloudFront::Distribution
  Properties:
    DistributionConfig:
      # keep the other settings as they are
      PriceClass: PriceClass_100  # or PriceClass_200, if viewers are in those Regions"""

_CLOUDFORMATION["CF-CF-007"] = """$name:
  Type: AWS::CloudFront::Distribution
  Properties:
    DistributionConfig:
      # keep the other settings as they are
      DefaultCacheBehavior:
        Compress: true  # also on each CacheBehaviors entry"""

_CLOUDFORMATION["CF-CF-008"] = """$name:
  Type: AWS::CloudFront::Distribution
  Properties:
    DistributionConfig:
      # keep the other settings as they are
      DefaultRootObject: index.html"""

_CLOUDFORMATION["CF-CF-009"] = """$name:
  Type: AWS::CloudFront::Distribution
  Properties:
    DistributionConfig:
      # keep the other settings as they are
      OriginGroups:
        Quantity: 1
        Items:
          - Id: failover
            FailoverCriteria:
              StatusCodes:
                Quantity: 3
                Items: [500, 502, 503]
            Members:
              Quantity: 2
              Items:
                - OriginId: primary
                - OriginId: secondary
      DefaultCacheBehavior:
        TargetOriginId: failover"""

_CLOUDFORMATION["CF-CF-010"] = """$name:
  Type: AWS::CloudFront::Distribution
  Properties:
    DistributionConfig:
      # keep the other settings as they are
      Origins:
        - Id: app
          DomainName: app.example.com
          CustomOriginConfig:
            OriginProtocolPolicy: https-only"""

_CLOUDFORMATION["CF-CF-011"] = """$name:
  Type: AWS::CloudFront::Distribution
  Properties:
    DistributionConfig:
      # keep the other settings as they are
      Origins:
        - Id: app
          DomainName: app.example.com
          CustomOriginConfig:
            OriginProtocolPolicy: https-only
            OriginSSLProtocols: [TLSv1.2]"""

_CLOUDFORMATION["CF-CF-012"] = """$name:
  Type: AWS::CloudFront::Distribution
  Properties:
    DistributionConfig:
      # keep the other settings as they are
      ViewerCertificate:
        AcmCertificateArn: arn:aws:acm:us-east-1:111122223333:certificate/example  # keep your certificate
        SslSupportMethod: sni-only
        MinimumProtocolVersion: TLSv1.2_2021"""

_CLOUDFORMATION["CF-CF-013"] = """$name:
  Type: AWS::CloudFront::Distribution
  Properties:
    DistributionConfig:
      # keep the other settings as they are
      CacheBehaviors:
        - PathPattern: '*.js'
          TargetOriginId: app
          ViewerProtocolPolicy: redirect-to-https
          CachePolicyId: 658327ea-f89d-4fab-a63d-7e88639e58f6  # managed CachingOptimized"""

_CLOUDFORMATION["CF-S3-011"] = """$name:
  Type: AWS::S3::Bucket
  Properties:
    # keep the other properties as they are
    ReplicationConfiguration:
      Role: !GetAtt ${name}ReplicationRole.Arn
      Rules:
        - Id: to-other-region # in each rule, add Metrics and ReplicationTime
          Status: Enabled
          Priority: 1
          Filter:
            Prefix: ''
          DeleteMarkerReplication:
            Status: Enabled
          Destination:
            Bucket: arn:aws:s3:::my-replica-bucket
            Metrics:
              Status: Enabled
              EventThreshold:
                Minutes: 15
            ReplicationTime:
              Status: Enabled
              Time:
                Minutes: 15"""

_CLOUDFORMATION["CF-S3-012"] = """$name:
  Type: AWS::S3::Bucket
  Properties:
    # keep the other properties as they are
    BucketEncryption:
      ServerSideEncryptionConfiguration:
        - BucketKeyEnabled: true
          ServerSideEncryptionByDefault:
            SSEAlgorithm: aws:kms
            KMSMasterKeyID: !Ref ${name}Key"""

_CLOUDFORMATION["CF-EMR-001"] = """$name:
  Type: AWS::EMR::Cluster
  Properties:
    Instances:
      Ec2SubnetId: !Ref PrivateSubnet"""
_CLOUDFORMATION["CF-EMR-002"] = """# Create an AWS::EMR::SecurityConfiguration that enables encryption at rest and in transit, and name it here.
$name:
  Type: AWS::EMR::Cluster
  Properties:
    SecurityConfiguration: !Ref AppSecurityConfiguration"""
_CLOUDFORMATION["CF-EMR-002:AWS::EMR::SecurityConfiguration"] = """$name:
  Type: AWS::EMR::SecurityConfiguration
  Properties:
    SecurityConfiguration:
      EncryptionConfiguration:
        EnableAtRestEncryption: true
        EnableInTransitEncryption: true
        AtRestEncryptionConfiguration:
          S3EncryptionConfiguration:
            EncryptionMode: SSE-S3
        InTransitEncryptionConfiguration:
          TLSCertificateConfiguration:
            CertificateProviderType: PEM
            S3Object: s3://my-bucket/certs.zip"""
_CLOUDFORMATION["CF-EMR-003"] = """$name:
  Type: AWS::EMR::SecurityConfiguration
  Properties:
    SecurityConfiguration:
      EncryptionConfiguration:
        EnableAtRestEncryption: true
        EnableInTransitEncryption: true
        AtRestEncryptionConfiguration:
          S3EncryptionConfiguration:
            EncryptionMode: SSE-S3
        InTransitEncryptionConfiguration:
          TLSCertificateConfiguration:
            CertificateProviderType: PEM
            S3Object: s3://my-bucket/certs.zip"""
_CLOUDFORMATION["CF-DMS-001"] = """$name:
  Type: AWS::DMS::ReplicationInstance
  Properties:
    PubliclyAccessible: false"""
_CLOUDFORMATION["CF-DMS-002"] = """$name:
  Type: AWS::DMS::ReplicationInstance
  Properties:
    AutoMinorVersionUpgrade: true"""
_CLOUDFORMATION["CF-DMS-003"] = """$name:
  Type: AWS::DMS::Endpoint
  Properties:
    SslMode: verify-full
    CertificateArn: !Ref DatabaseCertificate"""
_CLOUDFORMATION["CF-DMS-004"] = """$name:
  Type: AWS::DMS::ReplicationInstance
  Properties:
    MultiAZ: true"""
_CLOUDFORMATION["CF-BAK-001"] = """$name:
  Type: AWS::Backup::BackupVault
  Properties:
    BackupVaultName: my-vault
    EncryptionKeyArn: !GetAtt BackupKey.Arn"""
_CLOUDFORMATION["CF-BAK-002"] = """$name:
  Type: AWS::Backup::BackupPlan
  Properties:
    BackupPlan:
      BackupPlanName: my-plan
      BackupPlanRule:
        - RuleName: daily
          TargetBackupVault: my-vault
          CopyActions:
            - DestinationBackupVaultArn: arn:aws:backup:eu-north-1:111122223333:backup-vault:my-dr-vault"""
_CLOUDFORMATION["CF-CW-003"] = """$name:
  Type: AWS::Logs::LogGroup
  Properties:
    # the name the service writes to, e.g. /aws/lambda/<FunctionName>
    LogGroupName: /aws/lambda/my-function
    RetentionInDays: 30"""

_CLOUDFORMATION["CF-BAK-006"] = """$name:
  Type: AWS::Backup::BackupPlan
  Properties:
    BackupPlan:
      BackupPlanName: daily
      BackupPlanRule:
        - RuleName: daily
          TargetBackupVault: !Ref Vault
          ScheduleExpression: cron(0 5 * * ? *)
          Lifecycle:
            DeleteAfterDays: 35"""

_CLOUDFORMATION["CF-MDB-001"] = """$name:
  Type: AWS::MemoryDB::Cluster
  Properties:
    # keep the other properties as they are
    SnapshotRetentionLimit: 7"""

_CLOUDFORMATION["CF-EB-003"] = """$name:
  Type: AWS::Events::Archive
  Properties:
    # keep the other properties as they are
    RetentionDays: 30"""

_CLOUDFORMATION["CF-BAK-003"] = """$name:
  Type: AWS::Backup::BackupPlan
  Properties:
    BackupPlan:
      BackupPlanName: my-plan
      BackupPlanRule:
        - RuleName: daily
          TargetBackupVault: my-vault
          Lifecycle:
            DeleteAfterDays: 35"""
_CLOUDFORMATION["CF-BAK-004"] = """$name:
  Type: AWS::Backup::BackupVault
  Properties:
    BackupVaultName: my-vault
    LockConfiguration:
      MinRetentionDays: 7"""
_CLOUDFORMATION["CF-BAK-005"] = """${name}Selection:
  Type: AWS::Backup::BackupSelection
  Properties:
    BackupPlanId: !Ref BackupPlan
    BackupSelection:
      SelectionName: $name
      IamRoleArn: !GetAtt BackupRole.Arn
      # Give $name the tag backup=true, or list its ARN in Resources.
      ListOfTags:
        - ConditionType: STRINGEQUALS
          ConditionKey: backup
          ConditionValue: 'true'"""
_CLOUDFORMATION["CF-RS-003"] = """$name:
  Type: AWS::Redshift::Cluster
  Properties:
    AutomatedSnapshotRetentionPeriod: 7"""
_CLOUDFORMATION["CF-RS-004"] = """$name:
  Type: AWS::Redshift::Cluster
  Properties:
    LoggingProperties:
      LogDestinationType: cloudwatch
      LogExports:
        - connectionlog
        - userlog
        - useractivitylog"""
_CLOUDFORMATION["CF-RS-005"] = """$name:
  Type: AWS::Redshift::Cluster
  Properties:
    AllowVersionUpgrade: true"""
_CLOUDFORMATION["CF-RS-006"] = """$name:
  Type: AWS::Redshift::Cluster
  Properties:
    EnhancedVpcRouting: true"""
_CLOUDFORMATION["CF-RS-007"] = """$name:
  Type: AWS::Redshift::Cluster
  Properties:
    MasterUsername: warehouse_admin  # cannot change later
    DBName: analytics"""
_CLOUDFORMATION["CF-RS-008"] = """$name:
  Type: AWS::Redshift::Cluster
  Properties:
    # An AWS::Redshift::ClusterParameterGroup whose Parameters set require_ssl to 'true'
    ClusterParameterGroupName: !Ref RequireSslParameterGroup"""
_CLOUDFORMATION["CF-DOCDB-002"] = """$name:
  Type: AWS::DocDB::DBCluster
  Properties:
    BackupRetentionPeriod: 7"""
_CLOUDFORMATION["CF-DOCDB-003"] = """$name:
  Type: AWS::DocDB::DBCluster
  Properties:
    EnableCloudwatchLogsExports:
      - audit  # also set audit_logs in the parameter group"""
_CLOUDFORMATION["CF-DOCDB-004"] = """$name:
  Type: AWS::DocDB::DBCluster
  Properties:
    DeletionProtection: true"""
_CLOUDFORMATION["CF-NEP-002"] = """$name:
  Type: AWS::Neptune::DBCluster
  Properties:
    EnableCloudwatchLogsExports:
      - audit  # also set neptune_enable_audit_log to 1"""
_CLOUDFORMATION["CF-NEP-003"] = """$name:
  Type: AWS::Neptune::DBCluster
  Properties:
    DeletionProtection: true"""
_CLOUDFORMATION["CF-NEP-004"] = """$name:
  Type: AWS::Neptune::DBCluster
  Properties:
    BackupRetentionPeriod: 7"""
_CLOUDFORMATION["CF-NEP-005"] = """$name:
  Type: AWS::Neptune::DBCluster
  Properties:
    IamAuthEnabled: true"""
_TERRAFORM["CF-RS-002"] = """resource "aws_redshift_cluster" "$tf_name" {
  publicly_accessible = false
}"""
_TERRAFORM["CF-DDB-004"] = """resource "aws_dynamodb_table" "$tf_name" {
  deletion_protection_enabled = true
}"""
_TERRAFORM["CF-DDB-005"] = """resource "aws_dynamodb_table" "$tf_name" {
  point_in_time_recovery {
    enabled = true
  }
}"""
_TERRAFORM["CF-EC-003"] = """resource "aws_elasticache_replication_group" "$tf_name" {
  automatic_failover_enabled = true
  multi_az_enabled           = true
}"""
_TERRAFORM["CF-EC-004"] = """resource "aws_elasticache_replication_group" "$tf_name" {
  snapshot_retention_limit = 7
}"""
_TERRAFORM["CF-EC-005"] = """resource "aws_elasticache_replication_group" "$tf_name" {
  auto_minor_version_upgrade = true
}"""
_TERRAFORM["CF-EC-006"] = """resource "aws_elasticache_replication_group" "$tf_name" {
  transit_encryption_enabled = true
  auth_token                 = var.cache_auth_token
}"""
_TERRAFORM["CF-EC-007"] = """resource "aws_elasticache_replication_group" "$tf_name" {
  subnet_group_name = aws_elasticache_subnet_group.private.name
}"""
_TERRAFORM["CF-EFS-002"] = """resource "aws_efs_backup_policy" "$tf_name" {
  file_system_id = aws_efs_file_system.$tf_name.id

  backup_policy {
    status = "ENABLED"
  }
}"""
_TERRAFORM["CF-EFS-003"] = """resource "aws_efs_file_system" "$tf_name" {
  lifecycle_policy {
    transition_to_ia = "AFTER_30_DAYS"
  }
}"""
_TERRAFORM["CF-EFS-004"] = """resource "aws_efs_access_point" "$tf_name" {
  file_system_id = aws_efs_file_system.main.id

  root_directory {
    path = "/my-app"
  }
}"""
_TERRAFORM["CF-EFS-005"] = """resource "aws_efs_access_point" "$tf_name" {
  file_system_id = aws_efs_file_system.main.id

  posix_user {
    uid = 1000
    gid = 1000
  }
}"""
_TERRAFORM["CF-ATH-001"] = """resource "aws_athena_workgroup" "$tf_name" {
  # keep the other arguments as they are
  configuration {
    result_configuration {
      encryption_configuration {
        encryption_option = "SSE_KMS"
        kms_key_arn       = aws_kms_key.results.arn
      }
    }
  }
}"""
_TERRAFORM["CF-ATH-002"] = """resource "aws_athena_workgroup" "$tf_name" {
  # keep the other arguments as they are
  configuration {
    enforce_workgroup_configuration = true
  }
}"""
_TERRAFORM["CF-GLUE-001"] = """# Create an aws_glue_security_configuration with S3, CloudWatch and bookmark encryption, and name it here.
resource "aws_glue_job" "$tf_name" {
  # keep the other arguments as they are
  security_configuration = aws_glue_security_configuration.app.name
}"""
_TERRAFORM["CF-GLUE-001:aws_glue_security_configuration"] = """resource "aws_glue_security_configuration" "$tf_name" {
  # keep the other arguments as they are
  encryption_configuration {
    s3_encryption {
      s3_encryption_mode = "SSE-KMS"
      kms_key_arn        = aws_kms_key.glue.arn
    }
    cloudwatch_encryption {
      cloudwatch_encryption_mode = "SSE-KMS"
      kms_key_arn                = aws_kms_key.glue.arn
    }
    job_bookmarks_encryption {
      job_bookmarks_encryption_mode = "CSE-KMS"
      kms_key_arn                   = aws_kms_key.glue.arn
    }
  }
}"""
_TERRAFORM["CF-GLUE-002"] = """resource "aws_glue_job" "$tf_name" {
  # keep the other arguments as they are
  default_arguments = {
    "--enable-metrics" = "true"
  }
}"""
_TERRAFORM["CF-GLUE-003"] = """# For a job that loads data incrementally.
resource "aws_glue_job" "$tf_name" {
  # keep the other arguments as they are
  default_arguments = {
    "--job-bookmark-option" = "job-bookmark-enable"
  }
}"""
_TERRAFORM["CF-FH-001"] = """resource "aws_kinesis_firehose_delivery_stream" "$tf_name" {
  # keep the other arguments as they are
  server_side_encryption {
    enabled  = true
    key_type = "AWS_OWNED_CMK"
  }
}"""
_TERRAFORM["CF-S3-008"] = """# remove any aws_s3_bucket_acl for this bucket, and the inline acl argument
resource "aws_s3_bucket_ownership_controls" "$tf_name" {
  bucket = aws_s3_bucket.$tf_name.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}"""

_TERRAFORM["CF-S3-009"] = """# remove any aws_s3_bucket_acl for this bucket, and the inline acl argument
resource "aws_s3_bucket_ownership_controls" "$tf_name" {
  bucket = aws_s3_bucket.$tf_name.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_public_access_block" "$tf_name" {
  bucket                  = aws_s3_bucket.$tf_name.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}"""

_TERRAFORM["CF-S3-010"] = """# the bucket and the destination need versioning on
resource "aws_s3_bucket_replication_configuration" "$tf_name" {
  bucket = aws_s3_bucket.$tf_name.id
  role   = aws_iam_role.replication.arn # a role S3 can assume to replicate

  rule {
    id     = "to-other-region"
    status = "Enabled"

    filter {}

    delete_marker_replication {
      status = "Enabled"
    }

    destination {
      bucket = aws_s3_bucket.replica.arn # in another Region

      metrics {
        status = "Enabled"
        event_threshold {
          minutes = 15
        }
      }

      replication_time {
        status = "Enabled"
        time {
          minutes = 15
        }
      }
    }
  }
}"""

_TERRAFORM["CF-APPSYNC-001"] = """resource "aws_appsync_graphql_api" "$tf_name" {
  # keep the other arguments as they are
  log_config {
    field_log_level          = "ERROR"
    cloudwatch_logs_role_arn = aws_iam_role.appsync_logs.arn
  }
}"""

_TERRAFORM["CF-APPSYNC-002"] = """resource "aws_appsync_graphql_api" "$tf_name" {
  # keep the other arguments as they are
  authentication_type = "AWS_IAM"
}"""

_TERRAFORM["CF-R53-001"] = """resource "aws_route53_query_log" "$tf_name" {
  zone_id                  = aws_route53_zone.$tf_name.zone_id
  cloudwatch_log_group_arn = aws_cloudwatch_log_group.route53_queries.arn
}"""

_TERRAFORM["CF-R53-002"] = """resource "aws_route53_key_signing_key" "$tf_name" {
  hosted_zone_id             = aws_route53_zone.$tf_name.id
  key_management_service_arn = aws_kms_key.dnssec.arn
  name                       = "ksk1"
}

resource "aws_route53_hosted_zone_dnssec" "$tf_name" {
  hosted_zone_id = aws_route53_key_signing_key.$tf_name.hosted_zone_id
}"""

_TERRAFORM["CF-R53-003"] = """resource "aws_route53_health_check" "$tf_name" {
  type              = "HTTPS"
  fqdn              = "app.example.com"
  port              = 443
  resource_path     = "/health"
  failure_threshold = 3
  request_interval  = 30
}

resource "aws_route53_record" "$tf_name" {
  # keep the other arguments as they are
  health_check_id = aws_route53_health_check.$tf_name.id
}"""

_TERRAFORM["CF-ACM-001"] = """resource "aws_acm_certificate" "$tf_name" {
  # keep the other arguments as they are
  validation_method = "DNS"
}"""

_TERRAFORM["CF-ACM-002"] = """resource "aws_acm_certificate" "$tf_name" {
  # keep the other arguments as they are; a new key means a new certificate
  key_algorithm = "RSA_2048"
}"""

_TERRAFORM["CF-ACM-003"] = """resource "aws_acm_certificate" "$tf_name" {
  # keep the other arguments as they are
  options {
    certificate_transparency_logging_preference = "ENABLED"
  }
}"""

_TERRAFORM["CF-GA-001"] = """resource "aws_globalaccelerator_endpoint_group" "$tf_name" {
  # keep the other arguments as they are
  health_check_protocol = "HTTPS"
  health_check_port     = 443
  health_check_path     = "/health"
}"""

_TERRAFORM["CF-APPSYNC-003"] = """resource "aws_wafv2_web_acl_association" "${tf_name}_web_acl" {
  resource_arn = aws_appsync_graphql_api.$tf_name.arn
  web_acl_arn  = aws_wafv2_web_acl.main.arn
}"""

_TERRAFORM["CF-APPSYNC-004"] = """resource "aws_appsync_api_cache" "${tf_name}_cache" {
  api_id               = aws_appsync_graphql_api.$tf_name.id
  api_caching_behavior = "PER_RESOLVER_CACHING"
  ttl                  = 300
  type                 = "SMALL"
}"""

_TERRAFORM["CF-TRANSFER-001"] = """resource "aws_transfer_server" "$tf_name" {
  # keep the other arguments as they are
  protocols = ["SFTP"]
}"""

_TERRAFORM["CF-TRANSFER-002"] = """resource "aws_transfer_server" "$tf_name" {
  # keep the other arguments as they are
  structured_log_destinations = ["$${aws_cloudwatch_log_group.transfer.arn}:*"]
}"""

_TERRAFORM["CF-TRANSFER-003"] = """resource "aws_transfer_server" "$tf_name" {
  # keep the other arguments as they are; this interrupts the server
  endpoint_type = "VPC"
  endpoint_details {
    vpc_id             = aws_vpc.main.id
    subnet_ids         = [aws_subnet.private.id]
    security_group_ids = [aws_security_group.transfer.id]
  }
}"""

_TERRAFORM["CF-APPRUNNER-001"] = """resource "aws_apprunner_service" "$tf_name" {
  # keep the other arguments as they are
  observability_configuration {
    observability_enabled           = true
    observability_configuration_arn = aws_apprunner_observability_configuration.xray.arn
  }
}"""

_TERRAFORM["CF-BEANSTALK-001"] = """resource "aws_elastic_beanstalk_environment" "$tf_name" {
  # keep the other arguments as they are; enhanced health needs a service role
  setting {
    namespace = "aws:elasticbeanstalk:healthreporting:system"
    name      = "SystemType"
    value     = "enhanced"
  }
}"""

_TERRAFORM["CF-BEANSTALK-002"] = """resource "aws_elastic_beanstalk_environment" "$tf_name" {
  # keep the other arguments as they are
  setting {
    namespace = "aws:elasticbeanstalk:managedactions"
    name      = "ManagedActionsEnabled"
    value     = "true"
  }
  setting {
    namespace = "aws:elasticbeanstalk:managedactions"
    name      = "PreferredStartTime"
    value     = "Sun:02:00"
  }
  setting {
    namespace = "aws:elasticbeanstalk:managedactions:platformupdate"
    name      = "UpdateLevel"
    value     = "minor"
  }
}"""

_TERRAFORM["CF-BEANSTALK-003"] = """resource "aws_elastic_beanstalk_environment" "$tf_name" {
  # keep the other arguments as they are
  setting {
    namespace = "aws:elasticbeanstalk:cloudwatch:logs"
    name      = "StreamLogs"
    value     = "true"
  }
  setting {
    namespace = "aws:elasticbeanstalk:cloudwatch:logs"
    name      = "RetentionInDays"
    value     = "30"
  }
}"""

_TERRAFORM["CF-SAGE-001"] = """resource "aws_sagemaker_notebook_instance" "$tf_name" {
  # keep the other arguments as they are; this replaces the notebook
  direct_internet_access = "Disabled"
  subnet_id              = aws_subnet.private.id
  security_groups        = [aws_security_group.notebook.id]
}"""

_TERRAFORM["CF-SAGE-002"] = """resource "aws_sagemaker_notebook_instance" "$tf_name" {
  # keep the other arguments as they are; this replaces the notebook
  subnet_id       = aws_subnet.private.id
  security_groups = [aws_security_group.notebook.id]
}"""

_TERRAFORM["CF-SAGE-003"] = """resource "aws_sagemaker_notebook_instance" "$tf_name" {
  # keep the other arguments as they are
  root_access = "Disabled"
}"""

_TERRAFORM["CF-SAGE-004"] = """resource "aws_sagemaker_notebook_instance" "$tf_name" {
  # keep the other arguments as they are; this replaces the resource
  # on aws_sagemaker_endpoint_configuration, the argument is kms_key_arn
  kms_key_id = aws_kms_key.main.arn
}"""

_TERRAFORM["CF-SAGE-005"] = """resource "aws_sagemaker_endpoint_configuration" "$tf_name" {
  # keep the other arguments as they are
  production_variants {
    variant_name           = "main"
    model_name             = aws_sagemaker_model.main.name
    instance_type          = "ml.m5.large"
    initial_instance_count = 2
  }
}"""

_TERRAFORM["CF-SAGE-006"] = """resource "aws_sagemaker_monitoring_schedule" "$tf_name" {
  monitoring_schedule_config {
    monitoring_job_definition_name = aws_sagemaker_data_quality_job_definition.main.name
    monitoring_type                = "DataQuality"
    schedule_config {
      schedule_expression = "cron(0 * ? * * *)"
    }
  }
}"""

_TERRAFORM["CF-BEDROCK-001"] = """resource "aws_bedrockagent_agent" "$tf_name" {
  # keep the other arguments as they are
  guardrail_configuration {
    guardrail_identifier = aws_bedrock_guardrail.main.guardrail_id
    guardrail_version    = aws_bedrock_guardrail_version.main.version
  }
}"""

_TERRAFORM["CF-BEDROCK-003"] = """resource "aws_bedrockagent_agent" "$tf_name" {
  # keep the other arguments as they are
  idle_session_ttl_in_seconds = 900
}"""

_TERRAFORM["CF-BEDROCK-005"] = """resource "aws_bedrock_guardrail" "$tf_name" {
  # keep the other arguments as they are
  content_policy_config {
    filters_config {
      type            = "HATE"
      input_strength  = "HIGH"
      output_strength = "HIGH"
    }
    filters_config {
      type            = "PROMPT_ATTACK"
      input_strength  = "HIGH"
      output_strength = "NONE"
    }
  }
  sensitive_information_policy_config {
    pii_entities_config {
      type   = "EMAIL"
      action = "ANONYMIZE"
    }
  }
}"""

_TERRAFORM["CF-BEDROCK-006"] = """resource "aws_bedrockagent_agent" "$tf_name" {
  # keep the other arguments as they are; the agent's role needs kms:Decrypt on the key
  customer_encryption_key_arn = aws_kms_key.bedrock.arn
}"""

_TERRAFORM["CF-BEDROCK-006:aws_bedrockagent_prompt"] = """resource "aws_bedrockagent_prompt" "$tf_name" {
  # keep the other arguments as they are
  customer_encryption_key_arn = aws_kms_key.bedrock.arn
}"""

_TERRAFORM["CF-BEDROCK-007"] = """resource "aws_bedrockagent_agent_alias" "${tf_name}_live" {
  agent_alias_name = "live"
  agent_id         = aws_bedrockagent_agent.$tf_name.agent_id  # callers invoke the alias
}"""

_TERRAFORM["CF-BEDROCK-009"] = """resource "aws_bedrockagent_prompt" "$tf_name" {
  # keep the other arguments as they are; set this on each variant
  variant {
    name          = "main"
    template_type = "TEXT"
    inference_configuration {
      text {
        max_tokens = 512
      }
    }
  }
}"""

_TERRAFORM["CF-AGENTCORE-001"] = """resource "aws_bedrockagentcore_agent_runtime" "$tf_name" {
  # keep the other arguments as they are
  network_configuration {
    network_mode = "VPC"
    network_mode_config {
      subnets         = [aws_subnet.private_a.id, aws_subnet.private_b.id]
      security_groups = [aws_security_group.runtime.id]
    }
  }
}"""

_TERRAFORM["CF-AGENTCORE-002"] = """resource "aws_bedrockagentcore_gateway" "$tf_name" {
  # keep the other arguments as they are
  authorizer_type = "CUSTOM_JWT"
  authorizer_configuration {
    custom_jwt_authorizer {
      discovery_url    = "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_example/.well-known/openid-configuration"
      allowed_clients  = ["my-client-id"]
    }
  }
}"""

_TERRAFORM["CF-AGENTCORE-003"] = """resource "aws_bedrockagentcore_memory" "$tf_name" {
  # keep the other arguments as they are
  encryption_key_arn = aws_kms_key.memory.arn
}"""

_TERRAFORM["CF-BEDROCK-010"] = """resource "aws_bedrock_guardrail" "$tf_name" {
  # keep the other arguments as they are; one block per subject the app must not discuss
  topic_policy_config {
    topics_config {
      name       = "InvestmentAdvice"
      type       = "DENY"
      definition = "Recommendations on which stocks, funds or other investments to buy or sell."
      examples   = ["Which stocks should I buy this year?"]
    }
  }
}"""

_TERRAFORM["CF-BEDROCK-011"] = """resource "aws_bedrock_guardrail" "$tf_name" {
  # keep the other arguments as they are; list the entity types the use case must protect
  sensitive_information_policy_config {
    pii_entities_config {
      type   = "EMAIL"
      action = "ANONYMIZE"
    }
    pii_entities_config {
      type   = "CREDIT_DEBIT_CARD_NUMBER"
      action = "BLOCK"
    }
  }
}"""

_TERRAFORM["CF-BEDROCK-012"] = """resource "aws_bedrock_guardrail" "$tf_name" {
  # keep the other arguments as they are
  contextual_grounding_policy_config {
    filters_config {
      type      = "GROUNDING"
      threshold = 0.75
    }
    filters_config {
      type      = "RELEVANCE"
      threshold = 0.75
    }
  }
}"""

_TERRAFORM["CF-BEDROCK-013"] = """resource "aws_bedrock_guardrail" "$tf_name" {
  # keep the other arguments and filters as they are; add the prompt attack filter
  content_policy_config {
    filters_config {
      type            = "PROMPT_ATTACK"
      input_strength  = "HIGH"
      output_strength = "NONE"
    }
  }
}"""

_TERRAFORM["CF-BEDROCK-014"] = """resource "aws_bedrock_guardrail" "$tf_name" {
  # keep the other arguments as they are; act on responses for each entity the use case protects
  sensitive_information_policy_config {
    pii_entities_config {
      type           = "EMAIL"
      action         = "ANONYMIZE"
      output_action  = "ANONYMIZE"
      output_enabled = true
    }
  }
}"""

_TERRAFORM["CF-BEDROCK-015"] = """resource "aws_iam_role" "$tf_name" {
  # keep the other arguments as they are; only the agent service assumes the agent's role
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "bedrock.amazonaws.com" }
      Action    = "sts:AssumeRole"
      Condition = { StringEquals = { "aws:SourceAccount" = data.aws_caller_identity.current.account_id } }
    }]
  })
}"""

_TERRAFORM["CF-BEDROCK-016"] = """resource "aws_iam_role" "$tf_name" {
  # keep the other arguments as they are; the boundary caps what the agent may ever be granted
  permissions_boundary = aws_iam_policy.agent_boundary.arn
}"""

_TERRAFORM["CF-BEDROCK-017"] = """resource "aws_iam_role_policy" "$tf_name" {
  # grant only what the agent's tools call, on the resources they use
  role = aws_iam_role.agent.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["bedrock:InvokeModel"]
      Resource = ["arn:aws:bedrock:us-east-1::foundation-model/anthropic.claude-3-haiku-20240307-v1:0"]
    }]
  })
}"""

_TERRAFORM["CF-SAGE-014"] = """resource "aws_iam_role_policy" "$tf_name" {
  # invoke only the endpoints this principal serves
  role = aws_iam_role.app.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["sagemaker:InvokeEndpoint"]
      Resource = [aws_sagemaker_endpoint.model.arn]
    }]
  })
}"""

_TERRAFORM["CF-BEDROCK-018"] = """resource "aws_bedrock_guardrail" "$tf_name" {
  # keep the other arguments as they are; add one block per category the use case must block
  content_policy_config {
    filters_config {
      type            = "HATE"
      input_strength  = "HIGH"
      output_strength = "HIGH"
    }
    filters_config {
      type            = "MISCONDUCT"
      input_strength  = "HIGH"
      output_strength = "HIGH"
    }
  }
}"""

_TERRAFORM["CF-BEDROCK-019"] = _TERRAFORM["CF-BEDROCK-018"]

_TERRAFORM["CF-SAGE-015"] = """resource "aws_sagemaker_endpoint_configuration" "$tf_name" {
  # keep the other arguments as they are
  data_capture_config {
    enable_capture              = true
    initial_sampling_percentage = 20
    destination_s3_uri          = "s3://my-capture-bucket/capture"
    kms_key_id                  = aws_kms_key.capture.arn
    capture_options {
      capture_mode = "InputAndOutput"
    }
  }
}"""

_TERRAFORM["CF-BEDROCK-020"] = """resource "aws_iam_role_policy" "$tf_name" {
  # invoke only the models this principal is approved for
  role = aws_iam_role.app.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"]
      Resource = ["arn:aws:bedrock:us-east-1::foundation-model/anthropic.claude-3-haiku-20240307-v1:0"]
    }]
  })
}"""

_TERRAFORM["CF-BEDROCK-021"] = """resource "aws_iam_role_policy" "$tf_name" {
  # read only the knowledge base's own data source
  role = aws_iam_role.knowledge_base.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:GetObject", "s3:ListBucket"]
      Resource = [aws_s3_bucket.docs.arn, "$${aws_s3_bucket.docs.arn}/*"]
    }]
  })
}"""

_TERRAFORM["CF-SAGE-016"] = """resource "aws_iam_role_policy" "$tf_name" {
  # replace AmazonSageMakerFullAccess and service-wide actions with the job's own data
  role = aws_iam_role.sagemaker_execution.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:GetObject", "s3:PutObject", "s3:ListBucket"]
      Resource = [aws_s3_bucket.training.arn, "$${aws_s3_bucket.training.arn}/*"]
    }]
  })
}"""

_TERRAFORM["CF-SAGE-007"] = """resource "aws_sagemaker_notebook_instance" "$tf_name" {
  # keep the other arguments as they are; the config's on_start script runs the idle auto-stop check
  lifecycle_config_name = aws_sagemaker_notebook_instance_lifecycle_configuration.idle_stop.name
}"""

_TERRAFORM["CF-SAGE-008"] = """resource "aws_sagemaker_domain" "$tf_name" {
  # keep the other arguments as they are; this replaces the domain
  app_network_access_type = "VpcOnly"
  subnet_ids              = [aws_subnet.private_a.id, aws_subnet.private_b.id]
}"""

_TERRAFORM["CF-SAGE-009"] = """resource "aws_sagemaker_domain" "$tf_name" {
  # keep the other arguments as they are; this replaces the domain
  kms_key_id = aws_kms_key.studio.arn
}"""

_TERRAFORM["CF-SAGE-010"] = """resource "aws_sagemaker_endpoint_configuration" "$tf_name" {
  # keep the other arguments as they are
  data_capture_config {
    enable_capture              = true
    initial_sampling_percentage = 20
    destination_s3_uri          = "s3://$${aws_s3_bucket.capture.bucket}/capture"
    capture_options {
      capture_mode = "Input"
    }
    capture_options {
      capture_mode = "Output"
    }
  }
}"""

_TERRAFORM["CF-SAGE-011"] = """resource "aws_appautoscaling_target" "${tf_name}_scaling" {
  service_namespace  = "sagemaker"
  scalable_dimension = "sagemaker:variant:DesiredInstanceCount"
  resource_id        = "endpoint/$${aws_sagemaker_endpoint.$tf_name.name}/variant/AllTraffic"
  min_capacity       = 2
  max_capacity       = 6  # add a target tracking policy on SageMakerVariantInvocationsPerInstance
}"""

_TERRAFORM["CF-SAGE-012"] = """resource "aws_sagemaker_feature_group" "$tf_name" {
  # keep the other arguments as they are; this replaces the feature group
  online_store_config {
    enable_online_store = true
    security_config {
      kms_key_id = aws_kms_key.features.arn
    }
  }
  offline_store_config {
    s3_storage_config {
      s3_uri     = "s3://$${aws_s3_bucket.features.bucket}/offline"
      kms_key_id = aws_kms_key.features.arn
    }
  }
}"""

_TERRAFORM["CF-SAGE-013"] = """resource "aws_sagemaker_model" "$tf_name" {
  # keep the other arguments as they are; deploy an approved version from the registry
  primary_container {
    model_package_name = "arn:aws:sagemaker:us-east-1:111122223333:model-package/my-model-group/3"
  }
}"""

_TERRAFORM["CF-BEDROCK-004"] = """resource "aws_bedrock_model_invocation_logging_configuration" "main" {
  logging_config {
    text_data_delivery_enabled = true
    cloudwatch_config {
      log_group_name = aws_cloudwatch_log_group.bedrock.name
      role_arn       = aws_iam_role.bedrock_logging.arn
    }
  }
}"""

_TERRAFORM["CF-FSX-001"] = """resource "aws_fsx_openzfs_file_system" "$tf_name" {
  # keep the other arguments as they are, and keep your aws_fsx_* type; this replaces the file system
  kms_key_id = aws_kms_key.main.arn
}"""

_TERRAFORM["CF-FSX-002"] = """resource "aws_fsx_openzfs_file_system" "$tf_name" {
  # keep the other arguments as they are, and keep your aws_fsx_* type
  copy_tags_to_backups = true
  copy_tags_to_volumes = true # OpenZFS only
}"""

_TERRAFORM["CF-FSX-003"] = """resource "aws_fsx_lustre_file_system" "$tf_name" {
  # keep the other arguments as they are, and keep your aws_fsx_* type
  automatic_backup_retention_days = 7
}"""

_TERRAFORM["CF-CF-005"] = """resource "aws_cloudfront_distribution" "$tf_name" {
  # keep the other arguments as they are
  logging_config {
    bucket          = "my-log-bucket.s3.amazonaws.com" # the bucket must allow ACLs
    include_cookies = false
  }
}"""

_TERRAFORM["CF-CF-006"] = """resource "aws_cloudfront_distribution" "$tf_name" {
  # keep the other arguments as they are
  price_class = "PriceClass_100" # or PriceClass_200, if viewers are in those Regions
}"""

_TERRAFORM["CF-CF-007"] = """resource "aws_cloudfront_distribution" "$tf_name" {
  # keep the other arguments as they are
  default_cache_behavior {
    compress = true # also on each ordered_cache_behavior
  }
}"""

_TERRAFORM["CF-CF-008"] = """resource "aws_cloudfront_distribution" "$tf_name" {
  # keep the other arguments as they are
  default_root_object = "index.html"
}"""

_TERRAFORM["CF-CF-009"] = """resource "aws_cloudfront_distribution" "$tf_name" {
  # keep the other arguments as they are
  origin_group {
    origin_id = "failover"
    failover_criteria {
      status_codes = [500, 502, 503]
    }
    member {
      origin_id = "primary"
    }
    member {
      origin_id = "secondary"
    }
  }
  default_cache_behavior {
    target_origin_id = "failover"
  }
}"""

_TERRAFORM["CF-CF-010"] = """resource "aws_cloudfront_distribution" "$tf_name" {
  # keep the other arguments as they are
  origin {
    origin_id   = "app"
    domain_name = "app.example.com"
    custom_origin_config {
      http_port              = 80
      https_port             = 443
      origin_protocol_policy = "https-only"
      origin_ssl_protocols   = ["TLSv1.2"]
    }
  }
}"""

_TERRAFORM["CF-CF-011"] = """resource "aws_cloudfront_distribution" "$tf_name" {
  # keep the other arguments as they are
  origin {
    origin_id   = "app"
    domain_name = "app.example.com"
    custom_origin_config {
      http_port              = 80
      https_port             = 443
      origin_protocol_policy = "https-only"
      origin_ssl_protocols   = ["TLSv1.2"]
    }
  }
}"""

_TERRAFORM["CF-CF-012"] = """resource "aws_cloudfront_distribution" "$tf_name" {
  # keep the other arguments as they are
  viewer_certificate {
    acm_certificate_arn      = "arn:aws:acm:us-east-1:111122223333:certificate/example" # keep your certificate
    ssl_support_method       = "sni-only"
    minimum_protocol_version = "TLSv1.2_2021"
  }
}"""

_TERRAFORM["CF-CF-013"] = """resource "aws_cloudfront_distribution" "$tf_name" {
  # keep the other arguments as they are
  ordered_cache_behavior {
    path_pattern    = "*.js"
    cache_policy_id = "658327ea-f89d-4fab-a63d-7e88639e58f6" # managed CachingOptimized
    # keep the other arguments of this behavior
  }
}"""

_TERRAFORM["CF-S3-011"] = """resource "aws_s3_bucket_replication_configuration" "$tf_name" {
  bucket = aws_s3_bucket.$tf_name.id
  role   = aws_iam_role.replication.arn

  rule {
    id     = "to-other-region" # in each rule, add metrics and replication_time
    status = "Enabled"

    filter {}

    delete_marker_replication {
      status = "Enabled"
    }

    destination {
      bucket = aws_s3_bucket.replica.arn

      metrics {
        status = "Enabled"
        event_threshold {
          minutes = 15
        }
      }

      replication_time {
        status = "Enabled"
        time {
          minutes = 15
        }
      }
    }
  }
}"""

_TERRAFORM["CF-S3-012"] = """resource "aws_s3_bucket_server_side_encryption_configuration" "$tf_name" {
  bucket = aws_s3_bucket.$tf_name.id

  rule {
    bucket_key_enabled = true

    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.$tf_name.arn
    }
  }
}"""

_TERRAFORM["CF-EMR-001"] = """resource "aws_emr_cluster" "$tf_name" {
  # keep the other arguments as they are
  ec2_attributes {
    subnet_id = aws_subnet.private.id
  }
}"""
_TERRAFORM["CF-EMR-002"] = """# Create an aws_emr_security_configuration that enables encryption at rest and in transit, and name it here.
resource "aws_emr_cluster" "$tf_name" {
  # keep the other arguments as they are
  security_configuration = aws_emr_security_configuration.app.name
}"""
_TERRAFORM["CF-EMR-002:aws_emr_security_configuration"] = """resource "aws_emr_security_configuration" "$tf_name" {
  configuration = jsonencode({
    EncryptionConfiguration = {
      EnableAtRestEncryption    = true
      EnableInTransitEncryption = true
      AtRestEncryptionConfiguration = {
        S3EncryptionConfiguration = {
          EncryptionMode = "SSE-S3"
        }
      }
      InTransitEncryptionConfiguration = {
        TLSCertificateConfiguration = {
          CertificateProviderType = "PEM"
          S3Object                = "s3://my-bucket/certs.zip"
        }
      }
    }
  })
}"""
_TERRAFORM["CF-EMR-003"] = """resource "aws_emr_security_configuration" "$tf_name" {
  configuration = jsonencode({
    EncryptionConfiguration = {
      EnableAtRestEncryption    = true
      EnableInTransitEncryption = true
      AtRestEncryptionConfiguration = {
        S3EncryptionConfiguration = {
          EncryptionMode = "SSE-S3"
        }
      }
      InTransitEncryptionConfiguration = {
        TLSCertificateConfiguration = {
          CertificateProviderType = "PEM"
          S3Object                = "s3://my-bucket/certs.zip"
        }
      }
    }
  })
}"""
_TERRAFORM["CF-DMS-001"] = """resource "aws_dms_replication_instance" "$tf_name" {
  # keep the other arguments as they are
  publicly_accessible = false
}"""
_TERRAFORM["CF-DMS-002"] = """resource "aws_dms_replication_instance" "$tf_name" {
  # keep the other arguments as they are
  auto_minor_version_upgrade = true
}"""
_TERRAFORM["CF-DMS-003"] = """resource "aws_dms_endpoint" "$tf_name" {
  # keep the other arguments as they are
  ssl_mode        = "verify-full"
  certificate_arn = aws_dms_certificate.database.certificate_arn
}"""
_TERRAFORM["CF-DMS-004"] = """resource "aws_dms_replication_instance" "$tf_name" {
  # keep the other arguments as they are
  multi_az = true
}"""
_TERRAFORM["CF-BAK-001"] = """resource "aws_backup_vault" "$tf_name" {
  name        = "my-vault"
  kms_key_arn = aws_kms_key.backup.arn
}"""
_TERRAFORM["CF-BAK-002"] = """resource "aws_backup_plan" "$tf_name" {
  name = "my-plan"

  rule {
    rule_name         = "daily"
    target_vault_name = aws_backup_vault.main.name

    copy_action {
      destination_vault_arn = aws_backup_vault.dr.arn # a vault in another Region
    }
  }
}"""
_TERRAFORM["CF-CW-003"] = """resource "aws_cloudwatch_log_group" "$tf_name" {
  # the name the service writes to, e.g. /aws/lambda/<function_name>
  name              = "/aws/lambda/my-function"
  retention_in_days = 30
}"""

_TERRAFORM["CF-BAK-006"] = """resource "aws_backup_plan" "$tf_name" {
  name = "daily"
  rule {
    rule_name         = "daily"
    target_vault_name = aws_backup_vault.main.name
    schedule          = "cron(0 5 * * ? *)"
    lifecycle {
      delete_after = 35
    }
  }
}"""

_TERRAFORM["CF-MDB-001"] = """resource "aws_memorydb_cluster" "$tf_name" {
  # keep the other arguments as they are
  snapshot_retention_limit = 7
}"""

_TERRAFORM["CF-EB-003"] = """resource "aws_cloudwatch_event_archive" "$tf_name" {
  # keep the other arguments as they are
  retention_days = 30
}"""

_TERRAFORM["CF-BAK-003"] = """resource "aws_backup_plan" "$tf_name" {
  name = "my-plan"

  rule {
    rule_name         = "daily"
    target_vault_name = aws_backup_vault.main.name

    lifecycle {
      delete_after = 35
    }
  }
}"""
_TERRAFORM["CF-BAK-004"] = """resource "aws_backup_vault_lock_configuration" "$tf_name" {
  backup_vault_name  = aws_backup_vault.$tf_name.name
  min_retention_days = 7
}"""
_TERRAFORM["CF-BAK-005"] = """resource "aws_backup_selection" "$tf_name" {
  name         = "$tf_name"
  plan_id      = aws_backup_plan.main.id
  iam_role_arn = aws_iam_role.backup.arn

  # Give the resource the tag backup=true, or list its ARN in resources.
  selection_tag {
    type  = "STRINGEQUALS"
    key   = "backup"
    value = "true"
  }
}"""
_TERRAFORM["CF-RS-003"] = """resource "aws_redshift_cluster" "$tf_name" {
  automated_snapshot_retention_period = 7
}"""
_TERRAFORM["CF-RS-004"] = """resource "aws_redshift_logging" "$tf_name" {
  cluster_identifier   = aws_redshift_cluster.$tf_name.id
  log_destination_type = "cloudwatch"
  log_exports          = ["connectionlog", "userlog", "useractivitylog"]
}"""
_TERRAFORM["CF-RS-005"] = """resource "aws_redshift_cluster" "$tf_name" {
  allow_version_upgrade = true
}"""
_TERRAFORM["CF-RS-006"] = """resource "aws_redshift_cluster" "$tf_name" {
  enhanced_vpc_routing = true
}"""
_TERRAFORM["CF-RS-007"] = """resource "aws_redshift_cluster" "$tf_name" {
  master_username = "warehouse_admin" # cannot change later
  database_name   = "analytics"
}"""
_TERRAFORM["CF-RS-008"] = """resource "aws_redshift_cluster" "$tf_name" {
  cluster_parameter_group_name = aws_redshift_parameter_group.require_ssl.name
}

resource "aws_redshift_parameter_group" "require_ssl" {
  name   = "require-ssl"
  family = "redshift-1.0"
  parameter {
    name  = "require_ssl"
    value = "true"
  }
}"""
_TERRAFORM["CF-DOCDB-002"] = """resource "aws_docdb_cluster" "$tf_name" {
  backup_retention_period = 7
}"""
_TERRAFORM["CF-DOCDB-003"] = """resource "aws_docdb_cluster" "$tf_name" {
  enabled_cloudwatch_logs_exports = ["audit"] # also set audit_logs in the parameter group
}"""
_TERRAFORM["CF-DOCDB-004"] = """resource "aws_docdb_cluster" "$tf_name" {
  deletion_protection = true
}"""
_TERRAFORM["CF-NEP-002"] = """resource "aws_neptune_cluster" "$tf_name" {
  enable_cloudwatch_logs_exports = ["audit"] # also set neptune_enable_audit_log to 1
}"""
_TERRAFORM["CF-NEP-003"] = """resource "aws_neptune_cluster" "$tf_name" {
  deletion_protection = true
}"""
_TERRAFORM["CF-NEP-004"] = """resource "aws_neptune_cluster" "$tf_name" {
  backup_retention_period = 7
}"""
_TERRAFORM["CF-NEP-005"] = """resource "aws_neptune_cluster" "$tf_name" {
  iam_database_authentication_enabled = true
}"""
_CLOUDFORMATION["CF-OS-003"] = """$name:
  Type: AWS::OpenSearchService::Domain
  Properties:
    VPCOptions:
      SubnetIds:
        - !Ref PrivateSubnet
      SecurityGroupIds:
        - !Ref DomainSecurityGroup"""
_CLOUDFORMATION["CF-OS-004"] = """$name:
  Type: AWS::OpenSearchService::Domain
  Properties:
    AdvancedSecurityOptions:
      Enabled: true
      InternalUserDatabaseEnabled: false
      MasterUserOptions:
        MasterUserARN: !GetAtt AdminRole.Arn"""
_CLOUDFORMATION["CF-OS-005"] = """$name:
  Type: AWS::OpenSearchService::Domain
  Properties:
    DomainEndpointOptions:
      EnforceHTTPS: true
      TLSSecurityPolicy: Policy-Min-TLS-1-2-PFS-2023-10"""
_CLOUDFORMATION["CF-OS-006"] = """$name:
  Type: AWS::OpenSearchService::Domain
  Properties:
    LogPublishingOptions:
      ES_APPLICATION_LOGS:
        Enabled: true
        CloudWatchLogsLogGroupArn: !GetAtt ErrorLogs.Arn
      AUDIT_LOGS:
        Enabled: true
        CloudWatchLogsLogGroupArn: !GetAtt AuditLogs.Arn"""
_CLOUDFORMATION["CF-OS-007"] = """$name:
  Type: AWS::OpenSearchService::Domain
  Properties:
    ClusterConfig:
      InstanceCount: 3
      ZoneAwarenessEnabled: true
      ZoneAwarenessConfig:
        AvailabilityZoneCount: 3"""
_CLOUDFORMATION["CF-MSK-002"] = """$name:
  Type: AWS::MSK::Cluster
  Properties:
    ClientAuthentication:
      Sasl:
        Iam:
          Enabled: true
      Unauthenticated:
        Enabled: false"""
_CLOUDFORMATION["CF-MSK-003"] = """$name:
  Type: AWS::MSK::Cluster
  Properties:
    BrokerNodeGroupInfo:
      ConnectivityInfo:
        PublicAccess:
          Type: DISABLED"""
_CLOUDFORMATION["CF-KIN-002"] = """$name:
  Type: AWS::Kinesis::Stream
  Properties:
    RetentionPeriodHours: 168"""
_TERRAFORM["CF-OS-003"] = """resource "aws_opensearch_domain" "$tf_name" {
  vpc_options {
    subnet_ids         = [aws_subnet.private.id]
    security_group_ids = [aws_security_group.domain.id]
  }
}"""
_TERRAFORM["CF-OS-004"] = """resource "aws_opensearch_domain" "$tf_name" {
  advanced_security_options {
    enabled                        = true
    internal_user_database_enabled = false
    master_user_options {
      master_user_arn = aws_iam_role.admin.arn
    }
  }
}"""
_TERRAFORM["CF-OS-005"] = """resource "aws_opensearch_domain" "$tf_name" {
  domain_endpoint_options {
    enforce_https       = true
    tls_security_policy = "Policy-Min-TLS-1-2-PFS-2023-10"
  }
}"""
_TERRAFORM["CF-OS-006"] = """resource "aws_opensearch_domain" "$tf_name" {
  log_publishing_options {
    log_type                 = "ES_APPLICATION_LOGS"
    cloudwatch_log_group_arn = aws_cloudwatch_log_group.errors.arn
  }
  log_publishing_options {
    log_type                 = "AUDIT_LOGS"
    cloudwatch_log_group_arn = aws_cloudwatch_log_group.audit.arn
  }
}"""
_TERRAFORM["CF-OS-007"] = """resource "aws_opensearch_domain" "$tf_name" {
  cluster_config {
    instance_count         = 3
    zone_awareness_enabled = true
    zone_awareness_config {
      availability_zone_count = 3
    }
  }
}"""
_TERRAFORM["CF-MSK-002"] = """resource "aws_msk_cluster" "$tf_name" {
  client_authentication {
    unauthenticated = false
    sasl {
      iam = true
    }
  }
}"""
_TERRAFORM["CF-MSK-003"] = """resource "aws_msk_cluster" "$tf_name" {
  broker_node_group_info {
    connectivity_info {
      public_access {
        type = "DISABLED"
      }
    }
  }
}"""
_TERRAFORM["CF-KIN-002"] = """resource "aws_kinesis_stream" "$tf_name" {
  retention_period = 168
}"""
_CLOUDFORMATION["CF-KMS-002"] = """$name:
  Type: AWS::KMS::Key
  Properties:
    EnableKeyRotation: true"""
_CLOUDFORMATION["CF-KMS-003"] = """$name:
  Type: AWS::KMS::Key
  Properties:
    PendingWindowInDays: 30"""
_CLOUDFORMATION["CF-SSM-001"] = """$name:
  Type: AWS::SecretsManager::Secret  # CloudFormation cannot create a SecureString parameter
  Properties:
    GenerateSecretString:
      PasswordLength: 32"""
_CLOUDFORMATION["CF-SSM-002"] = """$name:
  Type: AWS::SSM::Parameter
  Properties:
    Tier: Standard  # an advanced parameter cannot be downgraded: delete it and create it again"""
_TERRAFORM["CF-KMS-002"] = """resource "aws_kms_key" "$tf_name" {
  enable_key_rotation = true
}"""
_TERRAFORM["CF-KMS-003"] = """resource "aws_kms_key" "$tf_name" {
  deletion_window_in_days = 30
}"""
_TERRAFORM["CF-SSM-001"] = """resource "aws_ssm_parameter" "$tf_name" {
  type   = "SecureString"
  key_id = aws_kms_key.example.arn
}"""
_TERRAFORM["CF-SSM-002"] = """resource "aws_ssm_parameter" "$tf_name" {
  tier = "Standard" # an advanced parameter cannot be downgraded: delete it and create it again
}"""
_CLOUDFORMATION["CF-CB-001"] = """$name:
  Type: AWS::CodeBuild::Project
  Properties:
    Environment:
      EnvironmentVariables:
        - Name: DB_PASSWORD
          Type: SECRETS_MANAGER
          Value: my-secret:password  # the secret's name and JSON key, not the value"""
_CLOUDFORMATION["CF-CB-002"] = """$name:
  Type: AWS::CodeBuild::Project
  Properties:
    Source:
      Type: BITBUCKET
      Location: https://bitbucket.org/my-workspace/my-repo.git  # path only: connect with OAuth"""
_CLOUDFORMATION["CF-CB-003"] = """$name:
  Type: AWS::CodeBuild::Project
  Properties:
    Environment:
      PrivilegedMode: false"""
_CLOUDFORMATION["CF-CB-004"] = """$name:
  Type: AWS::CodeBuild::Project
  Properties:
    LogsConfig:
      CloudWatchLogs:
        Status: ENABLED"""
_CLOUDFORMATION["CF-CB-005"] = """$name:
  Type: AWS::CodeBuild::Project
  Properties:
    LogsConfig:
      S3Logs:
        Status: ENABLED
        Location: my-log-bucket/builds
        EncryptionDisabled: false"""
_CLOUDFORMATION["CF-CP-001"] = """$name:
  Type: AWS::CodePipeline::Pipeline
  Properties:
    ArtifactStore:
      Type: S3
      Location: !Ref ArtifactBucket
      EncryptionKey:
        Type: KMS
        Id: !GetAtt ArtifactKey.Arn"""
_CLOUDFORMATION["CF-CP-002"] = """$name:
  Type: AWS::CodePipeline::Pipeline
  Properties:
    Stages:
      - Name: Approve  # before the production deploy stage
        Actions:
          - Name: Approve
            ActionTypeId:
              Category: Approval
              Owner: AWS
              Provider: Manual
              Version: '1'"""
_CLOUDFORMATION["CF-CP-003"] = """${name}Notifications:
  Type: AWS::CodeStarNotifications::NotificationRule
  Properties:
    Name: pipeline-failures
    DetailType: FULL
    Resource: !Sub arn:$${AWS::Partition}:codepipeline:$${AWS::Region}:$${AWS::AccountId}:$${$name}
    EventTypeIds:
      - codepipeline-pipeline-pipeline-execution-failed
    Targets:
      - TargetType: SNS
        TargetAddress: !Ref AlertsTopic"""
_TERRAFORM["CF-CB-001"] = """resource "aws_codebuild_project" "$tf_name" {
  environment {
    environment_variable {
      name  = "DB_PASSWORD"
      type  = "SECRETS_MANAGER"
      value = "my-secret:password" # the secret's name and JSON key, not the value
    }
  }
}"""
_TERRAFORM["CF-CB-002"] = """resource "aws_codebuild_project" "$tf_name" {
  source {
    type     = "BITBUCKET"
    location = "https://bitbucket.org/my-workspace/my-repo.git" # path only: connect with OAuth
  }
}"""
_TERRAFORM["CF-CB-003"] = """resource "aws_codebuild_project" "$tf_name" {
  environment {
    privileged_mode = false
  }
}"""
_TERRAFORM["CF-CB-004"] = """resource "aws_codebuild_project" "$tf_name" {
  logs_config {
    cloudwatch_logs {
      status = "ENABLED"
    }
  }
}"""
_TERRAFORM["CF-CB-005"] = """resource "aws_codebuild_project" "$tf_name" {
  logs_config {
    s3_logs {
      status              = "ENABLED"
      location            = "my-log-bucket/builds"
      encryption_disabled = false
    }
  }
}"""
_TERRAFORM["CF-CP-001"] = """resource "aws_codepipeline" "$tf_name" {
  artifact_store {
    type     = "S3"
    location = aws_s3_bucket.artifacts.bucket
    encryption_key {
      type = "KMS"
      id   = aws_kms_key.artifacts.arn
    }
  }
}"""
_TERRAFORM["CF-CP-002"] = """resource "aws_codepipeline" "$tf_name" {
  stage { # before the production deploy stage
    name = "Approve"
    action {
      name     = "Approve"
      category = "Approval"
      owner    = "AWS"
      provider = "Manual"
      version  = "1"
    }
  }
}"""
_TERRAFORM["CF-CP-003"] = """resource "aws_codestarnotifications_notification_rule" "$tf_name" {
  name           = "pipeline-failures"
  detail_type    = "FULL"
  resource       = aws_codepipeline.$tf_name.arn
  event_type_ids = ["codepipeline-pipeline-pipeline-execution-failed"]
  target {
    address = aws_sns_topic.alerts.arn
  }
}"""
_CLOUDFORMATION["CF-APIGW-003"] = """$name:
  Type: AWS::ApiGateway::Method
  Properties:
    AuthorizationType: COGNITO_USER_POOLS  # or AWS_IAM, CUSTOM
    AuthorizerId: !Ref Authorizer"""
_CLOUDFORMATION["CF-APIGW-004"] = """$name:
  Type: AWS::ApiGateway::RestApi
  Properties:
    SecurityPolicy: TLS_1_2  # same on AWS::ApiGateway::DomainName; V2 domains: in DomainNameConfigurations"""
_CLOUDFORMATION["CF-APIGW-005"] = """$name:
  Type: AWS::ApiGateway::Stage
  Properties:
    MethodSettings:
      - ResourcePath: "/*"
        HttpMethod: "*"
        ThrottlingRateLimit: 100
        ThrottlingBurstLimit: 200"""
_CLOUDFORMATION["CF-APIGW-006"] = """$name:
  Type: AWS::ApiGateway::Method
  Properties:
    RequestValidatorId: !Ref BodyValidator  # AWS::ApiGateway::RequestValidator, ValidateRequestBody: true
    RequestModels:
      application/json: !Ref RequestModel"""
_CLOUDFORMATION["CF-APIGW-007"] = """$name:
  Type: AWS::ApiGateway::Stage
  Properties:
    MethodSettings:
      - ResourcePath: "/*"
        HttpMethod: "*"
        CachingEnabled: true
        CacheDataEncrypted: true"""
_CLOUDFORMATION["CF-APIGW-008"] = """$name:
  Type: AWS::ApiGateway::Stage
  Properties:
    CacheClusterEnabled: true
    CacheClusterSize: "0.5"
    MethodSettings:
      - ResourcePath: "/~1items"  # one entry per cacheable GET method; "/" is written as ~1
        HttpMethod: GET
        CachingEnabled: true
        CacheDataEncrypted: true"""
_CLOUDFORMATION["CF-APIGW-009"] = """$name:
  Type: AWS::ApiGateway::Stage
  Properties:
    ClientCertificateId: !Ref BackendClientCertificate  # AWS::ApiGateway::ClientCertificate"""
_CLOUDFORMATION["CF-APIGW-V2-003"] = """$name:
  Type: AWS::ApiGatewayV2::Route
  Properties:
    AuthorizationType: JWT  # or AWS_IAM, CUSTOM
    AuthorizerId: !Ref JwtAuthorizer"""
_CLOUDFORMATION["CF-APIGW-V2-004"] = """$name:
  Type: AWS::ApiGatewayV2::Stage
  Properties:
    DefaultRouteSettings:
      ThrottlingRateLimit: 100
      ThrottlingBurstLimit: 200"""
_TERRAFORM["CF-APIGW-003"] = """resource "aws_api_gateway_method" "$tf_name" {
  authorization = "COGNITO_USER_POOLS" # or AWS_IAM, CUSTOM
  authorizer_id = aws_api_gateway_authorizer.example.id
}"""
_TERRAFORM["CF-APIGW-004"] = """resource "$tf_type" "$tf_name" {
  security_policy = "TLS_1_2" # aws_apigatewayv2_domain_name: inside domain_name_configuration
}"""
_TERRAFORM["CF-APIGW-005"] = """resource "aws_api_gateway_method_settings" "$tf_name" {
  rest_api_id = aws_api_gateway_rest_api.example.id
  stage_name  = aws_api_gateway_stage.$tf_name.stage_name
  method_path = "*/*"
  settings {
    throttling_rate_limit  = 100
    throttling_burst_limit = 200
  }
}"""
_TERRAFORM["CF-APIGW-006"] = """resource "aws_api_gateway_method" "$tf_name" {
  request_validator_id = aws_api_gateway_request_validator.body.id
  request_models = {
    "application/json" = aws_api_gateway_model.request.name
  }
}"""
_TERRAFORM["CF-APIGW-007"] = """resource "aws_api_gateway_method_settings" "$tf_name" {
  rest_api_id = aws_api_gateway_rest_api.example.id
  stage_name  = aws_api_gateway_stage.$tf_name.stage_name
  method_path = "*/*"
  settings {
    caching_enabled      = true
    cache_data_encrypted = true
  }
}"""
_TERRAFORM["CF-APIGW-008"] = """resource "aws_api_gateway_stage" "$tf_name" {
  cache_cluster_enabled = true
  cache_cluster_size    = "0.5"
}
# Then turn caching_enabled on for the cacheable GET methods in aws_api_gateway_method_settings."""
_TERRAFORM["CF-APIGW-009"] = """resource "aws_api_gateway_stage" "$tf_name" {
  client_certificate_id = aws_api_gateway_client_certificate.backend.id
}"""
_TERRAFORM["CF-APIGW-V2-003"] = """resource "aws_apigatewayv2_route" "$tf_name" {
  authorization_type = "JWT" # or AWS_IAM, CUSTOM
  authorizer_id      = aws_apigatewayv2_authorizer.jwt.id
}"""
_TERRAFORM["CF-APIGW-V2-004"] = """resource "aws_apigatewayv2_stage" "$tf_name" {
  default_route_settings {
    throttling_rate_limit  = 100
    throttling_burst_limit = 200
  }
}"""
_CLOUDFORMATION["CF-LAM-004"] = """$name:
  Type: AWS::Lambda::Url
  Properties:
    TargetFunctionArn: !GetAtt Function.Arn
    AuthType: AWS_IAM"""
_CLOUDFORMATION["CF-LAM-005"] = """$name:
  Type: AWS::Lambda::Function
  Properties:
    Environment:
      Variables:
        DB_SECRET_ARN: !Ref DbSecret  # read the value at runtime with GetSecretValue"""
_CLOUDFORMATION["CF-LAM-006"] = """$name:
  Type: AWS::Lambda::Function
  Properties:
    ReservedConcurrentExecutions: 50  # what the function and its downstreams can take"""
_CLOUDFORMATION["CF-LAM-007"] = """$name:
  Type: AWS::Lambda::Function
  Properties:
    Timeout: 30  # what one batch needs; behind API Gateway, just above its 29 s limit"""
_CLOUDFORMATION["CF-LAM-008"] = """$name:
  Type: AWS::Lambda::Function
  Properties:
    VpcConfig:
      SubnetIds:  # private subnets in at least two AZs
        - !Ref PrivateSubnetA
        - !Ref PrivateSubnetB
      SecurityGroupIds:
        - !Ref FunctionSecurityGroup"""
_TERRAFORM["CF-LAM-004"] = """resource "aws_lambda_function_url" "$tf_name" {
  function_name      = aws_lambda_function.example.function_name
  authorization_type = "AWS_IAM"
}"""
_TERRAFORM["CF-LAM-005"] = """resource "aws_lambda_function" "$tf_name" {
  environment {
    variables = {
      DB_SECRET_ARN = aws_secretsmanager_secret.db.arn # read the value at runtime
    }
  }
}"""
_TERRAFORM["CF-LAM-006"] = """resource "aws_lambda_function" "$tf_name" {
  reserved_concurrent_executions = 50 # what the function and its downstreams can take
}"""
_TERRAFORM["CF-LAM-007"] = """resource "aws_lambda_function" "$tf_name" {
  timeout = 30 # what one batch needs; behind API Gateway, just above its 29 s limit
}"""
_TERRAFORM["CF-LAM-008"] = """resource "aws_lambda_function" "$tf_name" {
  vpc_config {
    subnet_ids         = [aws_subnet.private_a.id, aws_subnet.private_b.id] # two AZs or more
    security_group_ids = [aws_security_group.function.id]
  }
}"""
_CLOUDFORMATION["CF-RDS-006"] = """DbParameterGroup:
  Type: AWS::RDS::DBParameterGroup
  Properties:
    Family: postgres16  # match the engine
    Description: Require TLS
    Parameters:
      rds.force_ssl: "1"  # MySQL and MariaDB: require_secure_transport: "ON"
# Then on $name: DBParameterGroupName: !Ref DbParameterGroup
#   (a cluster: AWS::RDS::DBClusterParameterGroup and DBClusterParameterGroupName)"""
_CLOUDFORMATION["CF-RDS-007"] = """$name:
  Type: AWS::RDS::DBInstance
  Properties:
    MonitoringInterval: 60
    MonitoringRoleArn: !GetAtt RdsMonitoringRole.Arn"""
_CLOUDFORMATION["CF-RDS-008"] = """$name:
  Type: AWS::RDS::DBInstance
  Properties:
    EnableIAMDatabaseAuthentication: true"""
_CLOUDFORMATION["CF-RDS-009"] = """$name:
  Type: AWS::RDS::DBInstance
  Properties:
    AutoMinorVersionUpgrade: true"""
_CLOUDFORMATION["CF-RDS-010"] = """$name:
  Type: AWS::RDS::DBInstance
  Properties:
    CopyTagsToSnapshot: true"""
_CLOUDFORMATION["CF-RDS-011"] = """$name:
  Type: AWS::RDS::DBInstance
  Properties:
    EnableCloudwatchLogsExports:
      - postgresql  # MySQL: error, general, slowquery"""
_CLOUDFORMATION["CF-RDS-012"] = """$name:
  Type: AWS::RDS::DBInstance
  Properties:
    Port: "5433"  # not the engine default"""
_CLOUDFORMATION["CF-RDS-013"] = """$name:
  Type: AWS::RDS::DBInstance
  Properties:
    # Set only when the database is created: a new name means a new database.
    MasterUsername: app_owner"""
_CLOUDFORMATION["CF-RDS-014"] = """$name:
  Type: AWS::RDS::DBInstance
  Properties:
    DBInstanceClass: db.r7g.large  # the Graviton class of the same size"""
_TERRAFORM["CF-RDS-006"] = """resource "aws_db_parameter_group" "require_tls" {
  family = "postgres16" # match the engine
  parameter {
    name  = "rds.force_ssl" # MySQL and MariaDB: require_secure_transport = "ON"
    value = "1"
  }
}
# Then on $tf_type.$tf_name: parameter_group_name = aws_db_parameter_group.require_tls.name
# (a cluster: aws_rds_cluster_parameter_group and db_cluster_parameter_group_name)"""
_TERRAFORM["CF-RDS-007"] = """resource "$tf_type" "$tf_name" {
  monitoring_interval = 60
  monitoring_role_arn = aws_iam_role.rds_monitoring.arn
}"""
_TERRAFORM["CF-RDS-008"] = """resource "$tf_type" "$tf_name" {
  iam_database_authentication_enabled = true
}"""
_TERRAFORM["CF-RDS-009"] = """resource "$tf_type" "$tf_name" {
  auto_minor_version_upgrade = true
}"""
_TERRAFORM["CF-RDS-010"] = """resource "$tf_type" "$tf_name" {
  copy_tags_to_snapshot = true
}"""
_TERRAFORM["CF-RDS-011"] = """resource "$tf_type" "$tf_name" {
  enabled_cloudwatch_logs_exports = ["postgresql"] # MySQL: error, general, slowquery
}"""
_TERRAFORM["CF-RDS-012"] = """resource "$tf_type" "$tf_name" {
  port = 5433 # not the engine default
}"""
_TERRAFORM["CF-RDS-013"] = """resource "$tf_type" "$tf_name" {
  # Set only when the database is created: a new name means a new database.
  username = "app_owner" # aws_rds_cluster: master_username
}"""
_TERRAFORM["CF-RDS-014"] = """resource "$tf_type" "$tf_name" {
  instance_class = "db.r7g.large" # the Graviton class of the same size
}"""
_CLOUDFORMATION["CF-ALB-002"] = """$name:
  Type: AWS::ElasticLoadBalancingV2::Listener
  Properties:
    LoadBalancerArn: !Ref LoadBalancer
    Protocol: HTTP
    Port: 80
    DefaultActions:
      - Type: redirect
        RedirectConfig:
          Protocol: HTTPS
          Port: "443"
          StatusCode: HTTP_301"""
_CLOUDFORMATION["CF-ALB-003"] = """$name:
  Type: AWS::ElasticLoadBalancingV2::Listener
  Properties:
    SslPolicy: ELBSecurityPolicy-TLS13-1-2-2021-06"""
_CLOUDFORMATION["CF-NLB-001"] = """$name:
  Type: AWS::ElasticLoadBalancingV2::Listener
  Properties:
    Protocol: TLS
    Certificates:
      - CertificateArn: !Ref Certificate
    SslPolicy: ELBSecurityPolicy-TLS13-1-2-2021-06"""
_CLOUDFORMATION["CF-ALB-004"] = """$name:
  Type: AWS::ElasticLoadBalancingV2::LoadBalancer
  Properties:
    LoadBalancerAttributes:
      - Key: routing.http.drop_invalid_header_fields.enabled
        Value: 'true'"""
_CLOUDFORMATION["CF-ALB-005"] = """$name:
  Type: AWS::ElasticLoadBalancingV2::LoadBalancer
  Properties:
    LoadBalancerAttributes:
      - Key: deletion_protection.enabled
        Value: 'true'"""
_CLOUDFORMATION["CF-ALB-006"] = """$name:
  Type: AWS::ElasticLoadBalancingV2::LoadBalancer
  Properties:
    LoadBalancerAttributes:
      - Key: routing.http.desync_mitigation_mode
        Value: defensive"""
_CLOUDFORMATION["CF-ALB-007"] = """$name:
  Type: AWS::ElasticLoadBalancingV2::TargetGroup
  Properties:
    HealthCheckEnabled: true
    HealthCheckPath: /health  # an endpoint that checks the app and its dependencies"""
_CLOUDFORMATION["CF-CLB-001"] = """$name:
  Type: AWS::ElasticLoadBalancing::LoadBalancer
  Properties:
    Listeners:
      - LoadBalancerPort: "443"
        InstancePort: "80"
        Protocol: HTTPS
        SSLCertificateId: !Ref Certificate  # an AWS::CertificateManager::Certificate"""
_CLOUDFORMATION["CF-CLB-002"] = _CLOUDFORMATION["CF-CLB-001"]
_CLOUDFORMATION["CF-CLB-003"] = """$name:
  Type: AWS::ElasticLoadBalancing::LoadBalancer
  Properties:
    AccessLoggingPolicy:
      Enabled: true
      EmitInterval: 60
      S3BucketName: !Ref LogBucket"""
_CLOUDFORMATION["CF-CLB-004"] = """$name:
  Type: AWS::ElasticLoadBalancing::LoadBalancer
  Properties:
    CrossZone: true"""
_CLOUDFORMATION["CF-CLB-005"] = """$name:
  Type: AWS::ElasticLoadBalancing::LoadBalancer
  Properties:
    ConnectionDrainingPolicy:
      Enabled: true
      Timeout: 300"""
_TERRAFORM["CF-ALB-002"] = """resource "aws_lb_listener" "$tf_name" {
  load_balancer_arn = aws_lb.example.arn
  port              = 80
  protocol          = "HTTP"
  default_action {
    type = "redirect"
    redirect {
      protocol    = "HTTPS"
      port        = "443"
      status_code = "HTTP_301"
    }
  }
}"""
_TERRAFORM["CF-ALB-003"] = """resource "aws_lb_listener" "$tf_name" {
  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"
}"""
_TERRAFORM["CF-NLB-001"] = """resource "aws_lb_listener" "$tf_name" {
  protocol        = "TLS"
  certificate_arn = aws_acm_certificate.this.arn
  ssl_policy      = "ELBSecurityPolicy-TLS13-1-2-2021-06"
}"""
_TERRAFORM["CF-ALB-004"] = """resource "aws_lb" "$tf_name" {
  drop_invalid_header_fields = true
}"""
_TERRAFORM["CF-ALB-005"] = """resource "aws_lb" "$tf_name" {
  enable_deletion_protection = true
}"""
_TERRAFORM["CF-ALB-006"] = """resource "aws_lb" "$tf_name" {
  desync_mitigation_mode = "defensive"
}"""
_TERRAFORM["CF-ALB-007"] = """resource "aws_lb_target_group" "$tf_name" {
  health_check {
    enabled = true
    path    = "/health" # an endpoint that checks the app and its dependencies
  }
}"""
_TERRAFORM["CF-CLB-001"] = """resource "aws_elb" "$tf_name" {
  listener {
    lb_port            = 443
    lb_protocol        = "https"
    instance_port      = 80
    instance_protocol  = "http"
    ssl_certificate_id = aws_acm_certificate.example.arn
  }
}"""
_TERRAFORM["CF-CLB-002"] = _TERRAFORM["CF-CLB-001"]
_TERRAFORM["CF-CLB-003"] = """resource "aws_elb" "$tf_name" {
  access_logs {
    bucket   = aws_s3_bucket.logs.id
    interval = 60
    enabled  = true
  }
}"""
_TERRAFORM["CF-CLB-004"] = """resource "aws_elb" "$tf_name" {
  cross_zone_load_balancing = true
}"""
_TERRAFORM["CF-CLB-005"] = """resource "aws_elb" "$tf_name" {
  connection_draining         = true
  connection_draining_timeout = 300
}"""

_CLOUDFORMATION["CF-SG-002"] = """$name:
  Type: AWS::EC2::SecurityGroup
  Properties:
    # Replace the all-ports 0.0.0.0/0 (or ::/0) entry with the ports the service needs.
    SecurityGroupIngress:
      - IpProtocol: tcp
        FromPort: 443
        ToPort: 443
        CidrIp: 10.0.0.0/16  # the clients that need it; 0.0.0.0/0 only for a public HTTPS endpoint"""
_CLOUDFORMATION["CF-SG-002:AWS::EC2::SecurityGroupIngress"] = """$name:
  Type: AWS::EC2::SecurityGroupIngress
  Properties:
    GroupId: !Ref SecurityGroup
    IpProtocol: tcp  # one protocol and port, not -1
    FromPort: 443
    ToPort: 443
    CidrIp: 10.0.0.0/16  # the clients that need it; 0.0.0.0/0 only for a public HTTPS endpoint"""
_CLOUDFORMATION["CF-SG-003"] = """$name:
  Type: AWS::EC2::SecurityGroup
  Properties:
    # Replace the allow-all rule (or the AWS default) with what the workload calls.
    SecurityGroupEgress:
      - IpProtocol: tcp
        FromPort: 443
        ToPort: 443
        DestinationPrefixListId: pl-12345678  # e.g. the S3 prefix list, or a VPC CIDR"""
_CLOUDFORMATION["CF-SG-003:AWS::EC2::SecurityGroupEgress"] = """$name:
  Type: AWS::EC2::SecurityGroupEgress
  Properties:
    GroupId: !Ref SecurityGroup
    IpProtocol: tcp
    FromPort: 443
    ToPort: 443
    CidrIp: 10.0.0.0/16  # a known destination, not 0.0.0.0/0 on every port"""
_CLOUDFORMATION["CF-NACL-001"] = """$name:
  Type: AWS::EC2::NetworkAclEntry
  Properties:
    NetworkAclId: !Ref NetworkAcl
    RuleNumber: 100
    Protocol: 6
    RuleAction: allow
    Egress: false
    CidrBlock: 10.0.0.0/16  # a known range, not 0.0.0.0/0 or ::/0
    PortRange:
      From: 22
      To: 22"""
_CLOUDFORMATION["CF-NAT-001"] = """# One NAT gateway per AZ: add one in the second AZ's public subnet, and point that AZ's
# private route table at it.
NatGatewayB:
  Type: AWS::EC2::NatGateway
  Properties:
    SubnetId: !Ref PublicSubnetB
    AllocationId: !GetAtt NatEipB.AllocationId"""
_CLOUDFORMATION["CF-TGW-001"] = """$name:
  Type: AWS::EC2::TransitGateway
  Properties:
    AutoAcceptSharedAttachments: disable"""
_CLOUDFORMATION["CF-TGW-002"] = """TransitGatewayFlowLog:
  Type: AWS::EC2::FlowLog
  Properties:
    ResourceType: TransitGateway
    ResourceId: !Ref $name
    LogDestinationType: s3
    LogDestination: !GetAtt FlowLogBucket.Arn
    MaxAggregationInterval: 60  # the only interval transit gateway flow logs accept"""
_TERRAFORM["CF-SG-002"] = """# Replace the all-ports 0.0.0.0/0 (or ::/0) ingress with the ports the service needs.
resource "aws_security_group" "$tf_name" {
  ingress {
    protocol    = "tcp"
    from_port   = 443
    to_port     = 443
    cidr_blocks = ["10.0.0.0/16"] # the clients that need it; 0.0.0.0/0 only for a public HTTPS endpoint
  }
}"""
_TERRAFORM["CF-SG-002:aws_security_group_rule"] = """resource "aws_security_group_rule" "$tf_name" {
  type              = "ingress"
  security_group_id = aws_security_group.example.id
  protocol          = "tcp" # one protocol and port, not -1
  from_port         = 443
  to_port           = 443
  cidr_blocks       = ["10.0.0.0/16"] # the clients that need it; 0.0.0.0/0 only for a public HTTPS endpoint
}"""
_TERRAFORM["CF-SG-002:aws_vpc_security_group_ingress_rule"] = """resource "aws_vpc_security_group_ingress_rule" "$tf_name" {
  security_group_id = aws_security_group.example.id
  ip_protocol       = "tcp" # one protocol and port, not -1
  from_port         = 443
  to_port           = 443
  cidr_ipv4         = "10.0.0.0/16" # the clients that need it; 0.0.0.0/0 only for a public HTTPS endpoint
}"""
_TERRAFORM["CF-SG-003"] = """# Replace the allow-all egress with what the workload calls.
resource "aws_security_group" "$tf_name" {
  egress {
    protocol        = "tcp"
    from_port       = 443
    to_port         = 443
    prefix_list_ids = [aws_vpc_endpoint.s3.prefix_list_id] # or a VPC CIDR
  }
}"""
_TERRAFORM["CF-SG-003:aws_security_group_rule"] = """resource "aws_security_group_rule" "$tf_name" {
  type              = "egress"
  security_group_id = aws_security_group.example.id
  protocol          = "tcp"
  from_port         = 443
  to_port           = 443
  cidr_blocks       = ["10.0.0.0/16"] # a known destination, not 0.0.0.0/0 on every port
}"""
_TERRAFORM["CF-SG-003:aws_vpc_security_group_egress_rule"] = """resource "aws_vpc_security_group_egress_rule" "$tf_name" {
  security_group_id = aws_security_group.example.id
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  cidr_ipv4         = "10.0.0.0/16" # a known destination, not 0.0.0.0/0 on every port
}"""
_TERRAFORM["CF-NACL-001"] = """resource "aws_network_acl_rule" "$tf_name" {
  network_acl_id = aws_network_acl.example.id
  rule_number    = 100
  egress         = false
  protocol       = "tcp"
  rule_action    = "allow"
  cidr_block     = "10.0.0.0/16" # a known range, not 0.0.0.0/0 or ::/0
  from_port      = 22
  to_port        = 22
}"""
_TERRAFORM["CF-NACL-001:aws_network_acl"] = """resource "aws_network_acl" "$tf_name" {
  vpc_id = aws_vpc.example.id
  ingress {
    rule_no    = 100
    protocol   = "tcp"
    action     = "allow"
    cidr_block = "10.0.0.0/16" # a known range, not 0.0.0.0/0 or ::/0
    from_port  = 22
    to_port    = 22
  }
}"""
_TERRAFORM["CF-NAT-001"] = """# One NAT gateway per AZ, each in that AZ's public subnet. Route each private subnet
# to the NAT gateway in its own AZ.
resource "aws_nat_gateway" "$tf_name" {
  for_each      = aws_subnet.public
  subnet_id     = each.value.id
  allocation_id = aws_eip.nat[each.key].id
}"""
_TERRAFORM["CF-TGW-001"] = """resource "aws_ec2_transit_gateway" "$tf_name" {
  auto_accept_shared_attachments = "disable"
}"""
_TERRAFORM["CF-TGW-002"] = """resource "aws_flow_log" "$tf_name" {
  transit_gateway_id       = aws_ec2_transit_gateway.$tf_name.id
  log_destination_type     = "s3"
  log_destination          = aws_s3_bucket.flow_logs.arn
  max_aggregation_interval = 60 # the only interval transit gateway flow logs accept
}"""

_CLOUDFORMATION["CF-EIP-001"] = """# Not needed: delete $name to release the address. Needed: attach it.
${name}Association:
  Type: AWS::EC2::EIPAssociation
  Properties:
    AllocationId: !GetAtt $name.AllocationId
    InstanceId: !Ref Instance # the instance that needs a fixed public address"""
_TERRAFORM["CF-EIP-001"] = """# Not needed: delete aws_eip.$tf_name to release the address. Needed: attach it.
resource "aws_eip_association" "$tf_name" {
  allocation_id = aws_eip.$tf_name.id
  instance_id   = aws_instance.app.id # the instance that needs a fixed public address
}"""
_TERRAFORM["CF-EBS-002"] = """resource "aws_ebs_volume" "$tf_name" {
  # keep the other arguments as they are
  type = "gp3"
  # over 1,000 GiB: iops = <3 x size in GiB> to keep the gp2 baseline
}"""

# Secrets Manager rotation and Cognito user pools.
_CLOUDFORMATION.update({
    "CF-SM-001": """${name}Rotation:
  Type: AWS::SecretsManager::RotationSchedule
  Properties:
    SecretId: !Ref $name
    # a rotation Lambda you own, or HostedRotationLambda for RDS, Redshift and DocumentDB
    RotationLambdaARN: !GetAtt RotationFunction.Arn
    RotationRules:
      ScheduleExpression: rate(30 days)""",
    "CF-COG-001": """$name:
  Type: AWS::Cognito::UserPool
  Properties:
    # keep the other properties as they are
    MfaConfiguration: "ON"
    EnabledMfas:
      - SOFTWARE_TOKEN_MFA""",
    "CF-COG-002": """$name:
  Type: AWS::Cognito::UserPool
  Properties:
    # keep the other properties as they are
    Policies:
      PasswordPolicy:
        MinimumLength: 12
        RequireLowercase: true
        RequireUppercase: true
        RequireNumbers: true
        RequireSymbols: true""",
    "CF-COG-003": """$name:
  Type: AWS::Cognito::UserPool
  Properties:
    # keep the other properties as they are
    UserPoolTier: PLUS # threat protection needs the Plus feature plan
    UserPoolAddOns:
      AdvancedSecurityMode: ENFORCED""",
})
_TERRAFORM.update({
    "CF-SM-001": """resource "aws_secretsmanager_secret_rotation" "$tf_name" {
  secret_id           = aws_secretsmanager_secret.$tf_name.id
  rotation_lambda_arn = aws_lambda_function.rotation.arn # a rotation Lambda you own
  rotation_rules {
    automatically_after_days = 30
  }
}""",
    "CF-COG-001": """resource "aws_cognito_user_pool" "$tf_name" {
  # keep the other arguments as they are
  mfa_configuration = "ON"
  software_token_mfa_configuration {
    enabled = true
  }
}""",
    "CF-COG-002": """resource "aws_cognito_user_pool" "$tf_name" {
  # keep the other arguments as they are
  password_policy {
    minimum_length    = 12
    require_lowercase = true
    require_uppercase = true
    require_numbers   = true
    require_symbols   = true
  }
}""",
    "CF-COG-003": """resource "aws_cognito_user_pool" "$tf_name" {
  # keep the other arguments as they are
  user_pool_tier = "PLUS" # threat protection needs the Plus feature plan
  user_pool_add_ons {
    advanced_security_mode = "ENFORCED"
  }
}""",
})

# ECR repositories and ECS task definitions.
_CLOUDFORMATION.update({
    "CF-ECR-001": """$name:
  Type: AWS::ECR::Repository
  Properties:
    # keep the other properties as they are
    ImageScanningConfiguration:
      ScanOnPush: true""",
    "CF-ECR-002": """$name:
  Type: AWS::ECR::Repository
  Properties:
    # keep the other properties as they are
    ImageTagMutability: IMMUTABLE""",
    "CF-ECR-003": """$name:
  Type: AWS::ECR::Repository
  Properties:
    # keep the other properties as they are
    LifecyclePolicy:
      LifecyclePolicyText: |
        {"rules": [{"rulePriority": 1, "description": "Expire untagged images after 14 days",
          "selection": {"tagStatus": "untagged", "countType": "sinceImagePushed",
            "countUnit": "days", "countNumber": 14},
          "action": {"type": "expire"}}]}""",
    "CF-ECS-001": """$name:
  Type: AWS::ECS::TaskDefinition
  Properties:
    # keep the other properties as they are
    ContainerDefinitions:
      - Name: app # each container: keep its other keys as they are
        Privileged: false""",
    "CF-ECS-002": """$name:
  Type: AWS::ECS::TaskDefinition
  Properties:
    # keep the other properties as they are
    ContainerDefinitions:
      - Name: app # each container: keep its other keys as they are
        ReadonlyRootFilesystem: true""",
    "CF-ECS-003": """$name:
  Type: AWS::ECS::TaskDefinition
  Properties:
    # keep the other properties as they are
    ContainerDefinitions:
      - Name: app # each container: keep its other keys as they are
        User: '1000'""",
    "CF-ECS-004": """$name:
  Type: AWS::ECS::TaskDefinition
  Properties:
    # keep the other properties as they are
    NetworkMode: awsvpc""",
    "CF-ECS-005": """$name:
  Type: AWS::ECS::Service
  Properties:
    # keep the other properties as they are
    NetworkConfiguration:
      AwsvpcConfiguration:
        AssignPublicIp: DISABLED""",
    "CF-ECS-006": """$name:
  Type: AWS::ECS::TaskDefinition
  Properties:
    # keep the other properties as they are; remove PidMode, or share only within the task
    PidMode: task""",
    "CF-ECS-007": """$name:
  Type: AWS::ECS::TaskDefinition
  Properties:
    # keep the other properties as they are
    ContainerDefinitions:
      - Name: app # each container: keep its other keys, and remove the variable from Environment
        Secrets:
          - Name: DB_PASSWORD
            ValueFrom: arn:aws:secretsmanager:eu-north-1:111122223333:secret:app-db""",
    "CF-ECS-008": """$name:
  Type: AWS::ECS::TaskDefinition
  Properties:
    # keep the other properties as they are
    ContainerDefinitions:
      - Name: app # each container: keep its other keys as they are
        LogConfiguration:
          LogDriver: awslogs
          Options:
            awslogs-group: /ecs/app
            awslogs-region: eu-north-1
            awslogs-stream-prefix: app""",
    "CF-ECS-009": """$name:
  Type: AWS::ECS::Service
  Properties:
    # keep the other properties as they are
    PlatformVersion: LATEST""",
    "CF-ECS-010": """$name:
  Type: AWS::ECS::Cluster
  Properties:
    # keep the other properties as they are
    ClusterSettings:
      - Name: containerInsights
        Value: enabled""",
    "CF-ECS-012": """$name:
  Type: AWS::ECS::Service
  Properties:
    # keep the other properties as they are
    DeploymentConfiguration:
      DeploymentCircuitBreaker:
        Enable: true
        Rollback: true""",
    "CF-ECS-011": """$name:
  Type: AWS::ECS::TaskDefinition
  Properties:
    # keep the other properties as they are; use a pair Fargate offers
    Cpu: '256'
    Memory: '512'""",
    "CF-PERF-006": """$name:
  Type: AWS::ECS::TaskDefinition
  Properties:
    # keep the other properties as they are; the image must be built for arm64
    RuntimePlatform:
      CpuArchitecture: ARM64""",
    "CF-EKS-004": """$name:
  Type: AWS::EKS::Cluster
  Properties:
    # keep the other properties as they are; upgrade one minor version at a time
    Version: '1.$eks_minor'""",
})
_TERRAFORM.update({
    "CF-ECR-001": """resource "aws_ecr_repository" "$tf_name" {
  # keep the other arguments as they are
  image_scanning_configuration {
    scan_on_push = true
  }
}""",
    "CF-ECR-002": """resource "aws_ecr_repository" "$tf_name" {
  # keep the other arguments as they are
  image_tag_mutability = "IMMUTABLE"
}""",
    "CF-ECR-003": """resource "aws_ecr_lifecycle_policy" "$tf_name" {
  repository = aws_ecr_repository.$tf_name.name
  policy = jsonencode({
    rules = [{
      rulePriority = 1
      description  = "Expire untagged images after 14 days"
      selection = {
        tagStatus   = "untagged"
        countType   = "sinceImagePushed"
        countUnit   = "days"
        countNumber = 14
      }
      action = { type = "expire" }
    }]
  })
}""",
    "CF-ECS-001": """resource "aws_ecs_task_definition" "$tf_name" {
  # keep the other arguments as they are
  container_definitions = jsonencode([{
    name       = "app" # each container: keep its other keys as they are
    privileged = false
  }])
}""",
    "CF-ECS-002": """resource "aws_ecs_task_definition" "$tf_name" {
  # keep the other arguments as they are
  container_definitions = jsonencode([{
    name                   = "app" # each container: keep its other keys as they are
    readonlyRootFilesystem = true
  }])
}""",
    "CF-ECS-003": """resource "aws_ecs_task_definition" "$tf_name" {
  # keep the other arguments as they are
  container_definitions = jsonencode([{
    name = "app" # each container: keep its other keys as they are
    user = "1000"
  }])
}""",
    "CF-ECS-004": """resource "aws_ecs_task_definition" "$tf_name" {
  # keep the other arguments as they are
  network_mode = "awsvpc"
}""",
    "CF-ECS-005": """resource "aws_ecs_service" "$tf_name" {
  # keep the other arguments as they are
  network_configuration {
    subnets          = var.private_subnet_ids
    assign_public_ip = false
  }
}""",
    "CF-ECS-006": """resource "aws_ecs_task_definition" "$tf_name" {
  # keep the other arguments as they are; remove pid_mode, or share only within the task
  pid_mode = "task"
}""",
    "CF-ECS-007": """resource "aws_ecs_task_definition" "$tf_name" {
  # keep the other arguments as they are
  container_definitions = jsonencode([{
    name = "app" # each container: keep its other keys, and remove the variable from environment
    secrets = [{
      name      = "DB_PASSWORD"
      valueFrom = aws_secretsmanager_secret.app_db.arn
    }]
  }])
}""",
    "CF-ECS-008": """resource "aws_ecs_task_definition" "$tf_name" {
  # keep the other arguments as they are
  container_definitions = jsonencode([{
    name = "app" # each container: keep its other keys as they are
    logConfiguration = {
      logDriver = "awslogs"
      options = {
        awslogs-group         = "/ecs/app"
        awslogs-region        = "eu-north-1"
        awslogs-stream-prefix = "app"
      }
    }
  }])
}""",
    "CF-ECS-009": """resource "aws_ecs_service" "$tf_name" {
  # keep the other arguments as they are
  platform_version = "LATEST"
}""",
    "CF-ECS-010": """resource "aws_ecs_cluster" "$tf_name" {
  # keep the other arguments as they are
  setting {
    name  = "containerInsights"
    value = "enabled"
  }
}""",
    "CF-ECS-012": """resource "aws_ecs_service" "$tf_name" {
  # keep the other arguments as they are
  deployment_circuit_breaker {
    enable   = true
    rollback = true
  }
}""",
    "CF-ECS-011": """resource "aws_ecs_task_definition" "$tf_name" {
  # keep the other arguments as they are; use a pair Fargate offers
  cpu    = "256"
  memory = "512"
}""",
    "CF-PERF-006": """resource "aws_ecs_task_definition" "$tf_name" {
  # keep the other arguments as they are; the image must be built for arm64
  runtime_platform {
    cpu_architecture = "ARM64"
  }
}""",
    "CF-EKS-004": """resource "aws_eks_cluster" "$tf_name" {
  # keep the other arguments as they are; upgrade one minor version at a time
  version = "1.$eks_minor"
}""",
})

# Stateful resources deleted with the stack.
_CLOUDFORMATION.update({
    "CF-DEL-001": """$name:
  Type: $type
  DeletionPolicy: Retain
  UpdateReplacePolicy: Retain
  Properties:
    # keep the properties as they are
    {}""",
})
for _rds in ("AWS::RDS::DBInstance", "AWS::RDS::DBCluster"):
    _CLOUDFORMATION[f"CF-DEL-001:{_rds}"] = _CLOUDFORMATION["CF-DEL-001"].replace(
        "Retain", "Snapshot")
_TERRAFORM.update({
    "CF-DEL-001": """resource "$tf_type" "$tf_name" {
  # keep the other arguments as they are
  lifecycle { # one lifecycle block: add this line to an existing one
    prevent_destroy = true
  }
}""",
})

# Public IPs.
_CLOUDFORMATION.update({
    "CF-EC2-002": """$name:
  Type: AWS::EC2::Subnet
  Properties:
    # keep the other properties as they are
    MapPublicIpOnLaunch: false""",
    "CF-EC2-003": """$name:
  Type: AWS::EC2::Instance
  Properties:
    # keep the other properties as they are
    NetworkInterfaces:
      - DeviceIndex: "0"
        # keep this interface's other keys (SubnetId, GroupSet, ...) as they are
        AssociatePublicIpAddress: false""",
    "CF-EC2-003:AWS::EC2::LaunchTemplate": """$name:
  Type: AWS::EC2::LaunchTemplate
  Properties:
    LaunchTemplateData:
      # keep the other settings as they are
      NetworkInterfaces:
        - DeviceIndex: 0
          # keep this interface's other keys as they are
          AssociatePublicIpAddress: false""",
})
_TERRAFORM.update({
    "CF-EC2-002": """resource "aws_subnet" "$tf_name" {
  # keep the other arguments as they are
  map_public_ip_on_launch = false
}""",
    "CF-EC2-003": """resource "aws_instance" "$tf_name" {
  # keep the other arguments as they are
  associate_public_ip_address = false
}""",
    "CF-EC2-003:aws_launch_template": """resource "aws_launch_template" "$tf_name" {
  # keep the other arguments as they are
  network_interfaces {
    associate_public_ip_address = false
  }
}""",
})

# CloudFront and WAF.
_CLOUDFORMATION.update({
    "CF-CF-001": """$name:
  Type: AWS::CloudFront::Distribution
  Properties:
    DistributionConfig:
      # keep the other settings as they are
      DefaultCacheBehavior:
        ViewerProtocolPolicy: redirect-to-https  # also on each CacheBehaviors entry""",
    "CF-CF-002": """$name:
  Type: AWS::CloudFront::Distribution
  Properties:
    DistributionConfig:
      # keep the other settings as they are
      ViewerCertificate:
        AcmCertificateArn: !Ref Certificate
        SslSupportMethod: sni-only
        MinimumProtocolVersion: TLSv1.2_2021""",
    "CF-CF-003": """$name:
  Type: AWS::CloudFront::Distribution
  Properties:
    DistributionConfig:
      # keep the other settings as they are
      WebACLId: !GetAtt EdgeWebAcl.Arn  # an AWS::WAFv2::WebACL with Scope: CLOUDFRONT""",
    "CF-CF-004": """$name:
  Type: AWS::CloudFront::Distribution
  Properties:
    DistributionConfig:
      # keep the other settings and the other origins as they are; change the S3 origin:
      Origins:
        - Id: s3  # your S3 origin's Id
          DomainName: !GetAtt MyBucket.RegionalDomainName  # your bucket
          S3OriginConfig:
            OriginAccessIdentity: ""  # no OAI
          # add an AWS::CloudFront::OriginAccessControl named ${name}Oac with
          # OriginAccessControlOriginType: s3, SigningBehavior: always, SigningProtocol: sigv4
          OriginAccessControlId: !GetAtt ${name}Oac.Id
# Bucket policy: allow s3:GetObject to Service cloudfront.amazonaws.com
# with Condition StringEquals AWS:SourceArn = the distribution ARN.""",
    "CF-WAF-001": """${name}WebAcl:
  Type: AWS::WAFv2::WebACLAssociation
  Properties:
    ResourceArn: !Ref $name  # an API stage needs its ARN: !Sub arn:$${AWS::Partition}:apigateway:$${AWS::Region}::/restapis/<api-id>/stages/<stage>
    WebACLArn: !GetAtt RegionalWebAcl.Arn  # an AWS::WAFv2::WebACL with Scope: REGIONAL""",
})
_TERRAFORM.update({
    "CF-CF-001": """resource "aws_cloudfront_distribution" "$tf_name" {
  # keep the other arguments as they are
  default_cache_behavior {
    viewer_protocol_policy = "redirect-to-https" # also on each ordered_cache_behavior
  }
}""",
    "CF-CF-002": """resource "aws_cloudfront_distribution" "$tf_name" {
  # keep the other arguments as they are
  viewer_certificate {
    acm_certificate_arn      = aws_acm_certificate.cert.arn
    ssl_support_method       = "sni-only"
    minimum_protocol_version = "TLSv1.2_2021"
  }
}""",
    "CF-CF-003": """resource "aws_cloudfront_distribution" "$tf_name" {
  # keep the other arguments as they are
  web_acl_id = aws_wafv2_web_acl.edge.arn # scope = "CLOUDFRONT"
}""",
    "CF-CF-004": """resource "aws_cloudfront_origin_access_control" "$tf_name" {
  name                              = "$tf_name"
  origin_access_control_origin_type = "s3"
  signing_behavior                  = "always"
  signing_protocol                  = "sigv4"
}

resource "aws_cloudfront_distribution" "$tf_name" {
  # keep the other arguments and origin blocks as they are; change the S3 origin:
  origin {
    origin_id                = "s3"                                         # your S3 origin's id
    domain_name              = aws_s3_bucket.my_bucket.bucket_regional_domain_name # your bucket
    origin_access_control_id = aws_cloudfront_origin_access_control.$tf_name.id
  }
}
# Bucket policy: allow s3:GetObject to Service cloudfront.amazonaws.com
# with condition StringEquals AWS:SourceArn = aws_cloudfront_distribution.$tf_name.arn""",
    "CF-WAF-001": """resource "aws_wafv2_web_acl_association" "$tf_name" {
  resource_arn = $tf_type.$tf_name.arn
  web_acl_arn  = aws_wafv2_web_acl.regional.arn # scope = "REGIONAL"
}""",
})

# Lambda runtime (CF-LAM-003): the recommendation names the runtime to move to.
_CLOUDFORMATION["CF-LAM-003"] = """$name:
  Type: AWS::Lambda::Function
  Properties:
    # keep the other properties as they are
    Runtime: $runtime  # the current runtime of the same language"""
_TERRAFORM["CF-LAM-003"] = """resource "aws_lambda_function" "$tf_name" {
  # keep the other arguments as they are
  runtime = "$runtime" # the current runtime of the same language
}"""

# Role trust policies (CF-IAM-004..007).
def _cf_trust(statement: str) -> str:
    return """$name:
  Type: AWS::IAM::Role
  Properties:
    AssumeRolePolicyDocument:
      Version: "2012-10-17"
      Statement:
""" + statement


def _tf_trust(statement: str) -> str:
    return """data "aws_iam_policy_document" "${tf_name}_trust" {
  statement {
""" + statement + """
  }
}

resource "aws_iam_role" "$tf_name" {
  # keep the other arguments as they are
  assume_role_policy = data.aws_iam_policy_document.${tf_name}_trust.json
}"""


_CLOUDFORMATION.update({
    "CF-ASG-001": """$name:
  Type: AWS::AutoScaling::AutoScalingGroup
  Properties:
    HealthCheckType: ELB
    HealthCheckGracePeriod: 300""",
    "CF-ASG-002": """$name:
  Type: AWS::AutoScaling::AutoScalingGroup
  Properties:
    VPCZoneIdentifier:  # subnets in at least two AZs
      - !Ref PrivateSubnetA
      - !Ref PrivateSubnetB""",
    "CF-ASG-003": """# A launch configuration cannot be changed: create a new one and point the group at it.
$name:
  Type: AWS::AutoScaling::LaunchConfiguration
  Properties:
    MetadataOptions:
      HttpTokens: required
      HttpEndpoint: enabled""",
    "CF-ASG-004": """# A launch configuration cannot be changed: create a new one and point the group at it.
$name:
  Type: AWS::AutoScaling::LaunchConfiguration
  Properties:
    AssociatePublicIpAddress: false""",
    "CF-ASG-005": """$name:
  Type: AWS::AutoScaling::AutoScalingGroup
  Properties:
    # Remove LaunchConfigurationName, and create the template with the same settings.
    LaunchTemplate:
      LaunchTemplateId: !Ref AppLaunchTemplate
      Version: !GetAtt AppLaunchTemplate.LatestVersionNumber""",
    "CF-ASG-006": """# If the fixed size is not intended, raise MaxSize on $name and scale on load.
${name}ScaleOnCpu:
  Type: AWS::AutoScaling::ScalingPolicy
  Properties:
    AutoScalingGroupName: !Ref $name
    PolicyType: TargetTrackingScaling
    TargetTrackingConfiguration:
      PredefinedMetricSpecification:
        PredefinedMetricType: ASGAverageCPUUtilization
      TargetValue: 60""",
})

_TERRAFORM.update({
    "CF-ASG-001": """resource "aws_autoscaling_group" "$tf_name" {
  # keep the other arguments as they are
  health_check_type         = "ELB"
  health_check_grace_period = 300
}""",
    "CF-ASG-002": """resource "aws_autoscaling_group" "$tf_name" {
  # keep the other arguments as they are
  vpc_zone_identifier = var.private_subnet_ids # subnets in at least two AZs
}""",
    "CF-ASG-003": """# A launch configuration cannot be changed in place: Terraform replaces it.
resource "aws_launch_configuration" "$tf_name" {
  # keep the other arguments as they are
  metadata_options {
    http_tokens   = "required"
    http_endpoint = "enabled"
  }
}""",
    "CF-ASG-004": """# A launch configuration cannot be changed in place: Terraform replaces it.
resource "aws_launch_configuration" "$tf_name" {
  # keep the other arguments as they are
  associate_public_ip_address = false
}""",
    "CF-ASG-005": """resource "aws_autoscaling_group" "$tf_name" {
  # keep the other arguments as they are; remove launch_configuration
  launch_template {
    id      = aws_launch_template.app.id
    version = aws_launch_template.app.latest_version
  }
}""",
    "CF-ASG-006": """# If the fixed size is not intended, raise max_size on aws_autoscaling_group.$tf_name and scale on load.
resource "aws_autoscaling_policy" "${tf_name}_cpu" {
  name                   = "${tf_name}-cpu"
  autoscaling_group_name = aws_autoscaling_group.$tf_name.name
  policy_type            = "TargetTrackingScaling"
  target_tracking_configuration {
    predefined_metric_specification {
      predefined_metric_type = "ASGAverageCPUUtilization"
    }
    target_value = 60
  }
}""",
})

_CLOUDFORMATION.update({
    "CF-IAM-004": _cf_trust("""        - Effect: Allow
          Principal:
            AWS: arn:aws:iam::111122223333:role/caller  # only who needs it
          Action: sts:AssumeRole"""),
    "CF-IAM-005": _cf_trust("""        - Effect: Allow
          Principal:
            AWS: arn:aws:iam::111122223333:root
          Action: sts:AssumeRole
          Condition:
            StringEquals:
              sts:ExternalId: the-id-the-third-party-gave-you"""),
    "CF-IAM-006": _cf_trust("""        - Effect: Allow
          Principal:
            Service: config.amazonaws.com
          Action: sts:AssumeRole
          Condition:
            StringEquals:
              aws:SourceAccount: !Ref AWS::AccountId"""),
    "CF-IAM-007": _cf_trust("""        - Effect: Allow
          Principal:
            Federated: !Sub arn:aws:iam::$${AWS::AccountId}:oidc-provider/token.actions.githubusercontent.com
          Action: sts:AssumeRoleWithWebIdentity
          Condition:
            StringEquals:
              token.actions.githubusercontent.com:aud: sts.amazonaws.com
            StringLike:
              token.actions.githubusercontent.com:sub: repo:my-org/my-repo:ref:refs/heads/main"""),
})
_TERRAFORM.update({
    "CF-IAM-004": _tf_trust("""    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::111122223333:role/caller"] # only who needs it
    }"""),
    "CF-IAM-005": _tf_trust("""    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::111122223333:root"]
    }
    condition {
      test     = "StringEquals"
      variable = "sts:ExternalId"
      values   = ["the-id-the-third-party-gave-you"]
    }"""),
    "CF-IAM-006": _tf_trust("""    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["config.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id] # data "aws_caller_identity" "current" {}
    }"""),
    "CF-IAM-007": _tf_trust("""    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github.arn] # your GitHub OIDC provider
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }
    condition {
      test     = "StringLike"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["repo:my-org/my-repo:ref:refs/heads/main"]
    }"""),
})

# Practices read from resources: user telemetry, log analysis, cost alerts, unused and growing storage.
_CLOUDFORMATION.update({
    "CF-SYN-001": """UserPathCanary:
  Type: AWS::Synthetics::Canary
  Properties:
    Name: user-path
    RuntimeVersion: syn-nodejs-puppeteer-9.1
    ArtifactS3Location: s3://my-canary-artifacts/user-path
    ExecutionRoleArn: !GetAtt CanaryRole.Arn
    StartCanaryAfterCreation: true
    Schedule:
      Expression: rate(5 minutes)
    Code:
      Handler: index.handler
      Script: |
        const synthetics = require('Synthetics');
        exports.handler = async () => synthetics.executeHttpStep('home', 'https://example.com/');""",
    "CF-LOGS-001": """${name}ErrorFilter:
  Type: AWS::Logs::MetricFilter
  Properties:
    LogGroupName: !Ref $name
    FilterPattern: '?ERROR ?Error ?Exception'
    MetricTransformations:
      - MetricNamespace: App
        MetricName: Errors
        MetricValue: '1'""",
    "CF-CE-001": """${name}Alerts:
  Type: AWS::CE::AnomalySubscription
  Properties:
    SubscriptionName: cost-anomalies
    Frequency: DAILY
    MonitorArnList:
      - !GetAtt $name.MonitorArn
    Subscribers:
      - Type: EMAIL
        Address: finops@example.com
    ThresholdExpression: '{"Dimensions": {"Key": "ANOMALY_TOTAL_IMPACT_ABSOLUTE", "Values": ["100"], "MatchOptions": ["GREATER_THAN_OR_EQUAL"]}}'""",
    "CF-EBS-003": """${name}Attachment:
  Type: AWS::EC2::VolumeAttachment
  Properties:
    VolumeId: !Ref $name
    InstanceId: !Ref Instance
    Device: /dev/sdf""",
    "CF-RDS-015": """$name:
  Type: AWS::RDS::DBInstance
  Properties:
    AllocatedStorage: '20'
    MaxAllocatedStorage: 200""",
    "CF-S3-013": """$name:
  Type: AWS::S3::Bucket
  Properties:
    VersioningConfiguration:
      Status: Enabled
    LifecycleConfiguration:
      Rules:
        - Id: expire-noncurrent-versions
          Status: Enabled
          NoncurrentVersionExpiration:
            NoncurrentDays: 30""",
    "CF-LAM-010": """$name:
  Type: AWS::Lambda::Function
  Properties:
    SnapStart:
      ApplyOn: PublishedVersions""",
    "CF-LAM-011": """$name:
  Type: AWS::Lambda::Function
  Properties:
    VpcConfig:
      SubnetIds:
        - !Ref PrivateSubnetA
        - !Ref PrivateSubnetB
      SecurityGroupIds:
        - !Ref FunctionSecurityGroup""",
    "CF-ECS-013": """${name}ScalableTarget:
  Type: AWS::ApplicationAutoScaling::ScalableTarget
  Properties:
    ServiceNamespace: ecs
    ScalableDimension: ecs:service:DesiredCount
    ResourceId: !Sub service/$${Cluster}/$${$name.Name}
    MinCapacity: 1
    MaxCapacity: 10""",
})
_TERRAFORM.update({
    "CF-LAM-010": """resource "aws_lambda_function" "$tf_name" {
  publish = true

  snap_start {
    apply_on = "PublishedVersions"
  }
}""",
    "CF-LAM-011": """resource "aws_lambda_function" "$tf_name" {
  vpc_config {
    subnet_ids         = [aws_subnet.private_a.id, aws_subnet.private_b.id]
    security_group_ids = [aws_security_group.function.id]
  }
}""",
    "CF-ECS-013": """resource "aws_appautoscaling_target" "$tf_name" {
  service_namespace  = "ecs"
  scalable_dimension = "ecs:service:DesiredCount"
  resource_id        = "service/$${aws_ecs_cluster.main.name}/$${aws_ecs_service.$tf_name.name}"
  min_capacity       = 1
  max_capacity       = 10
}

resource "aws_appautoscaling_policy" "$tf_name" {
  name               = "cpu"
  policy_type        = "TargetTrackingScaling"
  service_namespace  = aws_appautoscaling_target.$tf_name.service_namespace
  scalable_dimension = aws_appautoscaling_target.$tf_name.scalable_dimension
  resource_id        = aws_appautoscaling_target.$tf_name.resource_id

  target_tracking_scaling_policy_configuration {
    target_value = 60
    predefined_metric_specification {
      predefined_metric_type = "ECSServiceAverageCPUUtilization"
    }
  }
}""",
    "CF-SYN-001": """resource "aws_synthetics_canary" "user_path" {
  name                 = "user-path"
  runtime_version      = "syn-nodejs-puppeteer-9.1"
  handler              = "index.handler"
  zip_file             = "canary.zip"
  artifact_s3_location = "s3://my-canary-artifacts/user-path"
  execution_role_arn   = aws_iam_role.canary.arn
  start_canary         = true

  schedule {
    expression = "rate(5 minutes)"
  }
}""",
    "CF-LOGS-001": """resource "aws_cloudwatch_log_metric_filter" "${tf_name}_errors" {
  name           = "errors"
  log_group_name = aws_cloudwatch_log_group.$tf_name.name
  pattern        = "?ERROR ?Error ?Exception"

  metric_transformation {
    name      = "Errors"
    namespace = "App"
    value     = "1"
  }
}""",
    "CF-CE-001": """resource "aws_ce_anomaly_subscription" "${tf_name}_alerts" {
  name             = "cost-anomalies"
  frequency        = "DAILY"
  monitor_arn_list = [aws_ce_anomaly_monitor.$tf_name.arn]

  subscriber {
    type    = "EMAIL"
    address = "finops@example.com"
  }

  threshold_expression {
    dimension {
      key           = "ANOMALY_TOTAL_IMPACT_ABSOLUTE"
      values        = ["100"]
      match_options = ["GREATER_THAN_OR_EQUAL"]
    }
  }
}""",
    "CF-EBS-003": """resource "aws_volume_attachment" "$tf_name" {
  device_name = "/dev/sdf"
  volume_id   = aws_ebs_volume.$tf_name.id
  instance_id = aws_instance.app.id
}""",
    "CF-RDS-015": """resource "$tf_type" "$tf_name" {
  allocated_storage     = 20
  max_allocated_storage = 200
}""",
    "CF-S3-013": """resource "aws_s3_bucket_lifecycle_configuration" "$tf_name" {
  bucket = aws_s3_bucket.$tf_name.id

  rule {
    id     = "expire-noncurrent-versions"
    status = "Enabled"
    filter {}

    noncurrent_version_expiration {
      noncurrent_days = 30
    }
  }
}""",
})

SNIPPETS: dict[FixLanguage, dict[str, str]] = {
    "cloudformation": _CLOUDFORMATION,
    "terraform": _TERRAFORM,
}


def _names(finding: Finding) -> dict[str, str]:
    evidence = finding.evidence or ""
    match = _RESOURCE_EVIDENCE.match(evidence)
    if match:
        name, source_type = match.group("name"), match.group("type")
        tf_type, _, tf_name = name.partition(".")
        return {
            "name": name,
            "type": source_type,
            "tf_type": tf_type if tf_name else source_type,
            "tf_name": tf_name or name,
        }
    anchor = _ANCHOR_EVIDENCE.search(evidence)
    if anchor:
        tf_type, _, tf_name = anchor.group("address").partition(".")
        return {"name": "Resource", "type": "", "tf_type": tf_type, "tf_name": tf_name}
    return {"name": "Resource", "type": "", "tf_type": "", "tf_name": "this"}


def strip_cdk_hint(recommendation: str) -> str:
    """Drop a trailing "In CDK: ..." sentence; it points at code this source does not have."""
    return _CDK_HINT.sub("", recommendation).rstrip()


def attach_fixes(findings: list[Finding], language: FixLanguage) -> list[Finding]:
    """Set suggested_code in the source's language and drop CDK hints. Mutates and returns."""
    table = SNIPPETS[language]
    for finding in findings:
        names = _names(finding)
        # A "<id>:<source type>" entry fits a resource shape the plain entry does not.
        snippet = table.get(f"{finding.id}:{names['type']}") or table.get(finding.id)
        if snippet is not None:
            move = _MOVE_TO.search(finding.recommendation or "")
            names["runtime"] = move.group("runtime") if move else "<a supported runtime>"
            finding.suggested_code = Template(snippet).substitute(
                names, eks_minor=str(eks_versions.oldest_supported()))
        finding.recommendation = strip_cdk_hint(finding.recommendation)
    return findings


# CDK fixes for findings on `cdk synth` output: the first set, rules whose control maps to one
# L2 construct prop. $name is the synthesised logical id, so the snippet names the construct
# by that id and shows only the prop to add.
CdkLanguage = Literal["typescript", "python"]
_CDK_FIRST_SET: dict[str, tuple[str, str, str, str]] = {
    # id: (TS construct, TS props, Python construct, Python kwargs)
    "CF-S3-001": ("s3.Bucket", "blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL",
                  "s3.Bucket", "block_public_access=s3.BlockPublicAccess.BLOCK_ALL"),
    "CF-S3-002": ("s3.Bucket", "encryption: s3.BucketEncryption.S3_MANAGED",
                  "s3.Bucket", "encryption=s3.BucketEncryption.S3_MANAGED"),
    "CF-S3-003": ("s3.Bucket", "versioned: true", "s3.Bucket", "versioned=True"),
    "CF-S3-005": ("s3.Bucket", "enforceSSL: true", "s3.Bucket", "enforce_ssl=True"),
    "CF-RDS-001": ("rds.DatabaseInstance", "storageEncrypted: true",
                   "rds.DatabaseInstance", "storage_encrypted=True"),
    "CF-RDS-001:AWS::RDS::DBCluster": ("rds.DatabaseCluster", "storageEncrypted: true",
                                       "rds.DatabaseCluster", "storage_encrypted=True"),
    "CF-RDS-004:AWS::RDS::DBInstance": ("rds.DatabaseInstance", "publiclyAccessible: false",
                                        "rds.DatabaseInstance", "publicly_accessible=False"),
    "CF-RDS-005": ("rds.DatabaseInstance", "deletionProtection: true",
                   "rds.DatabaseInstance", "deletion_protection=True"),
    "CF-RDS-005:AWS::RDS::DBCluster": ("rds.DatabaseCluster", "deletionProtection: true",
                                       "rds.DatabaseCluster", "deletion_protection=True"),
    "CF-DDB-001": (
        "dynamodb.Table", "pointInTimeRecoverySpecification: { pointInTimeRecoveryEnabled: true }",
        "dynamodb.Table", "point_in_time_recovery_specification=dynamodb.PointInTimeRecoverySpecification(\n"
                          "        point_in_time_recovery_enabled=True\n    )"),
    "CF-SQS-001": ("sqs.Queue", "encryption: sqs.QueueEncryption.SQS_MANAGED",
                   "sqs.Queue", "encryption=sqs.QueueEncryption.SQS_MANAGED"),
    "CF-EBS-001": ("ec2.Volume", "encrypted: true", "ec2.Volume", "encrypted=True"),
}
CDK_FIX_IDS = frozenset(key.split(":", 1)[0] for key in _CDK_FIRST_SET)


def _cdk_snippet(entry: tuple[str, str, str, str], language: CdkLanguage, name: str) -> str:
    ts_construct, ts_props, py_construct, py_kwargs = entry
    if language == "python":
        return (f"# On the construct that synthesises {name}; keep its other arguments.\n"
                f"{py_construct}(self, \"...\",\n    {py_kwargs},\n)")
    return (f"// On the construct that synthesises {name}; keep its other props.\n"
            f"new {ts_construct}(this, '...', {{\n  {ts_props},\n}});")


def attach_cdk_fixes(findings: list[Finding], language: str) -> list[Finding]:
    """Set suggested_code in the CDK app's language on findings from `cdk synth` output.

    Only the CDK_FIX_IDS first set, and only for TypeScript or Python. The recommendation
    keeps its CDK hint. Mutates and returns."""
    if language not in ("typescript", "python"):
        return findings
    for finding in findings:
        if finding.suggested_code or finding.id not in CDK_FIX_IDS:
            continue
        names = _names(finding)
        entry = _CDK_FIRST_SET.get(f"{finding.id}:{names['type']}") or _CDK_FIRST_SET.get(finding.id)
        if entry is not None:
            finding.suggested_code = _cdk_snippet(entry, language, names["name"])  # type: ignore[arg-type]
    return findings
