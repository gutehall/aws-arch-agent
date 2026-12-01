"""V2 reports a problem once when a template check covers the CDK rule for that control."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from aws_arch_agent.rules.cf_template import (
    CF_COVERS_STATIC,
    CF_PARTLY_COVERS_STATIC,
    drop_static_covered_by_cf,
    run_cf_rules_from_paths,
)
from aws_arch_agent.rules.registry import ALL_RULES
from aws_arch_agent.rules.well_architected import question_of

RULE_BY_ID = {r.id: r for r in ALL_RULES}
RULES_DIR = Path(__file__).parents[1] / "src" / "aws_arch_agent" / "rules"


def _lambda(**extra: Any) -> dict:
    props = {"Role": "arn:aws:iam::111122223333:role/r", "Handler": "index.handler",
             "Runtime": "nodejs22.x", "Code": {"ZipFile": "x"}}
    return {"Type": "AWS::Lambda::Function", "Properties": {**props, **extra}}


def _db(**extra: Any) -> dict:
    return {"Type": "AWS::RDS::DBInstance",
            "Properties": {"Engine": "postgres", "DBInstanceClass": "db.t4g.micro", **extra}}


_TABLE = {"Type": "AWS::DynamoDB::Table", "Properties": {
    "KeySchema": [{"AttributeName": "id", "KeyType": "HASH"}],
    "AttributeDefinitions": [{"AttributeName": "id", "AttributeType": "S"}],
    "BillingMode": "PAY_PER_REQUEST",
}}
_LOG_GROUP = {"Type": "AWS::Logs::LogGroup", "Properties": {}}
_REST_STAGE = {"Type": "AWS::ApiGateway::Stage",
               "Properties": {"RestApiId": {"Ref": "Api"}, "StageName": "prod"}}
_HTTP_STAGE = {"Type": "AWS::ApiGatewayV2::Stage",
               "Properties": {"ApiId": {"Ref": "Api"}, "StageName": "$default"}}


def _open_sg(port: int) -> dict:
    return {"Type": "AWS::EC2::SecurityGroup", "Properties": {
        "GroupDescription": "sg",
        "SecurityGroupIngress": [
            {"IpProtocol": "tcp", "FromPort": port, "ToPort": port, "CidrIp": "0.0.0.0/0"},
        ],
    }}


_PUBLIC_KEY = {"Type": "AWS::KMS::Key", "Properties": {"KeyPolicy": {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "kms:*", "Resource": "*"}],
}}}

def _ref(name: str) -> dict:
    return {"Ref": name}


def _az(i: int) -> dict:
    return {"Fn::Select": [i, {"Fn::GetAZs": ""}]}


# One NAT gateway that private subnets in two AZs route through, as CDK natGateways: 1.
_ONE_NAT_TWO_AZS: dict = {
    "Public": {"Type": "AWS::EC2::Subnet", "Properties": {"VpcId": "vpc-1", "AvailabilityZone": _az(0)}},
    "Nat": {"Type": "AWS::EC2::NatGateway", "Properties": {"SubnetId": _ref("Public")}},
    **{f"Private{i}": {"Type": "AWS::EC2::Subnet",
                       "Properties": {"VpcId": "vpc-1", "AvailabilityZone": _az(i)}} for i in (0, 1)},
    **{f"Table{i}": {"Type": "AWS::EC2::RouteTable", "Properties": {"VpcId": "vpc-1"}} for i in (0, 1)},
    **{f"Assoc{i}": {"Type": "AWS::EC2::SubnetRouteTableAssociation", "Properties": {
        "RouteTableId": _ref(f"Table{i}"), "SubnetId": _ref(f"Private{i}")}} for i in (0, 1)},
    **{f"Route{i}": {"Type": "AWS::EC2::Route", "Properties": {
        "RouteTableId": _ref(f"Table{i}"), "DestinationCidrBlock": "0.0.0.0/0",
        "NatGatewayId": _ref("Nat")}} for i in (0, 1)},
}

_DB_ENGINE = "engine: rds.DatabaseInstanceEngine.postgres({ version: rds.PostgresEngineVersion.VER_16 })"
_FN = (
    'new lambda.Function(this, "Fn", { runtime: lambda.Runtime.NODEJS_22_X, '
    'handler: "index.handler", code: lambda.Code.fromInline("x") });'
)

# (template check, CDK rule, synthesised resource, CDK source that fires the CDK rule)
PAIRS: list[tuple[str, str, dict, str]] = [
    ("CF-ALARM-001", "OPS-010", {"Type": "AWS::SQS::Queue", "Properties": {}}, _FN),
    ("CF-ALARM-002", "OPS-011", {"Type": "AWS::CloudWatch::Alarm", "Properties": {}},
     "new cloudwatch.Alarm(this, 'A', {});"),
    ("CF-ALARM-003", "OPS-027", {
         "Topic": {"Type": "AWS::SNS::Topic", "Properties": {}},
         "Alarm": {"Type": "AWS::CloudWatch::Alarm", "Properties": {"AlarmActions": [{"Ref": "Topic"}]}}},
     "new cloudwatch.Alarm(this, 'A', {}).addAlarmAction(new SnsAction(topic));"),
    ("CF-IAM-009", "SEC-069", {"Type": "AWS::IAM::User", "Properties": {
        "LoginProfile": {"Password": "x"}}},
     "new iam.User(this, 'U', { password: SecretValue.unsafePlainText('x') });"),
    ("CF-IAM-010", "SEC-070", {"Type": "AWS::IAM::AccessKey", "Properties": {"UserName": "u"}},
     "new iam.AccessKey(this, 'K', { user });"),
    ("CF-IAM-011", "SEC-071", {"Type": "AWS::IAM::User", "Properties": {
        "ManagedPolicyArns": ["arn:aws:iam::aws:policy/ReadOnlyAccess"]}},
     "new iam.User(this, 'U', { managedPolicies: [readOnly] });"),
    ("CF-DASH-001", "OPS-021", {f"Queue{i}": {"Type": "AWS::SQS::Queue", "Properties": {}} for i in range(21)}, _FN),
    ("CF-SQS-001", "SEC-013", {"Type": "AWS::SQS::Queue", "Properties": {}},
     "new sqs.Queue(this, 'Q');"),
    ("CF-SQS-002", "REL-008", {"Type": "AWS::SQS::Queue", "Properties": {}},
     "new sqs.Queue(this, 'Q');"),
    ("CF-SG-001", "SEC-003", _open_sg(22),
     "sg.addIngressRule(ec2.Peer.anyIpv4(), ec2.Port.tcp(22));"),
    ("CF-SG-001", "SEC-004", _open_sg(5432),
     "sg.addIngressRule(ec2.Peer.anyIpv4(), ec2.Port.tcp(5432));"),
    ("CF-DDB-001", "REL-004", _TABLE,
     "new dynamodb.Table(this, 'T', { partitionKey: { name: 'id', type: dynamodb.AttributeType.STRING } });"),
    ("CF-DDB-002", "SEC-008", _TABLE,
     "new dynamodb.Table(this, 'T', { partitionKey: { name: 'id', type: dynamodb.AttributeType.STRING } });"),
    ("CF-CW-001", "COST-001", _LOG_GROUP,
     "new logs.LogGroup(this, 'LG', { retention: logs.RetentionDays.INFINITE });"),
    ("CF-CW-002", "SEC-062", _LOG_GROUP, "new logs.LogGroup(this, 'LG');"),
    ("CF-APIGW-001", "OPS-005", _REST_STAGE, "new apigateway.RestApi(this, 'Api');"),
    ("CF-APIGW-V2-001", "OPS-005", _HTTP_STAGE, "new HttpApi(this, 'Api');"),
    ("CF-APIGW-002", "OPS-003", _REST_STAGE, "new apigateway.RestApi(this, 'Api');"),
    ("CF-APIGW-V2-002", "OPS-003", _HTTP_STAGE, "new apigateway.HttpApi(this, 'Api');"),
    ("CF-LAM-002", "OPS-003", _lambda(DeadLetterConfig={"TargetArn": "arn:aws:sqs:::dlq"}), _FN),
    ("CF-LAM-001", "REL-003", _lambda(TracingConfig={"Mode": "Active"}), _FN),
    ("CF-RDS-002", "REL-002", _db(BackupRetentionPeriod=0),
     f'new rds.DatabaseInstance(this, "DB", {{ {_DB_ENGINE} }});'),
    ("CF-RDS-004", "SEC-064", _db(PubliclyAccessible=True),
     f"new rds.DatabaseInstance(this, 'DB', {{ publiclyAccessible: true, {_DB_ENGINE} }});"),
    ("CF-RDS-005", "REL-030", _db(),
     f"new rds.DatabaseInstance(this, 'DB', {{ {_DB_ENGINE}, vpc }});"),
    ("CF-S3-003", "REL-031", {"Type": "AWS::S3::Bucket", "Properties": {}},
     'new s3.Bucket(this, "B");'),
    ("CF-KMS-001", "SEC-007", _PUBLIC_KEY,
     "const key = new kms.Key(this, 'Key');\n"
     "key.addToResourcePolicy(new iam.PolicyStatement({ Principal: '*', Action: 'kms:*' }));"),
    ("CF-ALB-001", "OPS-006",
     {"Type": "AWS::ElasticLoadBalancingV2::LoadBalancer", "Properties": {"Type": "network"}},
     "new elbv2.NetworkLoadBalancer(this, 'Nlb', { vpc });"),
    ("CF-SG-002", "SEC-003", {"Type": "AWS::EC2::SecurityGroup", "Properties": {
        "GroupDescription": "sg",
        "SecurityGroupIngress": [{"IpProtocol": "-1", "CidrIp": "0.0.0.0/0"}],
        "SecurityGroupEgress": [{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
                                 "CidrIp": "10.0.0.0/16"}],
    }}, "sg.addIngressRule(ec2.Peer.anyIpv4(), ec2.Port.tcp(22));"),
    ("CF-SG-003", "SEC-054", {"Type": "AWS::EC2::SecurityGroup", "Properties": {
        "GroupDescription": "sg",
        "SecurityGroupEgress": [{"IpProtocol": "-1", "CidrIp": "0.0.0.0/0"}],
    }}, "new ec2.SecurityGroup(this, 'Sg', { vpc, allowAllOutbound: true });"),
    ("CF-NAT-001", "REL-012", _ONE_NAT_TWO_AZS, "new ec2.Vpc(this, 'Vpc', { natGateways: 1 });"),
    ("CF-LAM-009", "REL-033", {
        "CallerRole": {"Type": "AWS::IAM::Role", "Properties": {"AssumeRolePolicyDocument": {}}},
        "Caller": _lambda(Role={"Fn::GetAtt": ["CallerRole", "Arn"]}),
        "Worker": _lambda(),
        "Invoke": {"Type": "AWS::IAM::Policy", "Properties": {
            "PolicyName": "invoke", "Roles": [{"Ref": "CallerRole"}],
            "PolicyDocument": {"Statement": [{"Effect": "Allow", "Action": "lambda:InvokeFunction",
                                              "Resource": {"Fn::GetAtt": ["Worker", "Arn"]}}]}}},
    }, "const worker = new lambda.Function(this, 'Worker', {});\n"
       "const caller = new lambda.Function(this, 'Caller', {});\nworker.grantInvoke(caller);"),
    ("CF-VPC-004", "REL-032", {
        "Vpc": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": "10.0.0.0/16"}},
        "Subnet": {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Vpc"}, "CidrBlock": "10.0.0.0/24",
            "AvailabilityZone": {"Fn::Select": [0, {"Fn::GetAZs": ""}]}}},
    }, "new ec2.Vpc(this, 'Vpc', { maxAzs: 1 });"),
    ("CF-TGW-002", "OPS-016", {"Type": "AWS::EC2::TransitGateway", "Properties": {}},
     "new ec2.CfnTransitGateway(this, 'Tgw', {});"),
    ("CF-ALB-002", "SEC-011", {"Type": "AWS::ElasticLoadBalancingV2::Listener", "Properties": {
        "Protocol": "HTTP", "Port": 80,
        "DefaultActions": [{"Type": "forward", "TargetGroupArn": "arn"}]}},
     "new elbv2.ApplicationLoadBalancer(this, 'Alb', { vpc });"),
    ("CF-ALB-003", "SEC-012", {"Type": "AWS::ElasticLoadBalancingV2::Listener", "Properties": {
        "Protocol": "HTTPS", "Port": 443,
        "DefaultActions": [{"Type": "forward", "TargetGroupArn": "arn"}]}},
     "new elbv2.ApplicationLoadBalancer(this, 'Alb', { vpc });"),
    ("CF-ALB-007", "REL-007", {"Type": "AWS::ElasticLoadBalancingV2::TargetGroup", "Properties": {
        "Protocol": "HTTP", "Port": 80}},
     "new elbv2.ApplicationTargetGroup(this, 'Tg', { vpc, port: 80 });"),
    ("CF-RDS-006", "SEC-021", _db(Engine="mysql", DBParameterGroupName="default.mysql8.0"),
     f'new rds.DatabaseInstance(this, "DB", {{ {_DB_ENGINE} }});'),
    ("CF-RDS-007", "OPS-009", _db(Engine="mysql"),
     f'new rds.DatabaseInstance(this, "DB", {{ {_DB_ENGINE} }});'),
    ("CF-RDS-014", "COST-010", _db(Engine="postgres", DBInstanceClass="db.m5.large"),
     f'new rds.DatabaseInstance(this, "DB", {{ {_DB_ENGINE} }});'),
    ("CF-LAM-004", "SEC-057", {"Type": "AWS::Lambda::Url", "Properties": {
        "TargetFunctionArn": "arn", "AuthType": "NONE"}}, "fn.addFunctionUrl();"),
    ("CF-LAM-005", "SEC-017", _lambda(Environment={"Variables": {"DB_PASSWORD": "literal-value"}}),
     "new lambda.Function(this, 'Fn', { environment: { PASSWORD: 'secret123456789' } });"),
    ("CF-LAM-005", "BP-002", _lambda(Environment={"Variables": {"DB_PASSWORD": "literal-value"}}),
     "new lambda.Function(this, 'Fn', { environment: { PASSWORD: 'secret123456789' } });"),
    ("CF-LAM-006", "REL-027", _lambda(), _FN),
    ("CF-LAM-007", "REL-009", {
        "Fn": _lambda(),
        "Map": {"Type": "AWS::Lambda::EventSourceMapping", "Properties": {
            "FunctionName": {"Ref": "Fn"}, "EventSourceArn": "arn:aws:sqs:eu-west-1:1:q"}},
    }, _FN),
    ("CF-APIGW-003", "SEC-009", {"Type": "AWS::ApiGateway::Method", "Properties": {
        "HttpMethod": "GET", "AuthorizationType": "NONE", "RestApiId": "a", "ResourceId": "r"}},
     "new apigateway.RestApi(this, 'Api');"),
    ("CF-APIGW-V2-003", "SEC-009", {"Type": "AWS::ApiGatewayV2::Route", "Properties": {
        "ApiId": "a", "RouteKey": "GET /items"}}, "new apigateway.RestApi(this, 'Api');"),
    ("CF-APIGW-004", "SEC-010", {"Type": "AWS::ApiGateway::RestApi", "Properties": {"Name": "a"}},
     "new apigateway.RestApi(this, 'Api');"),
    ("CF-APIGW-005", "REL-006", {"Type": "AWS::ApiGateway::Stage", "Properties": {
        "RestApiId": "a", "StageName": "prod"}}, "new apigateway.RestApi(this, 'Api');"),
    ("CF-APIGW-V2-004", "REL-006", {"Type": "AWS::ApiGatewayV2::Stage", "Properties": {
        "ApiId": "a", "StageName": "$default"}}, "new apigateway.RestApi(this, 'Api');"),
    ("CF-APIGW-006", "REL-028", {"Type": "AWS::ApiGateway::Method", "Properties": {
        "HttpMethod": "POST", "AuthorizationType": "AWS_IAM", "RestApiId": "a", "ResourceId": "r"}},
     "new apigateway.RestApi(this, 'Api');"),
    ("CF-APIGW-008", "PERF-004", {
        "Api": {"Type": "AWS::ApiGateway::RestApi", "Properties": {"Name": "a"}},
        "Get": {"Type": "AWS::ApiGateway::Method", "Properties": {
            "HttpMethod": "GET", "RestApiId": {"Ref": "Api"}, "ResourceId": "r"}},
        "Stage": {"Type": "AWS::ApiGateway::Stage", "Properties": {"RestApiId": {"Ref": "Api"}}},
    }, "new apigateway.RestApi(this, 'Api');"),
    ("CF-OS-003", "SEC-041", {"Type": "AWS::OpenSearchService::Domain", "Properties": {}},
     "new opensearch.Domain(this, 'D');"),
    ("CF-OS-004", "SEC-040", {"Type": "AWS::OpenSearchService::Domain", "Properties": {}},
     "new opensearch.Domain(this, 'D');"),
    ("CF-MSK-002", "SEC-045", {"Type": "AWS::MSK::Cluster", "Properties": {}},
     "new msk.Cluster(this, 'C');"),
    ("CF-KIN-002", "REL-019", {
        "Stream": {"Type": "AWS::Kinesis::Stream", "Properties": {}},
        "Map": {"Type": "AWS::Lambda::EventSourceMapping", "Properties": {
            "FunctionName": "f", "EventSourceArn": {"Fn::GetAtt": ["Stream", "Arn"]}}},
    }, "new kinesis.Stream(this, 'S');"),
    ("CF-KMS-002", "SEC-023", {"Type": "AWS::KMS::Key", "Properties": {}},
     "new kms.Key(this, 'K');"),
    ("CF-SSM-001", "SEC-033", {"Type": "AWS::SSM::Parameter", "Properties": {
        "Name": "/app/db/password", "Type": "String", "Value": "x"}},
     "new ssm.StringParameter(this, 'P', { parameterName: '/app/db/password', stringValue: 'x' });"),
    ("CF-CB-003", "SEC-053", {"Type": "AWS::CodeBuild::Project", "Properties": {
        "Environment": {"PrivilegedMode": True}}},
     "new codebuild.Project(this, 'B', { environment: { privileged: true } });"),
    ("CF-CB-004", "OPS-020", {"Type": "AWS::CodeBuild::Project", "Properties": {
        "LogsConfig": {"CloudWatchLogs": {"Status": "DISABLED"}}}},
     "new codebuild.Project(this, 'B');"),
    ("CF-CP-001", "SEC-052", {"Type": "AWS::CodePipeline::Pipeline", "Properties": {
        "ArtifactStore": {"Type": "S3", "Location": "b"}}},
     "new codepipeline.Pipeline(this, 'P');"),
    ("CF-CP-002", "REL-021", {"Type": "AWS::CodePipeline::Pipeline", "Properties": {
        "Name": "prod-release", "Stages": [{"Name": "Deploy", "Actions": [
            {"Name": "d", "ActionTypeId": {"Category": "Deploy"}}]}]}},
     "new codepipeline.Pipeline(this, 'P', { pipelineName: 'prod-release' });"),
    ("CF-CP-003", "OPS-017", {"Type": "AWS::CodePipeline::Pipeline", "Properties": {}},
     "new codepipeline.Pipeline(this, 'P');"),
    ("CF-DDB-005", "REL-005", {"Type": "AWS::DynamoDB::Table", "Properties": {}},
     "new dynamodb.Table(this, 'T');"),
    ("CF-EC-003", "REL-016", {"Type": "AWS::ElastiCache::ReplicationGroup", "Properties": {}},
     "new elasticache.CfnReplicationGroup(this, 'R');"),
    ("CF-EFS-002", "REL-017", {"Type": "AWS::EFS::FileSystem", "Properties": {}},
     "new efs.FileSystem(this, 'F');"),
    ("CF-EFS-003", "REL-018", {"Type": "AWS::EFS::FileSystem", "Properties": {}},
     "new efs.FileSystem(this, 'F');"),
    ("CF-BAK-001", "SEC-063", {"Type": "AWS::Backup::BackupVault", "Properties": {}},
     "new backup.BackupVault(this, 'V');"),
    ("CF-BAK-002", "REL-014", {"Type": "AWS::Backup::BackupPlan", "Properties": {"BackupPlan": {
        "BackupPlanName": "p", "BackupPlanRule": [{"RuleName": "daily"}]}}},
     "new backup.BackupPlan(this, 'P');"),
    ("CF-BAK-005", "REL-013", {"Type": "AWS::DynamoDB::Table", "Properties": {}},
     "new DynamoDB.Table(this, 'T');"),
    ("CF-ECS-010", "OPS-008", {"Type": "AWS::ECS::Cluster", "Properties": {}},
     "new ecs.Cluster(this, 'C');"),
    ("CF-ECS-011", "PERF-007", {"Type": "AWS::ECS::TaskDefinition", "Properties": {
        "RequiresCompatibilities": ["FARGATE"], "Cpu": "256", "Memory": "600"}},
     "new ecs.FargateTaskDefinition(this, 'Td');"),
    ("CF-ATH-001", "SEC-042", {"Type": "AWS::Athena::WorkGroup", "Properties": {"Name": "wg"}},
     "new athena.CfnWorkGroup(this, 'W', { name: 'wg' });"),
    ("CF-GLUE-001", "SEC-043", {"Type": "AWS::Glue::Job", "Properties": {"Command": {"Name": "glueetl"}}},
     "new glue.CfnJob(this, 'J', { command: { name: 'glueetl' }, role: role.roleArn });"),
    ("CF-GLUE-002", "OPS-015", {"Type": "AWS::Glue::Job", "Properties": {"Command": {"Name": "glueetl"}}},
     "new glue.CfnJob(this, 'J', { command: { name: 'glueetl' }, role: role.roleArn });"),
    ("CF-COST-002", "COST-006",
     {"Type": "AWS::EC2::NatGateway", "Properties": {"SubnetId": {"Ref": "Public"}}},
     "new ec2.Vpc(this, 'Vpc', { natGateways: 1 });"),
    ("CF-S3-010", "REL-026",
     {"Type": "AWS::S3::Bucket", "Properties": {"Tags": [{"Key": "Tier", "Value": "critical"}]}},
     'new s3.Bucket(this, "B");'),
    ("CF-S3-011", "OPS-025",
     {"Type": "AWS::S3::Bucket", "Properties": {"ReplicationConfiguration": {"Role": "r", "Rules": [
         {"Status": "Enabled", "Destination": {"Bucket": "arn:aws:s3:::dest"}}]}}},
     "new s3.Bucket(this, 'B', { replicationRule: {} });"),
    ("CF-SAGE-002", "SEC-046", {"Type": "AWS::SageMaker::NotebookInstance", "Properties": {}},
     "new sagemaker.CfnNotebookInstance(this, 'N', {});"),
    ("CF-SAGE-004", "SEC-047", {"Type": "AWS::SageMaker::NotebookInstance", "Properties": {}},
     "new sagemaker.CfnNotebookInstance(this, 'N', {});"),
    ("CF-FSX-001", "SEC-050", {"Type": "AWS::FSx::FileSystem", "Properties": {"FileSystemType": "WINDOWS"}},
     "new fsx.LustreFileSystem(this, 'F', {});"),
    ("CF-R53-002", "SEC-032", {"Type": "AWS::Route53::HostedZone", "Properties": {"Name": "example.com"}},
     "new route53.PublicHostedZone(this, 'Z', { zoneName: 'example.com' });"),
    ("CF-R53-003", "SEC-031", {"Type": "AWS::Route53::RecordSet", "Properties": {
        "Name": "a.example.com", "Type": "A", "Weight": 10, "SetIdentifier": "a"}},
     "new route53.RecordSet(this, 'R', { zone, recordName: 'a' });"),
    ("CF-ACM-001", "REL-022", {"Type": "AWS::CertificateManager::Certificate", "Properties": {
        "DomainName": "example.com"}},
     "new acm.Certificate(this, 'C', { domainName: 'example.com' });"),
    ("CF-GA-001", "REL-020", {"Type": "AWS::GlobalAccelerator::EndpointGroup", "Properties": {
        "EndpointConfigurations": [{"EndpointId": "i-0123456789abcdef0"}]}},
     "new globalaccelerator.Accelerator(this, 'A');"),
    ("CF-APPSYNC-001", "SEC-048", {"Type": "AWS::AppSync::GraphQLApi", "Properties": {"AuthenticationType": "AWS_IAM"}},
     "new appsync.GraphqlApi(this, 'A', { name: 'api', schema: schema });"),
    ("CF-APPSYNC-003", "SEC-049", {"Type": "AWS::AppSync::GraphQLApi", "Properties": {"AuthenticationType": "AWS_IAM"}},
     "new appsync.GraphqlApi(this, 'A', { name: 'api', schema: schema });"),
    ("CF-APPSYNC-004", "PERF-013", {"Type": "AWS::AppSync::GraphQLApi", "Properties": {"AuthenticationType": "AWS_IAM"}},
     "new appsync.GraphqlApi(this, 'A', { name: 'api', schema: schema });"),
    ("CF-TRANSFER-002", "SEC-051", {"Type": "AWS::Transfer::Server", "Properties": {}},
     "new transfer.CfnServer(this, 'T', { identityProviderType: 'SERVICE_MANAGED' });"),
    ("CF-APPRUNNER-001", "OPS-018", {"Type": "AWS::AppRunner::Service", "Properties": {}},
     "new apprunner.Service(this, 'S', { source: apprunner.Source.fromEcr({ repository }) });"),
    ("CF-CF-005", "OPS-007", {"Type": "AWS::CloudFront::Distribution", "Properties": {"DistributionConfig": {
         "Origins": [{"Id": "a", "DomainName": "a.example.com", "CustomOriginConfig": {"OriginProtocolPolicy": "https-only"}}],
         "DefaultCacheBehavior": {"TargetOriginId": "a", "ViewerProtocolPolicy": "https-only"}}}}, "new cloudfront.Distribution(this, 'D', {});"),
    ("CF-CF-006", "COST-011", {"Type": "AWS::CloudFront::Distribution", "Properties": {"DistributionConfig": {
         "Origins": [{"Id": "a", "DomainName": "a.example.com", "CustomOriginConfig": {"OriginProtocolPolicy": "https-only"}}],
         "DefaultCacheBehavior": {"TargetOriginId": "a", "ViewerProtocolPolicy": "https-only"}}}}, "new cloudfront.Distribution(this, 'D', {});"),
    ("CF-CF-007", "SUST-006", {"Type": "AWS::CloudFront::Distribution", "Properties": {"DistributionConfig": {
         "Origins": [{"Id": "a", "DomainName": "a.example.com", "CustomOriginConfig": {"OriginProtocolPolicy": "https-only"}}],
         "DefaultCacheBehavior": {"TargetOriginId": "a", "ViewerProtocolPolicy": "https-only"}}}}, "new cloudfront.Distribution(this, 'D', {});"),
    ("CF-CF-013", "PERF-006", {"Type": "AWS::CloudFront::Distribution", "Properties": {"DistributionConfig": {
         "Origins": [{"Id": "a", "DomainName": "a.example.com", "CustomOriginConfig": {"OriginProtocolPolicy": "https-only"}}],
         "DefaultCacheBehavior": {"TargetOriginId": "a", "ViewerProtocolPolicy": "https-only"}, "CacheBehaviors": [{"PathPattern": "*.js", "TargetOriginId": "a", "ViewerProtocolPolicy": "https-only", "CachePolicyId": "4135ea2d-6df8-44a3-9df3-4b5a84be39ad"}]}}}, "new cloudfront.Distribution(this, 'D', {});"),
    # Once partial: the case each template check used to skip.
    ("CF-NACL-001", "SEC-055", {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": "10.0.0.0/16"}},
     "new ec2.Vpc(this, 'V');"),
    ("CF-RDS-003", "REL-001", {
        "Cluster": {"Type": "AWS::RDS::DBCluster", "Properties": {"Engine": "aurora-postgresql"}},
        "Writer": {"Type": "AWS::RDS::DBInstance", "Properties": {
            "Engine": "aurora-postgresql", "DBClusterIdentifier": {"Ref": "Cluster"},
            "DBInstanceClass": "db.r7g.large"}}},
     "new rds.DatabaseCluster(this, 'C', { engine, writer: rds.ClusterInstance.provisioned('w') });"),
    ("CF-ECS-013", "COST-002", {"Type": "AWS::ECS::Service", "Properties": {"DesiredCount": 2}},
     "new ecs.FargateService(this, 'S', { cluster, taskDefinition });"),
    ("CF-PERF-006", "PERF-001", {"Type": "AWS::ECS::TaskDefinition", "Properties": {
        "RequiresCompatibilities": ["FARGATE"], "Cpu": "256", "Memory": "512"}},
     "new ecs.FargateService(this, 'S', { cluster, taskDefinition });"),
    ("CF-PERF-005", "PERF-001", {"Type": "AWS::EC2::Instance", "Properties": {"InstanceType": "m7i.large"}},
     "new ec2.Instance(this, 'I', { vpc, instanceType, machineImage });"),
    ("CF-PERF-001", "PERF-001", _lambda(), "new lambda.Function(this, 'F', { runtime, handler, code });"),
    ("CF-PERF-002", "PERF-002", {"Type": "AWS::ElasticLoadBalancingV2::LoadBalancer", "Properties": {
        "Type": "application"}},
     "new elbv2.ApplicationLoadBalancer(this, 'L', { vpc });"),
    ("CF-PERF-003", "PERF-008", _db(DBInstanceClass="db.r5.xlarge"),
     "new rds.DatabaseInstance(this, 'Db', { instanceType: 'db.r5.xlarge' });"),
    ("CF-SUST-001", "SUST-001", {"Type": "AWS::AutoScaling::AutoScalingGroup", "Properties": {
        "MinSize": "1", "MaxSize": "3"}},
     "new autoscaling.AutoScalingGroup(this, 'G', { vpc, instanceType, machineImage });"),
    ("CF-SUST-002", "SUST-001", {"Type": "AWS::ECS::Service", "Properties": {"LaunchType": "FARGATE"}},
     "new ecs.FargateService(this, 'S', { cluster, taskDefinition });"),
    # Once advice: the property the CDK rule guessed at from a keyword.
    ("CF-LAM-010", "PERF-015", _lambda(Runtime="java21"),
     "new lambda.Function(this, 'F', { runtime: lambda.Runtime.JAVA_21, handler, code });"),
    ("CF-LAM-011", "REL-010", {
        "Db": _db(),
        "Fn": _lambda(Environment={"Variables": {"DB_HOST": {"Fn::GetAtt": ["Db", "Endpoint.Address"]}}})},
     "new rds.DatabaseInstance(this, 'Db', { engine });\nnew lambda.Function(this, 'F', { runtime, handler, code });"),
]


def _scan(tmp_path: Path, rule_id: str, resource: dict, source: str) -> list:
    (tmp_path / "package.json").write_text("{}", encoding="utf-8")
    lib = tmp_path / "lib"
    lib.mkdir()
    (lib / "stack.ts").write_text(source + "\n", encoding="utf-8")
    template = tmp_path / "cdk.out" / "Stack.template.json"
    template.parent.mkdir()
    resources = resource if "Type" not in resource else {"Res": resource}  # or several
    template.write_text(json.dumps({"Resources": resources}), encoding="utf-8")
    static = RULE_BY_ID[rule_id].run(tmp_path, "typescript")
    cf = run_cf_rules_from_paths([template], repo_path=tmp_path)
    return static + cf


@pytest.mark.parametrize(
    ("cf_id", "rule_id", "resource", "source"),
    PAIRS,
    ids=[f"{cf_id}-{rule_id}" for cf_id, rule_id, _r, _s in PAIRS],
)
def test_v2_reports_only_the_template_finding(
    tmp_path: Path, cf_id: str, rule_id: str, resource: dict, source: str
) -> None:
    findings = _scan(tmp_path, rule_id, resource, source)
    ids = {f.id for f in findings}
    assert {cf_id, rule_id} <= ids, f"fixture does not fire both checks: {sorted(ids)}"
    kept = {f.id for f in drop_static_covered_by_cf(findings)}
    assert cf_id in kept
    if question_of(cf_id) == question_of(rule_id):
        assert rule_id not in kept
    else:
        # Different questions: the CDK finding stays, so its own question shows it.
        assert rule_id in kept


# Pairs whose template check answers another question than the CDK rule it covers.
CROSS_QUESTION_PAIRS = {
    ("CF-EC-002", "SEC-025"), ("CF-OS-002", "SEC-039"), ("CF-MSK-001", "SEC-044"),
    ("CF-KMS-001", "SEC-007"), ("CF-S3-007", "COST-007"),
}


def test_the_five_cross_question_pairs_keep_both_findings() -> None:
    from aws_arch_agent.models import Finding

    found = {(c, s) for c, ss in CF_COVERS_STATIC.items() for s in ss if question_of(c) != question_of(s)}
    assert found == CROSS_QUESTION_PAIRS
    for cf_id, rule_id in CROSS_QUESTION_PAIRS:
        findings = [Finding(id=cf_id, title="t", recommendation="r"),
                    Finding(id=rule_id, title="t", recommendation="r")]
        assert {f.id for f in drop_static_covered_by_cf(findings)} == {cf_id, rule_id}


def test_the_tag_policy_keeps_a_guess_on_another_question_when_it_reports(monkeypatch) -> None:
    from aws_arch_agent.models import Finding
    from aws_arch_agent.rules import tag_policy

    monkeypatch.setattr(tag_policy, "policy_checked", lambda: True)
    guesses = [Finding(id=r, title="t", recommendation="r") for r in tag_policy.REPLACED_STATIC_RULES]
    # The policy passed: the guesses go.
    assert not {f.id for f in drop_static_covered_by_cf(list(guesses))} & set(tag_policy.REPLACED_STATIC_RULES)
    # The policy reported on COST 3: COST-015 (COST 3) goes, BP-001 (OPS 2) stays.
    kept = {f.id for f in drop_static_covered_by_cf([Finding(id="CF-TAG-001", title="t", recommendation="r"), *guesses])}
    assert "BP-001" in kept and "COST-015" not in kept


def test_v2_on_the_minimal_cdk_fixture_reports_each_problem_once() -> None:
    """CDK rules and template checks on one real CDK app, as V2 merges them."""
    repo = Path(__file__).parent / "fixtures" / "minimal-cdk"
    template = repo / "cdk.out" / "MinimalStack.template.json"
    static = [f for rule in RULE_BY_ID.values() for f in rule.run(repo, "typescript")]
    kept = drop_static_covered_by_cf(static + run_cf_rules_from_paths([template], repo_path=repo))
    reported = {f.id for f in kept}
    for cf_id in reported:
        same = {s for s in CF_COVERS_STATIC.get(cf_id, ()) if question_of(s) == question_of(cf_id)}
        assert not same & reported, f"{cf_id} and its CDK rule both report"
    keys = [(f.id, f.file, f.line, f.evidence) for f in kept]
    assert len(keys) == len(set(keys)), "one finding reported twice"


def test_every_pair_is_in_the_map() -> None:
    for cf_id, rule_id, _resource, _source in PAIRS:
        assert rule_id in CF_COVERS_STATIC[cf_id]


def test_partial_pairs_keep_the_cdk_finding() -> None:
    from aws_arch_agent.models import Finding

    for cf_id, (rule_ids, _why) in CF_PARTLY_COVERS_STATIC.items():
        assert cf_id not in CF_COVERS_STATIC
        findings = [Finding(id=cf_id, title="t", recommendation="r")]
        findings += [Finding(id=r, title="t", recommendation="r") for r in rule_ids]
        kept = {f.id for f in drop_static_covered_by_cf(findings)}
        assert set(rule_ids) <= kept


# Template checks known to name the same control as a CDK rule. Each must be tied in
# CF_COVERS_STATIC or explained in CF_PARTLY_COVERS_STATIC.
KNOWN_SAME_CONTROL: list[tuple[str, str]] = [
    *[(cf_id, rule_id) for cf_id, rule_id, _r, _s in PAIRS],
    ("CF-RDS-003", "REL-001"),
    ("CF-PERF-001", "PERF-001"),
    ("CF-CT-001", "OPS-001"),
    ("CF-CT-002", "OPS-001"),
    ("CF-CT-003", "OPS-001"),
    ("CF-TAG-001", "BP-001"),
    ("CF-NACL-001", "SEC-055"),
    ("CF-ECS-013", "COST-002"),
]

# Title words that do not name a control.
_FILLER = frozenset({
    "a", "an", "the", "is", "be", "may", "not", "no", "has", "miss", "missing", "enabled",
    "set", "configured", "explicitly", "with", "or", "to", "of", "on", "for", "template",
    "level",
})


def _title_words(title: str) -> frozenset[str]:
    return frozenset(w for w in re.findall(r"[a-z0-9]+", title.lower()) if w not in _FILLER)


def _template_check_titles() -> dict[str, str]:
    """First literal title per template check id, read from the rule sources."""
    pattern = re.compile(r'id="(CF-[A-Z0-9-]+)",\s*title=\(?\s*"([^"]+)"')
    titles: dict[str, str] = {}
    for path in sorted(RULES_DIR.glob("*.py")):
        for cf_id, title in pattern.findall(path.read_text(encoding="utf-8")):
            titles.setdefault(cf_id, title)
    return titles


def _accounted_for(cf_id: str, rule_id: str) -> bool:
    if rule_id in CF_COVERS_STATIC.get(cf_id, ()):
        return True
    return rule_id in CF_PARTLY_COVERS_STATIC.get(cf_id, ((), ""))[0]


def test_known_same_control_pairs_are_accounted_for() -> None:
    missing = [p for p in KNOWN_SAME_CONTROL if not _accounted_for(*p)]
    assert not missing, f"tie in CF_COVERS_STATIC or explain in CF_PARTLY_COVERS_STATIC: {missing}"


def test_template_check_with_a_cdk_rule_title_is_accounted_for() -> None:
    titles = _template_check_titles()
    assert len(titles) > 40  # the title pattern still reads the sources
    missing = [
        (cf_id, rule.id, title, rule.title)
        for cf_id, title in titles.items()
        for rule in ALL_RULES
        if _title_words(title) == _title_words(rule.title) and not _accounted_for(cf_id, rule.id)
    ]
    assert not missing, f"same control, not in either map: {missing}"


def test_glue_bookmark_disable_keeps_ops_019_for_jobs_with_the_option_unset(tmp_path: Path) -> None:
    disabled = {"Type": "AWS::Glue::Job", "Properties": {
        "Command": {"Name": "glueetl"}, "DefaultArguments": {"--job-bookmark-option": "job-bookmark-disable"}}}
    source = "new glue.CfnJob(this, 'J', { command: { name: 'glueetl' }, role: role.roleArn });"
    findings = _scan(tmp_path, "OPS-019", disabled, source)
    kept = {f.id for f in drop_static_covered_by_cf(findings)}
    assert {"CF-GLUE-003", "OPS-019"} <= kept


def test_rel_003_is_silent_when_any_function_has_an_on_failure_destination(tmp_path: Path) -> None:
    (tmp_path / "lib").mkdir()
    (tmp_path / "lib" / "s.ts").write_text(
        "new lambda.Function(this, 'F', { onFailure: new SqsDestination(q) });\n", encoding="utf-8")
    assert RULE_BY_ID["REL-003"].run(tmp_path, "typescript") == []


def test_perf_006_is_silent_when_the_source_sets_caching_disabled(tmp_path: Path) -> None:
    (tmp_path / "lib").mkdir()
    (tmp_path / "lib" / "s.ts").write_text(
        "new cloudfront.Distribution(this, 'D', { defaultBehavior: { origin, "
        "cachePolicy: cloudfront.CachePolicy.CACHING_DISABLED } });\n", encoding="utf-8")
    assert RULE_BY_ID["PERF-006"].run(tmp_path, "typescript") == []
