from __future__ import annotations
import re
from pathlib import Path
from typing import List
from aws_arch_agent.models import Finding
from aws_arch_agent.rules.base import Rule, cdk_bool_prop, code_glob
from aws_arch_agent.rules.cdk_patterns import construct, pick, prop
from aws_arch_agent.rules.scope import findings_for_unmatched
from aws_arch_agent.tools.files import read_text_safe
from aws_arch_agent.tools.rg import rg


# Java builder, C# initializer and Go struct forms of "natGateways: 1" or "maxAzs: 1".
_SINGLE_NAT = {
    "java": r"\.(?:natGateways|maxAzs)\s*\(\s*1\s*\)",
    "csharp": r"\b(?:NatGateways|MaxAzs)\s*=\s*1\b",
    "go": r"\b(?:NatGateways|MaxAzs)\s*:\s*jsii\.Number\(\s*1\s*\)",
}


class RdsMultiAzMissing(Rule):
    id = "REL-001"
    title = "RDS may miss Multi-AZ"
    category = "Reliability"
    severity = "Medium"
    themes = ("resilience",)
    recommendation = "Consider Multi-AZ for higher availability (especially in production)."

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        rds_pat = pick(language, r'new\s+rds\.(DatabaseInstance|DatabaseCluster)\(', r'rds\.(DatabaseInstance|DatabaseCluster)\(', lambda lang: construct(lang, "DatabaseInstance", "DatabaseCluster"))
        rds = rg(repo_path, rds_pat, glob=code_glob(language))
        maz = rg(repo_path, cdk_bool_prop("multiAz"), glob=code_glob(language))
        return findings_for_unmatched(
            self,
            rds,
            maz,
            self.recommendation,
        )


class BackupRetentionMissing(Rule):
    id = "REL-002"
    title = "RDS may miss backup retention"
    category = "Reliability"
    severity = "Medium"
    themes = ("resilience", "data-protection",)
    recommendation = "Set backupRetention per RPO/RTO (e.g. 7–35 days)."

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        rds_pat = pick(language, r'new\s+rds\.(DatabaseInstance|DatabaseCluster)\(', r'rds\.(DatabaseInstance|DatabaseCluster)\(', lambda lang: construct(lang, "DatabaseInstance", "DatabaseCluster"))
        rds = rg(repo_path, rds_pat, glob=code_glob(language))
        br = rg(repo_path, pick(language, r'backup_retention|backupRetention\s*:', r'backup_retention|backupRetention\s*:', lambda lang: prop(lang, "backupRetention")), glob=code_glob(language))
        out: List[Finding] = []
        if rds and not br:
            f, ln, txt = rds[0]
            out.append(Finding(
                id=self.id,
                title=self.title,
                severity="Medium",
                category=self.category,
                file=f,
                line=ln,
                evidence=txt,
                recommendation=self.recommendation,
            ))
        return out


class LambdaDlqMissing(Rule):
    id = "REL-003"
    title = "Lambda may miss DLQ / on-failure destination"
    category = "Reliability"
    severity = "Low"
    themes = ("resilience",)
    recommendation = "Consider DLQ or onFailure destinations for better error handling."

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        # Updated to catch NodejsFunction, PythonFunction, DockerImageFunction, etc.
        lambda_pat = pick(language, r'new\s+(lambda\.Function|NodejsFunction|PythonFunction|DockerImageFunction)\(', r'(lambda_.Function|aws_lambda_python_alpha.PythonFunction|aws_lambda.Function)\(', lambda lang: construct(lang, "Function", "NodejsFunction", "PythonFunction", "DockerImageFunction"))
        lambdas = rg(repo_path, lambda_pat, glob=code_glob(language))
        dlq = rg(repo_path, pick(language, r'dead_letter_queue|deadLetterQueue|on_failure|onFailure', r'dead_letter_queue|deadLetterQueue|on_failure|onFailure', lambda lang: "|".join(prop(lang, p) for p in ("deadLetterQueue", "deadLetterQueueEnabled", "onFailure"))), glob=code_glob(language))
        out: List[Finding] = []
        if lambdas and not dlq:
            f, ln, txt = lambdas[0]
            out.append(Finding(
                id=self.id,
                title=self.title,
                severity="Low",
                category=self.category,
                file=f,
                line=ln,
                evidence=txt,
                recommendation=self.recommendation,
            ))
        return out


class DynamoDbPitrMissing(Rule):
    id = "REL-004"
    title = "DynamoDB may miss point-in-time recovery"
    category = "Reliability"
    severity = "Medium"
    themes = ("resilience", "data-protection",)
    recommendation = (
        "Enable point-in-time recovery (PITR) for DynamoDB tables to protect against accidental "
        "deletes/updates. In CDK: pointInTimeRecovery: true"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        ddb_pat = pick(language, r'new\s+(dynamodb\.Table|Table)\(', r'(dynamodb.Table|aws_dynamodb.Table)\(', lambda lang: construct(lang, "Table"))
        tables = rg(repo_path, ddb_pat, glob=code_glob(language))
        pitr = rg(repo_path, cdk_bool_prop("pointInTimeRecovery"), glob=code_glob(language))
        out: List[Finding] = []
        if tables and not pitr:
            f, ln, txt = tables[0]
            out.append(Finding(
                id=self.id,
                title=self.title,
                severity="Medium",
                category=self.category,
                file=f,
                line=ln,
                evidence=txt,
                recommendation=self.recommendation,
            ))
        return out


class DynamoDbBackupMissing(Rule):
    id = "REL-005"
    title = "DynamoDB may miss automated backups"
    category = "Reliability"
    severity = "Low"
    themes = ("resilience", "data-protection",)
    recommendation = (
        "Consider AWS Backup or point-in-time recovery for DynamoDB tables to meet RPO/RTO "
        "requirements."
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        ddb_pat = pick(language, r'new\s+(dynamodb\.Table|Table)\(', r'(dynamodb.Table|aws_dynamodb.Table)\(', lambda lang: construct(lang, "Table"))
        tables = rg(repo_path, ddb_pat, glob=code_glob(language))
        # Check for AWS Backup, backup plans, or point-in-time recovery
        backup = rg(repo_path, pick(language, r'BackupPlan|backup.*Table|pointInTimeRecovery', r'BackupPlan|backup.*Table|pointInTimeRecovery', lambda lang: "BackupPlan|[bB]ackup.*Table|" + "|".join(prop(lang, p) for p in ("pointInTimeRecovery", "pointInTimeRecoverySpecification"))), glob=code_glob(language))
        out: List[Finding] = []
        if tables and not backup:
            f, ln, txt = tables[0]
            out.append(Finding(
                id=self.id,
                title=self.title,
                severity="Low",
                category=self.category,
                file=f,
                line=ln,
                evidence=txt,
                recommendation=self.recommendation,
            ))
        return out


class ApiGatewayThrottling(Rule):
    id = "REL-006"
    title = "API Gateway throttling not configured"
    category = "Reliability"
    severity = "Medium"
    themes = ("resilience",)
    recommendation = (
        "Configure throttling limits for API Gateway to prevent overwhelming backend services. In"
        " CDK: throttle with rateLimit and burstLimit"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        api_pat = pick(language, r'new\s+(apigateway\.(RestApi|HttpApi)|RestApi|HttpApi)\(', r'(apigateway\.(RestApi|HttpApi)|RestApi|HttpApi)\(', lambda lang: construct(lang, "RestApi", "HttpApi"))
        apis = rg(repo_path, api_pat, glob=code_glob(language))
        throttle = rg(repo_path, pick(language, r'throttle|rateLimit|burstLimit', r'throttle|rateLimit|burstLimit', lambda lang: "|".join(prop(lang, p) for p in ("throttle", "rateLimit", "burstLimit", "throttlingRateLimit", "throttlingBurstLimit"))), glob=code_glob(language))
        return findings_for_unmatched(
            self,
            apis,
            throttle,
            self.recommendation,
        )


class AlbHealthCheck(Rule):
    id = "REL-007"
    title = "ALB health check configuration missing"
    category = "Reliability"
    severity = "Medium"
    themes = ("resilience",)
    recommendation = (
        "Configure health checks for ALB/NLB target groups with appropriate path, interval, and "
        "thresholds. In CDK: healthCheck property"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        target_pat = pick(language, r'new\s+elbv2\.(ApplicationTargetGroup|NetworkTargetGroup)\(', r'elbv2\.(ApplicationTargetGroup|NetworkTargetGroup)\(', lambda lang: construct(lang, "ApplicationTargetGroup", "NetworkTargetGroup"))
        targets = rg(repo_path, target_pat, glob=code_glob(language))
        health = rg(repo_path, pick(language, r'healthCheck\s*:|configureHealthCheck', r'healthCheck\s*:|configureHealthCheck', lambda lang: prop(lang, "healthCheck") + r"|\.[cC]onfigureHealthCheck\s*\("), glob=code_glob(language))
        out: List[Finding] = []
        if targets and not health:
            f, ln, txt = targets[0]
            out.append(Finding(
                id=self.id,
                title=self.title,
                severity="Medium",
                category=self.category,
                file=f,
                line=ln,
                evidence=txt,
                recommendation=self.recommendation,
            ))
        return out


class SqsDlqMissing(Rule):
    id = "REL-008"
    title = "SQS missing dead-letter queue configuration"
    category = "Reliability"
    severity = "Medium"
    themes = ("resilience",)
    recommendation = (
        "Configure dead-letter queue for SQS to handle failed message processing. In CDK: "
        "deadLetterQueue with maxReceiveCount"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        sqs_pat = pick(language, r'new\s+sqs\.Queue\(', r'sqs\.Queue\(', lambda lang: construct(lang, "Queue"))
        queues = rg(repo_path, sqs_pat, glob=code_glob(language))
        dlq = rg(
            repo_path,
            pick(language, r"deadLetterQueue\s*:|dead_letter_queue\s*=|redrivePolicy|redrive_policy", r"deadLetterQueue\s*:|dead_letter_queue\s*=|redrivePolicy|redrive_policy", lambda lang: "|".join(prop(lang, p) for p in ("deadLetterQueue", "redrivePolicy"))),
            glob=code_glob(language),
        )
        return findings_for_unmatched(
            self,
            queues,
            dlq,
            self.recommendation,
        )


class LambdaTimeout(Rule):
    id = "REL-009"
    title = "Lambda timeout may be too low or too high"
    category = "Reliability"
    severity = "Low"
    themes = ("resilience",)
    recommendation = (
        "Set appropriate Lambda timeout based on function workload (avoid default 3s or max 15min"
        " unless needed). In CDK: timeout: Duration.seconds(30)"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        lambda_pat = pick(language, r'new\s+(lambda\.Function|NodejsFunction|PythonFunction|DockerImageFunction)\(', r'(lambda_.Function|aws_lambda_python_alpha.PythonFunction|aws_lambda.Function)\(', lambda lang: construct(lang, "Function", "NodejsFunction", "PythonFunction", "DockerImageFunction"))
        lambdas = rg(repo_path, lambda_pat, glob=code_glob(language))
        timeout = rg(
            repo_path,
            pick(language, r"timeout\s*[:=]\s*Duration\.(seconds|minutes)\(", r"timeout\s*[:=]\s*Duration\.(seconds|minutes)\(", lambda lang: prop(lang, "timeout") + r".*Duration[._](?:[sS]econds|[mM]inutes)\("),
            glob=code_glob(language),
        )
        return findings_for_unmatched(
            self,
            lambdas,
            timeout,
            self.recommendation,
        )


class LambdaVpcAccess(Rule):
    id = "REL-010"
    title = "Lambda not in VPC when accessing RDS/ElastiCache"
    category = "Reliability"
    severity = "Medium"
    themes = ("resilience", "network-exposure",)
    recommendation = (
        "Lambda functions accessing RDS/ElastiCache should be in VPC for security and "
        "connectivity. In CDK: vpc and vpcSubnets properties"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        lambda_pat = pick(language, r'new\s+(lambda\.Function|NodejsFunction|PythonFunction|DockerImageFunction)\(', r'(lambda_.Function|aws_lambda_python_alpha.PythonFunction|aws_lambda.Function)\(', lambda lang: construct(lang, "Function", "NodejsFunction", "PythonFunction", "DockerImageFunction"))
        lambdas = rg(repo_path, lambda_pat, glob=code_glob(language))
        rds_or_cache = rg(repo_path, r'DatabaseInstance|DatabaseCluster|CfnCacheCluster', glob=code_glob(language))
        vpc_config = rg(repo_path, pick(language, r'vpc\s*:\s*|vpcSubnets', r'vpc\s*:\s*|vpcSubnets', lambda lang: "|".join(prop(lang, p) for p in ("vpc", "vpcSubnets"))), glob=code_glob(language))
        if not rds_or_cache:
            return []
        return findings_for_unmatched(
            self,
            lambdas,
            vpc_config,
            self.recommendation,
        )


class RdsReadReplicas(Rule):
    id = "REL-011"
    title = "RDS read replicas missing for read-heavy workloads"
    category = "Reliability"
    severity = "Low"
    themes = ("resilience",)
    recommendation = (
        "Consider RDS read replicas for read-heavy workloads to improve performance and "
        "availability"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        # Answered by the usage file (rules/usage_signals.py); quiet when it states nothing.
        from aws_arch_agent.rules import usage_signals

        return usage_signals.read_replicas(self, repo_path)


class NatGatewaySingleAz(Rule):
    id = "REL-012"
    title = "NAT Gateway single point of failure (need multi-AZ)"
    category = "Reliability"
    severity = "Medium"
    themes = ("resilience",)
    recommendation = (
        "Use NAT Gateways in multiple AZs for high availability. In CDK: natGateways: 2 or higher"
        " (matches maxAzs)"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        nat_pat = pick(language, r'natGateways\s*:\s*1(?![0-9])|maxAzs\s*:\s*1(?![0-9])', r'nat_gateways\s*=\s*1(?![0-9])', _SINGLE_NAT)
        single_nat = rg(repo_path, nat_pat, glob=code_glob(language))
        out: List[Finding] = []
        for f, ln, txt in single_nat[:1]:
            out.append(Finding(
                id=self.id,
                title=self.title,
                severity="Medium",
                category=self.category,
                file=f,
                line=ln,
                evidence=txt,
                recommendation=self.recommendation,
            ))
        return out


class BackupVaultMissing(Rule):
    id = "REL-013"
    title = "AWS Backup vault not configured"
    category = "Reliability"
    severity = "Low"
    themes = ("resilience", "data-protection",)
    recommendation = (
        "Consider AWS Backup for centralized backup management across services (RDS, DynamoDB, "
        "EFS, EC2)"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        resources = rg(repo_path, r'DatabaseInstance|DynamoDB|EFS|EC2', glob=code_glob(language))
        backup = rg(repo_path, r'backup\.BackupVault|backup\.BackupPlan', glob=code_glob(language))
        out: List[Finding] = []
        if resources and not backup:
            return [Finding(
                id=self.id,
                title=self.title,
                severity="Low",
                category=self.category,
                file=None,
                line=None,
                evidence=None,
                recommendation=self.recommendation,
            )]
        return out


class CrossRegionBackup(Rule):
    id = "REL-014"
    title = "Cross-region backup replication missing"
    category = "Reliability"
    severity = "Low"
    themes = ("resilience", "data-protection",)
    recommendation = (
        "Consider cross-region backup replication for disaster recovery. In AWS Backup: configure"
        " copy actions"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        backup = rg(repo_path, r'backup\.BackupVault|backup\.BackupPlan', glob=code_glob(language))
        cross_region = rg(repo_path, r'copyActions|destinationBackupVault', glob=code_glob(language))
        out: List[Finding] = []
        if backup and not cross_region:
            f, ln, txt = backup[0]
            out.append(Finding(
                id=self.id,
                title=self.title,
                severity="Low",
                category=self.category,
                file=f,
                line=ln,
                evidence=txt,
                recommendation=self.recommendation,
            ))
        return out


class StepFunctionsRetry(Rule):
    id = "REL-015"
    title = "Step Functions retry/catch not configured"
    category = "Reliability"
    severity = "Low"
    themes = ("resilience",)
    recommendation = (
        "Add retry and catch blocks to Step Functions for better error handling. In CDK: "
        "addRetry() and addCatch()"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        sfn_pat = pick(language, r'new\s+sfn\.StateMachine\(', r'sfn\.StateMachine\(', lambda lang: construct(lang, "StateMachine"))
        sfns = rg(repo_path, sfn_pat, glob=code_glob(language))
        retry = rg(repo_path, pick(language, r'addRetry|addCatch|retryOnServiceExceptions', r'addRetry|addCatch|retryOnServiceExceptions', lambda lang: r"\.[aA]dd(?:Retry|Catch)\s*\(|" + prop(lang, "retryOnServiceExceptions")), glob=code_glob(language))
        out: List[Finding] = []
        if sfns and not retry:
            f, ln, txt = sfns[0]
            out.append(Finding(
                id=self.id,
                title=self.title,
                severity="Low",
                category=self.category,
                file=f,
                line=ln,
                evidence=txt,
                recommendation=self.recommendation,
            ))
        return out


class ElastiCacheMultiAz(Rule):
    id = "REL-016"
    title = "ElastiCache not using multi-AZ"
    category = "Reliability"
    severity = "Medium"
    themes = ("resilience",)
    recommendation = (
        "Enable multi-AZ for ElastiCache for high availability. Set automaticFailoverEnabled to "
        "true"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        cache_pat = pick(language, r'new\s+elasticache\.(CfnCacheCluster|CfnReplicationGroup)\(', r'elasticache\.(CfnCacheCluster|CfnReplicationGroup)\(', lambda lang: construct(lang, "CfnCacheCluster", "CfnReplicationGroup"))
        caches = rg(repo_path, cache_pat, glob=code_glob(language))
        multi_az = rg(repo_path, pick(language, r'automaticFailoverEnabled|multiAzEnabled', r'automaticFailoverEnabled|multiAzEnabled', lambda lang: "|".join(prop(lang, p) for p in ("automaticFailoverEnabled", "multiAzEnabled"))), glob=code_glob(language))
        out: List[Finding] = []
        if caches and not multi_az:
            f, ln, txt = caches[0]
            out.append(Finding(
                id=self.id,
                title=self.title,
                severity="Medium",
                category=self.category,
                file=f,
                line=ln,
                evidence=txt,
                recommendation=self.recommendation,
            ))
        return out


class EfsBackupPolicy(Rule):
    id = "REL-017"
    title = "EFS backup policy not configured"
    category = "Reliability"
    severity = "Medium"
    themes = ("resilience", "data-protection",)
    recommendation = (
        "Enable automatic backups for EFS file systems. In CDK: enableAutomaticBackups: true"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        efs_pat = pick(language, r'new\s+efs\.FileSystem\(', r'efs\.FileSystem\(', lambda lang: construct(lang, "FileSystem"))
        filesystems = rg(repo_path, efs_pat, glob=code_glob(language))
        backup = rg(repo_path, pick(language, r'enableAutomaticBackups|backupPolicy', r'enableAutomaticBackups|backupPolicy', lambda lang: "|".join(prop(lang, p) for p in ("enableAutomaticBackups", "backupPolicy"))), glob=code_glob(language))
        out: List[Finding] = []
        if filesystems and not backup:
            f, ln, txt = filesystems[0]
            out.append(Finding(
                id=self.id,
                title=self.title,
                severity="Medium",
                category=self.category,
                file=f,
                line=ln,
                evidence=txt,
                recommendation=self.recommendation,
            ))
        return out


class EfsLifecyclePolicy(Rule):
    id = "REL-018"
    title = "EFS lifecycle policy not configured"
    category = "Reliability"
    severity = "Low"
    themes = ("finops",)
    recommendation = (
        "Configure lifecycle policy for EFS to transition infrequently accessed files to IA "
        "storage class for cost savings"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        efs_pat = pick(language, r'new\s+efs\.FileSystem\(', r'efs\.FileSystem\(', lambda lang: construct(lang, "FileSystem"))
        filesystems = rg(repo_path, efs_pat, glob=code_glob(language))
        lifecycle = rg(repo_path, pick(language, r'lifecyclePolicy|transitionToIA', r'lifecyclePolicy|transitionToIA', lambda lang: "|".join(prop(lang, p) for p in ("lifecyclePolicy", "transitionToIA"))), glob=code_glob(language))
        out: List[Finding] = []
        if filesystems and not lifecycle:
            f, ln, txt = filesystems[0]
            out.append(Finding(
                id=self.id,
                title=self.title,
                severity="Low",
                category=self.category,
                file=f,
                line=ln,
                evidence=txt,
                recommendation=self.recommendation,
            ))
        return out


# A Kinesis retention of 7 days (168 hours) or more. Days 7-999; hours 168-9999.
_DAYS_7 = r"(?:[7-9]|[1-9][0-9]|[1-9][0-9][0-9])"
_HOURS_168 = r"(?:16[89]|1[7-9][0-9]|[2-9][0-9][0-9]|[1-9][0-9]{3})"
# L2 Stream: retentionPeriod as a Duration. L1 CfnStream: retentionPeriodHours as a number.
_KINESIS_RETENTION = {
    "typescript": (rf"retentionPeriod\s*:\s*(?:\w+\.)?Duration\.(?:days\(\s*{_DAYS_7}\s*\)|hours\(\s*{_HOURS_168}\s*\))"
                   rf"|retentionPeriodHours\s*:\s*{_HOURS_168}\b"),
    "python": (rf"retention_period\s*=\s*(?:\w+\.)?Duration\.(?:days\(\s*{_DAYS_7}\s*\)|hours\(\s*{_HOURS_168}\s*\))"
               rf"|retention_period_hours\s*=\s*{_HOURS_168}\b"),
    "java": (rf"\.retentionPeriod\s*\(\s*Duration\.(?:days\(\s*{_DAYS_7}\s*\)|hours\(\s*{_HOURS_168}\s*\))"
             rf"|\.retentionPeriodHours\s*\(\s*{_HOURS_168}\s*\)"),
    "csharp": (rf"\bRetentionPeriod\s*=\s*Duration\.(?:Days\(\s*{_DAYS_7}\s*\)|Hours\(\s*{_HOURS_168}\s*\))"
               rf"|\bRetentionPeriodHours\s*=\s*{_HOURS_168}\b"),
    "go": (rf"\bRetentionPeriod\s*:\s*(?:\w+\.)?(?:Duration_Days\(\s*jsii\.Number\(\s*{_DAYS_7}\s*\)"
           rf"|Duration_Hours\(\s*jsii\.Number\(\s*{_HOURS_168}\s*\))"
           rf"|\bRetentionPeriodHours\s*:\s*jsii\.Number\(\s*{_HOURS_168}\s*\)"),
}


class KinesisRetention(Rule):
    id = "REL-019"
    title = "Kinesis stream retention period too short"
    category = "Reliability"
    severity = "Low"
    themes = ("resilience", "data-protection",)
    recommendation = (
        "Set appropriate retention period for Kinesis streams (default 24h may be too short). In "
        "CDK: retentionPeriod: Duration.days(7)"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        kinesis_pat = pick(language, r'new\s+kinesis\.(Stream|CfnStream)\(', r'kinesis\.(Stream|CfnStream)\(', lambda lang: construct(lang, "Stream", "CfnStream"))
        streams = rg(repo_path, kinesis_pat, glob=code_glob(language))
        retention = rg(repo_path, pick(language, _KINESIS_RETENTION["typescript"], _KINESIS_RETENTION["python"],
                                       _KINESIS_RETENTION), glob=code_glob(language))
        out: List[Finding] = []
        if streams and not retention:
            f, ln, txt = streams[0]
            out.append(Finding(
                id=self.id,
                title=self.title,
                severity="Low",
                category=self.category,
                file=f,
                line=ln,
                evidence=txt,
                recommendation=self.recommendation,
            ))
        return out


class GlobalAcceleratorHealthChecks(Rule):
    id = "REL-020"
    title = "Global Accelerator health checks not configured"
    category = "Reliability"
    severity = "Medium"
    themes = ("resilience",)
    recommendation = (
        "Configure health checks for Global Accelerator endpoints for automatic failover"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        ga_pat = pick(language, r'new\s+globalaccelerator\.(Accelerator|CfnAccelerator)\(', r'globalaccelerator\.(Accelerator|CfnAccelerator)\(', lambda lang: construct(lang, "Accelerator", "CfnAccelerator"))
        accelerators = rg(repo_path, ga_pat, glob=code_glob(language))
        health = rg(repo_path, pick(language, r'healthCheckProtocol|healthCheckPath', r'healthCheckProtocol|healthCheckPath', lambda lang: "|".join(prop(lang, p) for p in ("healthCheckProtocol", "healthCheckPath"))), glob=code_glob(language))
        out: List[Finding] = []
        if accelerators and not health:
            f, ln, txt = accelerators[0]
            out.append(Finding(
                id=self.id,
                title=self.title,
                severity="Medium",
                category=self.category,
                file=f,
                line=ln,
                evidence=txt,
                recommendation=self.recommendation,
            ))
        return out


class CodePipelineApproval(Rule):
    id = "REL-021"
    title = "CodePipeline missing manual approval for production"
    category = "Reliability"
    severity = "Low"
    themes = ("resilience",)
    recommendation = (
        "Add manual approval stage before production deployments in CodePipeline. In CDK: new "
        "ManualApprovalAction()"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        pipeline_pat = pick(language, r'new\s+codepipeline\.(Pipeline|CfnPipeline)\(', r'codepipeline\.(Pipeline|CfnPipeline)\(', lambda lang: construct(lang, "Pipeline", "CfnPipeline"))
        pipelines = rg(repo_path, pipeline_pat, glob=code_glob(language))
        approval = rg(repo_path, r'ManualApprovalAction|approval', glob=code_glob(language))
        production = rg(repo_path, r'prod|production', glob=code_glob(language))
        out: List[Finding] = []
        if pipelines and production and not approval:
            f, ln, txt = pipelines[0]
            out.append(Finding(
                id=self.id,
                title=self.title,
                severity="Low",
                category=self.category,
                file=f,
                line=ln,
                evidence=txt,
                recommendation=self.recommendation,
            ))
        return out


class AcmCertificateValidation(Rule):
    id = "REL-022"
    title = "ACM certificate validation method not specified"
    category = "Reliability"
    severity = "Low"
    themes = ("resilience",)
    recommendation = (
        "Specify DNS validation for ACM certificates for automatic renewal. In CDK: validation: "
        "acm.CertificateValidation.fromDns()"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        acm_pat = pick(language, r'new\s+acm\.(Certificate|DnsValidatedCertificate)\(', r'acm\.(Certificate|DnsValidatedCertificate)\(', lambda lang: construct(lang, "Certificate", "DnsValidatedCertificate"))
        certs = rg(repo_path, acm_pat, glob=code_glob(language))
        validation = rg(repo_path, pick(language, r'validation.*CertificateValidation\.(fromDns|fromEmail)', r'validation.*CertificateValidation\.(fromDns|fromEmail)', lambda lang: prop(lang, "validation") + r".*CertificateValidation[._][fF]rom(?:Dns|Email)"), glob=code_glob(language))
        out: List[Finding] = []
        if certs and not validation:
            f, ln, txt = certs[0]
            out.append(Finding(
                id=self.id,
                title=self.title,
                severity="Low",
                category=self.category,
                file=f,
                line=ln,
                evidence=txt,
                recommendation=self.recommendation,
            ))
        return out


class SqsVisibilityTimeout(Rule):
    id = "REL-024"
    title = "SQS visibility timeout may need review"
    category = "Reliability"
    severity = "Low"
    themes = ("resilience",)
    recommendation = (
        "Set visibility timeout to at least 6x your Lambda timeout (if using Lambda). Prevents "
        "duplicate processing."
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        sqs_pat = pick(language, r'new\s+sqs\.Queue\(', r'sqs\.Queue\(', lambda lang: construct(lang, "Queue"))
        queues = rg(repo_path, sqs_pat, glob=code_glob(language))
        visibility = rg(repo_path, pick(language, r'visibilityTimeout|visibility_timeout', r'visibilityTimeout|visibility_timeout', lambda lang: prop(lang, "visibilityTimeout")), glob=code_glob(language))
        out: List[Finding] = []
        if queues and not visibility:
            f, ln, txt = queues[0]
            out.append(Finding(
                id=self.id,
                title=self.title,
                severity="Low",
                category=self.category,
                file=f,
                line=ln,
                evidence=txt,
                recommendation=self.recommendation,
            ))
        return out


class S3ReplicationMissing(Rule):
    id = "REL-026"
    title = "S3 replication not configured for critical buckets"
    category = "Reliability"
    severity = "Low"
    themes = ("resilience", "data-protection",)
    recommendation = (
        "For critical data, configure S3 Cross-Region Replication (CRR) for disaster recovery."
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        bucket_pat = pick(language, r'new\s+s3\.Bucket\(', r's3\.Bucket\(', lambda lang: construct(lang, "Bucket"))
        buckets = rg(repo_path, bucket_pat, glob=code_glob(language))
        replication = rg(repo_path, pick(language, r'replicationRule|replicationConfiguration|enableReplication', r'replicationRule|replicationConfiguration|enableReplication', lambda lang: "|".join(prop(lang, p) for p in ("replicationRules", "replicationConfiguration", "enableReplication"))), glob=code_glob(language))
        out: List[Finding] = []
        if buckets and not replication:
            return [Finding(
                id=self.id,
                title=self.title,
                severity="Low",
                category=self.category,
                file=None,
                line=None,
                evidence=None,
                recommendation=self.recommendation,
            )]
        return out


class LambdaReservedConcurrency(Rule):
    id = "REL-027"
    title = "Lambda reserved concurrency not configured for critical functions"
    category = "Reliability"
    severity = "Low"
    themes = ("resilience",)
    recommendation = (
        "Consider reserved concurrency to prevent one function from consuming all account "
        "concurrency."
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        lambda_pat = pick(language, r'new\s+(lambda\.Function|NodejsFunction|PythonFunction)\(', r'(lambda_.Function|aws_lambda.Function)\(', lambda lang: construct(lang, "Function", "NodejsFunction", "PythonFunction"))
        lambdas = rg(repo_path, lambda_pat, glob=code_glob(language))
        reserved = rg(repo_path, pick(language, r'reservedConcurrentExecutions|reserved_concurrent_executions', r'reservedConcurrentExecutions|reserved_concurrent_executions', lambda lang: prop(lang, "reservedConcurrentExecutions")), glob=code_glob(language))
        out: List[Finding] = []
        if lambdas and not reserved:
            return [Finding(
                id=self.id,
                title=self.title,
                severity="Low",
                category=self.category,
                file=None,
                line=None,
                evidence=None,
                recommendation=self.recommendation,
            )]
        return out


class ApiGatewayRequestValidator(Rule):
    id = "REL-028"
    title = "API Gateway request validation not configured"
    category = "Reliability"
    severity = "Low"
    themes = ("resilience", "security-baseline",)
    recommendation = "Add request validators to API Gateway to reject malformed requests early."

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        api_pat = pick(language, r'new\s+(apigateway\.RestApi|RestApi)\(', r'(apigateway.RestApi|RestApi)\(', lambda lang: construct(lang, "RestApi"))
        apis = rg(repo_path, api_pat, glob=code_glob(language))
        validator = rg(repo_path, r'requestValidator|RequestValidator|addRequestValidator', glob=code_glob(language))
        out: List[Finding] = []
        if apis and not validator:
            f, ln, txt = apis[0]
            out.append(Finding(
                id=self.id,
                title=self.title,
                severity="Low",
                category=self.category,
                file=f,
                line=ln,
                evidence=txt,
                recommendation=self.recommendation,
            ))
        return out


class EventBridgeRetryPolicy(Rule):
    id = "REL-029"
    title = "EventBridge rule retry policy not configured"
    category = "Reliability"
    severity = "Low"
    themes = ("resilience",)
    recommendation = (
        "Configure retry policy for EventBridge rules. Use maximumEventAge and "
        "maximumRetryAttempts."
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        rule_pat = pick(language, r'new\s+events\.Rule\(', r'events\.Rule\(', lambda lang: construct(lang, "Rule"))
        rules = rg(repo_path, rule_pat, glob=code_glob(language))
        retry = rg(repo_path, pick(language, r'retryPolicy|retry_policy', r'retryPolicy|retry_policy', lambda lang: prop(lang, "retryPolicy")), glob=code_glob(language))
        out: List[Finding] = []
        if rules and not retry:
            f, ln, txt = rules[0]
            out.append(Finding(
                id=self.id,
                title=self.title,
                severity="Low",
                category=self.category,
                file=f,
                line=ln,
                evidence=txt,
                recommendation=self.recommendation,
            ))
        return out


class RdsDeletionProtection(Rule):
    id = "REL-030"
    title = "RDS deletion protection not enabled"
    category = "Reliability"
    severity = "Medium"
    themes = ("resilience", "data-protection",)
    recommendation = (
        "Enable deletion protection for production RDS instances. In CDK: deletionProtection: "
        "true"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        rds_pat = pick(language, r'new\s+rds\.(DatabaseInstance|DatabaseCluster)\(', r'rds\.(DatabaseInstance|DatabaseCluster)\(', lambda lang: construct(lang, "DatabaseInstance", "DatabaseCluster"))
        dbs = rg(repo_path, rds_pat, glob=code_glob(language))
        protection = rg(repo_path, cdk_bool_prop("deletionProtection"), glob=code_glob(language))
        out: List[Finding] = []
        if dbs and not protection:
            f, ln, txt = dbs[0]
            out.append(Finding(
                id=self.id,
                title=self.title,
                severity="Medium",
                category=self.category,
                file=f,
                line=ln,
                evidence=txt,
                recommendation=self.recommendation,
            ))
        return out


class S3VersioningMissing(Rule):
    id = "REL-031"
    title = "S3 bucket versioning not enabled"
    category = "Reliability"
    severity = "Medium"
    themes = ("resilience", "data-protection",)
    recommendation = (
        "Enable S3 versioning for data protection and recovery. In CDK: versioned: true"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        bucket_pat = pick(language, r'new\s+s3\.Bucket\(', r's3\.Bucket\(', lambda lang: construct(lang, "Bucket"))
        buckets = rg(repo_path, bucket_pat, glob=code_glob(language))
        versioning = rg(
            repo_path,
            cdk_bool_prop("versioned") + r"|versioning.*enabled|BucketVersioned",
            glob=code_glob(language),
        )
        out: List[Finding] = []
        if buckets and not versioning:
            f, ln, txt = buckets[0]
            out.append(Finding(
                id=self.id,
                title=self.title,
                severity="Medium",
                category=self.category,
                file=f,
                line=ln,
                evidence=txt,
                recommendation=self.recommendation,
            ))
        return out


# ec2.Vpc( / new Vpc( in TypeScript and Python.
_VPC_CALL = re.compile(r"(?<![\w.])(?:ec2\.)?Vpc\(")
_ONE_MAX_AZ = re.compile(r"\b(?:maxAzs|max_azs)\s*[:=]\s*1(?![\d.])")
# availabilityZones: ['eu-west-1a'] with one entry (a trailing comma is allowed).
_ONE_LISTED_AZ = re.compile(
    r"\b(?:availabilityZones|availability_zones)\s*[:=]\s*\[\s*[^\],\s][^\],]*?\s*,?\s*\]"
)


def _call_args(text: str, open_paren: int) -> str:
    """The text between the parenthesis at open_paren and its match (or the end of text)."""
    depth = 0
    for i in range(open_paren, len(text)):
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
            if depth == 0:
                return text[open_paren + 1:i]
    return text[open_paren + 1:]


class VpcSingleAz(Rule):
    id = "REL-032"
    title = "VPC uses one Availability Zone"
    category = "Reliability"
    severity = "Medium"
    themes = ("resilience",)
    recommendation = (
        "This VPC puts each subnet tier in one Availability Zone, so if that zone fails the "
        "workload has nowhere left to run. Use maxAzs of 2 or more, or list two or more "
        "availabilityZones, and spread the resources across them."
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        out: List[Finding] = []
        seen: list[str] = []
        for f, _ln, _txt in rg(repo_path, r"Vpc\(", glob=code_glob(language)):
            if f in seen:
                continue
            seen.append(f)
            text = read_text_safe(repo_path / f)
            for call in _VPC_CALL.finditer(text):
                args = _call_args(text, call.end() - 1)
                if not (_ONE_MAX_AZ.search(args) or _ONE_LISTED_AZ.search(args)):
                    continue
                start = text.rfind("\n", 0, call.start()) + 1
                end = text.find("\n", call.start())
                out.append(Finding(
                    id=self.id,
                    title=self.title,
                    severity="Medium",
                    category=self.category,
                    file=f,
                    line=text.count("\n", 0, call.start()) + 1,
                    evidence=text[start:end if end != -1 else None].strip(),
                    recommendation=self.recommendation,
                ))
        return out


# A variable (or this./self. field) assigned a new Lambda function: lambda.Function,
# lambda_.Function, NodejsFunction, PythonFunction, GoFunction, DockerImageFunction.
_FUNCTION_VAR = re.compile(
    r"(?:\b(?:const|let|var)\s+|\b(?:this|self)\.|^[ \t]*)(\w+)\s*(?::\s*[\w.]+\s*)?=\s*"
    r"(?:new\s+)?(?:[\w]+\.)*(?:Function|NodejsFunction|PythonFunction|GoFunction"
    r"|DockerImageFunction)\(",
    re.MULTILINE,
)
_GRANT_INVOKE = re.compile(
    r"\b(\w+)\.(?:grantInvoke|grant_invoke)\(\s*(?:this\.|self\.)?(\w+)\s*\)"
)
_ADD_TO_ROLE = re.compile(r"\b(\w+)\.(?:role!?\??\.)?(?:addToRolePolicy|add_to_role_policy"
                          r"|addToPrincipalPolicy|add_to_principal_policy)\(")
_INVOKE_IN_POLICY = re.compile(r"['\"]lambda:(?:InvokeFunction|Invoke\*|\*)['\"]")
_ON_FAILURE = re.compile(r"\b(?:onFailure|on_failure|onSuccess|on_success)\s*[:=]")


class LambdaDirectInvoke(Rule):
    id = "REL-033"
    title = "Lambda function is granted direct invoke on another function"
    category = "Reliability"
    severity = "Medium"
    themes = ("resilience",)
    recommendation = (
        "One function calling another synchronously ties their failures, timeouts and "
        "throttling together. Put an SQS queue (SqsEventSource), an EventBridge bus or a Step "
        "Functions state machine between them, or invoke the callee asynchronously with "
        "onFailure set to a destination, instead of grantInvoke."
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        out: List[Finding] = []
        seen: list[str] = []
        pattern = r"grantInvoke\(|grant_invoke\(|add_?[Tt]o_?(?:[Rr]ole|[Pp]rincipal)_?[Pp]olicy\("
        for f, _ln, _txt in rg(repo_path, pattern, glob=code_glob(language)):
            if f in seen:
                continue
            seen.append(f)
            text = read_text_safe(repo_path / f)
            # Function variable -> whether it is invoked async with a destination.
            functions: dict[str, bool] = {}
            for match in _FUNCTION_VAR.finditer(text):
                args = _call_args(text, match.end() - 1)
                functions[match.group(1)] = bool(_ON_FAILURE.search(args))
            for match in _GRANT_INVOKE.finditer(text):
                callee, caller = match.group(1), match.group(2)
                if caller in functions and caller != callee and not functions.get(callee):
                    out.append(self._finding(f, text, match.start()))
            for match in _ADD_TO_ROLE.finditer(text):
                if match.group(1) not in functions:
                    continue
                if _INVOKE_IN_POLICY.search(_call_args(text, match.end() - 1)):
                    out.append(self._finding(f, text, match.start()))
        return out

    def _finding(self, file: str, text: str, offset: int) -> Finding:
        start = text.rfind("\n", 0, offset) + 1
        end = text.find("\n", offset)
        return Finding(
            id=self.id,
            title=self.title,
            severity="Medium",
            category=self.category,
            file=file,
            line=text.count("\n", 0, offset) + 1,
            evidence=text[start:end if end != -1 else None].strip(),
            recommendation=self.recommendation,
        )
