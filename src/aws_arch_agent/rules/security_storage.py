from __future__ import annotations
from pathlib import Path
from typing import List
from aws_arch_agent.models import Finding
from aws_arch_agent.rules.base import Rule, code_glob
from aws_arch_agent.rules.cdk_patterns import bool_prop, construct, enum_ref, pick, prop
from aws_arch_agent.rules.scope import findings_for_unmatched, findings_when_same_file
from aws_arch_agent.tools.rg import rg

class S3PublicAccessNotBlocked(Rule):
    id = "SEC-005"
    title = "S3 bucket may miss Block Public Access"
    category = "Security"
    severity = "High"
    themes = ("network-exposure",)
    recommendation = (
        "Set 'blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL' for buckets that should not be "
        "public."
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        # Heuristic: bucket declared but no blockPublicAccess config in same repo
        bucket_pat = pick(language, r'new\s+s3\.Bucket\(', r's3\.Bucket\(', lambda lang: construct(lang, "Bucket"))
        buckets = rg(repo_path, bucket_pat, glob=code_glob(language))
        bpa_pat = r'block_public_access|blockPublicAccess\s*:\s*s3\.BlockPublicAccess'
        bpa = rg(repo_path, pick(language, bpa_pat, bpa_pat, lambda lang: prop(lang, "blockPublicAccess")), glob=code_glob(language))
        suggested = pick(
            language,
            'new s3.Bucket(this, "B", {\n  blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL,\n});',
            's3.Bucket(self, "B", block_public_access=s3.BlockPublicAccess.BLOCK_ALL)',
            {
                "java": 'Bucket.Builder.create(this, "B")\n'
                '    .blockPublicAccess(BlockPublicAccess.BLOCK_ALL)\n    .build();',
                "csharp": 'new Bucket(this, "B", new BucketProps\n{\n'
                '    BlockPublicAccess = BlockPublicAccess.BLOCK_ALL,\n});',
                "go": 'awss3.NewBucket(stack, jsii.String("B"), &awss3.BucketProps{\n'
                '\tBlockPublicAccess: awss3.BlockPublicAccess_BLOCK_ALL(),\n})',
            },
        )
        return findings_for_unmatched(
            self,
            buckets,
            bpa,
            self.recommendation,
            suggested_code=suggested,
        )



class S3EncryptionMissing(Rule):
    id = "SEC-006"
    title = "S3 bucket encryption explicitly disabled"
    category = "Security"
    severity = "Medium"
    themes = ("data-protection",)
    recommendation = (
        "S3 encrypts new objects with SSE-S3 when encryption is omitted. "
        "Remove the explicit UNENCRYPTED setting."
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        # SSE-S3 is the AWS default. Omitted encryption is not a finding.
        # Customer-managed KMS is not required unless a separate policy says so.
        disabled = rg(repo_path, r"BucketEncryption\.UNENCRYPTED", glob=code_glob(language))
        out: List[Finding] = []
        for f, ln, txt in disabled:
            suggested = pick(
                language,
                'new s3.Bucket(this, "B", { encryption: s3.BucketEncryption.S3_MANAGED });',
                's3.Bucket(self, "B", encryption=s3.BucketEncryption.S3_MANAGED)',
                {
                    "java": 'Bucket.Builder.create(this, "B")'
                    '.encryption(BucketEncryption.S3_MANAGED).build();',
                    "csharp": 'new Bucket(this, "B", new BucketProps '
                    '{ Encryption = BucketEncryption.S3_MANAGED });',
                    "go": 'awss3.NewBucket(stack, jsii.String("B"), &awss3.BucketProps{'
                    'Encryption: awss3.BucketEncryption_S3_MANAGED})',
                },
            )
            out.append(Finding(
                id=self.id,
                title=self.title,
                severity="Medium",
                category=self.category,
                file=f,
                line=ln,
                evidence=txt,
                recommendation=self.recommendation,
                suggested_code=suggested,
            ))
        return out



class DynamoDbEncryptionMissing(Rule):
    id = "SEC-008"
    title = "DynamoDB table may miss encryption"
    category = "Security"
    severity = "Medium"
    themes = ("data-protection",)
    recommendation = (
        "Enable encryption for DynamoDB tables. Use AWS_MANAGED (default) or CUSTOMER_MANAGED "
        "(KMS) per requirements. In CDK: encryption: dynamodb.TableEncryption.AWS_MANAGED"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        ddb_pat = pick(language, r'new\s+(dynamodb\.Table|Table)\(', r'(dynamodb.Table|aws_dynamodb.Table)\(', lambda lang: construct(lang, "Table"))
        tables = rg(repo_path, ddb_pat, glob=code_glob(language))
        enc = rg(repo_path, pick(language, r'encryption\s*:\s*(TableEncryption\.|dynamodb\.TableEncryption\.)|(AWS_MANAGED|CUSTOMER_MANAGED)', r'encryption\s*:\s*(TableEncryption\.|dynamodb\.TableEncryption\.)|(AWS_MANAGED|CUSTOMER_MANAGED)', lambda lang: "|".join(enum_ref(lang, "TableEncryption", m) for m in ("AWS_MANAGED", "CUSTOMER_MANAGED"))), glob=code_glob(language))
        return findings_for_unmatched(
            self,
            tables,
            enc,
            self.recommendation,
        )



class SqsEncryptionMissing(Rule):
    id = "SEC-013"
    title = "SQS queue not encrypted"
    category = "Security"
    severity = "Medium"
    themes = ("data-protection",)
    recommendation = (
        "Enable SQS encryption (KMS or SQS managed). In CDK: encryption: "
        "sqs.QueueEncryption.KMS_MANAGED"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        sqs_pat = pick(language, r'new\s+sqs\.Queue\(', r'sqs\.Queue\(', lambda lang: construct(lang, "Queue"))
        queues = rg(repo_path, sqs_pat, glob=code_glob(language))
        enc = rg(
            repo_path,
            pick(language, r"encryption\s*[:=]\s*sqs\.QueueEncryption|encryptionMasterKey|encryption_master_key\s*=", r"encryption\s*[:=]\s*sqs\.QueueEncryption|encryptionMasterKey|encryption_master_key\s*=", lambda lang: "|".join([*(enum_ref(lang, "QueueEncryption", m) for m in ("KMS_MANAGED", "KMS", "SQS_MANAGED")), prop(lang, "encryptionMasterKey")])),
            glob=code_glob(language),
        )
        return findings_for_unmatched(
            self,
            queues,
            enc,
            self.recommendation,
        )



class SnsEncryptionMissing(Rule):
    id = "SEC-014"
    title = "SNS topic not encrypted"
    category = "Security"
    severity = "Medium"
    themes = ("data-protection",)
    recommendation = "Enable SNS topic encryption with KMS. In CDK: masterKey: kms.Key"

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        sns_pat = pick(language, r'new\s+sns\.Topic\(', r'sns\.Topic\(', lambda lang: construct(lang, "Topic"))
        topics = rg(repo_path, sns_pat, glob=code_glob(language))
        enc = rg(
            repo_path,
            pick(language, r"masterKey\s*:|master_key\s*=|encryptionMasterKey|encryption_master_key\s*=", r"masterKey\s*:|master_key\s*=|encryptionMasterKey|encryption_master_key\s*=", lambda lang: "|".join(prop(lang, p) for p in ("masterKey", "encryptionMasterKey"))),
            glob=code_glob(language),
        )
        return findings_for_unmatched(
            self,
            topics,
            enc,
            self.recommendation,
        )



class EfsEncryptionMissing(Rule):
    id = "SEC-037"
    title = "EFS encryption not enabled"
    category = "Security"
    severity = "High"
    themes = ("data-protection",)
    recommendation = "Enable encryption at rest for EFS file systems. In CDK: encrypted: true"

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        efs_pat = pick(language, r'new\s+efs\.FileSystem\(', r'efs\.FileSystem\(', lambda lang: construct(lang, "FileSystem"))
        filesystems = rg(repo_path, efs_pat, glob=code_glob(language))
        encryption = rg(repo_path, pick(language, r'encrypted\s*:\s*true', r'encrypted\s*:\s*true', lambda lang: bool_prop(lang, "encrypted")), glob=code_glob(language))
        out: List[Finding] = []
        if filesystems and not encryption:
            f, ln, txt = filesystems[0]
            out.append(Finding(
                id=self.id,
                title=self.title,
                severity="High",
                category=self.category,
                file=f,
                line=ln,
                evidence=txt,
                recommendation=self.recommendation,
            ))
        return out



class KinesisEncryption(Rule):
    id = "SEC-038"
    title = "Kinesis stream encryption not enabled"
    category = "Security"
    severity = "Medium"
    themes = ("data-protection",)
    recommendation = (
        "Enable server-side encryption for Kinesis streams. In CDK: encryption: "
        "kinesis.StreamEncryption.KMS"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        kinesis_pat = pick(language, r'new\s+kinesis\.(Stream|CfnStream)\(', r'kinesis\.(Stream|CfnStream)\(', lambda lang: construct(lang, "Stream", "CfnStream"))
        streams = rg(repo_path, kinesis_pat, glob=code_glob(language))
        encryption = rg(repo_path, pick(language, r'encryption\s*:\s*StreamEncryption|encryptionType.*KMS', r'encryption\s*:\s*StreamEncryption|encryptionType.*KMS', lambda lang: "|".join((enum_ref(lang, "StreamEncryption", "KMS"), enum_ref(lang, "StreamEncryption", "MANAGED"), prop(lang, "encryptionType") + ".*KMS"))), glob=code_glob(language))
        out: List[Finding] = []
        if streams and not encryption:
            f, ln, txt = streams[0]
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



class OpenSearchEncryption(Rule):
    id = "SEC-039"
    title = "OpenSearch domain encryption not enabled"
    category = "Security"
    severity = "High"
    themes = ("data-protection", "network-exposure",)
    recommendation = (
        "Enable encryption at rest and node-to-node encryption for OpenSearch. In CDK: "
        "encryptionAtRest.enabled: true, nodeToNodeEncryption: true"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        os_pat = pick(language, r'new\s+opensearch\.(Domain|CfnDomain)\(', r'opensearch\.(Domain|CfnDomain)\(', lambda lang: construct(lang, "Domain", "CfnDomain"))
        domains = rg(repo_path, os_pat, glob=code_glob(language))
        encryption = rg(repo_path, pick(language, r'encryptionAtRest.*enabled.*true|nodeToNodeEncryption.*true', r'encryptionAtRest.*enabled.*true|nodeToNodeEncryption.*true', lambda lang: prop(lang, "encryptionAtRest") + ".*" + bool_prop(lang, "enabled") + "|" + bool_prop(lang, "nodeToNodeEncryption")), glob=code_glob(language))
        out: List[Finding] = []
        if domains and not encryption:
            f, ln, txt = domains[0]
            out.append(Finding(
                id=self.id,
                title=self.title,
                severity="High",
                category=self.category,
                file=f,
                line=ln,
                evidence=txt,
                recommendation=self.recommendation,
            ))
        return out



class OpenSearchFineGrainedAccess(Rule):
    id = "SEC-040"
    title = "OpenSearch fine-grained access control not enabled"
    category = "Security"
    severity = "Medium"
    themes = ("identity",)
    recommendation = (
        "Enable fine-grained access control for OpenSearch for better security. In CDK: "
        "fineGrainedAccessControl.enabled: true"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        os_pat = pick(language, r'new\s+opensearch\.(Domain|CfnDomain)\(', r'opensearch\.(Domain|CfnDomain)\(', lambda lang: construct(lang, "Domain", "CfnDomain"))
        domains = rg(repo_path, os_pat, glob=code_glob(language))
        fgac = rg(repo_path, pick(language, r'fineGrainedAccessControl.*enabled|masterUserOptions', r'fineGrainedAccessControl.*enabled|masterUserOptions', lambda lang: "|".join(prop(lang, p) for p in ("fineGrainedAccessControl", "masterUserOptions"))), glob=code_glob(language))
        out: List[Finding] = []
        if domains and not fgac:
            f, ln, txt = domains[0]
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



class OpenSearchVpcOnly(Rule):
    id = "SEC-041"
    title = "OpenSearch domain not in VPC"
    category = "Security"
    severity = "High"
    themes = ("network-exposure",)
    recommendation = (
        "Deploy OpenSearch domains within VPC for secure access. In CDK: vpc and vpcSubnets "
        "properties"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        os_pat = pick(language, r'new\s+opensearch\.(Domain|CfnDomain)\(', r'opensearch\.(Domain|CfnDomain)\(', lambda lang: construct(lang, "Domain", "CfnDomain"))
        domains = rg(repo_path, os_pat, glob=code_glob(language))
        vpc = rg(repo_path, pick(language, r'vpcSubnets|vpc\s*:', r'vpcSubnets|vpc\s*:', lambda lang: "|".join(prop(lang, p) for p in ("vpcSubnets", "vpc"))), glob=code_glob(language))
        out: List[Finding] = []
        if domains and not vpc:
            f, ln, txt = domains[0]
            out.append(Finding(
                id=self.id,
                title=self.title,
                severity="High",
                category=self.category,
                file=f,
                line=ln,
                evidence=txt,
                recommendation=self.recommendation,
            ))
        return out



class AthenaEncryption(Rule):
    id = "SEC-042"
    title = "Athena query result encryption not enabled"
    category = "Security"
    severity = "Medium"
    themes = ("data-protection",)
    recommendation = (
        "Enable encryption for Athena query results. Configure encryptionConfiguration in "
        "workgroup settings"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        athena_pat = pick(language, r'new\s+athena\.(CfnWorkGroup|Workgroup)\(', r'athena\.(CfnWorkGroup|Workgroup)\(', lambda lang: construct(lang, "CfnWorkGroup", "Workgroup"))
        workgroups = rg(repo_path, athena_pat, glob=code_glob(language))
        encryption = rg(repo_path, pick(language, r'encryptionConfiguration|resultConfigurationUpdates.*encryption', r'encryptionConfiguration|resultConfigurationUpdates.*encryption', lambda lang: prop(lang, "encryptionConfiguration") + "|" + prop(lang, "resultConfigurationUpdates") + ".*[eE]ncryption"), glob=code_glob(language))
        out: List[Finding] = []
        if workgroups and not encryption:
            f, ln, txt = workgroups[0]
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



class GlueEncryption(Rule):
    id = "SEC-043"
    title = "Glue job encryption not configured"
    category = "Security"
    severity = "Medium"
    themes = ("data-protection",)
    recommendation = (
        "Configure encryption for Glue jobs (CloudWatch logs, job bookmarks, S3). Create a "
        "security configuration and reference it"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        glue_pat = pick(language, r'new\s+glue\.(Job|CfnJob)\(', r'glue\.(Job|CfnJob)\(', lambda lang: construct(lang, "Job", "CfnJob"))
        jobs = rg(repo_path, glue_pat, glob=code_glob(language))
        encryption = rg(repo_path, pick(language, r'securityConfiguration|encryptionConfiguration', r'securityConfiguration|encryptionConfiguration', lambda lang: "|".join(prop(lang, p) for p in ("securityConfiguration", "encryptionConfiguration"))), glob=code_glob(language))
        out: List[Finding] = []
        if jobs and not encryption:
            f, ln, txt = jobs[0]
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



class MskEncryption(Rule):
    id = "SEC-044"
    title = "MSK cluster encryption not configured"
    category = "Security"
    severity = "High"
    themes = ("data-protection",)
    recommendation = (
        "Enable encryption in transit for MSK cluster. Configure encryptionInTransit with "
        "clientBroker: TLS"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        msk_pat = pick(language, r'new\s+msk\.(Cluster|CfnCluster)\(', r'msk\.(Cluster|CfnCluster)\(', lambda lang: construct(lang, "Cluster", "CfnCluster"))
        clusters = rg(repo_path, msk_pat, glob=code_glob(language))
        encryption = rg(repo_path, pick(language, r'encryptionInTransit|clientBroker.*TLS', r'encryptionInTransit|clientBroker.*TLS', lambda lang: prop(lang, "encryptionInTransit") + "|" + prop(lang, "clientBroker") + ".*TLS"), glob=code_glob(language))
        out: List[Finding] = []
        if clusters and not encryption:
            f, ln, txt = clusters[0]
            out.append(Finding(
                id=self.id,
                title=self.title,
                severity="High",
                category=self.category,
                file=f,
                line=ln,
                evidence=txt,
                recommendation=self.recommendation,
            ))
        return out



class MskAuthentication(Rule):
    id = "SEC-045"
    title = "MSK cluster client authentication not configured"
    category = "Security"
    severity = "High"
    themes = ("identity",)
    recommendation = (
        "Configure client authentication for MSK (SASL/SCRAM or mTLS). In CDK: "
        "clientAuthentication property"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        msk_pat = pick(language, r'new\s+msk\.(Cluster|CfnCluster)\(', r'msk\.(Cluster|CfnCluster)\(', lambda lang: construct(lang, "Cluster", "CfnCluster"))
        clusters = rg(repo_path, msk_pat, glob=code_glob(language))
        auth = rg(repo_path, pick(language, r'clientAuthentication|sasl|tls', r'clientAuthentication|sasl|tls', lambda lang: prop(lang, "clientAuthentication") + r"|ClientAuthentication[._](?:[sS]asl|[tT]ls)"), glob=code_glob(language))
        out: List[Finding] = []
        if clusters and not auth:
            f, ln, txt = clusters[0]
            out.append(Finding(
                id=self.id,
                title=self.title,
                severity="High",
                category=self.category,
                file=f,
                line=ln,
                evidence=txt,
                recommendation=self.recommendation,
            ))
        return out



class RedshiftEncryptionMissing(Rule):
    id = "SEC-059"
    title = "Redshift cluster encryption not enabled"
    category = "Security"
    severity = "High"
    themes = ("data-protection",)
    recommendation = (
        "Enable encryption at rest for Redshift clusters. In CDK: encrypted: true with kmsKeyId "
        "for customer-managed keys."
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        rs_pat = pick(language, r'new\s+redshift\.(Cluster|CfnCluster)\(', r'redshift\.(Cluster|CfnCluster)\(', lambda lang: construct(lang, "Cluster", "CfnCluster"))
        clusters = rg(repo_path, rs_pat, glob=code_glob(language))
        enc = rg(repo_path, pick(language, r'encrypted\s*:\s*true|encryption.*KMS', r'encrypted\s*:\s*true|encryption.*KMS', lambda lang: bool_prop(lang, "encrypted") + r"|[eE]ncryption.*KMS"), glob=code_glob(language))
        out: List[Finding] = []
        if clusters and not enc:
            f, ln, txt = clusters[0]
            out.append(Finding(
                id=self.id,
                title=self.title,
                severity="High",
                category=self.category,
                file=f,
                line=ln,
                evidence=txt,
                recommendation=self.recommendation,
            ))
        return out



class DocumentDbEncryptionMissing(Rule):
    id = "SEC-060"
    title = "DocumentDB cluster encryption not enabled"
    category = "Security"
    severity = "High"
    themes = ("data-protection",)
    recommendation = (
        "Enable encryption at rest for DocumentDB clusters. In CDK: storageEncrypted: true"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        docdb_pat = pick(language, r'new\s+docdb\.(DatabaseCluster|CfnDBCluster)\(', r'docdb\.(DatabaseCluster|CfnDBCluster)\(', lambda lang: construct(lang, "DatabaseCluster", "CfnDBCluster"))
        clusters = rg(repo_path, docdb_pat, glob=code_glob(language))
        enc = rg(repo_path, pick(language, r'storageEncrypted\s*:\s*true|storage_encrypted\s*:\s*True', r'storageEncrypted\s*:\s*true|storage_encrypted\s*:\s*True', lambda lang: bool_prop(lang, "storageEncrypted")), glob=code_glob(language))
        out: List[Finding] = []
        if clusters and not enc:
            f, ln, txt = clusters[0]
            out.append(Finding(
                id=self.id,
                title=self.title,
                severity="High",
                category=self.category,
                file=f,
                line=ln,
                evidence=txt,
                recommendation=self.recommendation,
            ))
        return out



class NeptuneEncryptionMissing(Rule):
    id = "SEC-061"
    title = "Neptune database encryption not enabled"
    category = "Security"
    severity = "High"
    themes = ("data-protection",)
    recommendation = (
        "Enable encryption at rest for Neptune databases. In CDK: storageEncrypted: true"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        neptune_pat = pick(language, r'new\s+neptune\.(DatabaseCluster|CfnDBCluster)\(', r'neptune\.(DatabaseCluster|CfnDBCluster)\(', lambda lang: construct(lang, "DatabaseCluster", "CfnDBCluster"))
        clusters = rg(repo_path, neptune_pat, glob=code_glob(language))
        enc = rg(repo_path, pick(language, r'storageEncrypted\s*:\s*true|storage_encrypted\s*:\s*True', r'storageEncrypted\s*:\s*true|storage_encrypted\s*:\s*True', lambda lang: bool_prop(lang, "storageEncrypted")), glob=code_glob(language))
        out: List[Finding] = []
        if clusters and not enc:
            f, ln, txt = clusters[0]
            out.append(Finding(
                id=self.id,
                title=self.title,
                severity="High",
                category=self.category,
                file=f,
                line=ln,
                evidence=txt,
                recommendation=self.recommendation,
            ))
        return out



class CloudWatchLogsKmsEncryption(Rule):
    id = "SEC-062"
    title = "CloudWatch Logs not encrypted with KMS"
    category = "Security"
    severity = "Medium"
    themes = ("data-protection", "observability",)
    recommendation = (
        "Encrypt CloudWatch Logs with KMS for sensitive data. In CDK: encryptionKey: kms.Key"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        log_pat = pick(language, r'new\s+logs\.(LogGroup|LogGroupBase)\(', r'logs\.(LogGroup|LogGroupBase)\(', lambda lang: construct(lang, "LogGroup", "LogGroupBase"))
        log_groups = rg(repo_path, log_pat, glob=code_glob(language))
        kms = rg(repo_path, pick(language, r'encryptionKey|encryption_key|kmsKey', r'encryptionKey|encryption_key|kmsKey', lambda lang: "|".join(prop(lang, p) for p in ("encryptionKey", "kmsKey"))), glob=code_glob(language))
        out: List[Finding] = []
        if log_groups and not kms:
            f, ln, txt = log_groups[0]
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



class BackupVaultEncryption(Rule):
    id = "SEC-063"
    title = "Backup vault encryption not configured"
    category = "Security"
    severity = "Medium"
    themes = ("data-protection", "resilience",)
    recommendation = "Configure KMS encryption for Backup vaults. In CDK: encryptionKeyArn property"

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        vault_pat = pick(language, r'new\s+backup\.(BackupVault|CfnBackupVault)\(', r'backup\.(BackupVault|CfnBackupVault)\(', lambda lang: construct(lang, "BackupVault", "CfnBackupVault"))
        vaults = rg(repo_path, vault_pat, glob=code_glob(language))
        enc = rg(repo_path, pick(language, r'encryptionKeyArn|encryption_key_arn', r'encryptionKeyArn|encryption_key_arn', lambda lang: prop(lang, "encryptionKeyArn")), glob=code_glob(language))
        out: List[Finding] = []
        if vaults and not enc:
            f, ln, txt = vaults[0]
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



class RdsPubliclyAccessible(Rule):
    id = "SEC-064"
    title = "RDS instance may be publicly accessible"
    category = "Security"
    severity = "High"
    themes = ("network-exposure",)
    recommendation = (
        "Set publiclyAccessible to false. Omitted uses the CloudFormation default, which is not "
        "public."
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        rds_pat = pick(language, r'new\s+rds\.(DatabaseInstance|DatabaseCluster)\(', r'rds\.(DatabaseInstance|DatabaseCluster)\(', lambda lang: construct(lang, "DatabaseInstance", "DatabaseCluster"))
        glob = code_glob(language)
        dbs = rg(repo_path, rds_pat, glob=glob)
        public_true = rg(
            repo_path,
            r"publiclyAccessible\s*:\s*true|publicly_accessible\s*[:=]\s*True",
            glob=glob,
        )
        return findings_when_same_file(
            self,
            dbs,
            public_true,
            self.recommendation,
        )


