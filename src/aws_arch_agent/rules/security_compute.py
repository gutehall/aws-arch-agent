from __future__ import annotations
import re
from pathlib import Path
from typing import List
from aws_arch_agent.models import Finding
from aws_arch_agent.rules import lambda_runtimes
from aws_arch_agent.rules.base import Rule, cdk_bool_prop, code_glob
from aws_arch_agent.rules.cdk_patterns import bool_prop, construct, enum_ref, pick, prop
from aws_arch_agent.rules.scope import findings_for_unmatched
from aws_arch_agent.tools.rg import rg

# Any SageMaker L1 construct in Java, C# or Go. A bare "sagemaker." would also hit imports.
def _sagemaker(language: str) -> str:
    if language == "go":
        return r"\bawssagemaker\.New\w+\s*\("
    return construct(
        language, "CfnNotebookInstance", "CfnEndpoint", "CfnEndpointConfig", "CfnModel", "CfnDomain"
    )


class EcsReadonlyRootFs(Rule):
    id = "SEC-020"
    title = "ECS task definition not using read-only root filesystem"
    category = "Security"
    severity = "Low"
    themes = ("security-baseline",)
    recommendation = (
        "Use read-only root filesystem for ECS containers when possible. In CDK: "
        "readonlyRootFilesystem: true"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        task_pat = pick(
            language,
            r"new\s+ecs\.(?:FargateTaskDefinition|TaskDefinition)\(",
            r"ecs\.(?:FargateTaskDefinition|TaskDefinition)\(",
            lambda lang: construct(lang, "FargateTaskDefinition", "TaskDefinition"),
        )
        tasks = rg(repo_path, task_pat, glob=code_glob(language))
        readonly = rg(
            repo_path,
            cdk_bool_prop("readonlyRootFilesystem"),
            glob=code_glob(language),
        )
        return findings_for_unmatched(
            self,
            tasks,
            readonly,
            self.recommendation,
        )



class RdsSslConnection(Rule):
    id = "SEC-021"
    title = "RDS not enforcing SSL/TLS connections"
    category = "Security"
    severity = "Medium"
    themes = ("data-protection",)
    recommendation = (
        "Enforce SSL/TLS connections to RDS. Create a parameter group with rds.force_ssl=1 "
        "(PostgreSQL) or require_secure_transport=ON (MySQL)"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        rds_pat = pick(language, r'new\s+rds\.(DatabaseInstance|DatabaseCluster)\(', r'rds\.(DatabaseInstance|DatabaseCluster)\(', lambda lang: construct(lang, "DatabaseInstance", "DatabaseCluster"))
        dbs = rg(repo_path, rds_pat, glob=code_glob(language))
        ssl = rg(repo_path, r'require_ssl|rds\.force_ssl|parameterGroup.*require_ssl', glob=code_glob(language))
        out: List[Finding] = []
        if dbs and not ssl:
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



class ElastiCacheEncryption(Rule):
    id = "SEC-025"
    title = "ElastiCache not using encryption in-transit/at-rest"
    category = "Security"
    severity = "Medium"
    themes = ("data-protection",)
    recommendation = (
        "Enable encryption at-rest and in-transit for ElastiCache. Set atRestEncryptionEnabled "
        "and transitEncryptionEnabled to true"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        cache_pat = pick(language, r'new\s+elasticache\.(CfnCacheCluster|CfnReplicationGroup)\(', r'elasticache\.(CfnCacheCluster|CfnReplicationGroup)\(', lambda lang: construct(lang, "CfnCacheCluster", "CfnReplicationGroup"))
        caches = rg(repo_path, cache_pat, glob=code_glob(language))
        enc = rg(repo_path, pick(language, r'atRestEncryptionEnabled|transitEncryptionEnabled', r'atRestEncryptionEnabled|transitEncryptionEnabled', lambda lang: "|".join(prop(lang, p) for p in ("atRestEncryptionEnabled", "transitEncryptionEnabled"))), glob=code_glob(language))
        out: List[Finding] = []
        if caches and not enc:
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



class EcrImageScanning(Rule):
    id = "SEC-028"
    title = "ECR repository image scanning not enabled"
    category = "Security"
    severity = "Medium"
    themes = ("security-baseline",)
    recommendation = (
        "Enable image scanning on push for ECR repositories to detect vulnerabilities. In CDK: "
        "imageScanOnPush: true"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        ecr_pat = pick(language, r'new\s+ecr\.Repository\(', r'ecr\.Repository\(', lambda lang: construct(lang, "Repository"))
        repos = rg(repo_path, ecr_pat, glob=code_glob(language))
        scanning = rg(repo_path, cdk_bool_prop("imageScanOnPush"), glob=code_glob(language))
        out: List[Finding] = []
        if repos and not scanning:
            f, ln, txt = repos[0]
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



class EcrImageImmutability(Rule):
    id = "SEC-029"
    title = "ECR image tag immutability not configured"
    category = "Security"
    severity = "Low"
    themes = ("security-baseline",)
    recommendation = (
        "Set image tag immutability for ECR repositories to prevent tag overwrites. In CDK: "
        "imageTagMutability: ecr.TagMutability.IMMUTABLE"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        ecr_pat = pick(language, r'new\s+ecr\.Repository\(', r'ecr\.Repository\(', lambda lang: construct(lang, "Repository"))
        repos = rg(repo_path, ecr_pat, glob=code_glob(language))
        immutable = rg(repo_path, pick(language, r'imageTagMutability.*IMMUTABLE', r'imageTagMutability.*IMMUTABLE', lambda lang: prop(lang, "imageTagMutability") + ".*IMMUTABLE"), glob=code_glob(language))
        out: List[Finding] = []
        if repos and not immutable:
            f, ln, txt = repos[0]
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



class EcrLifecyclePolicy(Rule):
    id = "SEC-030"
    title = "ECR repository lifecycle policy missing"
    category = "Security"
    severity = "Low"
    themes = ("security-baseline", "finops",)
    recommendation = (
        "Add lifecycle policy to ECR to automatically clean up old images and reduce storage "
        "costs. In CDK: repository.addLifecycleRule()"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        ecr_pat = pick(language, r'new\s+ecr\.Repository\(', r'ecr\.Repository\(', lambda lang: construct(lang, "Repository"))
        repos = rg(repo_path, ecr_pat, glob=code_glob(language))
        lifecycle = rg(repo_path, pick(language, r'addLifecycleRule|lifecyclePolicy', r'addLifecycleRule|lifecyclePolicy', lambda lang: r"\.[aA]ddLifecycleRule\s*\(|" + prop(lang, "lifecyclePolicy")), glob=code_glob(language))
        out: List[Finding] = []
        if repos and not lifecycle:
            f, ln, txt = repos[0]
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



class SagemakerNotebookVpc(Rule):
    id = "SEC-046"
    title = "SageMaker notebook instance not in VPC"
    category = "Security"
    severity = "Medium"
    themes = ("network-exposure",)
    recommendation = (
        "Deploy SageMaker notebook instances in VPC for secure access. Configure subnetId and "
        "securityGroupIds"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        sm_pat = pick(language, r'new\s+sagemaker\.(CfnNotebookInstance|NotebookInstance)\(', r'sagemaker\.(CfnNotebookInstance|NotebookInstance)\(', lambda lang: construct(lang, "CfnNotebookInstance", "NotebookInstance"))
        notebooks = rg(repo_path, sm_pat, glob=code_glob(language))
        vpc = rg(repo_path, pick(language, r'subnetId|securityGroupIds', r'subnetId|securityGroupIds', lambda lang: "|".join(prop(lang, p) for p in ("subnetId", "securityGroupIds"))), glob=code_glob(language))
        out: List[Finding] = []
        if notebooks and not vpc:
            f, ln, txt = notebooks[0]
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



class SagemakerEncryption(Rule):
    id = "SEC-047"
    title = "SageMaker encryption not enabled"
    category = "Security"
    severity = "Medium"
    themes = ("data-protection",)
    recommendation = (
        "Enable KMS encryption for SageMaker resources (notebooks, training jobs, endpoints). "
        "Configure kmsKeyId"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        sm_pat = pick(language, r'new\s+sagemaker\.', r'sagemaker\.', _sagemaker)
        resources = rg(repo_path, sm_pat, glob=code_glob(language))
        encryption = rg(repo_path, pick(language, r'kmsKeyId|volumeKmsKeyId', r'kmsKeyId|volumeKmsKeyId', lambda lang: "|".join(prop(lang, p) for p in ("kmsKeyId", "volumeKmsKeyId"))), glob=code_glob(language))
        out: List[Finding] = []
        if resources and not encryption:
            f, ln, txt = resources[0]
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



class FsxEncryption(Rule):
    id = "SEC-050"
    title = "FSx file system encryption not enabled"
    category = "Security"
    severity = "High"
    themes = ("data-protection",)
    recommendation = "Enable encryption for FSx file systems with KMS. In CDK: kmsKey property"

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        fsx_pat = pick(language, r'new\s+fsx\.(LustreFileSystem|WindowsFileSystem|OntapFileSystem)\(', r'fsx\.(LustreFileSystem|WindowsFileSystem|OntapFileSystem)\(', lambda lang: construct(lang, "LustreFileSystem", "WindowsFileSystem", "OntapFileSystem"))
        filesystems = rg(repo_path, fsx_pat, glob=code_glob(language))
        encryption = rg(repo_path, pick(language, r'kmsKey|kmsKeyId', r'kmsKey|kmsKeyId', lambda lang: "|".join(prop(lang, p) for p in ("kmsKey", "kmsKeyId"))), glob=code_glob(language))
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



class TransferFamilyLogging(Rule):
    id = "SEC-051"
    title = "Transfer Family server logging not enabled"
    category = "Security"
    severity = "Low"
    themes = ("observability", "security-baseline",)
    recommendation = (
        "Enable logging for Transfer Family servers for audit trail. Configure loggingRole"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        transfer_pat = pick(language, r'new\s+transfer\.(CfnServer|Server)\(', r'transfer\.(CfnServer|Server)\(', lambda lang: construct(lang, "CfnServer", "Server"))
        servers = rg(repo_path, transfer_pat, glob=code_glob(language))
        logging = rg(repo_path, r'loggingRole|LoggingRole', glob=code_glob(language))
        out: List[Finding] = []
        if servers and not logging:
            f, ln, txt = servers[0]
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



class CodePipelineEncryption(Rule):
    id = "SEC-052"
    title = "CodePipeline artifact encryption not enabled"
    category = "Security"
    severity = "Medium"
    themes = ("data-protection",)
    recommendation = (
        "Enable KMS encryption for CodePipeline artifact bucket. In CDK: artifactBucket with "
        "encryption"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        pipeline_pat = pick(language, r'new\s+codepipeline\.(Pipeline|CfnPipeline)\(', r'codepipeline\.(Pipeline|CfnPipeline)\(', lambda lang: construct(lang, "Pipeline", "CfnPipeline"))
        pipelines = rg(repo_path, pipeline_pat, glob=code_glob(language))
        encryption = rg(repo_path, pick(language, r'encryptionKey|artifactBucket.*encryption', r'encryptionKey|artifactBucket.*encryption', lambda lang: prop(lang, "encryptionKey") + "|" + prop(lang, "artifactBucket") + ".*[eE]ncryption"), glob=code_glob(language))
        out: List[Finding] = []
        if pipelines and not encryption:
            f, ln, txt = pipelines[0]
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



class CodeBuildPrivilegedMode(Rule):
    id = "SEC-053"
    title = "CodeBuild project using privileged mode"
    category = "Security"
    severity = "Medium"
    themes = ("security-baseline",)
    recommendation = (
        "Avoid privileged mode in CodeBuild unless required for Docker-in-Docker. It increases "
        "security risk."
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        privileged = rg(repo_path, r'privileged\s*:\s*true', glob=code_glob(language))
        out: List[Finding] = []
        for f, ln, txt in privileged[:2]:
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



class EcsTaskRunAsRoot(Rule):
    id = "SEC-058"
    title = "ECS task may run as root user"
    category = "Security"
    severity = "Medium"
    themes = ("security-baseline",)
    recommendation = (
        "Run ECS containers as non-root user. Set runAsNonRoot: true and specify user in "
        "container definition."
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        task_pat = pick(language, r'new\s+ecs\.(TaskDefinition|FargateTaskDefinition|Ec2TaskDefinition)\(', r'ecs\.(TaskDefinition|FargateTaskDefinition|Ec2TaskDefinition)\(', lambda lang: construct(lang, "TaskDefinition", "FargateTaskDefinition", "Ec2TaskDefinition"))
        tasks = rg(repo_path, task_pat, glob=code_glob(language))
        run_as_non_root = rg(repo_path, cdk_bool_prop("runAsNonRoot"), glob=code_glob(language))
        out: List[Finding] = []
        if tasks and not run_as_non_root:
            f, ln, txt = tasks[0]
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


class LambdaDeprecatedRuntime(Rule):
    id = "SEC-068"
    title = "Lambda function uses a deprecated runtime"
    category = "Security"
    severity = "High"
    themes = ("security-baseline",)
    # General guidance. run() writes the runtime, its date and its replacement instead.
    recommendation = (
        "Move to a supported Lambda runtime. Deprecated runtimes get no security patches, "
        "and AWS then blocks creating and updating functions on them (Security Hub Lambda.2)."
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        out: List[Finding] = []
        for f, ln, txt in rg(repo_path, r"\bRuntime\.([A-Z][A-Z0-9_]*)\b", glob=code_glob(language)):
            for constant in re.findall(r"\bRuntime\.([A-Z][A-Z0-9_]*)\b", txt):
                runtime = lambda_runtimes.cdk_runtime_id(constant)
                found = lambda_runtimes.status(runtime) if runtime else None
                if runtime is None or found is None:
                    continue
                state, when = found
                target = lambda_runtimes.replacement(runtime)
                move = f" Move to {target}." if target else ""
                out.append(Finding(
                    id=self.id,
                    title=self.title if state == "deprecated"
                    else "Lambda function runtime is deprecated within 6 months",
                    severity="High" if state == "deprecated" else "Low",
                    category=self.category,
                    file=f,
                    line=ln,
                    evidence=txt,
                    recommendation=(
                        f"Runtime.{constant} ({runtime}) "
                        + ("was deprecated" if state == "deprecated" else "is deprecated")
                        + f" on {when.isoformat()}. Deprecated runtimes get no security patches, "
                        "and AWS then blocks creating and updating functions on them "
                        f"(Security Hub Lambda.2).{move}"
                    ),
                ))
        return out


class Ec2Imdsv2NotRequired(Rule):
    id = "SEC-066"
    title = "EC2 instance may not require IMDSv2"
    category = "Security"
    severity = "Medium"
    themes = ("security-baseline",)
    recommendation = (
        "Set requireImdsv2: true on ec2.Instance and ec2.LaunchTemplate, or apply "
        "InstanceRequireImdsv2Aspect to the app. With IMDSv1, an SSRF bug in the workload "
        "can read the instance role's credentials."
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        glob = code_glob(language)
        # An aspect on the app covers every instance and launch template in it.
        if rg(repo_path, r"(?:Instance|LaunchTemplate)RequireImdsv2Aspect", glob=glob):
            return []
        ec2_pat = pick(
            language,
            r"new\s+ec2\.(?:Instance|LaunchTemplate)\(",
            r"ec2\.(?:Instance|LaunchTemplate)\(",
            lambda lang: construct(lang, "Instance", "Instance_", "LaunchTemplate"),
        )
        resources = rg(repo_path, ec2_pat, glob=glob)
        imds_required = (
            cdk_bool_prop("requireImdsv2")
            + r"|(?:httpTokens|http_tokens)\s*[:=]\s*ec2\.LaunchTemplateHttpTokens\.REQUIRED"
        )
        required = rg(
            repo_path,
            pick(
                language,
                imds_required,
                imds_required,
                lambda lang: bool_prop(lang, "requireImdsv2") + "|" + prop(lang, "httpTokens")
                + ".*" + enum_ref(lang, "LaunchTemplateHttpTokens", "REQUIRED"),
            ),
            glob=glob,
        )
        suggested = pick(
            language,
            'new ec2.Instance(this, "I", { /* ... */ requireImdsv2: true });',
            'ec2.Instance(self, "I", require_imdsv2=True)  # plus the other arguments',
            {
                "java": 'Instance.Builder.create(this, "I") /* ... */ .requireImdsv2(true).build();',
                "csharp": 'new Instance_(this, "I", new InstanceProps { /* ... */ RequireImdsv2 = true });',
                "go": 'awsec2.NewInstance(stack, jsii.String("I"), &awsec2.InstanceProps{\n'
                '\t// ...\n\tRequireImdsv2: jsii.Bool(true),\n})',
            },
        )
        return findings_for_unmatched(
            self,
            resources,
            required,
            self.recommendation,
            suggested_code=suggested,
        )
