"""C# and Go: a static rule's "control is set" check reads the jsii property syntax.

C# writes props as ``Encrypted = true`` and enums as ``BucketEncryption.KMS``. Go writes
``Encrypted: jsii.Bool(true)`` and ``awss3.BucketEncryption_KMS``. A construct with the
control set gives no finding. The same construct without it gives one.
"""
from pathlib import Path

import pytest

from aws_arch_agent.rules.registry import ALL_RULES

RULE_BY_ID = {r.id: r for r in ALL_RULES}

_CS_HEADER = "using Amazon.CDK;\nusing Amazon.CDK.AWS.S3;\n\n"
_GO_HEADER = (
    'package main\n\nimport (\n\t"github.com/aws/aws-cdk-go/awscdk/v2"\n'
    '\t"github.com/aws/jsii-runtime-go"\n)\n\n'
)
_CS_STACK = "class AppStack : Stack {"
_GO_STACK = 'stack := awscdk.NewStack(app, jsii.String("S"), nil)'

# (rule id, construct class or (C# line, Go line), C# control, Go control[, Go package])
# A control that starts with "." is a method call on the construct, after the props block.
CASES = [
    ("SEC-008", "Table", "Encryption = TableEncryption.AWS_MANAGED,", "Encryption: awsdynamodb.TableEncryption_AWS_MANAGED,"),
    ("SEC-013", "Queue", "Encryption = QueueEncryption.KMS_MANAGED,", "Encryption: awssqs.QueueEncryption_KMS_MANAGED,"),
    ("SEC-014", "Topic", "MasterKey = key,", "MasterKey: key,"),
    ("SEC-037", "FileSystem", "Encrypted = true,", "Encrypted: jsii.Bool(true),"),
    ("SEC-038", "Stream", "Encryption = StreamEncryption.KMS,", "Encryption: awskinesis.StreamEncryption_KMS,"),
    ("SEC-039", "Domain", "EncryptionAtRest = new EncryptionAtRestOptions { Enabled = true },",
     "EncryptionAtRest: &awsopensearchservice.EncryptionAtRestOptions{Enabled: jsii.Bool(true)},"),
    ("SEC-040", "Domain", "FineGrainedAccessControl = new AdvancedSecurityOptions { MasterUserName = \"a\" },",
     "FineGrainedAccessControl: &awsopensearchservice.AdvancedSecurityOptions{MasterUserName: jsii.String(\"a\")},"),
    ("SEC-041", "Domain", "Vpc = vpc,", "Vpc: vpc,"),
    ("SEC-042", "CfnWorkGroup", "EncryptionConfiguration = enc,", "EncryptionConfiguration: enc,"),
    ("SEC-043", "Job", "SecurityConfiguration = sc,", "SecurityConfiguration: sc,"),
    ("SEC-044", "Cluster", "EncryptionInTransit = new EncryptionInTransitConfig { ClientBroker = ClientBrokerEncryption.TLS },",
     "EncryptionInTransit: &awsmsk.EncryptionInTransitConfig{ClientBroker: awsmsk.ClientBrokerEncryption_TLS},"),
    ("SEC-045", "Cluster", "ClientAuthentication = ClientAuthentication.Sasl(new SaslAuthProps { Iam = true }),",
     "ClientAuthentication: awsmsk.ClientAuthentication_Sasl(&awsmsk.SaslAuthProps{Iam: jsii.Bool(true)}),"),
    ("SEC-059", "Cluster", "Encrypted = true,", "Encrypted: jsii.Bool(true),"),
    ("SEC-060", "DatabaseCluster", "StorageEncrypted = true,", "StorageEncrypted: jsii.Bool(true),"),
    ("SEC-061", "DatabaseCluster", "StorageEncrypted = true,", "StorageEncrypted: jsii.Bool(true),"),
    ("SEC-062", "LogGroup", "EncryptionKey = key,", "EncryptionKey: key,"),
    ("SEC-063", "CfnBackupVault", "EncryptionKeyArn = arn,", "EncryptionKeyArn: arn,"),
    ("SEC-025", "CfnReplicationGroup", "AtRestEncryptionEnabled = true,", "AtRestEncryptionEnabled: jsii.Bool(true),"),
    ("SEC-029", "Repository", "ImageTagMutability = TagMutability.IMMUTABLE,", "ImageTagMutability: awsecr.TagMutability_IMMUTABLE,"),
    ("SEC-030", "Repository", ".AddLifecycleRule(new LifecycleRule { MaxImageCount = 5 })",
     ".AddLifecycleRule(&awsecr.LifecycleRule{MaxImageCount: jsii.Number(5)})"),
    ("SEC-046", "CfnNotebookInstance", "SubnetId = \"subnet-1\",", "SubnetId: jsii.String(\"subnet-1\"),"),
    ("SEC-047", "CfnEndpointConfig", "KmsKeyId = \"key\",", "KmsKeyId: jsii.String(\"key\"),", "awssagemaker"),
    ("SEC-050", "LustreFileSystem", "KmsKey = key,", "KmsKey: key,"),
    ("SEC-052", "Pipeline", "EncryptionKey = key,", "EncryptionKey: key,"),
    ("SEC-066", "LaunchTemplate", "HttpTokens = LaunchTemplateHttpTokens.REQUIRED,",
     "HttpTokens: awsec2.LaunchTemplateHttpTokens_REQUIRED,"),
    ("SEC-015", "Secret", ".AddRotationSchedule(\"R\", new RotationScheduleOptions { RotationLambda = fn })",
     ".AddRotationSchedule(jsii.String(\"R\"), &awssecretsmanager.RotationScheduleOptions{RotationLambda: fn})"),
    ("SEC-033", "CfnParameter", "Type = \"SecureString\",", "Type: awsssm.ParameterType_SECURE_STRING,"),
    ("SEC-034", "UserPool", "Mfa = Mfa.REQUIRED,", "Mfa: awscognito.Mfa_REQUIRED,"),
    ("SEC-035", "UserPool", "PasswordPolicy = new PasswordPolicy { MinLength = 12 },",
     "PasswordPolicy: &awscognito.PasswordPolicy{MinLength: jsii.Number(12)},"),
    ("SEC-036", "UserPool", "AdvancedSecurityMode = AdvancedSecurityMode.ENFORCED,",
     "AdvancedSecurityMode: awscognito.AdvancedSecurityMode_ENFORCED,"),
    ("SEC-022", "Vpc", ".AddGatewayEndpoint(\"S3\", opts)", ".AddGatewayEndpoint(jsii.String(\"S3\"), opts)"),
    ("SEC-032", "PublicHostedZone", ".EnableDnssec(new ZoneSigningOptions { KmsKey = key })",
     ".EnableDnssec(&awsroute53.ZoneSigningOptions{KmsKey: key})"),
    ("SEC-057", "FunctionUrl", "AuthType = FunctionUrlAuthType.AWS_IAM,", "AuthType: awslambda.FunctionUrlAuthType_AWS_IAM,"),
    ("SEC-009", "RestApi", "DefaultMethodOptions = new MethodOptions { AuthorizationType = AuthorizationType.IAM },",
     "DefaultMethodOptions: &awsapigateway.MethodOptions{AuthorizationType: awsapigateway.AuthorizationType_IAM},"),
    ("SEC-010", "DomainName", "SecurityPolicy = SecurityPolicy.TLS_1_2,", "SecurityPolicy: awsapigateway.SecurityPolicy_TLS_1_2,"),
    ("SEC-011", "ApplicationLoadBalancer", ".AddRedirect(new ApplicationLoadBalancerRedirectConfig())",
     ".AddRedirect(&awselasticloadbalancingv2.ApplicationLoadBalancerRedirectConfig{})"),
    ("SEC-018", "Distribution", "DefaultBehavior = new BehaviorOptions { ViewerProtocolPolicy = ViewerProtocolPolicy.HTTPS_ONLY },",
     "DefaultBehavior: &awscloudfront.BehaviorOptions{ViewerProtocolPolicy: awscloudfront.ViewerProtocolPolicy_HTTPS_ONLY},"),
    ("SEC-019", "Distribution", "MinimumProtocolVersion = SecurityPolicyProtocol.TLS_V1_2_2021,",
     "MinimumProtocolVersion: awscloudfront.SecurityPolicyProtocol_TLS_V1_2_2021,"),
    ("SEC-048", "GraphqlApi", "LogConfig = new LogConfig { FieldLogLevel = FieldLogLevel.ALL },",
     "LogConfig: &awsappsync.LogConfig{FieldLogLevel: awsappsync.FieldLogLevel_ALL},"),
    ("REL-002", "DatabaseInstance", "BackupRetention = Duration.Days(7),", "BackupRetention: awscdk.Duration_Days(jsii.Number(7)),"),
    ("REL-003", "Function", "DeadLetterQueueEnabled = true,", "DeadLetterQueueEnabled: jsii.Bool(true),"),
    ("REL-005", "Table", "PointInTimeRecovery = true,", "PointInTimeRecovery: jsii.Bool(true),"),
    ("REL-006", "RestApi", "DeployOptions = new StageOptions { ThrottlingRateLimit = 100 },",
     "DeployOptions: &awsapigateway.StageOptions{ThrottlingRateLimit: jsii.Number(100)},"),
    ("REL-007", "ApplicationTargetGroup", "HealthCheck = new HealthCheck { Path = \"/health\" },",
     "HealthCheck: &awselasticloadbalancingv2.HealthCheck{Path: jsii.String(\"/health\")},"),
    ("REL-008", "Queue", "DeadLetterQueue = new DeadLetterQueue { Queue = dlq, MaxReceiveCount = 3 },",
     "DeadLetterQueue: &awssqs.DeadLetterQueue{Queue: dlq, MaxReceiveCount: jsii.Number(3)},"),
    ("REL-009", "Function", "Timeout = Duration.Seconds(30),", "Timeout: awscdk.Duration_Seconds(jsii.Number(30)),"),
    ("REL-010", ("// reads a DatabaseInstance\nvar r = new Function(this, \"R\", new FunctionProps {",
                 "// reads a DatabaseInstance\nr := awscdk.NewFunction(stack, jsii.String(\"R\"), &awscdk.FunctionProps{"),
     "Vpc = vpc,", "Vpc: vpc,"),
    ("REL-015", "StateMachine", ".AddRetry(new RetryProps { MaxAttempts = 3 })", ".AddRetry(&awsstepfunctions.RetryProps{MaxAttempts: jsii.Number(3)})"),
    ("REL-016", "CfnReplicationGroup", "AutomaticFailoverEnabled = true,", "AutomaticFailoverEnabled: jsii.Bool(true),"),
    ("REL-017", "FileSystem", "EnableAutomaticBackups = true,", "EnableAutomaticBackups: jsii.Bool(true),"),
    ("REL-018", "FileSystem", "LifecyclePolicy = LifecyclePolicy.AFTER_30_DAYS,", "LifecyclePolicy: awsefs.LifecyclePolicy_AFTER_30_DAYS,"),
    ("REL-020", "Accelerator", "HealthCheckPath = \"/health\",", "HealthCheckPath: jsii.String(\"/health\"),"),
    ("REL-022", "Certificate", "Validation = CertificateValidation.FromDns(zone),",
     "Validation: awscertificatemanager.CertificateValidation_FromDns(zone),"),
    ("REL-024", "Queue", "VisibilityTimeout = Duration.Seconds(60),", "VisibilityTimeout: awscdk.Duration_Seconds(jsii.Number(60)),"),
    ("REL-026", "Bucket", "ReplicationRules = new [] { rule },", "ReplicationRules: &[]*awss3.ReplicationRule{rule},"),
    ("REL-027", "Function", "ReservedConcurrentExecutions = 10,", "ReservedConcurrentExecutions: jsii.Number(10),"),
    ("REL-029", "Rule", "RetryPolicy = new CfnRule.RetryPolicyProperty { MaximumRetryAttempts = 3 },",
     "RetryPolicy: &awsevents.CfnRule_RetryPolicyProperty{MaximumRetryAttempts: jsii.Number(3)},"),
    ("COST-011", "Distribution", "PriceClass = PriceClass.PRICE_CLASS_100,", "PriceClass: awscloudfront.PriceClass_PRICE_CLASS_100,"),
    ("COST-013", "Bucket", ".AddLifecycleRule(new LifecycleRule { Expiration = Duration.Days(30) })",
     ".AddLifecycleRule(&awss3.LifecycleRule{Expiration: awscdk.Duration_Days(jsii.Number(30))})"),
    ("OPS-005", "RestApi", "DeployOptions = new StageOptions { AccessLogDestination = dest },",
     "DeployOptions: &awsapigateway.StageOptions{AccessLogDestination: dest},"),
    ("OPS-006", "ApplicationLoadBalancer", ".LogAccessLogs(bucket)", ".LogAccessLogs(bucket, nil)"),
    ("OPS-007", "Distribution", "EnableLogging = true,", "EnableLogging: jsii.Bool(true),"),
    ("OPS-009", "DatabaseInstance", "MonitoringInterval = Duration.Seconds(60),",
     "MonitoringInterval: awscdk.Duration_Seconds(jsii.Number(60)),"),
    ("OPS-013", "Rule", "DeadLetterQueue = dlq,", "DeadLetterQueue: dlq,"),
    ("OPS-015", "Job", "EnableMetrics = true,", "EnableMetrics: jsii.Bool(true),"),
    ("OPS-017", "Pipeline", ".NotifyOn(\"N\", topic, opts)", ".NotifyOn(jsii.String(\"N\"), topic, opts)"),
    ("OPS-018", "Service", "ObservabilityConfiguration = cfg,", "ObservabilityConfiguration: cfg,"),
    ("OPS-019", "Job", "JobBookmarksEncryption = enc,", "JobBookmarksEncryption: enc,"),
    ("OPS-020", "Project", "Logging = new LoggingOptions { CloudWatch = cw },", "Logging: &awscodebuild.LoggingOptions{CloudWatch: cw},"),
    ("OPS-025", ("var r = new CfnBucket.ReplicationRuleProperty {", "r := &awss3.CfnBucket_ReplicationRuleProperty{"),
     "Metrics = new CfnBucket.MetricsProperty { Status = \"Enabled\" },",
     "Metrics: &awss3.CfnBucket_MetricsProperty{Status: jsii.String(\"Enabled\")},"),
    ("PERF-001", "FargateService", "Architecture = Architecture.ARM_64,",
     "Architecture: awslambda.Architecture_ARM_64(),"),
    ("PERF-004", "RestApi", "DeployOptions = new StageOptions { CachingEnabled = true },",
     "DeployOptions: &awsapigateway.StageOptions{CachingEnabled: jsii.Bool(true)},"),
    ("PERF-006", "Distribution", "DefaultTtl = Duration.Minutes(5),", "DefaultTtl: awscdk.Duration_Minutes(jsii.Number(5)),"),
    ("PERF-007", "FargateTaskDefinition", "Cpu = 256,", "Cpu: jsii.Number(256),"),
    ("PERF-013", "GraphqlApi", "CachingConfig = cfg,", "CachingConfig: cfg,"),
    ("PERF-015", ("var f = new Function(this, \"F\", new FunctionProps { Runtime = Runtime.JAVA_21,",
                  "f := awslambda.NewFunction(stack, jsii.String(\"F\"), &awslambda.FunctionProps{Runtime: awslambda.Runtime_JAVA_21(),"),
     "SnapStart = SnapStartConf.ON_PUBLISHED_VERSIONS,", "SnapStart: awslambda.SnapStartConf_ON_PUBLISHED_VERSIONS(),"),
    ("SUST-006", "Distribution", "DefaultBehavior = new BehaviorOptions { Origin = o, Compress = true },",
     "DefaultBehavior: &awscloudfront.BehaviorOptions{Origin: o, Compress: jsii.Bool(true)},"),
    ("BP-001", ("", ""), "Tags.Of(this).Add(\"team\", \"core\");",
     "awscdk.Tags_Of(stack).Add(jsii.String(\"team\"), jsii.String(\"core\"), nil)"),
    ("BP-004", (_CS_STACK, _GO_STACK), "Aspects.Of(this).Add(new Checks());", "awscdk.Aspects_Of(stack).Add(checks, nil)"),
    ("BP-005", (_CS_STACK, _GO_STACK), "var env = this.Node.TryGetContext(\"env\");",
     "env := stack.Node().TryGetContext(jsii.String(\"env\"))"),
]


def _source(lang: str, construct, control: str | None, go_pkg: str) -> tuple[str, str]:
    """File name and text: the construct, with or without the control."""
    cs = lang == "csharp"
    if isinstance(construct, tuple):
        lines = [construct[0] if cs else construct[1]]
        if control:
            lines.append(control)
    else:
        if cs:
            lines = [f'var r = new {construct}(this, "R", new {construct}Props {{']
        else:
            lines = [f'r := {go_pkg}.New{construct}(stack, jsii.String("R"), &{go_pkg}.{construct}Props{{']
        if control and not control.startswith("."):
            lines.append(control)
        lines.append("});" if cs else "})")
        if control and control.startswith("."):
            lines.append(f"r{control}" + (";" if cs else ""))
    body = "\n".join(lines) + "\n"
    if cs:
        return "AppStack.cs", _CS_HEADER + body
    return "stack.go", _GO_HEADER + "func build(app awscdk.App) {\n" + body + "}\n"


_PARAMS = [
    pytest.param(case, lang, id=f"{case[0]}-{lang}")
    for case in CASES
    for lang in ("csharp", "go")
]


@pytest.mark.parametrize("case,lang", _PARAMS)
def test_control_set_clears_the_finding(tmp_path: Path, case: tuple, lang: str) -> None:
    rule_id, construct, cs_control, go_control, *rest = case
    go_pkg = rest[0] if rest else "awscdk"
    control = cs_control if lang == "csharp" else go_control

    without = tmp_path / "without"
    without.mkdir()
    name, text = _source(lang, construct, None, go_pkg)
    (without / name).write_text(text)
    assert RULE_BY_ID[rule_id].run(without, lang), f"{rule_id} should fire without the control"

    with_control = tmp_path / "with"
    with_control.mkdir()
    name, text = _source(lang, construct, control, go_pkg)
    (with_control / name).write_text(text)
    assert RULE_BY_ID[rule_id].run(with_control, lang) == [], f"{rule_id} should clear with the control"


# REL-019: a Kinesis stream is reported unless its retention is 7 days (168 hours) or more.
_STREAM = {
    "typescript": ("lib/s.ts", "import * as kinesis from 'aws-cdk-lib/aws-kinesis';\n"
                   "new kinesis.Stream(this, 'S', {{ shardCount: 10{p} }});\n"),
    "python": ("app.py", "from aws_cdk import aws_kinesis as kinesis\nkinesis.Stream(self, 'S', shard_count=10{p})\n"),
    "java": ("App.java", "import software.amazon.awscdk.services.kinesis.Stream;\n"
             "class A {{ void m() {{ Stream.Builder.create(this, \"S\").shardCount(10){p}.build(); }} }}\n"),
    "csharp": ("Stack.cs", "using Amazon.CDK.AWS.Kinesis;\nnew Stream(this, \"S\", new StreamProps {{ ShardCount = 10{p} }});\n"),
    "go": ("stack.go", "import \"github.com/aws/aws-cdk-go/awscdk/v2/awskinesis\"\n"
           "awskinesis.NewStream(stack, jsii.String(\"S\"), &awskinesis.StreamProps{{ShardCount: jsii.Number(10){p}}})\n"),
}
_RETENTION = {
    "typescript": (", retentionPeriod: Duration.days({n})", ", retentionPeriod: Duration.hours({h})"),
    "python": (", retention_period=Duration.days({n})", ", retention_period=Duration.hours({h})"),
    "java": (".retentionPeriod(Duration.days({n}))", ".retentionPeriod(Duration.hours({h}))"),
    "csharp": (", RetentionPeriod = Duration.Days({n})", ", RetentionPeriod = Duration.Hours({h})"),
    "go": (", RetentionPeriod: awscdk.Duration_Days(jsii.Number({n}))",
           ", RetentionPeriod: awscdk.Duration_Hours(jsii.Number({h}))"),
}


@pytest.mark.parametrize("language", sorted(_STREAM))
@pytest.mark.parametrize(("days", "hours", "fires"), [
    (None, None, True),  # shardCount: 10 alone is not a retention period
    (2, None, True), (7, None, False), (365, None, False),
    (None, 24, True), (None, 168, False),
])
def test_rel_019_reads_only_a_retention_of_seven_days(
    tmp_path: Path, language: str, days: int | None, hours: int | None, fires: bool,
) -> None:
    from aws_arch_agent.rules.registry import ALL_RULES

    rule = next(r for r in ALL_RULES if r.id == "REL-019")
    name, template = _STREAM[language]
    setting = ""
    if days is not None:
        setting = _RETENTION[language][0].format(n=days)
    elif hours is not None:
        setting = _RETENTION[language][1].format(h=hours)
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(template.format(p=setting) + "// port 8080\n", encoding="utf-8")
    assert bool(rule.run(tmp_path, language)) is fires


def test_rel_019_go_accepts_an_aliased_cdk_import(tmp_path: Path) -> None:
    rule = next(r for r in ALL_RULES if r.id == "REL-019")
    (tmp_path / "stack.go").write_text(
        'import (\n  cdk "github.com/aws/aws-cdk-go/awscdk/v2"\n  "github.com/aws/aws-cdk-go/awscdk/v2/awskinesis"\n)\n'
        'awskinesis.NewStream(stack, jsii.String("S"), &awskinesis.StreamProps{'
        'RetentionPeriod: cdk.Duration_Days(jsii.Number(7))})\n', encoding="utf-8")
    assert rule.run(tmp_path, "go") == []


@pytest.mark.parametrize(("language", "name", "text"), [
    ("csharp", "Stack.cs", "using Amazon.CDK.AWS.ECS;\nnew FargateTaskDefinition(this, \"T\", new FargateTaskDefinitionProps { Cpu = cpu, // 2\n});\n"),
    ("go", "stack.go", '"github.com/aws/aws-cdk-go/awscdk/v2/awsecs"\nawsecs.NewFargateTaskDefinition(s, jsii.String("T"), &awsecs.FargateTaskDefinitionProps{Cpu: cpu}) // 2\n'),
])
def test_perf_007_needs_a_literal_size_not_a_digit_later_on_the_line(
    tmp_path: Path, language: str, name: str, text: str,
) -> None:
    rule = next(r for r in ALL_RULES if r.id == "PERF-007")
    (tmp_path / name).write_text(text, encoding="utf-8")
    assert rule.run(tmp_path, language)
