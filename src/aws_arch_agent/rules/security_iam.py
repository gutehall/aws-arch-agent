from __future__ import annotations
import re
from pathlib import Path
from typing import List, cast
from aws_arch_agent.models import Finding, Severity
from aws_arch_agent.rules.base import Rule, cdk_bool_prop, code_glob
from aws_arch_agent.rules.cdk_patterns import STACK_CLASS, bool_prop, construct, enum_ref, pick, prop
from aws_arch_agent.rules.scope import findings_for_unmatched, findings_when_same_file
from aws_arch_agent.tools.files import read_text_safe
from aws_arch_agent.tools.rg import rg

# First action value is "*" or a service wildcard such as "s3:*".
_WILDCARD_ACTION = (
    r"""(?i)(?:\bactions?\b|["']Action["'])\s*[:=]\s*\[?\s*["'](?:\*|[A-Za-z0-9-]+:\*)["']"""
)
_WILDCARD_RESOURCE = r"""(?i)(?:\bresources?\b|["']Resources?["'])\s*[:=]\s*\[?\s*["']\*["']"""
# ManagedPolicy.fromAwsManagedPolicyName with AdministratorAccess (Python: from_aws_managed_policy_name),
# or its ARN in fromManagedPolicyArn. AdministratorAccess-Amplify and similar are scoped.
_ADMIN_POLICY = (
    r"""(?:fromAwsManagedPolicyName|from_aws_managed_policy_name)\(\s*["']AdministratorAccess["']\s*\)"""
    r"""|:iam::aws:policy/AdministratorAccess["'`]"""
)


class IamWildcardAction(Rule):
    id = "SEC-001"
    title = "IAM policy uses wildcard actions"
    category = "Security"
    severity = "High"
    themes = ("identity",)
    recommendation = (
        "Restrict IAM actions to the minimum required (least privilege). Avoid '*' where "
        "possible."
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        hits = rg(repo_path, _WILDCARD_ACTION, glob=code_glob(language))
        out: List[Finding] = []
        for f, ln, txt in hits:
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



class IamWildcardResource(Rule):
    id = "SEC-002"
    title = "IAM policy uses wildcard resources"
    category = "Security"
    severity = "High"
    themes = ("identity",)
    recommendation = (
        "Restrict IAM resources to specific ARNs. Avoid '*' for resources where possible."
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        hits = rg(repo_path, _WILDCARD_RESOURCE, glob=code_glob(language))
        out: List[Finding] = []
        for f, ln, txt in hits:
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



class IamAdministratorAccess(Rule):
    id = "SEC-067"
    title = "IAM principal has full admin access"
    category = "Security"
    severity = "High"
    themes = ("identity",)
    recommendation = (
        "AdministratorAccess lets this principal do anything in the account, so a "
        "leaked credential or a bug has no limit (Security Hub IAM.1). Grant only the "
        "actions and resources it needs, for example with grant methods such as "
        "bucket.grantRead(role)."
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        suggested = pick(
            language,
            "role.addToPolicy(new iam.PolicyStatement({\n"
            "  actions: ['s3:GetObject'],\n"
            "  resources: [bucket.arnForObjects('*')],\n"
            "}));  // or bucket.grantRead(role)",
            "role.add_to_policy(iam.PolicyStatement(\n"
            "    actions=['s3:GetObject'],\n"
            "    resources=[bucket.arn_for_objects('*')],\n"
            "))  # or bucket.grant_read(role)",
            {
                "java": "role.addToPolicy(PolicyStatement.Builder.create()\n"
                "    .actions(List.of(\"s3:GetObject\"))\n"
                "    .resources(List.of(bucket.arnForObjects(\"*\")))\n"
                "    .build());  // or bucket.grantRead(role)",
                "csharp": "role.AddToPolicy(new PolicyStatement(new PolicyStatementProps\n{\n"
                "    Actions = new[] { \"s3:GetObject\" },\n"
                "    Resources = new[] { bucket.ArnForObjects(\"*\") },\n"
                "}));  // or bucket.GrantRead(role)",
                "go": "role.AddToPolicy(awsiam.NewPolicyStatement(&awsiam.PolicyStatementProps{\n"
                "\tActions:   jsii.Strings(\"s3:GetObject\"),\n"
                "\tResources: jsii.Strings(bucket.ArnForObjects(jsii.String(\"*\"))),\n"
                "}))  // or bucket.GrantRead(role, nil)",
            },
        )
        return [
            Finding(
                id=self.id,
                title=self.title,
                severity="High",
                category=self.category,
                file=f,
                line=ln,
                evidence=txt,
                recommendation=self.recommendation,
                suggested_code=suggested,
            )
            for f, ln, txt in rg(repo_path, _ADMIN_POLICY, glob=code_glob(language))
        ]



class KmsKeyPolicyWildcard(Rule):
    id = "SEC-007"
    title = "KMS key policy may use wildcard principal"
    category = "Security"
    severity = "High"
    themes = ("identity", "data-protection",)
    recommendation = (
        "Restrict KMS key policy to specific principals (IAM roles/users). Avoid Principal '*'."
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        kms = rg(repo_path, r"kms\.(Key|Alias)|aws_kms\.(Key|Alias)|KMS", glob=code_glob(language))
        wildcard = rg(
            repo_path,
            r'Principal\s*[:=]\s*["\']?\*["\']?|Principal\s*:\s*\{[^}]*\*',
            glob=code_glob(language),
        )
        return findings_when_same_file(
            self,
            kms,
            wildcard,
            self.recommendation,
        )



class SecretsManagerRotation(Rule):
    id = "SEC-015"
    title = "Secrets Manager rotation not enabled"
    category = "Security"
    severity = "Medium"
    themes = ("data-protection",)
    recommendation = (
        "Enable automatic rotation for Secrets Manager secrets. In CDK: "
        "secret.addRotationSchedule()"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        secret_pat = pick(language, r'new\s+secretsmanager\.Secret\(', r'secretsmanager\.Secret\(', lambda lang: construct(lang, "Secret"))
        secrets = rg(repo_path, secret_pat, glob=code_glob(language))
        rotation = rg(repo_path, pick(language, r'addRotationSchedule|rotationSchedule', r'addRotationSchedule|rotationSchedule', lambda lang: r"\.[aA]ddRotationSchedule\s*\(|" + prop(lang, "rotationSchedule")), glob=code_glob(language))
        out: List[Finding] = []
        if secrets and not rotation:
            f, ln, txt = secrets[0]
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



class HardcodedSecrets(Rule):
    id = "SEC-016"
    title = "Potential hardcoded credentials/secrets in code"
    category = "Security"
    severity = "High"
    themes = ("identity", "data-protection",)
    recommendation = (
        "Never hardcode secrets. Use AWS Secrets Manager, Systems Manager Parameter Store, or "
        "environment variables."
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        # Look for common patterns of hardcoded secrets
        patterns = [
            r'password\s*[:=]\s*["\'][^"\']{8,}["\']',
            r'api[_-]?key\s*[:=]\s*["\'][^"\']{16,}["\']',
            r'secret\s*[:=]\s*["\'][^"\']{16,}["\']',
            r'access[_-]?key\s*[:=]\s*["\']AKIA[0-9A-Z]{16}["\']',
        ]
        out: List[Finding] = []
        for pattern in patterns:
            hits = rg(repo_path, pattern, glob=code_glob(language), max_hits=3)
            for f, ln, txt in hits:
                # Skip test files and examples
                if 'test' in f.lower() or 'example' in f.lower() or 'sample' in f.lower():
                    continue
                out.append(Finding(
                    id=self.id,
                    title=self.title,
                    severity="High",
                    category=self.category,
                    file=f,
                    line=ln,
                    evidence=txt[:100] + "...",
                    recommendation=self.recommendation,
                ))
        return out[:5]  # Limit to 5 findings to avoid noise



class LambdaEnvSecrets(Rule):
    id = "SEC-017"
    title = "Lambda environment variables may contain secrets"
    category = "Security"
    severity = "Medium"
    themes = ("data-protection",)
    recommendation = (
        "Avoid storing secrets in Lambda environment variables. Use Secrets Manager or Parameter "
        "Store with proper IAM permissions."
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        env_secrets = rg(repo_path, r'environment\s*:\s*\{[^}]*(password|secret|key|token)[^}]*\}', glob=code_glob(language))
        out: List[Finding] = []
        for f, ln, txt in env_secrets[:3]:
            out.append(Finding(
                id=self.id,
                title=self.title,
                severity="Medium",
                category=self.category,
                file=f,
                line=ln,
                evidence=txt[:100],
                recommendation=self.recommendation,
            ))
        return out



class KmsKeyRotation(Rule):
    id = "SEC-023"
    title = "KMS key rotation not enabled"
    category = "Security"
    severity = "Low"
    themes = ("data-protection",)
    recommendation = (
        "Enable automatic key rotation for KMS customer-managed keys. In CDK: enableKeyRotation: "
        "true"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        kms_pat = pick(language, r'new\s+kms\.Key\(', r'kms\.Key\(', lambda lang: construct(lang, "Key"))
        keys = rg(repo_path, kms_pat, glob=code_glob(language))
        rotation = rg(
            repo_path,
            cdk_bool_prop("enableKeyRotation"),
            glob=code_glob(language),
        )
        return findings_for_unmatched(
            self,
            keys,
            rotation,
            self.recommendation,
        )



class SecurityHubNotEnabled(Rule):
    id = "SEC-026"
    title = "Security Hub not enabled"
    category = "Security"
    severity = "Low"
    themes = ("security-baseline",)
    recommendation = (
        "Consider enabling AWS Security Hub for centralized security and compliance monitoring"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        securityhub = rg(repo_path, r'CfnHub|securityhub\.CfnHub', glob=code_glob(language))
        if not securityhub:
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
        return []



class GuardDutyNotEnabled(Rule):
    id = "SEC-027"
    title = "GuardDuty not enabled"
    category = "Security"
    severity = "Low"
    themes = ("observability", "security-baseline",)
    recommendation = "Consider enabling Amazon GuardDuty for intelligent threat detection"

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        guardduty = rg(repo_path, r'CfnDetector|guardduty\.CfnDetector', glob=code_glob(language))
        if not guardduty:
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
        return []



class SsmParameterEncryption(Rule):
    id = "SEC-033"
    title = "SSM Parameter Store not using SecureString"
    category = "Security"
    severity = "Medium"
    themes = ("data-protection",)
    recommendation = (
        "Use SecureString type for sensitive SSM parameters. In CDK: type: "
        "ssm.ParameterType.SECURE_STRING"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        ssm_pat = pick(language, r'new\s+ssm\.(StringParameter|CfnParameter)\(', r'ssm\.(StringParameter|CfnParameter)\(', lambda lang: construct(lang, "StringParameter", "CfnParameter"))
        params = rg(repo_path, ssm_pat, glob=code_glob(language))
        secure = rg(repo_path, pick(language, r'ParameterType\.SECURE_STRING|type.*SecureString', r'ParameterType\.SECURE_STRING|type.*SecureString', lambda lang: enum_ref(lang, "ParameterType", "SECURE_STRING") + "|" + prop(lang, "type") + ".*SecureString"), glob=code_glob(language))
        out: List[Finding] = []
        if params and not secure:
            f, ln, txt = params[0]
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



class CognitoMfaMissing(Rule):
    id = "SEC-034"
    title = "Cognito User Pool MFA not required"
    category = "Security"
    severity = "High"
    themes = ("identity",)
    recommendation = (
        "Require MFA for Cognito User Pools to enhance security. In CDK: mfa: "
        "cognito.Mfa.REQUIRED"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        cognito_pat = pick(language, r'new\s+cognito\.UserPool\(', r'cognito\.UserPool\(', lambda lang: construct(lang, "UserPool"))
        pools = rg(repo_path, cognito_pat, glob=code_glob(language))
        mfa = rg(repo_path, pick(language, r'mfa\s*:\s*cognito\.Mfa\.REQUIRED|mfa.*REQUIRED', r'mfa\s*:\s*cognito\.Mfa\.REQUIRED|mfa.*REQUIRED', lambda lang: enum_ref(lang, "Mfa", "REQUIRED")), glob=code_glob(language))
        out: List[Finding] = []
        if pools and not mfa:
            f, ln, txt = pools[0]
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



class CognitoPasswordPolicy(Rule):
    id = "SEC-035"
    title = "Cognito User Pool password policy may be weak"
    category = "Security"
    severity = "Medium"
    themes = ("identity",)
    recommendation = (
        "Configure strong password policy for Cognito (min 12 chars, require uppercase, "
        "lowercase, numbers, symbols). In CDK: passwordPolicy property"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        cognito_pat = pick(language, r'new\s+cognito\.UserPool\(', r'cognito\.UserPool\(', lambda lang: construct(lang, "UserPool"))
        pools = rg(repo_path, cognito_pat, glob=code_glob(language))
        policy = rg(repo_path, pick(language, r'passwordPolicy\s*:|minLength.*12|requireUppercase.*true', r'passwordPolicy\s*:|minLength.*12|requireUppercase.*true', lambda lang: "|".join((prop(lang, "passwordPolicy"), prop(lang, "minLength") + ".*12", bool_prop(lang, "requireUppercase")))), glob=code_glob(language))
        return findings_for_unmatched(
            self,
            pools,
            policy,
            self.recommendation,
        )



class CognitoAdvancedSecurity(Rule):
    id = "SEC-036"
    title = "Cognito advanced security features not enabled"
    category = "Security"
    severity = "Low"
    themes = ("identity",)
    recommendation = (
        "Enable advanced security features for Cognito (adaptive authentication, compromised "
        "credentials check). In CDK: advancedSecurityMode: cognito.AdvancedSecurityMode.ENFORCED"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        cognito_pat = pick(language, r'new\s+cognito\.UserPool\(', r'cognito\.UserPool\(', lambda lang: construct(lang, "UserPool"))
        pools = rg(repo_path, cognito_pat, glob=code_glob(language))
        advanced = rg(repo_path, pick(language, r'advancedSecurityMode.*ENFORCED|userPoolAddOns', r'advancedSecurityMode.*ENFORCED|userPoolAddOns', lambda lang: prop(lang, "advancedSecurityMode") + ".*ENFORCED|" + prop(lang, "userPoolAddOns")), glob=code_glob(language))
        out: List[Finding] = []
        if pools and not advanced:
            f, ln, txt = pools[0]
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



class StackTerminationProtection(Rule):
    id = "SEC-056"
    title = "Stack termination protection not enabled"
    category = "Security"
    severity = "Medium"
    themes = ("resilience", "data-protection",)
    recommendation = (
        "Enable termination protection for production stacks. In CDK Stack props: "
        "terminationProtection: true"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        stack_pat = pick(language, r'class\s+\w+\s+extends\s+Stack|super\(scope.*Stack', r'class.*Stack\)|Stack\(scope', STACK_CLASS)
        stacks = rg(repo_path, stack_pat, glob=code_glob(language))
        protection = rg(repo_path, cdk_bool_prop("terminationProtection"), glob=code_glob(language))
        out: List[Finding] = []
        if stacks and not protection:
            f, ln, txt = stacks[0]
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



class MacieNotEnabled(Rule):
    id = "SEC-065"
    title = "Amazon Macie not enabled for sensitive data discovery"
    category = "Security"
    severity = "Low"
    themes = ("data-protection",)
    recommendation = (
        "Consider enabling Amazon Macie for automated discovery of sensitive data in S3 buckets."
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        s3_buckets = rg(repo_path, pick(language, r'new\s+s3\.Bucket\(', r's3\.Bucket\(', lambda lang: construct(lang, "Bucket")), glob=code_glob(language))
        macie = rg(repo_path, r'macie|Macie|CfnSession', glob=code_glob(language))
        out: List[Finding] = []
        if s3_buckets and not macie:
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



# CDK constructs of IAM users. `aws_iam.User(` (Python) matches as well.
_IAM_USER = r"iam\.(?:Cfn)?User\("
_USER_CALL = re.compile(r"iam\.(Cfn)?User\(")
# `const user = new iam.User(` / `self.user = aws_iam.User(`: the name methods are called on.
_USER_VARIABLE = re.compile(
    r"\b([A-Za-z_]\w*)\s*(?::\s*[\w.<>]+\s*)?=\s*(?:new\s+)?[\w.]*iam\.(?:Cfn)?User\("
)
_USER_PASSWORD = re.compile(r"\bpassword\s*[:=]")
_CFN_LOGIN_PROFILE = re.compile(r"\b(?:loginProfile|login_profile)\s*[:=]")
_USER_MANAGED_POLICIES = re.compile(r"\b(?:managedPolicies|managed_policies)\s*[:=]")
_CFN_USER_POLICIES = re.compile(
    r"\b(?:policies|managedPolicyArns|managed_policy_arns)\s*[:=]"
)
_USER_POLICY_METHODS = (
    r"addManagedPolicy|add_managed_policy|addToPolicy|add_to_policy|addToPrincipalPolicy"
    r"|add_to_principal_policy|attachInlinePolicy|attach_inline_policy"
)
_POLICY_CALL = re.compile(r"iam\.(?:Policy|ManagedPolicy|CfnPolicy|CfnManagedPolicy)\(")
_POLICY_USERS = re.compile(r"\busers\s*[:=]")
_ATTACH_TO_USER = re.compile(r"\.(?:attachToUser|attach_to_user)\(")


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


def _line_at(text: str, offset: int) -> tuple[int, str]:
    """1-based line number and stripped text of the line holding offset."""
    start = text.rfind("\n", 0, offset) + 1
    end = text.find("\n", offset)
    return text.count("\n", 0, offset) + 1, text[start:end if end != -1 else None].strip()


def _files_with(repo_path: Path, pattern: str, language: str) -> list[tuple[str, str]]:
    """(path, text) of each code file with a hit, in the order rg returns them."""
    seen: list[str] = []
    for f, _ln, _txt in rg(repo_path, pattern, glob=code_glob(language)):
        if f not in seen:
            seen.append(f)
    return [(f, read_text_safe(repo_path / f)) for f in seen]


class _IamUserRule(Rule):
    """A CDK rule that reads the arguments of iam.User and iam.CfnUser calls."""

    category = "Security"

    def _finding(self, file: str, text: str, offset: int) -> Finding:
        line, evidence = _line_at(text, offset)
        return Finding(
            id=self.id,
            title=self.title,
            severity=cast(Severity, self.severity),
            category=self.category,
            file=file,
            line=line,
            evidence=evidence,
            recommendation=self.recommendation,
        )


class IamUserConsolePassword(_IamUserRule):
    id = "SEC-069"
    themes = ("identity",)
    title = "IAM user has a console password"
    severity = "Medium"
    recommendation = (
        "Give people access through IAM Identity Center or a federated identity provider "
        "(SAML 2.0 or OIDC) and roles, not IAM users with console passwords, so joiners and "
        "leavers are handled in one place and sessions use temporary credentials. In CDK: "
        "sso.CfnPermissionSet and sso.CfnAssignment, or iam.SamlProvider with a role."
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        out: List[Finding] = []
        for f, text in _files_with(repo_path, _IAM_USER, language):
            for call in _USER_CALL.finditer(text):
                args = _call_args(text, call.end() - 1)
                pattern = _CFN_LOGIN_PROFILE if call.group(1) else _USER_PASSWORD
                if pattern.search(args):
                    out.append(self._finding(f, text, call.start()))
        return out


class IamAccessKeyCreated(_IamUserRule):
    id = "SEC-070"
    themes = ("identity",)
    title = "IAM access key is created in the code"
    severity = "Medium"
    recommendation = (
        "An access key is a long-lived credential, and CDK puts its secret in the stack. Use "
        "roles with temporary credentials instead: an IAM role for AWS compute, IAM Roles "
        "Anywhere for workloads outside AWS, and OIDC federation for CI. If a key cannot be "
        "avoided, keep it in Secrets Manager and rotate it."
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        return [
            Finding(
                id=self.id,
                title=self.title,
                severity="Medium",
                category=self.category,
                file=f,
                line=ln,
                evidence=txt,
                recommendation=self.recommendation,
            )
            for f, ln, txt in rg(repo_path, r"iam\.(?:Cfn)?AccessKey\(", glob=code_glob(language))
        ]


class IamUserDirectPolicies(_IamUserRule):
    id = "SEC-071"
    themes = ("identity",)
    title = "IAM user has policies attached directly"
    severity = "Low"
    recommendation = (
        "Attach policies to an IAM group for the job function and add the user to it, so "
        "permissions are not managed one person at a time (Security Hub IAM.2). In CDK: "
        "group.addManagedPolicy(...) and group.addUser(user), or groups: [group] on the user."
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        out: List[Finding] = []
        for f, text in _files_with(repo_path, _IAM_USER, language):
            for call in _USER_CALL.finditer(text):
                args = _call_args(text, call.end() - 1)
                pattern = _CFN_USER_POLICIES if call.group(1) else _USER_MANAGED_POLICIES
                if pattern.search(args):
                    out.append(self._finding(f, text, call.start()))
            names = sorted({m.group(1) for m in _USER_VARIABLE.finditer(text)})
            if names:
                calls = re.compile(
                    rf"\b(?:{'|'.join(map(re.escape, names))})\.(?:{_USER_POLICY_METHODS})\("
                )
                out.extend(self._finding(f, text, m.start()) for m in calls.finditer(text))
                for call in _POLICY_CALL.finditer(text):
                    if _POLICY_USERS.search(_call_args(text, call.end() - 1)):
                        out.append(self._finding(f, text, call.start()))
                matches = _ATTACH_TO_USER.finditer(text)
                out.extend(self._finding(f, text, m.start()) for m in matches)
        return out
