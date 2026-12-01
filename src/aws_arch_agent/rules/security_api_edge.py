from __future__ import annotations
from pathlib import Path
from typing import List
from aws_arch_agent.models import Finding
from aws_arch_agent.rules.base import Rule, code_glob
from aws_arch_agent.rules.cdk_patterns import construct, enum_ref, pick, prop
from aws_arch_agent.rules.scope import findings_for_unmatched
from aws_arch_agent.tools.rg import rg

# Known-bad listener policies. RECOMMENDED_TLS and TLS12* are not in this set.
_BAD_SSL = (
    r"ELBSecurityPolicy-2015-\d+|ELBSecurityPolicy-2016-0[8]"
    r"|ELBSecurityPolicy-TLS-1-[01]\b|SslPolicy\.TLS1[01]\b"
)
_GOOD_SSL = (
    r"RECOMMENDED_TLS|TLS12|TLS13|TLS_1_2|TLS-1-2|TLS-1-3|FS-1-2"
    r"|FIPS_TLS|FORWARD_SECRECY_TLS12|ELBSecurityPolicy-TLS13|ELBSecurityPolicy-FS-"
)

class ApiGatewayAuthMissing(Rule):
    id = "SEC-009"
    title = "API Gateway missing authentication"
    category = "Security"
    severity = "High"
    themes = ("identity", "network-exposure",)
    recommendation = (
        "Configure API Gateway authentication (API keys, IAM, Cognito User Pools, or Lambda "
        "authorizer). In CDK: defaultAuthorizer or authorizationType"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        api_pat = pick(language, r'new\s+(apigateway\.(RestApi|HttpApi)|RestApi|HttpApi)\(', r'(apigateway\.(RestApi|HttpApi)|RestApi|HttpApi)\(', lambda lang: construct(lang, "RestApi", "HttpApi"))
        apis = rg(repo_path, api_pat, glob=code_glob(language))
        auth = rg(repo_path, pick(language, r'authorizer|authorizationType|ApiKeyRequired|CognitoUserPoolsAuthorizer|LambdaAuthorizer', r'authorizer|authorizationType|ApiKeyRequired|CognitoUserPoolsAuthorizer|LambdaAuthorizer', lambda lang: "|".join(prop(lang, p) for p in ("authorizer", "defaultAuthorizer", "authorizationType", "apiKeyRequired")) + "|CognitoUserPoolsAuthorizer|LambdaAuthorizer"), glob=code_glob(language))
        out: List[Finding] = []
        if apis and not auth:
            f, ln, txt = apis[0]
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



class ApiGatewayTlsVersion(Rule):
    id = "SEC-010"
    title = "API Gateway may not enforce TLS 1.2+"
    category = "Security"
    severity = "Medium"
    themes = ("data-protection", "network-exposure",)
    recommendation = (
        "Enforce TLS 1.2+ for API Gateway custom domains. In CDK: securityPolicy: "
        "apigateway.SecurityPolicy.TLS_1_2"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        api_pat = pick(language, r'new\s+(apigateway\.(RestApi|HttpApi|DomainName)|RestApi|HttpApi|DomainName)\(', r'(apigateway\.(RestApi|HttpApi|DomainName)|RestApi|HttpApi|DomainName)\(', lambda lang: construct(lang, "RestApi", "HttpApi", "DomainName"))
        apis = rg(repo_path, api_pat, glob=code_glob(language))
        tls = rg(repo_path, pick(language, r'securityPolicy.*TLS_1_2|minimumTlsVersion', r'securityPolicy.*TLS_1_2|minimumTlsVersion', lambda lang: prop(lang, "securityPolicy") + ".*TLS_1_2|" + prop(lang, "minimumTlsVersion")), glob=code_glob(language))
        out: List[Finding] = []
        if apis and not tls:
            f, ln, txt = apis[0]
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



class AlbHttpsRedirect(Rule):
    id = "SEC-011"
    title = "ALB/NLB not enforcing HTTPS redirect"
    category = "Security"
    severity = "High"
    themes = ("data-protection",)
    recommendation = (
        "Configure an HTTP to HTTPS redirect. An HTTPS listener alone does not redirect HTTP. "
        "In CDK: ListenerAction.redirect({ protocol: 'HTTPS' })."
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        alb_pat = pick(language, r'new\s+elbv2\.(ApplicationLoadBalancer|NetworkLoadBalancer)\(', r'elbv2\.(ApplicationLoadBalancer|NetworkLoadBalancer)\(', lambda lang: construct(lang, "ApplicationLoadBalancer", "NetworkLoadBalancer"))
        albs = rg(repo_path, alb_pat, glob=code_glob(language))
        redirect = rg(
            repo_path,
            pick(language, r"addRedirect|add_redirect|HttpsRedirect|ListenerAction\.redirect", r"addRedirect|add_redirect|HttpsRedirect|ListenerAction\.redirect", r"\.[aA]ddRedirect\s*\(|HttpsRedirect|ListenerAction[._][rR]edirect"),
            glob=code_glob(language),
        )
        return findings_for_unmatched(
            self,
            albs,
            redirect,
            self.recommendation,
        )



class AlbSslPolicy(Rule):
    id = "SEC-012"
    title = "ALB using insecure SSL/TLS policy"
    category = "Security"
    severity = "Medium"
    themes = ("data-protection", "network-exposure",)
    recommendation = (
        "Use a TLS 1.2+ policy such as ELBSecurityPolicy-TLS13-1-2-2021-06. "
        "In CDK: sslPolicy: elbv2.SslPolicy.RECOMMENDED_TLS."
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        alb_pat = pick(language, r'new\s+elbv2\.ApplicationLoadBalancer\(', r'elbv2\.ApplicationLoadBalancer\(', lambda lang: construct(lang, "ApplicationLoadBalancer"))
        glob = code_glob(language)
        albs = rg(repo_path, alb_pat, glob=glob)
        good = rg(repo_path, _GOOD_SSL, glob=glob)
        bad = rg(repo_path, _BAD_SSL, glob=glob)
        findings = findings_for_unmatched(self, albs, good + bad, self.recommendation)
        findings.extend(findings_for_unmatched(self, bad, [], self.recommendation))
        return findings



class CloudFrontHttpsOnly(Rule):
    id = "SEC-018"
    title = "CloudFront not enforcing HTTPS"
    category = "Security"
    severity = "High"
    themes = ("data-protection", "network-exposure",)
    recommendation = (
        "Enforce HTTPS on CloudFront. In CDK: viewerProtocolPolicy: "
        "cloudfront.ViewerProtocolPolicy.HTTPS_ONLY or REDIRECT_TO_HTTPS."
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        cf_pat = pick(language, r'new\s+cloudfront\.(Distribution|CloudFrontWebDistribution)\(', r'cloudfront\.(Distribution|CloudFrontWebDistribution)\(', lambda lang: construct(lang, "Distribution", "CloudFrontWebDistribution"))
        distros = rg(repo_path, cf_pat, glob=code_glob(language))
        https = rg(
            repo_path,
            pick(language, r"ViewerProtocolPolicy\.(?:REDIRECT_TO_HTTPS|HTTPS_ONLY)|https-only|https_only", r"ViewerProtocolPolicy\.(?:REDIRECT_TO_HTTPS|HTTPS_ONLY)|https-only|https_only", lambda lang: "|".join((enum_ref(lang, "ViewerProtocolPolicy", "REDIRECT_TO_HTTPS"), enum_ref(lang, "ViewerProtocolPolicy", "HTTPS_ONLY"), "https-only"))),
            glob=code_glob(language),
        )
        return findings_for_unmatched(
            self,
            distros,
            https,
            self.recommendation,
        )



class CloudFrontLegacyTls(Rule):
    id = "SEC-019"
    title = "CloudFront using legacy SSL/TLS"
    category = "Security"
    severity = "Medium"
    themes = ("data-protection", "network-exposure",)
    recommendation = (
        "Use TLS 1.2+ for CloudFront custom SSL certificates. In CDK: minimumProtocolVersion: "
        "cloudfront.SecurityPolicyProtocol.TLS_V1_2_2021"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        cf_pat = pick(language, r'new\s+cloudfront\.(Distribution|CloudFrontWebDistribution)\(', r'cloudfront\.(Distribution|CloudFrontWebDistribution)\(', lambda lang: construct(lang, "Distribution", "CloudFrontWebDistribution"))
        distros = rg(repo_path, cf_pat, glob=code_glob(language))
        tls = rg(repo_path, pick(language, r'minimumProtocolVersion.*TLSv1\.2|SecurityPolicyProtocol\.TLS_V1_2', r'minimumProtocolVersion.*TLSv1\.2|SecurityPolicyProtocol\.TLS_V1_2', lambda lang: prop(lang, "minimumProtocolVersion") + r".*TLSv1\.2|SecurityPolicyProtocol[._]TLS_V1_2"), glob=code_glob(language))
        out: List[Finding] = []
        if distros and not tls:
            f, ln, txt = distros[0]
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



class AppSyncLogging(Rule):
    id = "SEC-048"
    title = "AppSync API logging not enabled"
    category = "Security"
    severity = "Low"
    themes = ("observability", "security-baseline",)
    recommendation = (
        "Enable logging for AppSync APIs for audit and troubleshooting. In CDK: logConfig with "
        "fieldLogLevel"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        appsync_pat = pick(language, r'new\s+appsync\.(GraphqlApi|CfnGraphQLApi)\(', r'appsync\.(GraphqlApi|CfnGraphQLApi)\(', lambda lang: construct(lang, "GraphqlApi", "CfnGraphQLApi"))
        apis = rg(repo_path, appsync_pat, glob=code_glob(language))
        logging = rg(repo_path, pick(language, r'logConfig|fieldLogLevel', r'logConfig|fieldLogLevel', lambda lang: "|".join(prop(lang, p) for p in ("logConfig", "fieldLogLevel"))), glob=code_glob(language))
        out: List[Finding] = []
        if apis and not logging:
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



class AppSyncWaf(Rule):
    id = "SEC-049"
    title = "AppSync API not protected by WAF"
    category = "Security"
    severity = "Low"
    themes = ("network-exposure",)
    recommendation = (
        "Consider AWS WAF for AppSync GraphQL APIs to protect against abuse and injection attacks"
    )

    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        appsync_pat = pick(language, r'new\s+appsync\.(GraphqlApi|CfnGraphQLApi)\(', r'appsync\.(GraphqlApi|CfnGraphQLApi)\(', lambda lang: construct(lang, "GraphqlApi", "CfnGraphQLApi"))
        apis = rg(repo_path, appsync_pat, glob=code_glob(language))
        waf = rg(repo_path, r'CfnWebACL|wafv2.*GraphQL', glob=code_glob(language))
        out: List[Finding] = []
        if apis and not waf:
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


