"""V1 pipeline: collect files, run rules, optional LLM verdicts, return report."""
from __future__ import annotations

import json
import logging
import re
from pathlib import Path
from typing import Literal, cast

from aws_arch_agent.models import IacSource, RepoContext, Finding
from aws_arch_agent.rules.registry import ALL_RULES
from aws_arch_agent.rules.repo_practices import REPO_RULES
from aws_arch_agent.rules.sustainability import REPO_NOTE_RULE_IDS
from aws_arch_agent.rules.cf_template import (
    run_cf_rules_from_paths,
    run_resource_checks,
    terraform_variable_findings,
)
from aws_arch_agent.rules.cards import catalog_titles
from aws_arch_agent.rules.fix_snippets import attach_fixes
from aws_arch_agent.rules.resource_model import TF_MODULE_CALL
from aws_arch_agent.rules.terraform_model import (
    TerraformError,
    find_modules,
    load_plan_modules,
    module_call_notes,
    plan_module_calls,
    resources_from_terraform,
    variables_from_terraform,
)
from aws_arch_agent.rules.runner import filter_by_severity, run_all_rules
from aws_arch_agent.rules import account, cf_template, effort, environments, nonprod, regions, stack_cost, themes
from aws_arch_agent.rules import ai_gate, usage_signals, well_architected
from aws_arch_agent import suppressions
from aws_arch_agent.rules.tag_policy import TagPolicy, policy_checked, use_tag_policy
from aws_arch_agent.report.markdown import render_markdown
from aws_arch_agent.agent.verdicts import apply_verdicts, judge_batches
from aws_arch_agent.agent.verdicts import prompt_need as verdict_prompt_need
from aws_arch_agent.agent.hypotheses import find_hypotheses, hypothesis_catalog
from aws_arch_agent.agent.hypotheses import prompt_need as hypothesis_prompt_need
from aws_arch_agent.progress import report
from aws_arch_agent.tools import llm as llm_tools
from aws_arch_agent.tools.llm import NO_LLM, LLMClient, LLMResult, aggregate_results
from aws_arch_agent.tools.files import iter_files, read_text_safe, truncation_notes, walk_files
from aws_arch_agent.tools.cdk_synth import cdk_manifest_languages, list_templates_from_path
from aws_arch_agent.tools.cfn_yaml import SAM_TRANSFORM, is_cf_template, is_sam_template
from aws_arch_agent.tools.paths import to_repo_relative
from aws_arch_agent.tools.rg import limit_to_files

logger = logging.getLogger(__name__)


RepoLanguage = Literal["typescript", "python", "java", "go", "csharp", "unknown"]
# Every language the CDK source rules read; `unknown` (mixed or unidentified) runs them all.
CDK_LANGUAGES: tuple[str, ...] = ("typescript", "python", "java", "go", "csharp")
IAC_CHOICES: tuple[str, ...] = ("auto", "cdk", "cloudformation", "terraform")


class IacError(ValueError):
    """An explicit --iac source has no matching files in the repo."""


_PYTHON_CMD = re.compile(
    r"(?:^|[\s\"'/])python(?:\d+(?:\.\d+)*)?(?=$|[\s\"'])",
    re.IGNORECASE,
)


def _cdk_app_command(repo_path: Path) -> str | None:
    """Return the cdk.json app command, or None when it is missing or unreadable."""
    cdk_json = repo_path / "cdk.json"
    if not cdk_json.is_file():
        return None
    try:
        data = json.loads(cdk_json.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeError):
        return None
    if not isinstance(data, dict):
        return None
    app = data.get("app")
    if isinstance(app, str) and app.strip():
        return app.strip()
    return None


_JAVA_CMD = re.compile(r"(?:^|[\s/])(?:mvn|mvnw|gradle|gradlew)\b|exec:java", re.IGNORECASE)
_GO_CMD = re.compile(r"(?:^|[\s/])go\s+run\b", re.IGNORECASE)
_DOTNET_CMD = re.compile(r"(?:^|[\s/])dotnet\b", re.IGNORECASE)


def _command_languages(app: str) -> set[str]:
    langs: set[str] = set()
    if _PYTHON_CMD.search(app) or re.search(r"\.py\b", app, re.IGNORECASE):
        langs.add("python")
    lowered = app.lower()
    if "npx" in lowered or "ts-node" in lowered or re.search(r"\.ts\b", app, re.IGNORECASE):
        langs.add("typescript")
    if _JAVA_CMD.search(app):
        langs.add("java")
    if _GO_CMD.search(app):
        langs.add("go")
    if _DOTNET_CMD.search(app):
        langs.add("csharp")
    return langs


def _package_has_cdk(repo_path: Path) -> bool:
    package_json = repo_path / "package.json"
    if not package_json.is_file():
        return False
    try:
        data = json.loads(package_json.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeError):
        return False
    if not isinstance(data, dict):
        return False
    for section in ("dependencies", "devDependencies", "peerDependencies"):
        deps = data.get(section)
        if not isinstance(deps, dict):
            continue
        for name in deps:
            if name == "aws-cdk-lib" or name.startswith("@aws-cdk/"):
                return True
    return False


def _has_bin_ts(repo_path: Path) -> bool:
    bin_dir = repo_path / "bin"
    if not bin_dir.is_dir():
        return False
    try:
        return any(bin_dir.glob("*.ts"))
    except (PermissionError, OSError):
        return False


def detect_language(repo_path: Path) -> RepoLanguage:
    """Return 'typescript', 'python', 'java', 'go', 'csharp', or 'unknown' from repo contents.

    unknown means every CDK language is scanned. A Python CDK app is not treated
    as TypeScript just because cdk.json exists. Java, Go and C# need their build manifest to
    name the CDK library (pom.xml or build.gradle, go.mod, a *.csproj).
    """
    app = _cdk_app_command(repo_path)
    from_command = _command_languages(app) if app else set()
    # Java, Go and C# need their manifest; the command alone does not pick them.
    others = cdk_manifest_languages(repo_path)
    typescript = "typescript" in from_command or _has_bin_ts(repo_path) or _package_has_cdk(repo_path)
    python = "python" in from_command or (repo_path / "app.py").is_file()
    py_project = (repo_path / "requirements.txt").is_file() or (repo_path / "pyproject.toml").is_file()
    if py_project and not typescript and not others:
        python = True
    # package.json alone is a TypeScript CDK app. It does not override a Python, Java, Go or
    # C# app (a JVM build often carries an empty package.json for tooling).
    if (repo_path / "package.json").is_file() and not python and not others:
        typescript = True

    found = [lang for lang, on in (("typescript", typescript), ("python", python)) if on] + sorted(others)
    if len(found) > 1:
        return "unknown"
    if found:
        return cast(RepoLanguage, found[0])

    saw_ts = False
    saw_py = False
    for check_dir in (repo_path, repo_path / "lib", repo_path / "bin", repo_path / "src"):
        if not check_dir.is_dir():
            continue
        try:
            saw_ts = saw_ts or any(check_dir.glob("*.ts"))
            saw_py = saw_py or any(check_dir.glob("*.py"))
        except (PermissionError, OSError):
            continue
    if saw_ts and saw_py:
        return "unknown"
    if saw_ts:
        return "typescript"
    if saw_py:
        return "python"
    return "unknown"


_PY_CDK_PACKAGE = re.compile(r"\baws[-_]cdk(?:[-_.]lib|\.)", re.IGNORECASE)


def _python_has_cdk(repo_path: Path) -> bool:
    for name in ("requirements.txt", "pyproject.toml", "setup.py"):
        path = repo_path / name
        if path.is_file() and _PY_CDK_PACKAGE.search(read_text_safe(path)):
            return True
    return False


def has_cdk_markers(repo_path: Path) -> bool:
    """True when cdk.json, a CDK app command, or a CDK package is present."""
    if (repo_path / "cdk.json").is_file() or _cdk_app_command(repo_path):
        return True
    return _package_has_cdk(repo_path) or _python_has_cdk(repo_path) or bool(cdk_manifest_languages(repo_path))


def is_terraform_file(path: Path) -> bool:
    name = path.name.lower()
    return name.endswith(".tf") or name.endswith(".tf.json")


def _has_cdk_entrypoint(repo_path: Path) -> bool:
    return _has_bin_ts(repo_path) or (repo_path / "app.py").is_file() or bool(cdk_manifest_languages(repo_path))


def detect_source(repo_path: Path, files: list[Path] | None = None) -> IacSource:
    """Return 'cdk', 'cloudformation', 'terraform', or 'mixed' from repo contents.

    CDK wins when its markers exist, so cdk.out templates and workflow YAML keep a CDK
    repo a CDK repo. 'mixed' is CloudFormation and Terraform without CDK. A repo with
    none of these falls back to 'cdk' (the source-code scan).
    """
    if has_cdk_markers(repo_path):
        return "cdk"
    if files is None:
        files = iter_files(repo_path, max_files=400)
    cloudformation = any(is_cf_template(p) for p in files)
    terraform = any(is_terraform_file(p) for p in files)
    if cloudformation and terraform:
        return "mixed"
    if cloudformation:
        return "cloudformation"
    if terraform:
        return "terraform"
    return "cdk"


def resolve_source(repo_path: Path, iac: str, files: list[Path] | None = None) -> IacSource:
    """Resolve --iac. auto detects; an explicit source with no matching files raises IacError."""
    choice = iac.strip().lower()
    if choice not in IAC_CHOICES:
        raise IacError(f"--iac must be one of {', '.join(IAC_CHOICES)} (got {iac!r})")
    if files is None:
        files = iter_files(repo_path, max_files=400)
    if choice == "auto":
        return detect_source(repo_path, files)
    if choice == "cdk":
        found = has_cdk_markers(repo_path) or _has_cdk_entrypoint(repo_path)
        label = "CDK app (cdk.json, CDK package, bin/*.ts, or app.py)"
    elif choice == "cloudformation":
        found = any(is_cf_template(p) for p in files)
        label = "CloudFormation template"
    else:
        found = any(is_terraform_file(p) for p in files)
        label = "Terraform (*.tf, *.tf.json)"
    if not found:
        raise IacError(f"--iac {choice}: no {label} files found in {repo_path}")
    return choice  # type: ignore[return-value]


_CDK_IMPORT = re.compile(
    r"aws-cdk|aws_cdk|from ['\"]constructs['\"]"
    r"|software\.amazon\.awscdk|github\.com/aws/aws-cdk-go|\busing\s+Amazon\.CDK\b"
)
_CDK_SUFFIXES = frozenset({".ts", ".js", ".py", ".java", ".go", ".cs"})
# Unit tests by naming convention: FooTest.java, FooTests.cs, foo_test.go.
# Case-sensitive, so Latest.java and Contest.cs are not tests.
_LANG_TEST_NAME = re.compile(r"(?:Tests?\.(?:java|cs)|_test\.go)$")
_TEST_DIRS = frozenset({"test", "tests", "__tests__"})


def _is_cdk_source(path: Path, repo_path: Path) -> bool:
    """App code that imports CDK. Tests and type stubs are not infrastructure."""
    name = path.name.lower()
    if path.suffix.lower() not in _CDK_SUFFIXES or name.endswith(".d.ts"):
        return False
    if ".test." in name or ".spec." in name or name.startswith("test_") or _LANG_TEST_NAME.search(path.name):
        return False
    if _TEST_DIRS.intersection(path.relative_to(repo_path).parts[:-1]):
        return False
    return bool(_CDK_IMPORT.search(read_text_safe(path)))


def iac_files(repo_path: Path, source: IacSource, max_files: int = 400) -> list[Path]:
    """The infrastructure code of this source among the files walked (--max-files)."""
    files = iter_files(repo_path, max_files=max_files)
    if source == "cdk":
        return [p for p in files if _is_cdk_source(p, repo_path)]
    return [
        p for p in files
        if (source in TEMPLATE_SOURCES and is_cf_template(p))
        or (source in TERRAFORM_SOURCES and is_terraform_file(p))
    ]


def _languages_to_scan(language: str) -> list[str]:
    """Return list of languages to run rules for (every CDK language when unknown)."""
    if language == "unknown":
        return list(CDK_LANGUAGES)
    return [language]


# Account controls an app stack does not own. Off unless rules.org or rules.include.
ORG_RULE_IDS = frozenset({
    "SEC-026", "SEC-027", "OPS-001", "OPS-014", "COST-014", "REPO-004", "REPO-007", "REPO-008",
    "REPO-012", "REPO-032", "REPO-069", "REPO-080", "REPO-133", "REPO-134", "REPO-136",
    "REPO-137", "REPO-141", "REPO-145",
    "REPO-162", "REPO-163",
    # Model invocation logging has no CloudFormation type: it is an account and Region setting.
    "CF-BEDROCK-004",
    # The --live-account cost export read (rules/account.py ORG_CONTROL_IDS), gated like REPO-069.
    "ACCT-004",
})


def _filter_rules(
    rules: list,
    include_ids: list[str] | None = None,
    exclude_ids: list[str] | None = None,
    *,
    org: bool = False,
) -> list:
    out = list(rules)
    if include_ids is not None:
        allowed = set(include_ids)
        out = [r for r in out if r.id in allowed]
    elif not org:
        live = account.live_checked()
        out = [r for r in out if r.id not in ORG_RULE_IDS or r.id in live]
    if exclude_ids is not None:
        blocked = set(exclude_ids)
        out = [r for r in out if r.id not in blocked]
    return out


def active_titles(
    rules_include: list[str] | None = None,
    rules_exclude: list[str] | None = None,
    rules_org: bool = False,
) -> dict[str, str]:
    """The catalog less what the config turned off, with the meaning of _filter_rules.

    It is not limited by source: a CDK scan still offers CF-* ids it does not run.
    """
    titles = catalog_titles()
    if rules_include is not None:
        allowed = set(rules_include)
        titles = {k: v for k, v in titles.items() if k in allowed}
    elif not rules_org:
        live = account.live_checked()
        titles = {k: v for k, v in titles.items() if k not in ORG_RULE_IDS or k in live}
    if rules_exclude is not None:
        blocked = set(rules_exclude)
        titles = {k: v for k, v in titles.items() if k not in blocked}
    return titles


# Sources scanned with the CF-* checks instead of the CDK regex pass.
TEMPLATE_SOURCES = frozenset({"cloudformation", "mixed"})
TERRAFORM_SOURCES = frozenset({"terraform", "mixed"})


def discover_templates(repo_path: Path, files: list[Path]) -> list[Path]:
    """Real CloudFormation templates in the repo, limited to the files walked (--max-files)."""
    found: list[Path] = []
    for path in files:
        found.extend(list_templates_from_path(path, real_only=True))
    return sorted(found)


def _scan_templates(
    repo_path: Path,
    templates: list[Path],
    rules_include: list[str] | None,
    rules_exclude: list[str] | None,
) -> tuple[list[Finding], list[str]]:
    """Run the shared template checks on raw CloudFormation. No synth, no CDK regex pass."""
    warnings: list[str] = []
    findings = run_cf_rules_from_paths(templates, repo_path=repo_path, warnings=warnings)
    attach_fixes(findings, "cloudformation")
    return _filter_ids(findings, rules_include, rules_exclude), warnings


def _filter_ids(
    findings: list[Finding], rules_include: list[str] | None, rules_exclude: list[str] | None
) -> list[Finding]:
    if rules_include is not None:
        allowed = set(rules_include)
        findings = [f for f in findings if f.id in allowed]
    if rules_exclude is not None:
        blocked = set(rules_exclude)
        findings = [f for f in findings if f.id not in blocked]
    return findings


def _plan_module(
    repo_path: Path, modules: list[Path], tf_plan: Path, warnings: list[str]
) -> tuple[Path | None, dict[str, dict[str, dict]]]:
    """Load --tf-plan (values per module address) and pick the root module it belongs to.
    Problems are warnings."""
    try:
        values = load_plan_modules(tf_plan)
    except TerraformError as exc:
        warnings.append(str(exc))
        return None, {}
    if len(modules) == 1:
        return modules[0], values
    plan_dir = tf_plan.resolve().parent
    if plan_dir in modules:
        return plan_dir, values
    warnings.append(
        f"--tf-plan {to_repo_relative(str(tf_plan), repo_path)}: {len(modules)} root modules "
        "and the plan file is in none of them; plan not applied"
    )
    return None, {}


def _scan_terraform(
    repo_path: Path,
    modules: list[Path],
    rules_include: list[str] | None,
    rules_exclude: list[str] | None,
    tf_plan: Path | None = None,
    notes: dict | None = None,
    children: list[Path] | None = None,
) -> tuple[list[Finding], list[str]]:
    """Run the CF-* checks on each Terraform root module and local child module. Findings point
    at the HCL file and line. Variable checks apply to root modules only.

    tf_plan (`terraform show -json` output) fills unresolved values in its root module and in
    the local child modules that root calls: each call address (`module.vpc`,
    `module.vpc.module.subnets`, `module.vpc[0]`) gets its own planned values.
    """
    warnings: list[str] = []
    findings: list[Finding] = []
    plan_target: Path | None = None
    plan_modules: dict[str, dict[str, dict]] = {}
    if tf_plan is not None:
        report("Reading Terraform plan")
        plan_target, plan_modules = _plan_module(repo_path, modules, tf_plan, warnings)
        if plan_target is not None and notes is not None:
            notes["terraform_plan_module"] = to_repo_relative(str(plan_target), repo_path)
        plan_region = regions.terraform_plan_region(tf_plan) if plan_target is not None else None
        if plan_target is not None and plan_region:
            regions.remember(plan_target, plan_region, "Terraform plan")
    plan_calls, expanded = (
        plan_module_calls(plan_target, plan_modules) if plan_target is not None else ({}, set())
    )
    # A child also called from a root without the plan is scanned without plan values too.
    plain_children = {
        child for root in modules if root != plan_target for child in plan_module_calls(root, {})[0]
    }
    remote, looped = module_call_notes([*modules, *(children or [])])
    for path, label in looped:
        if (path, label) in expanded:
            continue  # the plan expanded its instances
        warnings.append(
            f"{to_repo_relative(str(path), repo_path)}: {label} uses count or for_each; "
            "scanned once, instances not expanded"
        )
    if remote and notes is not None:
        notes["terraform_remote_modules_skipped"] = remote
    scanned = [*modules, *(children or [])]
    total = len(scanned)
    for index, module in enumerate(scanned, start=1):
        rel = to_repo_relative(str(module), repo_path)
        report(f"Terraform {rel} ({index}/{total})")
        is_root = module in modules
        # Each run is (call label, planned values); the label names the call in the finding.
        if is_root:
            runs: list[tuple[str, dict[str, dict] | None]] = [
                ("", plan_modules.get("") if module == plan_target else None)
            ]
        else:
            planned = plan_calls.get(module, [])
            runs = [(address, values) for address, values in planned if values]
            if len(runs) < len(planned) or not runs or module in plain_children:
                runs.append(("a call without plan values", None))
        # A child called more than once is scanned once per call: a finding the calls share
        # (same rule, file, line and evidence) is reported once, naming every call it came from.
        seen: dict[tuple, Finding] = {}
        calls_of: dict[tuple, list[str]] = {}
        module_warnings: list[str] = []
        unresolved: set[tuple[str, str]] = set()
        for call, plan_values in runs:
            resources = resources_from_terraform(module, module_warnings, plan_values)
            unresolved |= {
                (res.name, prop) for res in resources if res.source_type != TF_MODULE_CALL
                for prop in res.unresolved
            }
            module_findings = run_resource_checks(resources, module, module_warnings)
            if is_root:
                module_findings += environments.apply(
                    terraform_variable_findings(variables_from_terraform(module)), module, resources)
            for finding in module_findings:
                if finding.file:
                    finding.file = to_repo_relative(finding.file, repo_path)
                if len(runs) == 1:
                    findings.append(finding)
                    continue
                key = (finding.id, finding.file, finding.line, finding.evidence)
                if key not in seen:
                    seen[key] = finding
                    findings.append(finding)
                calls_of.setdefault(key, []).append(call)
        for key, calls in calls_of.items():
            # Not in the evidence: that is part of the baseline key, and a call list would
            # change it whenever a call is added.
            unique = list(dict.fromkeys(calls))
            names = ", ".join(unique[:5]) + (f" and {len(unique) - 5} more" if len(unique) > 5 else "")
            label = "Module call" if len(unique) == 1 else "Module calls"
            seen[key].recommendation = f"{seen[key].recommendation} {label} with this finding: {names}."
        warnings.extend(module_warnings if len(runs) == 1 else dict.fromkeys(module_warnings))
        if unresolved and notes is not None:
            notes.setdefault("terraform_unresolved", {})[rel] = {
                "properties": len(unresolved),
                "resources": len({name for name, _prop in unresolved}),
            }
    attach_fixes(findings, "terraform")
    return _filter_ids(findings, rules_include, rules_exclude), warnings


def _collect_findings(
    repo_path: Path,
    max_files: int,
    rules_include: list[str] | None,
    rules_exclude: list[str] | None,
    severity_threshold: str | None,
    rules_org: bool = False,
    iac: str = "auto",
    tf_plan: Path | None = None,
    rules_exclude_paths: dict[str, list[str]] | None = None,
) -> tuple[RepoContext, list[Finding], list[str]]:
    """Scan the repo. The caller scopes the AI gate with ai_gate.use()."""
    report("Reading files")
    files, truncated = walk_files(repo_path, max_files=max_files)
    source = resolve_source(repo_path, iac, files)
    report(f"Read {len(files)} files ({source})")
    language = detect_language(repo_path)
    ctx = RepoContext(
        repo_path=str(repo_path),
        language=language,
        source=source,
        files_scanned=len(files),
        key_files=[p.name for p in files if p.name in {"cdk.json", "package.json", "requirements.txt"}],
        notes=truncation_notes(truncated, max_files),
    )
    if source in TEMPLATE_SOURCES or source in TERRAFORM_SOURCES:
        findings, warnings = [], []
        if source in TEMPLATE_SOURCES:
            report("Looking for CloudFormation templates")
            templates = discover_templates(repo_path, files)
            ctx.notes["templates_scanned"] = len(templates)
            sam = [to_repo_relative(str(p), repo_path) for p in templates if is_sam_template(p)]
            if sam:
                ctx.notes["sam_templates"] = sam
                ctx.notes["sam_transform"] = SAM_TRANSFORM
            found, warned = _scan_templates(repo_path, templates, rules_include, rules_exclude)
            findings.extend(found)
            warnings.extend(warned)
        if source in TERRAFORM_SOURCES:
            modules, children = find_modules(files)
            ctx.notes["terraform_modules"] = [to_repo_relative(str(m), repo_path) for m in modules]
            if children:
                ctx.notes["terraform_child_modules"] = [
                    to_repo_relative(str(m), repo_path) for m in children
                ]
            found, warned = _scan_terraform(
                repo_path, modules, rules_include, rules_exclude, tf_plan, ctx.notes, children
            )
            findings.extend(found)
            warnings.extend(warned)
        # The repo-level checks (tests, pipeline, accounts, incidents, app security) read the tree.
        # The usage-signal rules (usage file and IaC text) and the repo-note rules SUST-004
        # and SUST-005 read the repo tree, so they run here too.
        usage_rules = [r for r in ALL_RULES
                       if r.id in usage_signals.USAGE_RULE_IDS or r.id in REPO_NOTE_RULE_IDS]
        repo_rules = _filter_rules([*REPO_RULES, *usage_rules], rules_include, rules_exclude, org=rules_org)
        found, warned = run_all_rules(repo_path, repo_rules, ["typescript"])
        findings.extend(found)
        warnings.extend(warned)
    else:
        rules = _filter_rules(ALL_RULES, rules_include, rules_exclude, org=rules_org)
        ai_gate.observe_cdk_source(files, repo_path)
        with limit_to_files(repo_path, files):
            findings, warnings = run_all_rules(repo_path, rules, _languages_to_scan(language))
    if tf_plan is not None and source not in TERRAFORM_SOURCES:
        warnings.append(f"--tf-plan applies only to a Terraform scan (source is {source}); ignored")
    findings = usage_signals.drop_sized(findings)
    findings = account.apply(findings, ctx.notes, rules_include, rules_exclude, rules_org, ORG_RULE_IDS)
    findings = suppressions.exclude_by_path(findings, rules_exclude_paths)
    findings = filter_by_severity(findings, severity_threshold)
    effort.annotate(findings)
    themes.annotate(findings)
    well_architected.annotate(findings)
    ctx.ai_lenses = ai_gate.active()
    return ctx, findings, warnings


CDK_COST_HINT = (
    "CDK source is not priced in V1: run --mode v2 (cdk synth), or --mode v2 --templates cdk.out, "
    "for estimated stack cost totals."
)


def analyze_v1(
    repo_path: Path,
    max_files: int = 400,
    use_llm: bool = True,
    rules_include: list[str] | None = None,
    rules_exclude: list[str] | None = None,
    severity_threshold: str | None = None,
    rules_org: bool = False,
    iac: str = "auto",
    tf_plan: Path | None = None,
    price_region: str | None = None,
    tag_policy: TagPolicy | None = None,
    environment_map: dict[str, str] | None = None,
    nonprod_max_size: str | None = None,
    dashboards_min_resources: int | None = None,
    theme_filter: list[str] | None = None,
    group_by: str = "severity",
    account_facts: account.AccountFacts | None = None,
    lenses_ai: bool | None = None,
    rules_exclude_paths: dict[str, list[str]] | None = None,
    finops: stack_cost.FinOps | None = None,
) -> tuple[str, RepoContext, list[Finding], list[str]]:
    """Run V1 pipeline: scan repo, run rules, optionally judge findings with the LLM; return (report_md, ctx, findings, warnings)."""
    with (
        regions.use_regions(price_region),
        use_tag_policy(tag_policy),
        stack_cost.collect(finops),
        environments.use_environments(environment_map, repo_path),
        nonprod.use_max_size(nonprod_max_size),
        cf_template.use_dashboard_min_resources(dashboards_min_resources),
        account.use_facts(account_facts),
        ai_gate.use(lenses_ai, account_checks=ai_gate.account_checks_flag(rules_org, rules_include)),
    ):
        ctx, findings, warnings = _collect_findings(
            repo_path, max_files, rules_include, rules_exclude, None, rules_org, iac,
            tf_plan, rules_exclude_paths,
        )
        if account_facts is not None:
            warnings = [*warnings, *account_facts.warnings]
        # Before the threshold and any theme filter: hiding a finding must not make its file
        # look as if no rule fired there.
        rule_findings = findings
        findings = filter_by_severity(findings, severity_threshold)
        if tag_policy is not None:
            ctx.notes["tag_policy"] = "checked" if policy_checked() else "not checked"
        if theme_filter:
            findings = themes.select(findings, theme_filter)
            ctx.notes["themes"] = list(theme_filter)
        on_templates = ctx.source in TEMPLATE_SOURCES or ctx.source in TERRAFORM_SOURCES
        ctx.rules_run = well_architected.rules_run(
            active_titles(rules_include, rules_exclude, rules_org),
            cdk=not on_templates,
            templates=on_templates,
            theme_filter=theme_filter,
            severity_threshold=severity_threshold,
            usage_stated=usage_signals.stated(repo_path),
        )
        cost = stack_cost.summary(findings, repo_path)
        if cost is not None:
            ctx.notes["cost"] = cost
        elif ctx.source == "cdk":
            ctx.notes["cost_hint"] = CDK_COST_HINT
        ctx.notes["prices"] = regions.note()

    if use_llm:
        report("Reviewing findings")
        llm = LLMClient()  # one client for the scan: one session, one model, one context
        titles = hypothesis_catalog(
            active_titles(rules_include, rules_exclude, rules_org), rule_findings, rules_include,
            ctx.ai_lenses,
        )
        files = iac_files(repo_path, ctx.source, max_files)
        llm.size_context(max(
            verdict_prompt_need(findings, repo_path),
            hypothesis_prompt_need(rule_findings, repo_path, files, titles=titles),
        ))
        ctx.llm = _judge(llm, findings, repo_path)
        _hypothesize(llm, ctx, rule_findings, repo_path, files, titles)
        ctx.llm_context_limit = context_limit(llm)
    else:
        ctx.llm = NO_LLM
    warnings = [*warnings, *suppressions.apply(findings, repo_path)]
    return render_markdown(ctx, findings, warnings=warnings, group_by=group_by), ctx, findings, warnings


def context_limit(llm: object) -> int | None:
    """The scan client's context limit once it sent a call; None for a test double."""
    return llm.used_context_limit() if isinstance(llm, llm_tools.LLMClient) else None


def _judge(llm: LLMClient, findings: list[Finding], repo_path: Path) -> LLMResult:
    """Label findings when every batch answered; the report stays rule output either way."""
    verdicts, results = judge_batches(llm, findings, repo_path)
    run = aggregate_results(results)
    if run.status == "ok":
        apply_verdicts(findings, verdicts)
    return run


def _hypothesize(
    llm: LLMClient,
    ctx: RepoContext,
    findings: list[Finding],
    repo_path: Path,
    files: list[Path],
    titles: dict[str, str] | None = None,
) -> None:
    """Ask about the files with no finding. The outcome goes in ctx.hypothesis_llm, not ctx.llm."""
    if ctx.llm.status not in ("ok", "skipped"):  # a model that did not answer gets no second wait
        return
    ctx.hypotheses, result = find_hypotheses(llm, findings, repo_path, files, titles=titles)
    ctx.hypothesis_llm = aggregate_results([result] if result else [])


def collect_ctx_findings(
    repo_path: Path,
    max_files: int = 400,
    rules_include: list[str] | None = None,
    rules_exclude: list[str] | None = None,
    severity_threshold: str | None = None,
    rules_org: bool = False,
    iac: str = "auto",
    tf_plan: Path | None = None,
    lenses_ai: bool | None = None,
    rules_exclude_paths: dict[str, list[str]] | None = None,
) -> tuple[RepoContext, list[Finding], list[str]]:
    """Run rules only and return context, findings, and warnings."""
    with ai_gate.use(lenses_ai, account_checks=ai_gate.account_checks_flag(rules_org, rules_include)):
        return _collect_findings(
            repo_path, max_files, rules_include, rules_exclude, severity_threshold, rules_org,
            iac, tf_plan, rules_exclude_paths,
        )
