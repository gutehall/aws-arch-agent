"""Shared rule execution for V1 and V2 pipelines."""
from __future__ import annotations

import logging
import re
from pathlib import Path

from aws_arch_agent.models import Finding
from aws_arch_agent.progress import report
from aws_arch_agent.tools.files import read_text_safe

logger = logging.getLogger(__name__)

SEVERITY_ORDER = ("Low", "Medium", "High")


def filter_by_severity(findings: list[Finding], severity_threshold: str | None) -> list[Finding]:
    """Keep findings at or above the given severity threshold.

    An unknown threshold raises ValueError: a typo must not silently turn the filter off.
    """
    if not severity_threshold:
        return findings
    try:
        idx = SEVERITY_ORDER.index(severity_threshold.capitalize())
    except ValueError:
        raise ValueError(
            f"severity_threshold must be high, medium, or low, got {severity_threshold!r}"
        ) from None
    allowed = set(SEVERITY_ORDER[idx:])
    return [f for f in findings if f.severity in allowed]


_FAILED_RULE = re.compile(r"^Rule (\S+) failed for ")


def failed_rule_ids(warnings: list[str]) -> list[str]:
    """The ids of the rules that raised during a scan, from run_all_rules warnings."""
    return sorted({m.group(1) for w in warnings if (m := _FAILED_RULE.match(w))})


# For Java, Go and C# a construct name like `Bucket` is common outside CDK code, so a hit in a
# file of that language counts only when the file imports the CDK. TypeScript and Python keep
# today's matching.
_CDK_IMPORT_BY_LANGUAGE = {
    "java": (".java", re.compile(r"software\.amazon\.awscdk")),
    "go": (".go", re.compile(r"github\.com/aws/aws-cdk-go")),
    "csharp": (".cs", re.compile(r"\busing\s+Amazon\.CDK\b")),
}


# Java, Go and C# unit tests by name (FooTest.java, FooTests.cs, foo_test.go).
_JSII_TEST_NAME = re.compile(r"(?:Tests?\.(?:java|cs)|_test\.go)$")


def _outside_cdk(finding: Finding, lang: str, repo_path: Path, cache: dict[str, bool]) -> bool:
    """True when a Java, Go or C# finding points at a unit test, or at a file of that language
    with no CDK import."""
    rule = _CDK_IMPORT_BY_LANGUAGE.get(lang)
    if rule is None or not finding.file or not finding.file.lower().endswith(rule[0]):
        return False
    if _JSII_TEST_NAME.search(finding.file):
        return True  # a unit test, not the app
    if finding.file not in cache:
        cache[finding.file] = not rule[1].search(read_text_safe(repo_path / finding.file))
    return cache[finding.file]


def _finding_key(finding: Finding) -> tuple[str, str | None, int | None, str | None]:
    return (finding.id, finding.file, finding.line, finding.evidence)


def run_all_rules(
    repo_path: Path,
    rules: list,
    languages: list[str],
) -> tuple[list[Finding], list[str]]:
    """Run rules for each language; return findings and warning messages for failed rules.

    The same finding from more than one language pass is kept once. Identity is
    id, file, line, and evidence. A different file or line stays.
    """
    findings: list[Finding] = []
    warnings: list[str] = []
    seen: set[tuple[str, str | None, int | None, str | None]] = set()
    no_cdk: dict[str, bool] = {}
    total = len(rules) * len(languages)
    done = 0
    for lang in languages:
        for rule in rules:
            done += 1
            report(f"Checking rules ({done}/{total}, {lang})")
            try:
                produced = rule.run(repo_path, lang)
            except Exception as e:
                msg = f"Rule {rule.id} failed for {lang}: {e}"
                warnings.append(msg)
                logger.warning(msg)
                continue
            for finding in produced:
                if _outside_cdk(finding, lang, repo_path, no_cdk):
                    continue
                key = _finding_key(finding)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(finding)
    return findings, warnings
