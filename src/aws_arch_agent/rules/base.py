"""Base rule class and code_glob helper for static CDK rules."""
from __future__ import annotations
import re
from abc import ABC, abstractmethod
from pathlib import Path
from typing import ClassVar, List
from aws_arch_agent.models import Finding

_CAMEL_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")

# Paths commonly excluded from static analysis (tests, build output, deps).
DEFAULT_EXCLUDE_GLOBS: tuple[str, ...] = (
    "**/*.test.ts",
    "**/*.spec.ts",
    "**/test/**",
    "**/tests/**",
    "**/__tests__/**",
    "**/build_rule_cases.py",
    "**/calibrate_rule_cases.py",
    "**/cdk.out/**",
    "**/node_modules/**",
    "**/dist/**",
    "**/build/**",
)


def code_glob(language: str) -> str:
    """Return ripgrep glob for code files in the given CDK language."""
    if language == "python":
        return "**/*.py"
    if language == "java":
        return "**/*.java"
    if language == "go":
        return "**/*.go"
    if language == "csharp":
        return "**/*.cs"
    return "**/*.ts"


def cdk_bool_prop(camel: str) -> str:
    """Ripgrep pattern for a CDK boolean that is true in any CDK language.

    ``enableKeyRotation: true`` and ``enable_key_rotation=True`` both match.
    Either separator is accepted, and the value may be ``true`` or ``True``.
    The Java builder ``.enableKeyRotation(true)``, C# ``EnableKeyRotation = true``
    and Go ``EnableKeyRotation: jsii.Bool(true)`` also match.
    """
    snake = _CAMEL_BOUNDARY.sub("_", camel).lower()
    names = "|".join(re.escape(name) for name in sorted({camel, snake}))
    pascal = re.escape(camel[:1].upper() + camel[1:])
    return (
        rf"(?:{names})\s*[:=]\s*(?:[Tt]rue)"
        rf"|\.{re.escape(camel)}\s*\(\s*true\s*\)"
        rf"|\b{pascal}\s*(?:=|:\s*jsii\.Bool\()\s*true\b"
    )


class Rule(ABC):
    """Base class for a single static rule (id, title, category, severity, run())."""

    id: str
    title: str
    category: str
    severity: str
    # One or more of rules.themes.THEMES. Set on every rule; a test enforces it.
    themes: ClassVar[tuple[str, ...]] = ()
    # What a finding tells the reader to do. run() writes it. Set on every rule; a test enforces it.
    recommendation: ClassVar[str] = ""
    exclude_globs: ClassVar[tuple[str, ...]] = DEFAULT_EXCLUDE_GLOBS

    @property
    def best_practices(self) -> tuple[str, ...]:
        """The Well-Architected best-practice ids this rule checks (rules/wa_map.py)."""
        from aws_arch_agent.rules.lenses import lens_best_practices_of
        from aws_arch_agent.rules.well_architected import best_practices_of

        return best_practices_of(self.id) or lens_best_practices_of(self.id)

    @property
    def question(self) -> str | None:
        """The Well-Architected question this rule answers, such as SEC 8."""
        from aws_arch_agent.rules.lenses import lens_question_of
        from aws_arch_agent.rules.well_architected import question_of

        return question_of(self.id) or lens_question_of(self.id)

    @abstractmethod
    def run(self, repo_path: Path, language: str = "typescript") -> List[Finding]:
        """Run rule against repo; return list of findings (possibly empty)."""
        raise NotImplementedError
