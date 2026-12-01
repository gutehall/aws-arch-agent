"""Ripgrep patterns for CDK construct syntax in Java, Go and C#.

The static rules keep their TypeScript and Python regexes as literals. These
helpers build the third arm for the jsii languages, where the same construct
is written differently:

- Java: ``new Bucket(this, "B")`` or ``Bucket.Builder.create(this, "B")...build()``.
- C#: ``new Bucket(this, "B", new BucketProps { BlockPublicAccess = ... })``.
- Go: ``awss3.NewBucket(stack, jsii.String("B"), &awss3.BucketProps{...})``.

Patterns use only syntax that ripgrep's default engine accepts (no lookaround).
"""
from __future__ import annotations
import re
from typing import Callable, Mapping, Union

JSII_LANGUAGES: tuple[str, ...] = ("java", "go", "csharp")

Other = Union[str, Mapping[str, str], Callable[[str], str]]

# A class that defines a CDK stack.
STACK_CLASS: Mapping[str, str] = {
    "java": r"\bextends\s+Stack\b",
    "csharp": r"\bclass\s+\w+\s*:\s*Stack\b",
    "go": r"\bawscdk\.NewStack\s*\(",
}


def _require_jsii(language: str) -> None:
    if language not in JSII_LANGUAGES:
        raise ValueError(f"no jsii pattern for language {language!r}")


def _pascal(camel: str) -> str:
    return camel[:1].upper() + camel[1:]


def construct(language: str, *classes: str) -> str:
    """Pattern for a construct call of any of ``classes`` in Java, Go or C#."""
    _require_jsii(language)
    if not classes:
        raise ValueError("construct() needs at least one class name")
    names = "|".join(re.escape(c) for c in classes)
    if language == "java":
        return rf"\bnew\s+(?:[\w.]+\.)?(?:{names})\s*\(|\b(?:{names})\.Builder\.create\s*\("
    if language == "go":
        return rf"\b(?:\w+\.)?New(?:{names})\s*\("
    return rf"\bnew\s+(?:[\w.]+\.)?(?:{names})\s*\("


def prop(language: str, camel: str) -> str:
    """Pattern for a construct property being set to any value."""
    _require_jsii(language)
    if language == "java":
        return rf"\.{re.escape(camel)}\s*\("
    pascal = re.escape(_pascal(camel))
    if language == "go":
        return rf"\b{pascal}\s*:"
    # C# object initializer: "Name = value", but not "Name == value".
    return rf"\b{pascal}\s*=(?:[^=]|$)"


def bool_prop(language: str, camel: str) -> str:
    """Pattern for a construct property set to true."""
    _require_jsii(language)
    if language == "java":
        return rf"\.{re.escape(camel)}\s*\(\s*true\s*\)"
    pascal = re.escape(_pascal(camel))
    if language == "go":
        return rf"\b{pascal}\s*:\s*(?:jsii\.Bool\(\s*true\s*\)|true)"
    return rf"\b{pascal}\s*=\s*true\b"


def enum_ref(language: str, enum: str, member: str) -> str:
    """Pattern for an enum member reference; jsii keeps UPPER_SNAKE members."""
    _require_jsii(language)
    if language == "go":
        return rf"\b(?:\w+\.)?{re.escape(enum)}_{re.escape(member)}\b"
    return rf"\b{re.escape(enum)}\.{re.escape(member)}\b"


def pick(language: str, typescript: str, python: str, other: Other) -> str:
    """Choose the pattern for ``language``.

    TypeScript and Python get their literal arms. Java, Go and C# get ``other``:
    a string, a mapping keyed by language, or a callable taking the language.
    A jsii language never falls back to the Python arm. Any other value falls
    back to TypeScript, the same default as ``code_glob``.
    """
    if language == "python":
        return python
    if language not in JSII_LANGUAGES:
        return typescript
    if isinstance(other, str):
        return other
    if callable(other):
        return other(language)
    return other[language]
