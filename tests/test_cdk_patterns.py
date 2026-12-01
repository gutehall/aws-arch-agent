"""Java, Go and C# construct patterns for the static CDK rules."""
from __future__ import annotations
import re
from pathlib import Path

import pytest

from aws_arch_agent.rules.base import cdk_bool_prop, code_glob
from aws_arch_agent.rules.cdk_patterns import bool_prop, construct, enum_ref, pick, prop
from aws_arch_agent.rules.security import S3PublicAccessNotBlocked

JAVA_BUILDER = 'Bucket.Builder.create(this, "B").blockPublicAccess(BlockPublicAccess.BLOCK_ALL).build();'
JAVA_NEW = 'new Bucket(this, "B");'
CSHARP = 'new Bucket(this, "B", new BucketProps { BlockPublicAccess = BlockPublicAccess.BLOCK_ALL });'
GO = (
    'awss3.NewBucket(stack, jsii.String("B"), '
    "&awss3.BucketProps{BlockPublicAccess: awss3.BlockPublicAccess_BLOCK_ALL()})"
)
TS = 'new s3.Bucket(this, "B", { blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL });'
PY = 's3.Bucket(self, "B", block_public_access=s3.BlockPublicAccess.BLOCK_ALL)'

SNIPPETS = {"java": [JAVA_BUILDER, JAVA_NEW], "csharp": [CSHARP], "go": [GO]}


@pytest.mark.parametrize("language", ["java", "csharp", "go"])
def test_construct_matches_each_language(language: str) -> None:
    pattern = re.compile(construct(language, "Bucket"))
    for snippet in SNIPPETS[language]:
        assert pattern.search(snippet), (language, snippet)


def test_construct_does_not_match_props_class_or_other_names() -> None:
    assert not re.search(construct("csharp", "Bucket"), "new BucketProps { }")
    assert not re.search(construct("java", "Bucket"), "BucketProps.builder().build()")
    assert not re.search(construct("go", "Bucket"), "&awss3.BucketProps{}")
    assert not re.search(construct("go", "Bucket"), JAVA_NEW)


@pytest.mark.parametrize("language", ["typescript", "python", "unknown"])
def test_helpers_reject_non_jsii_languages(language: str) -> None:
    for call in (
        lambda: construct(language, "Bucket"),
        lambda: prop(language, "blockPublicAccess"),
        lambda: bool_prop(language, "enforceSsl"),
        lambda: enum_ref(language, "RemovalPolicy", "DESTROY"),
    ):
        with pytest.raises(ValueError):
            call()


def test_prop_matches_each_language_form() -> None:
    assert re.search(prop("java", "blockPublicAccess"), JAVA_BUILDER)
    assert re.search(prop("csharp", "blockPublicAccess"), CSHARP)
    assert re.search(prop("go", "blockPublicAccess"), GO)
    assert not re.search(prop("java", "blockPublicAccess"), JAVA_NEW)
    assert not re.search(prop("csharp", "blockPublicAccess"), "if (BlockPublicAccess == null)")
    assert not re.search(prop("csharp", "blockPublicAccess"), GO)
    assert not re.search(prop("go", "blockPublicAccess"), CSHARP)


def test_bool_prop_matches_true_only() -> None:
    assert re.search(bool_prop("java", "enforceSsl"), ".enforceSsl(true)")
    assert not re.search(bool_prop("java", "enforceSsl"), ".enforceSsl(false)")
    assert re.search(bool_prop("csharp", "enforceSsl"), "EnforceSsl = true,")
    assert not re.search(bool_prop("csharp", "enforceSsl"), "EnforceSsl = false,")
    assert re.search(bool_prop("go", "enforceSsl"), "EnforceSsl: jsii.Bool(true),")
    assert not re.search(bool_prop("go", "enforceSsl"), "EnforceSsl: jsii.Bool(false),")


def test_enum_ref_matches_each_language_form() -> None:
    assert re.search(enum_ref("java", "BlockPublicAccess", "BLOCK_ALL"), JAVA_BUILDER)
    assert re.search(enum_ref("csharp", "BlockPublicAccess", "BLOCK_ALL"), CSHARP)
    assert re.search(enum_ref("go", "BlockPublicAccess", "BLOCK_ALL"), GO)
    assert not re.search(enum_ref("go", "BlockPublicAccess", "BLOCK_ALL"), CSHARP)
    assert not re.search(enum_ref("java", "BlockPublicAccess", "BLOCK_ALL"), GO)


def test_pick_never_gives_python_arm_to_jsii_languages() -> None:
    assert pick("typescript", "ts", "py", "other") == "ts"
    assert pick("python", "ts", "py", "other") == "py"
    for language in ("java", "go", "csharp"):
        assert pick(language, "ts", "py", "other") == "other"
        assert pick(language, "ts", "py", {"java": "j", "go": "g", "csharp": "c"}) == language[0]
        assert pick(language, "ts", "py", lambda lang: f"x-{lang}") == f"x-{language}"


def test_pick_does_not_call_other_for_typescript_or_python() -> None:
    def boom(lang: str) -> str:
        raise AssertionError(lang)

    assert pick("typescript", "ts", "py", boom) == "ts"
    assert pick("python", "ts", "py", boom) == "py"


def test_code_glob_per_language() -> None:
    assert code_glob("typescript") == "**/*.ts"
    assert code_glob("python") == "**/*.py"
    assert code_glob("java") == "**/*.java"
    assert code_glob("go") == "**/*.go"
    assert code_glob("csharp") == "**/*.cs"


def test_cdk_bool_prop_matches_jsii_forms_and_keeps_ts_python() -> None:
    pattern = re.compile(cdk_bool_prop("enableKeyRotation"))
    for text in (
        "enableKeyRotation: true",
        "enable_key_rotation=True",
        ".enableKeyRotation(true)",
        "EnableKeyRotation = true",
        "EnableKeyRotation: jsii.Bool(true)",
    ):
        assert pattern.search(text), text
    for text in (".enableKeyRotation(false)", "EnableKeyRotation = false", "EnableKeyRotation: jsii.Bool(false)"):
        assert not pattern.search(text), text


SEC005_CASES = {
    "java": (
        "src/main/java/com/example/AppStack.java",
        "import software.amazon.awscdk.services.s3.Bucket;\n"
        "import software.amazon.awscdk.services.s3.BlockPublicAccess;\n",
        '        Bucket.Builder.create(this, "B").build();\n',
        '        Bucket.Builder.create(this, "B")\n'
        "            .blockPublicAccess(BlockPublicAccess.BLOCK_ALL)\n"
        "            .build();\n",
    ),
    "go": (
        "app.go",
        'import (\n\t"github.com/aws/aws-cdk-go/awscdk/v2/awss3"\n\t"github.com/aws/jsii-runtime-go"\n)\n',
        '\tawss3.NewBucket(stack, jsii.String("B"), &awss3.BucketProps{})\n',
        '\tawss3.NewBucket(stack, jsii.String("B"), &awss3.BucketProps{\n'
        "\t\tBlockPublicAccess: awss3.BlockPublicAccess_BLOCK_ALL(),\n\t})\n",
    ),
    "csharp": (
        "src/App/AppStack.cs",
        "using Amazon.CDK.AWS.S3;\n",
        '        new Bucket(this, "B");\n',
        '        new Bucket(this, "B", new BucketProps\n        {\n'
        "            BlockPublicAccess = BlockPublicAccess.BLOCK_ALL,\n        });\n",
    ),
}


@pytest.mark.parametrize("language", sorted(SEC005_CASES))
def test_sec005_fires_without_block_public_access(tmp_path: Path, language: str) -> None:
    rel, header, open_bucket, _ = SEC005_CASES[language]
    path = tmp_path / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(header + open_bucket)
    findings = S3PublicAccessNotBlocked().run(tmp_path, language)
    assert [f.id for f in findings] == ["SEC-005"]
    assert findings[0].file is not None and findings[0].file.endswith(Path(rel).name)
    assert findings[0].suggested_code and "BLOCK_ALL" in findings[0].suggested_code
    assert "s3.Bucket(self" not in findings[0].suggested_code


@pytest.mark.parametrize("language", sorted(SEC005_CASES))
def test_sec005_quiet_with_block_public_access(tmp_path: Path, language: str) -> None:
    rel, header, _, blocked_bucket = SEC005_CASES[language]
    path = tmp_path / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(header + blocked_bucket)
    assert S3PublicAccessNotBlocked().run(tmp_path, language) == []
