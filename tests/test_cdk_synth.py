"""Tests for CDK synth helpers (list_cf_templates, load_json, load_template, summarize_templates, list_templates_from_path)."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from aws_arch_agent.tools.cdk_synth import (
    list_cf_templates,
    list_templates_from_path,
    load_json,
    load_template,
    summarize_templates,
    summarize_templates_from_paths,
)


def test_list_cf_templates_empty_dir(tmp_path: Path) -> None:
    """Empty or missing cdk.out returns empty list."""
    assert list_cf_templates(tmp_path) == []
    (tmp_path / "cdk.out").mkdir()
    assert list_cf_templates(tmp_path / "cdk.out") == []


def test_list_cf_templates_finds_json(tmp_path: Path) -> None:
    """Finds *.template.json under cdk.out."""
    cdk_out = tmp_path / "cdk.out"
    cdk_out.mkdir()
    (cdk_out / "Stack.template.json").write_text("{}", encoding="utf-8")
    (cdk_out / "Other.template.json").write_text("{}", encoding="utf-8")
    (cdk_out / "notemplate.txt").write_text("x", encoding="utf-8")
    paths = list_cf_templates(cdk_out)
    assert len(paths) == 2
    names = [p.name for p in paths]
    assert "Stack.template.json" in names
    assert "Other.template.json" in names


def test_load_json_valid(tmp_path: Path) -> None:
    """load_json returns dict for valid JSON file."""
    f = tmp_path / "a.json"
    f.write_text('{"Resources": {"A": {"Type": "AWS::S3::Bucket"}}}', encoding="utf-8")
    data = load_json(f)
    assert data["Resources"]["A"]["Type"] == "AWS::S3::Bucket"


def test_load_json_invalid_returns_empty(tmp_path: Path) -> None:
    """load_json returns empty dict on invalid JSON."""
    f = tmp_path / "bad.json"
    f.write_text("not json", encoding="utf-8")
    assert load_json(f) == {}


def test_summarize_templates_empty(tmp_path: Path) -> None:
    """summarize_templates with no templates returns message."""
    cdk_out = tmp_path / "cdk.out"
    cdk_out.mkdir()
    out = summarize_templates(cdk_out)
    assert "No synthesized templates" in out or "cdk.out" in out


def test_summarize_templates_with_fixture(tmp_path: Path) -> None:
    """summarize_templates produces summary lines for template files."""
    cdk_out = tmp_path / "cdk.out"
    cdk_out.mkdir()
    template = {"Resources": {"MyBucket": {"Type": "AWS::S3::Bucket", "Properties": {}}}}
    (cdk_out / "MyStack.template.json").write_text(json.dumps(template), encoding="utf-8")
    out = summarize_templates(cdk_out)
    assert "Synthesized CloudFormation" in out or "Summary" in out
    assert "MyStack" in out or "template" in out
    assert "S3" in out or "Resources" in out


def test_list_templates_from_path_file_json(tmp_path: Path) -> None:
    """list_templates_from_path with a file path returns that file if extension matches."""
    (tmp_path / "stack.template.json").write_text("{}", encoding="utf-8")
    paths = list_templates_from_path(tmp_path / "stack.template.json")
    assert len(paths) == 1
    assert paths[0].name == "stack.template.json"


def test_list_templates_from_path_file_yaml(tmp_path: Path) -> None:
    """list_templates_from_path with a .yaml file returns that file."""
    (tmp_path / "stack.yaml").write_text("Resources: {}", encoding="utf-8")
    paths = list_templates_from_path(tmp_path / "stack.yaml")
    assert len(paths) == 1
    assert paths[0].name == "stack.yaml"


def test_list_templates_from_path_dir_mixed(tmp_path: Path) -> None:
    """list_templates_from_path with a dir finds .template.json and .yaml."""
    (tmp_path / "a.template.json").write_text("{}", encoding="utf-8")
    (tmp_path / "b.yaml").write_text("Resources: {}", encoding="utf-8")
    (tmp_path / "c.yml").write_text("Resources: {}", encoding="utf-8")
    (tmp_path / "ignore.txt").write_text("x", encoding="utf-8")
    paths = list_templates_from_path(tmp_path)
    assert len(paths) == 3
    names = {p.name for p in paths}
    assert names == {"a.template.json", "b.yaml", "c.yml"}


def test_load_template_json(tmp_path: Path) -> None:
    """load_template loads JSON template."""
    (tmp_path / "t.json").write_text('{"Resources": {"X": {"Type": "AWS::S3::Bucket"}}}', encoding="utf-8")
    doc = load_template(tmp_path / "t.json")
    assert doc["Resources"]["X"]["Type"] == "AWS::S3::Bucket"


def test_load_template_yaml(tmp_path: Path) -> None:
    """load_template loads YAML template."""
    (tmp_path / "t.yaml").write_text(
        "Resources:\n  MyBucket:\n    Type: AWS::S3::Bucket\n    Properties: {}\n",
        encoding="utf-8",
    )
    doc = load_template(tmp_path / "t.yaml")
    assert doc["Resources"]["MyBucket"]["Type"] == "AWS::S3::Bucket"


def test_summarize_templates_from_paths(tmp_path: Path) -> None:
    """summarize_templates_from_paths produces summary from list of paths."""
    (tmp_path / "s1.template.json").write_text(
        json.dumps({"Resources": {"B": {"Type": "AWS::S3::Bucket"}}}),
        encoding="utf-8",
    )
    paths = [tmp_path / "s1.template.json"]
    out = summarize_templates_from_paths(paths)
    assert "CloudFormation" in out or "Summary" in out
    assert "s1" in out or "template" in out


def _cdk_on_path(fixture: Path) -> bool:
    return (fixture / "node_modules" / ".bin" / "cdk").exists() or shutil.which("cdk") is not None


@pytest.mark.skipif(shutil.which("npx") is None, reason="npx not on PATH")
def test_run_cdk_synth_on_minimal_fixture() -> None:
    """With CDK installed, a non-zero synth fails. Skip only when npx or cdk is absent."""
    from aws_arch_agent.tools.cdk_synth import run_cdk_synth

    fixture = Path(__file__).parent / "fixtures" / "minimal-cdk"
    if not (fixture / "cdk.json").exists():
        pytest.skip("minimal-cdk fixture missing")
    if not _cdk_on_path(fixture):
        if shutil.which("npm") is None:
            pytest.skip("cdk not on PATH")
        proc = subprocess.run(["npm", "install"], cwd=str(fixture), capture_output=True)
        if proc.returncode != 0 or not _cdk_on_path(fixture):
            pytest.skip("cdk not on PATH")
    rc, out, err = run_cdk_synth(fixture, language="typescript")
    assert rc == 0, (err or out)[-500:]


def test_synth_timeout_is_a_failed_synth(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from aws_arch_agent.tools.cdk_synth import run_cdk_synth

    def timed_out(*_args: object, **_kwargs: object) -> None:
        raise subprocess.TimeoutExpired(cmd=["npx", "cdk", "synth"], timeout=180)

    monkeypatch.setattr(subprocess, "run", timed_out)
    rc, out, err = run_cdk_synth(tmp_path)
    assert rc != 0
    assert out == ""
    assert err == "CDK synth timed out after 180s"


def test_missing_npx_is_a_failed_synth(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from aws_arch_agent.tools.cdk_synth import run_cdk_synth

    def missing(*_args: object, **_kwargs: object) -> None:
        raise FileNotFoundError("npx")

    monkeypatch.setattr(subprocess, "run", missing)
    rc, out, err = run_cdk_synth(tmp_path)
    assert rc == 127
    assert out == ""
    assert "npx not found" in err


def test_synth_uses_resolved_npx_and_utf8(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Windows needs the full npx.cmd path; output is decoded as UTF-8 on every OS."""
    from aws_arch_agent.tools import cdk_synth

    seen: dict[str, object] = {}

    def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        seen["cmd"] = cmd
        seen.update(kwargs)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(cdk_synth.shutil, "which", lambda name: r"C:\node\npx.cmd" if name == "npx" else None)
    monkeypatch.setattr(subprocess, "run", fake_run)
    cdk_synth.run_cdk_synth(tmp_path)
    assert seen["cmd"][:3] == [r"C:\node\npx.cmd", "cdk", "synth"]  # type: ignore[index]
    assert seen["encoding"] == "utf-8"
    assert seen["errors"] == "replace"


# CDK apps in other languages: V2 synth runs the app command from cdk.json, so the template
# checks apply whatever the language. Each needs its toolchain and the CDK CLI on PATH; the
# CI job sets REQUIRE_CDK_LANGUAGES=1 so a missing tool fails instead of skipping.
_LANGUAGE_FIXTURES = {"java": "mvn", "go": "go", "csharp": "dotnet"}


@pytest.mark.parametrize("language", sorted(_LANGUAGE_FIXTURES))
def test_v2_synthesises_a_cdk_app_in_each_language(language: str) -> None:
    import importlib.util
    import os

    fixture = Path(__file__).parent / "fixtures" / f"cdk-{language}"
    missing = [tool for tool in (_LANGUAGE_FIXTURES[language], "cdk") if shutil.which(tool) is None]
    if importlib.util.find_spec("langgraph") is None:
        missing.append("the v2 extra (langgraph)")
    if missing:
        if os.environ.get("REQUIRE_CDK_LANGUAGES") == "1":
            pytest.fail(f"missing: {', '.join(missing)}")
        pytest.skip(f"missing: {', '.join(missing)}")

    from aws_arch_agent.agent.v1 import detect_language, detect_source
    from aws_arch_agent.agent.v2_graph import analyze_v2
    assert detect_source(fixture) == "cdk"
    assert detect_language(fixture) == language
    _report, ctx, findings, warnings = analyze_v2(fixture, use_llm=False)
    assert ctx.notes["templates_scanned"] >= 1, warnings
    s3 = {f.id for f in findings if f.id.startswith("CF-S3-") and f.file and "cdk.out" in f.file}
    assert {"CF-S3-001", "CF-S3-005"} <= s3, warnings
    assert not any(f.suggested_code for f in findings if f.id == "CF-S3-005")  # no snippet in this language


def test_synth_uses_the_cdk_cli_when_the_app_has_no_package_json(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from aws_arch_agent.tools import cdk_synth

    seen: dict[str, object] = {}

    def fake_run(cmd, **_kwargs):
        seen["cmd"] = cmd
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(cdk_synth.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(cdk_synth.subprocess, "run", fake_run)
    (tmp_path / "go.mod").write_text("module x\nrequire github.com/aws/aws-cdk-go/awscdk/v2 v2.170.0\n",
                                     encoding="utf-8")
    cdk_synth.run_cdk_synth(tmp_path)
    assert seen["cmd"][:2] == ["/usr/bin/cdk", "synth"]  # type: ignore[index]
    (tmp_path / "package.json").write_text("{}", encoding="utf-8")
    cdk_synth.run_cdk_synth(tmp_path)
    assert seen["cmd"][:3] == ["/usr/bin/npx", "cdk", "synth"]  # type: ignore[index]
