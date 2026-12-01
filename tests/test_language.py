"""Language detection for TypeScript and Python CDK apps."""
import json
from pathlib import Path
from types import SimpleNamespace

from aws_arch_agent.agent.v1 import analyze_v1, detect_language
from aws_arch_agent.agent.v2_graph import node_synth
from aws_arch_agent.models import RepoContext


def test_python_cdk_with_cdk_json_scans_py(tmp_path: Path) -> None:
    (tmp_path / "cdk.json").write_text(json.dumps({"app": "python3 app.py"}), encoding="utf-8")
    (tmp_path / "package.json").write_text("{}", encoding="utf-8")
    (tmp_path / "app.py").write_text('s3.Bucket(self, "B")\n', encoding="utf-8")
    _report, ctx, findings, _warnings = analyze_v1(
        tmp_path, use_llm=False, rules_include=["SEC-005"]
    )
    assert ctx.language == "python"
    assert any(f.id == "SEC-005" and str(f.file).endswith("app.py") for f in findings)


def test_typescript_cdk_app_stays_typescript(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(
        json.dumps({"devDependencies": {"aws-cdk-lib": "2.170.0"}}),
        encoding="utf-8",
    )
    (tmp_path / "cdk.json").write_text(
        json.dumps({"app": "npx ts-node --prefer-ts-exts bin/app.ts"}),
        encoding="utf-8",
    )
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "app.ts").write_text('new s3.Bucket(this, "B");\n', encoding="utf-8")
    _report, ctx, findings, _warnings = analyze_v1(
        tmp_path, use_llm=False, rules_include=["SEC-005"]
    )
    assert ctx.language == "typescript"
    assert any(str(f.file).endswith("app.ts") for f in findings)


def test_mixed_repo_scans_both_languages(tmp_path: Path) -> None:
    (tmp_path / "cdk.json").write_text(json.dumps({"app": "python3 app.py"}), encoding="utf-8")
    (tmp_path / "app.py").write_text('s3.Bucket(self, "Py")\n', encoding="utf-8")
    (tmp_path / "package.json").write_text(
        json.dumps({"dependencies": {"aws-cdk-lib": "2.170.0"}}),
        encoding="utf-8",
    )
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "app.ts").write_text('new s3.Bucket(this, "Ts");\n', encoding="utf-8")
    _report, ctx, findings, _warnings = analyze_v1(
        tmp_path, use_llm=False, rules_include=["SEC-005"]
    )
    assert ctx.language == "unknown"
    names = {Path(f.file).name for f in findings if f.file}
    assert "app.py" in names
    assert "app.ts" in names


def test_aws_cdk_cli_package_does_not_force_typescript(tmp_path: Path) -> None:
    """The aws-cdk npm package is the CLI, not a TypeScript app."""
    (tmp_path / "cdk.json").write_text(json.dumps({"app": "python3 app.py"}), encoding="utf-8")
    (tmp_path / "app.py").write_text('s3.Bucket(self, "B")\n', encoding="utf-8")
    (tmp_path / "package.json").write_text(
        json.dumps({"devDependencies": {"aws-cdk": "2.170.0"}}),
        encoding="utf-8",
    )
    assert detect_language(tmp_path) == "python"


def test_package_json_alone_is_typescript(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text("{}\n", encoding="utf-8")
    assert detect_language(tmp_path) == "typescript"


def test_npx_app_command_is_typescript(tmp_path: Path) -> None:
    (tmp_path / "cdk.json").write_text(json.dumps({"app": "npx cdk"}), encoding="utf-8")
    assert detect_language(tmp_path) == "typescript"


def test_requirements_and_package_json_without_ts_entrypoint_is_python(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text("{}\n", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("aws-cdk-lib\n", encoding="utf-8")
    assert detect_language(tmp_path) == "python"


def test_minimal_cdk_fixture_is_typescript() -> None:
    fixture = Path(__file__).parent / "fixtures" / "minimal-cdk"
    assert detect_language(fixture) == "typescript"


def test_requirements_without_typescript_app_is_python(tmp_path: Path) -> None:
    (tmp_path / "cdk.json").write_text("{}\n", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("aws-cdk-lib\n", encoding="utf-8")
    assert detect_language(tmp_path) == "python"


def test_v2_synth_receives_python_app_command(tmp_path: Path, monkeypatch) -> None:
    (tmp_path / "cdk.json").write_text(json.dumps({"app": "python3 app.py"}), encoding="utf-8")
    (tmp_path / "app.py").write_text("import aws_cdk\n", encoding="utf-8")
    commands: list[list[str]] = []

    def fake_run(cmd, **_kwargs):
        commands.append(list(cmd))
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr("aws_arch_agent.tools.cdk_synth.subprocess.run", fake_run)
    ctx = RepoContext(repo_path=str(tmp_path), language=detect_language(tmp_path))
    node_synth(
        {
            "repo_path": str(tmp_path),
            "ctx": ctx,
            "templates_path": "",
            "skip_synth": False,
            "raw_findings": [],
        }
    )
    assert commands
    command = commands[0]
    assert command[command.index("--app") + 1] == "python3 app.py"


FIXTURES = Path(__file__).parent / "fixtures"


def test_each_cdk_fixture_is_detected_as_its_language() -> None:
    from aws_arch_agent.agent.v1 import detect_source

    for language in ("java", "go", "csharp"):
        fixture = FIXTURES / f"cdk-{language}"
        assert detect_language(fixture) == language, language
        assert detect_source(fixture) == "cdk"


def _java_app(root: Path, app: str = "mvn -e -q compile exec:java") -> None:
    (root / "cdk.json").write_text(json.dumps({"app": app}), encoding="utf-8")
    (root / "pom.xml").write_text(
        "<project><dependencies><dependency><groupId>software.amazon.awscdk</groupId>"
        "<artifactId>aws-cdk-lib</artifactId></dependency></dependencies></project>", encoding="utf-8")


def test_a_manifest_beats_an_empty_package_json(tmp_path: Path) -> None:
    _java_app(tmp_path)
    (tmp_path / "package.json").write_text("{}", encoding="utf-8")
    assert detect_language(tmp_path) == "java"


def test_a_command_without_its_manifest_does_not_pick_the_language(tmp_path: Path) -> None:
    (tmp_path / "cdk.json").write_text(json.dumps({"app": "go run ."}), encoding="utf-8")
    (tmp_path / "go.mod").write_text("module x\n", encoding="utf-8")  # no aws-cdk-go
    assert detect_language(tmp_path) == "unknown"


def test_gradle_and_go_and_dotnet_manifests(tmp_path: Path) -> None:
    gradle = tmp_path / "g"
    gradle.mkdir()
    (gradle / "build.gradle.kts").write_text('implementation("software.amazon.awscdk:aws-cdk-lib:2.170.0")',
                                             encoding="utf-8")
    assert detect_language(gradle) == "java"
    go = tmp_path / "go"
    go.mkdir()
    (go / "go.mod").write_text("module x\nrequire github.com/aws/aws-cdk-go/awscdk/v2 v2.170.0\n", encoding="utf-8")
    assert detect_language(go) == "go"
    cs = tmp_path / "cs" / "src" / "App"
    cs.mkdir(parents=True)
    (cs / "App.csproj").write_text('<PackageReference Include="Amazon.CDK.Lib" Version="2.170.0" />',
                                   encoding="utf-8")
    assert detect_language(tmp_path / "cs") == "csharp"


def test_typescript_plus_a_java_marker_is_unknown(tmp_path: Path) -> None:
    _java_app(tmp_path, app="npx ts-node bin/app.ts")
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "app.ts").write_text("import * as cdk from 'aws-cdk-lib';", encoding="utf-8")
    assert detect_language(tmp_path) == "unknown"


def test_cdk_source_includes_java_go_and_csharp_but_not_their_tests(tmp_path: Path) -> None:
    from aws_arch_agent.agent.v1 import _is_cdk_source

    files = {
        "src/main/java/App.java": "import software.amazon.awscdk.App;",
        "src/test/java/AppTest.java": "import software.amazon.awscdk.App;",
        "lib/StackTest.java": "import software.amazon.awscdk.App;",
        "app.go": 'import "github.com/aws/aws-cdk-go/awscdk/v2"',
        "app_test.go": 'import "github.com/aws/aws-cdk-go/awscdk/v2"',
        "src/App/Program.cs": "using Amazon.CDK;",
        "src/App/StackTests.cs": "using Amazon.CDK;",
        "src/Other.java": "import java.util.List;",
        "src/Latest.java": "import software.amazon.awscdk.App;",
    }
    for rel, text in files.items():
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    kept = {rel for rel in files if _is_cdk_source(tmp_path / rel, tmp_path)}
    assert kept == {"src/main/java/App.java", "app.go", "src/App/Program.cs", "src/Latest.java"}


def test_unknown_scans_every_cdk_language() -> None:
    from aws_arch_agent.agent.v1 import _languages_to_scan

    assert _languages_to_scan("unknown") == ["typescript", "python", "java", "go", "csharp"]
    assert RepoContext(repo_path=".", language="csharp").language == "csharp"


def _synth_cmd(repo: Path, monkeypatch, language: str = "java") -> list[str]:
    import subprocess

    from aws_arch_agent.tools import cdk_synth

    seen: dict[str, list[str]] = {}

    def fake_run(cmd, **_kwargs):
        seen["cmd"] = list(cmd)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(cdk_synth.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(cdk_synth.subprocess, "run", fake_run)
    cdk_synth.run_cdk_synth(repo, language=language)
    return seen["cmd"]


def test_a_java_app_with_an_app_command_gets_no_second_app(tmp_path: Path, monkeypatch) -> None:
    _java_app(tmp_path)
    assert "--app" not in _synth_cmd(tmp_path, monkeypatch)


def test_apps_with_no_app_command_get_their_build_tool(tmp_path: Path, monkeypatch) -> None:
    java = tmp_path / "java"
    java.mkdir()
    _java_app(java)
    (java / "cdk.json").write_text("{}", encoding="utf-8")
    assert _synth_cmd(java, monkeypatch)[-2:] == ["--app", "mvn -e -q compile exec:java"]
    gradle = tmp_path / "gradle"
    gradle.mkdir()
    (gradle / "build.gradle").write_text("implementation 'software.amazon.awscdk:aws-cdk-lib:2.170.0'",
                                         encoding="utf-8")
    assert _synth_cmd(gradle, monkeypatch)[-2:] == ["--app", "gradle run"]
    go = tmp_path / "go"
    go.mkdir()
    (go / "go.mod").write_text("module x\nrequire github.com/aws/aws-cdk-go/awscdk/v2 v2.170.0\n", encoding="utf-8")
    assert _synth_cmd(go, monkeypatch, "go")[-2:] == ["--app", "go run ."]
    cs = tmp_path / "cs"
    (cs / "src" / "App").mkdir(parents=True)
    (cs / "src" / "App" / "App.csproj").write_text('<PackageReference Include="Amazon.CDK.Lib" />', encoding="utf-8")
    assert _synth_cmd(cs, monkeypatch, "csharp")[-2:] == ["--app", "dotnet run --project src/App/App.csproj"]


def test_a_typescript_and_java_repo_reports_from_both(tmp_path: Path) -> None:
    _java_app(tmp_path, app="npx ts-node bin/app.ts")
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "app.ts").write_text(
        "import * as s3 from 'aws-cdk-lib/aws-s3';\nnew s3.Bucket(this, 'B');\n", encoding="utf-8")
    java = tmp_path / "src" / "main" / "java" / "App.java"
    java.parent.mkdir(parents=True)
    java.write_text("import software.amazon.awscdk.services.s3.Bucket;\n"
                    "class App { void m() { new Bucket(this, \"B\"); } }\n", encoding="utf-8")
    other = tmp_path / "src" / "main" / "java" / "Plain.java"
    other.write_text("class Plain { void m() { new Bucket(this, \"B\"); } }\n", encoding="utf-8")
    _report, ctx, findings, _w = analyze_v1(tmp_path, use_llm=False, rules_include=["SEC-005"])
    assert ctx.language == "unknown"
    files = {f.file for f in findings if f.id == "SEC-005"}
    assert {"bin/app.ts", "src/main/java/App.java"} <= files
    assert "src/main/java/Plain.java" not in files  # no CDK import: not a CDK construct


def test_jsii_unit_tests_and_rg_fallback(tmp_path: Path, monkeypatch) -> None:
    from aws_arch_agent.tools import rg as rg_mod

    _java_app(tmp_path)
    code = "import software.amazon.awscdk.services.s3.Bucket;\nclass X { void m() { new Bucket(this, \"B\"); } }\n"
    src = tmp_path / "src" / "main" / "java"
    src.mkdir(parents=True)
    (src / "App.java").write_text(code, encoding="utf-8")
    (src / "AppTest.java").write_text(code, encoding="utf-8")
    # Without ripgrep, the Python fallback searches .java files too.
    monkeypatch.setattr(rg_mod.subprocess, "run", lambda *a, **k: (_ for _ in ()).throw(FileNotFoundError("rg")))
    _report, ctx, findings, _w = analyze_v1(tmp_path, use_llm=False, rules_include=["SEC-005"])
    assert ctx.language == "java"
    assert {f.file for f in findings if f.id == "SEC-005"} == {"src/main/java/App.java"}


def test_a_python_app_without_package_json_keeps_npx(tmp_path: Path, monkeypatch) -> None:
    (tmp_path / "cdk.json").write_text(json.dumps({"app": "python3 app.py"}), encoding="utf-8")
    assert _synth_cmd(tmp_path, monkeypatch, "python")[:2] == ["/usr/bin/npx", "cdk"]
