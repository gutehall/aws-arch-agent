"""CDK synth runner and CloudFormation template listing/summary helpers."""
from __future__ import annotations
from pathlib import Path
from typing import Any, List, cast
import subprocess
import json
import os
import re
import shutil

from aws_arch_agent.tools.cfn_yaml import TEMPLATE_MAX_BYTES, is_cf_template, load_cfn_yaml
from aws_arch_agent.tools.files import DEFAULT_EXCLUDES, read_text_capped, read_text_safe, resolves_inside


# The build manifest that names the CDK library, per language. A Java, Go or C# app counts
# only when its manifest does, so a stray command in cdk.json does not pick the language.
_JAVA_MANIFESTS = ("pom.xml", "build.gradle", "build.gradle.kts")
_JAVA_CDK = "software.amazon.awscdk"
_GO_CDK = "github.com/aws/aws-cdk-go"
_DOTNET_CDK = re.compile(r"""Include\s*=\s*["']Amazon\.CDK""", re.IGNORECASE)
_CSPROJ_GLOBS = ("*.csproj", "*/*.csproj", "*/*/*.csproj")


def csproj_with_cdk(repo_path: Path) -> Path | None:
    """The first *.csproj (repo root, or up to two directories down) that references Amazon.CDK."""
    for pattern in _CSPROJ_GLOBS:
        try:
            for path in sorted(repo_path.glob(pattern)):
                if _DOTNET_CDK.search(read_text_safe(path)):
                    return path
        except OSError:
            continue
    return None


def cdk_manifest_languages(repo_path: Path) -> set[str]:
    """Java, Go and C# CDK apps, from the build manifests that reference the CDK library."""
    langs: set[str] = set()
    if any(_JAVA_CDK in read_text_safe(repo_path / name) for name in _JAVA_MANIFESTS
           if (repo_path / name).is_file()):
        langs.add("java")
    go_mod = repo_path / "go.mod"
    if go_mod.is_file() and _GO_CDK in read_text_safe(go_mod):
        langs.add("go")
    if csproj_with_cdk(repo_path) is not None:
        langs.add("csharp")
    return langs


def _detect_python_app(repo_path: Path) -> str | None:
    """Detect Python CDK app entry for synth. Returns e.g. 'python app.py' or None."""
    # cdk.json may already define "app"
    cdk_json = repo_path / "cdk.json"
    if cdk_json.exists():
        try:
            data = json.loads(cdk_json.read_text(encoding="utf-8"))
            if data.get("app"):
                return str(data["app"])
        except Exception:
            pass
    # Default Python CDK entry points
    for name in ("app.py", "main.py", "cdk_app.py"):
        if (repo_path / name).exists():
            return f"python {name}"
    return None


def _has_app_command(repo_path: Path) -> bool:
    try:
        data = json.loads((repo_path / "cdk.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return isinstance(data, dict) and isinstance(data.get("app"), str) and bool(data["app"].strip())


def fallback_app(repo_path: Path) -> str | None:
    """The app command for a Java, Go or C# CDK app whose cdk.json names none, or None.

    Java runs Maven when pom.xml names the CDK, else Gradle; Go runs `go run .`; C# runs the
    *.csproj that references Amazon.CDK. A cdk.json with an app command needs no fallback."""
    if _has_app_command(repo_path):
        return None
    langs = cdk_manifest_languages(repo_path)
    if "java" in langs:
        pom = repo_path / "pom.xml"
        return "mvn -e -q compile exec:java" if pom.is_file() and _JAVA_CDK in read_text_safe(pom) else "gradle run"
    if "go" in langs:
        return "go run ."
    csproj = csproj_with_cdk(repo_path) if "csharp" in langs else None
    if csproj is not None:
        return f"dotnet run --project {csproj.relative_to(repo_path).as_posix()}"
    return None


def run_cdk_synth(
    repo_path: Path,
    app: str | None = None,
    language: str = "typescript",
    timeout_s: int = 180,
    stacks: List[str] | None = None,
) -> tuple[int, str, str]:
    """Run cdk synth in the repo. When cdk.json names no app, Python CDK gets --app 'python
    app.py', and Java, Go and C# get their build tool's command (fallback_app).

    A timeout or a missing ``npx`` is a failed synth: non-zero code, empty stdout,
    and the reason in stderr. Callers must not treat those cases as an exception.
    """
    env = os.environ.copy()
    # A Java, Go or C# app has no package.json, so npx would fetch a package: use the CDK
    # CLI on PATH (npm install -g aws-cdk). JS and Python apps keep npx, as before.
    jsii_app = not (repo_path / "package.json").is_file() and bool(cdk_manifest_languages(repo_path))
    cdk = shutil.which("cdk") if jsii_app else None
    if cdk:
        cmd: List[str] = [cdk, "synth", "--quiet"]
    else:
        # On Windows npx is npx.cmd, which subprocess does not find by bare name.
        cmd = [shutil.which("npx") or "npx", "cdk", "synth", "--quiet"]
    if app:
        cmd += ["--app", app]
    elif language == "python":
        python_app = _detect_python_app(repo_path)
        if python_app:
            cmd += ["--app", python_app]
    else:
        other_app = fallback_app(repo_path)
        if other_app:
            cmd += ["--app", other_app]
    if stacks:
        # Stack ids are positional; "--" keeps one that starts with "-" from reading as a flag.
        cmd += ["--", *stacks]
    try:
        p = subprocess.run(
            cmd,
            cwd=str(repo_path),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_s,
            check=False,
            env=env,
        )
    except subprocess.TimeoutExpired as exc:
        return 124, "", f"CDK synth timed out after {exc.timeout}s"
    except FileNotFoundError as exc:
        return 127, "", f"npx not found: {exc}"
    return p.returncode, p.stdout, p.stderr


TEMPLATE_EXTENSIONS = (".template.json", ".yaml", ".yml")


def _is_template_extension(path: Path) -> bool:
    """True if path has a CloudFormation template extension."""
    suf = path.suffix.lower()
    if suf == ".json" and path.name.endswith(".template.json"):
        return True
    return suf in (".yaml", ".yml")


def list_cf_templates(cdk_out: Path) -> List[Path]:
    """Return sorted paths to *.template.json files under cdk_out (e.g. cdk.out)."""
    if not cdk_out.exists():
        return []
    return sorted([p for p in cdk_out.rglob("*.template.json") if p.is_file()])


def _discover_real_templates(root: Path) -> List[Path]:
    """Walk root like iter_files (skip excluded and dot dirs); keep real CloudFormation templates."""
    out: List[Path] = []
    stack = [root]
    while stack:
        current = stack.pop()
        try:
            entries = list(current.iterdir())
        except (PermissionError, OSError):
            continue
        for entry in entries:
            if entry.is_dir():
                # Symlinked dirs are skipped: a link loop would never end.
                if (
                    not entry.is_symlink()
                    and entry.name not in DEFAULT_EXCLUDES
                    and not entry.name.startswith(".")
                ):
                    stack.append(entry)
            elif (
                entry.is_file()
                and not (entry.is_symlink() and not resolves_inside(entry, root))
                and is_cf_template(entry)
            ):
                out.append(entry)  # a symlinked file counts only when it stays under root
    return sorted(out)


def list_templates_from_path(
    path: Path, allow_yaml: bool = True, real_only: bool = False
) -> List[Path]:
    """Return template files from path (file or directory). Supports .template.json, .yaml, .yml.

    real_only: walk a repo for real CloudFormation templates (any .json, .yaml, .yml,
    .template that has AWSTemplateFormatVersion or an AWS:: resource), skipping
    node_modules, cdk.out, and dot dirs. Workflow YAML and package.json are left out.
    """
    path = path.resolve()
    if not path.exists():
        return []
    if path.is_file():
        if real_only:
            return [path] if is_cf_template(path) else []
        if not _is_template_extension(path):
            return []
        return [path]
    if real_only:
        return _discover_real_templates(path)
    # Directory: collect matching files recursively, skipping symlinks (a link can
    # point outside the tree or loop forever).
    exts = ["*.template.json"]
    if allow_yaml:
        exts.extend(["*.yaml", "*.yml"])
    out: List[Path] = []
    for ext in exts:
        out.extend(path.rglob(ext))
    return sorted(set(p for p in out if p.is_file() and not _under_symlink(p, path)))


def _under_symlink(path: Path, root: Path) -> bool:
    """True when path, or any directory between root and path, is a symlink."""
    current = path
    while current != root and current != current.parent:
        if current.is_symlink():
            return True
        current = current.parent
    return False


def load_json(path: Path) -> dict[Any, Any]:
    """Load JSON file; return empty dict on parse error or missing file."""
    try:
        return cast(dict[Any, Any], json.loads(read_text_capped(path, TEMPLATE_MAX_BYTES)))
    except Exception:
        return {}


def load_template(path: Path) -> dict[Any, Any]:
    """Load CloudFormation template from JSON or YAML; return empty dict on error."""
    if not path.exists() or not path.is_file():
        return {}
    suf = path.suffix.lower()
    if suf == ".json" or path.name.endswith(".template.json"):
        return load_json(path)
    if suf in (".yaml", ".yml", ".template"):
        try:
            doc = load_cfn_yaml(read_text_capped(path, TEMPLATE_MAX_BYTES)) or {}
        except Exception:
            return {}
        return cast(dict[Any, Any], doc) if isinstance(doc, dict) else {}
    return {}


def summarize_templates(cdk_out: Path) -> str:
    """Produce a compact Markdown summary of synthesized CloudFormation templates in cdk_out."""
    templates = list_cf_templates(cdk_out)
    if not templates:
        return "No synthesized templates found in `cdk.out/`."

    lines: list[str] = []
    lines.append("## Synthesized CloudFormation Summary")
    lines.append("")
    for t in templates[:10]:
        doc = load_json(t)
        resources = doc.get("Resources", {}) or {}
        types: dict[str, int] = {}
        for _, r in resources.items():
            rt = r.get("Type", "Unknown")
            types[rt] = types.get(rt, 0) + 1

        lines.append(f"### {t.name}")
        lines.append(f"- Resources: **{len(resources)}**")
        top = sorted(types.items(), key=lambda x: x[1], reverse=True)[:12]
        if top:
            lines.append("- Top types: " + ", ".join([f"`{k}`×{v}" for k, v in top]))
        lines.append("")

    lines.append("> Tip: More template-based rules can be added (e.g. PublicAccessBlock on S3, encryption on RDS).")
    lines.append("")
    return "\n".join(lines)


def summarize_templates_from_paths(template_paths: List[Path]) -> str:
    """Produce a compact Markdown summary from a list of template paths (JSON or YAML)."""
    if not template_paths:
        return "No templates provided."
    lines: list[str] = []
    lines.append("## CloudFormation Template Summary")
    lines.append("")
    for t in template_paths[:10]:
        doc = load_template(t)
        resources = doc.get("Resources", {}) or {}
        types: dict[str, int] = {}
        for _, r in resources.items():
            rt = r.get("Type", "Unknown")
            types[rt] = types.get(rt, 0) + 1
        lines.append(f"### {t.name}")
        lines.append(f"- Resources: **{len(resources)}**")
        top = sorted(types.items(), key=lambda x: x[1], reverse=True)[:12]
        if top:
            lines.append("- Top types: " + ", ".join([f"`{k}`×{v}" for k, v in top]))
        lines.append("")
    return "\n".join(lines)
