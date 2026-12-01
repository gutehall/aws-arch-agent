"""The composite action declares its inputs safely, and the docs drop the old V2 Terraform text."""

from __future__ import annotations

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
ACTION = ROOT / ".github" / "actions" / "aws-arch-agent" / "action.yml"
STALE = re.compile(r"terraform exits 1|For Terraform, use V1")


def _doc_files() -> list[Path]:
    files = [ROOT / "README.md", *sorted((ROOT / "docs").rglob("*.md"))]
    files += sorted(p for p in (ROOT / ".github").rglob("*") if p.suffix in {".yml", ".yaml", ".md"})
    return files


def test_docs_drop_the_stale_v2_terraform_text() -> None:
    hits = [str(p.relative_to(ROOT)) for p in _doc_files() if STALE.search(p.read_text(encoding="utf-8"))]
    assert hits == []


def test_action_declares_the_new_inputs() -> None:
    inputs = yaml.safe_load(ACTION.read_text(encoding="utf-8"))["inputs"]
    for name in ("tf-plan", "live-account", "region", "theme", "group-by", "config", "templates", "job-summary"):
        assert name in inputs, name
    assert inputs["job-summary"]["default"] == "false"
    assert inputs["live-account"]["default"] == "false"


NEW_INPUTS = {
    "update-baseline": "--update-baseline",
    "compare-cost": "--compare-cost",
    "max-monthly-cost": "--max-monthly-cost",
    "max-cost-increase": "--max-cost-increase",
    "pricing-source": "--pricing-source",
    "usage-file": "--usage-file",
    "rag": "--rag",
    "suggestions": "--suggestions",
    "changed-since": "--changed-since",
}


def test_every_action_input_is_wired_and_documented() -> None:
    action = yaml.safe_load(ACTION.read_text(encoding="utf-8"))
    script = next(s["run"] for s in action["runs"]["steps"] if s.get("name") == "Run AWS Arch Agent")
    reference = (ROOT / "docs" / "REFERENCE.md").read_text(encoding="utf-8")
    for name in action["inputs"]:
        assert f"| `{name}` |" in reference, name
    for name, flag in NEW_INPUTS.items():
        assert name in action["inputs"], name
        assert f"ARGS+=({flag}" in script, flag
        assert f"`{flag}`" in reference, flag


def test_action_run_scripts_never_expand_inputs_directly() -> None:
    steps = yaml.safe_load(ACTION.read_text(encoding="utf-8"))["runs"]["steps"]
    scripts = [step["run"] for step in steps if "run" in step]
    assert scripts
    for script in scripts:
        assert "${{" not in script


def test_action_installs_the_account_extra_for_live_account() -> None:
    text = ACTION.read_text(encoding="utf-8")
    assert '"${ACTION_ROOT}[v2,account]"' in text
    assert '"${ACTION_ROOT}[v2]"' in text


def test_published_pre_commit_hook_is_documented() -> None:
    hooks = yaml.safe_load((ROOT / ".pre-commit-hooks.yaml").read_text(encoding="utf-8"))
    assert [h["id"] for h in hooks] == ["aws-arch-agent"]
    hook = hooks[0]
    assert hook["language"] == "python" and hook["pass_filenames"] is False
    assert hook["entry"].split()[:1] == ["aws-arch-agent"] and "--no-llm" in hook["entry"]
    # pre-commit installs the repo as a package: the entry must be one of its console scripts.
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'aws-arch-agent = "aws_arch_agent.cli:app"' in pyproject
    reference = (ROOT / "docs" / "REFERENCE.md").read_text(encoding="utf-8")
    assert "repo: https://github.com/gutehall/aws-arch-agent" in reference
    assert hook["entry"] in reference
