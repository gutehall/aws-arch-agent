"""AWS Security Finding Format output and the Security Hub import."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from aws_arch_agent.cli import app
from aws_arch_agent.models import Finding, RepoContext
from aws_arch_agent.report import asff

ACCOUNT, REGION = "111122223333", "eu-west-1"
NOW = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
# The fields ASFF requires on every finding BatchImportFindings accepts.
REQUIRED = {"SchemaVersion", "Id", "ProductArn", "GeneratorId", "AwsAccountId", "Types", "CreatedAt",
            "UpdatedAt", "Severity", "Title", "Description", "Resources"}


@pytest.fixture(autouse=True)
def _no_ci_repo_name(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in ("AWS_ARCH_AGENT_REPO", "GITHUB_REPOSITORY", "CI_PROJECT_PATH"):
        monkeypatch.delenv(var, raising=False)


def _ctx(tmp_path: Path) -> RepoContext:
    repo = tmp_path / "shop"
    repo.mkdir(exist_ok=True)
    return RepoContext(repo_path=str(repo), language="typescript")


def _f(rule: str = "CF-S3-001", severity: str = "High", line: int = 3, **kw: Any) -> Finding:
    return Finding(id=rule, title="S3 bucket may miss full PublicAccessBlock", severity=severity,
                   recommendation="Block public access.", file="t.yaml", line=line,
                   evidence="Data (AWS::S3::Bucket)", **kw)


def test_each_finding_has_the_required_fields_and_the_custom_product(tmp_path: Path) -> None:
    [item] = asff.render_asff(_ctx(tmp_path), [_f()], account=ACCOUNT, region=REGION, now=NOW)
    assert REQUIRED <= set(item)
    assert item["ProductArn"] == f"arn:aws:securityhub:{REGION}:{ACCOUNT}:product/{ACCOUNT}/default"
    assert item["SchemaVersion"] == "2018-10-08" and item["CreatedAt"] == "2026-12-01T09:00:00.000Z"
    assert item["Resources"][0]["Id"] == "shop/t.yaml"
    assert item["Resources"][0]["Details"]["Other"]["Line"] == "3"
    assert item["Workflow"] == {"Status": "NEW"} and item["RecordState"] == "ACTIVE"


@pytest.mark.parametrize(("severity", "label"), [("High", "HIGH"), ("Medium", "MEDIUM"), ("Low", "LOW")])
def test_severity_maps_to_the_asff_label(tmp_path: Path, severity: str, label: str) -> None:
    [item] = asff.render_asff(_ctx(tmp_path), [_f(severity=severity)], account=ACCOUNT, region=REGION)
    assert item["Severity"] == {"Label": label}


def test_the_id_survives_a_line_move_and_differs_per_rule(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    a, b, c = asff.render_asff(ctx, [_f(line=3), _f(line=40), _f(rule="CF-S3-005")], account=ACCOUNT, region=REGION)
    assert a["Id"] == b["Id"] != c["Id"]
    assert a["Id"].startswith("aws-arch-agent/shop/")


def test_accepted_findings_are_suppressed_not_dropped(tmp_path: Path) -> None:
    items = asff.render_asff(_ctx(tmp_path), [_f(), _f(rule="CF-S3-005")], account=ACCOUNT, region=REGION,
                             accepted=[True, False])
    assert [i["Workflow"]["Status"] for i in items] == ["SUPPRESSED", "NEW"]


def test_requirements_name_the_best_practice_and_the_fsbp_control(tmp_path: Path) -> None:
    acct = Finding(id="ACCT-001", title="t", severity="High", recommendation="r", best_practices=["SEC08-BP04"])
    [item] = asff.render_asff(_ctx(tmp_path), [acct], account=ACCOUNT, region=REGION)
    assert item["Compliance"]["RelatedRequirements"] == [
        "AWS Well-Architected SEC08-BP04", "AWS Foundational Security Best Practices S3.1"]
    assert item["Resources"][0]["Id"] == "shop"  # a repo-level finding points at the repo


def test_long_text_is_cut_to_the_asff_limits(tmp_path: Path) -> None:
    long = _f()
    long.evidence, long.title = "x" * 5000, "y" * 400
    [item] = asff.render_asff(_ctx(tmp_path), [long], account=ACCOUNT, region=REGION)
    assert len(item["Title"]) == 256 and len(item["Description"]) == 1024


@pytest.mark.parametrize(("account", "region"), [("1234", REGION), (ACCOUNT, "")])
def test_an_unknown_account_or_region_is_an_error(tmp_path: Path, account: str, region: str) -> None:
    with pytest.raises(asff.AsffError):
        asff.render_asff(_ctx(tmp_path), [_f()], account=account, region=region)


class FakeHub:
    def __init__(self, earlier: list[dict[str, Any]]) -> None:
        self.earlier = earlier
        self.batches: list[list[dict[str, Any]]] = []
        self.filters: dict[str, Any] = {}

    def get_paginator(self, name: str) -> "FakeHub":
        assert name == "get_findings"
        return self

    def paginate(self, Filters: dict[str, Any]) -> list[dict[str, Any]]:  # noqa: N803 - boto3 name
        self.filters = Filters
        return [{"Findings": self.earlier}]

    def batch_import_findings(self, Findings: list[dict[str, Any]]) -> dict[str, Any]:  # noqa: N803
        self.batches.append(Findings)
        return {"SuccessCount": len(Findings), "FailedCount": 0, "FailedFindings": []}


def test_import_batches_by_100_and_archives_what_is_gone(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    current = [_f(rule=f"CF-X-{i:03d}") for i in range(250)]
    items = asff.render_asff(ctx, current, account=ACCOUNT, region=REGION)
    still = dict(items[0])
    gone = {**items[0], "Id": "aws-arch-agent/shop/gone", "ProcessedAt": "2026-11-01T00:00:00Z",
            "ProductFields": {"aws-arch-agent/Repo": "shop", "aws/securityhub/FindingId": "x"}}
    hub = FakeHub([still, gone])
    imported, archived, failed = asff.import_findings(
        hub, items, repo="shop", account=ACCOUNT, region=REGION, now=lambda: "2026-12-01T10:00:00.000Z")
    assert (imported, archived, failed) == (250, 1, [])
    assert [len(b) for b in hub.batches] == [100, 100, 50, 1]
    [archived_item] = hub.batches[-1]
    assert archived_item["Id"] == "aws-arch-agent/shop/gone" and archived_item["RecordState"] == "ARCHIVED"
    assert archived_item["UpdatedAt"] == "2026-12-01T10:00:00.000Z"
    assert "ProcessedAt" not in archived_item and archived_item["ProductFields"] == {"aws-arch-agent/Repo": "shop"}
    assert hub.filters["ProductFields"] == [{"Key": "aws-arch-agent/Repo", "Value": "shop", "Comparison": "EQUALS"}]


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "shop"
    repo.mkdir()
    (repo / "t.json").write_text('{"Resources": {"B": {"Type": "AWS::S3::Bucket", "Properties": {}}}}',
                                 encoding="utf-8")
    return repo


def test_cli_writes_asff_from_the_out_suffix(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AWS_ACCOUNT_ID", ACCOUNT)
    out = tmp_path / "r.asff.json"
    result = CliRunner().invoke(app, ["--repo", str(_repo(tmp_path)), "--no-llm", "--region", REGION,
                                      "--out", str(out)])
    assert result.exit_code == 0, result.output
    findings = json.loads(out.read_text(encoding="utf-8"))["Findings"]
    assert findings and all(REQUIRED <= set(f) for f in findings)
    assert any(f["GeneratorId"] == "aws-arch-agent/CF-S3-001" for f in findings)


def test_cli_asff_without_an_account_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AWS_ACCOUNT_ID", raising=False)
    result = CliRunner().invoke(app, ["--repo", str(_repo(tmp_path)), "--no-llm", "--region", REGION,
                                      "--format", "asff", "--out", str(tmp_path / "r.json")])
    assert result.exit_code == 1 and "AWS_ACCOUNT_ID" in result.output


def test_cli_import_needs_live_account(tmp_path: Path) -> None:
    result = CliRunner().invoke(app, ["--repo", str(_repo(tmp_path)), "--no-llm", "--securityhub-import",
                                      "--out", str(tmp_path / "r.md")])
    assert result.exit_code == 1 and "--securityhub-import needs --live-account" in result.output


def test_the_repo_identity_prefers_ci_names_and_strips_remote_credentials(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    import subprocess

    ctx = _ctx(tmp_path)
    repo = Path(ctx.repo_path)
    assert asff.repo_name(ctx) == "shop"  # no CI variable, no git remote: the directory name
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "remote", "add", "origin", "https://user:s3cret@github.com/acme/shop.git"],
                   cwd=repo, check=True)
    assert asff.repo_name(ctx) == "github.com/acme/shop"
    subprocess.run(["git", "remote", "set-url", "origin", "git@gitlab.com:acme/infra/shop.git"], cwd=repo, check=True)
    assert asff.repo_name(ctx) == "gitlab.com/acme/infra/shop"
    monkeypatch.setenv("GITHUB_REPOSITORY", "acme/shop")
    assert asff.repo_name(ctx) == "acme/shop"
    monkeypatch.setenv("AWS_ARCH_AGENT_REPO", "payments/shop")
    assert asff.repo_name(ctx) == "payments/shop"


def test_no_archive_after_a_rule_failed(tmp_path: Path) -> None:
    items = asff.render_asff(_ctx(tmp_path), [_f()], account=ACCOUNT, region=REGION)
    hub = FakeHub([{**items[0], "Id": "aws-arch-agent/shop/gone"}])
    imported, archived, _failed = asff.import_findings(hub, items, repo="shop", account=ACCOUNT,
                                                       region=REGION, archive=False)
    assert (imported, archived) == (1, 0) and hub.filters == {}


def test_secrets_in_evidence_are_masked_but_the_id_is_not_changed(tmp_path: Path) -> None:
    secret = _f(rule="SEC-001")
    secret.evidence = 'const password = "hunter2hunter2"; key = "AKIAABCDEFGHIJKLMNOP"; id=AKIAABCDEFGHIJKLMNOP'
    plain = _f(rule="SEC-001")
    plain.evidence = "other"
    [item] = asff.render_asff(_ctx(tmp_path), [secret], account=ACCOUNT, region=REGION)
    text = json.dumps(item)
    assert "hunter2" not in text and "AKIAABCDEFGHIJKLMNOP" not in text
    assert item["Description"] == 'const password = "****"; key = "****"; id=****'
    assert item["Id"] != asff.render_asff(_ctx(tmp_path), [plain], account=ACCOUNT, region=REGION)[0]["Id"]
    assert asff.mask('Type: "S3"') == 'Type: "S3"'  # short literals stay readable
