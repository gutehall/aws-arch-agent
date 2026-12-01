"""AWS Security Finding Format (ASFF) renderer and the optional Security Hub import.

Each finding becomes one ASFF finding under the account's default custom product
(`arn:aws:securityhub:<region>:<account>:product/<account>/default`). Its `Id` is the SARIF
fingerprint (rule ID, repo-relative file, evidence) under the repo name, so a re-import updates
the same Security Hub finding instead of adding a new one. A finding an inline suppression or
the baseline accepted is kept with workflow status SUPPRESSED.

Format: https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-findings-format.html
"""
from __future__ import annotations

import json
import os
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence

from aws_arch_agent.models import Finding, RepoContext
from aws_arch_agent.report.sarif import fingerprint

SCHEMA_VERSION = "2018-10-08"
GENERATOR = "aws-arch-agent"
FINDING_TYPE = "Software and Configuration Checks/AWS Security Best Practices"
SEVERITY = {"High": "HIGH", "Medium": "MEDIUM", "Low": "LOW"}
BATCH = 100  # BatchImportFindings takes at most 100 findings per call
_TITLE_MAX = 256
_TEXT_MAX = 1024
_REQUIREMENTS_MAX = 32


class AsffError(ValueError):
    """The account or Region an ASFF finding needs is not known."""


def product_arn(account: str, region: str) -> str:
    """The account's default custom product, which BatchImportFindings accepts without setup."""
    return f"arn:aws:securityhub:{region}:{account}:product/{account}/default"


# Evidence is the matched IaC or code line, and a hardcoded-secret finding's line holds the
# secret. Security Hub keeps what is imported, so quoted literals of 8+ characters and AWS
# access key ids are masked. The Id comes from the unmasked fingerprint, so it does not change.
_QUOTED = re.compile(r"""(["'`])[^"'`\n]{8,}\1""")
_ACCESS_KEY = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")


def mask(text: str) -> str:
    return _ACCESS_KEY.sub("****", _QUOTED.sub(lambda m: f"{m.group(1)}****{m.group(1)}", text))


def _cut(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 1] + "…"


def repo_name(ctx: RepoContext) -> str:
    """A repo identity that stays the same across checkouts and differs between repos.

    Findings are keyed on it, and the import archives findings of the same name, so two repos
    must not share one. In order: AWS_ARCH_AGENT_REPO, GITHUB_REPOSITORY, CI_PROJECT_PATH, the
    origin remote as host/path (credentials and .git stripped), else the directory name."""
    for var in ("AWS_ARCH_AGENT_REPO", "GITHUB_REPOSITORY", "CI_PROJECT_PATH"):
        value = os.environ.get(var, "").strip()
        if value:
            return value
    remote = _origin(Path(ctx.repo_path))
    return remote or Path(ctx.repo_path).resolve().name or "repo"


def _origin(repo: Path) -> str | None:
    try:
        proc = subprocess.run(["git", "remote", "get-url", "origin"], cwd=repo, capture_output=True,
                              text=True, encoding="utf-8", errors="replace", timeout=10, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    url = proc.stdout.strip() if proc.returncode == 0 else ""
    if not url:
        return None
    # https://user:token@host/org/repo.git, ssh://git@host/org/repo, git@host:org/repo.git
    match = re.match(r"^(?:[a-z+]+://)?(?:[^@/]+@)?([^/:]+)[:/](.+?)(?:\.git)?/?$", url)
    return f"{match.group(1)}/{match.group(2)}" if match else None


def _requirements(f: Finding, fsbp: dict[str, str]) -> list[str]:
    reqs = [f"AWS Well-Architected {bp}" for bp in f.best_practices or []]
    if f.id in fsbp:
        reqs.append(f"AWS Foundational Security Best Practices {fsbp[f.id]}")
    return reqs[:_REQUIREMENTS_MAX]


def finding_id(f: Finding, repo: str) -> str:
    return f"{GENERATOR}/{repo}/{fingerprint(f)}"


def to_asff(
    f: Finding, *, repo: str, account: str, region: str, now: str,
    accepted: bool = False, fsbp: dict[str, str] | None = None,
) -> dict[str, Any]:
    """One ASFF finding. accepted: the baseline or an inline suppression accepted it."""
    other = {"Repo": repo, "RuleId": f.id}
    if f.file:
        other["File"] = f.file
    if f.line:
        other["Line"] = str(f.line)
    if f.evidence:
        other["Evidence"] = _cut(mask(f.evidence), _TEXT_MAX)
    resource_id = f"{repo}/{f.file}" if f.file else repo
    out: dict[str, Any] = {
        "SchemaVersion": SCHEMA_VERSION,
        "Id": finding_id(f, repo),
        "ProductArn": product_arn(account, region),
        "GeneratorId": f"{GENERATOR}/{f.id}",
        "AwsAccountId": account,
        "Region": region,
        "Types": [FINDING_TYPE],
        "CreatedAt": now,
        "UpdatedAt": now,
        "Severity": {"Label": SEVERITY.get(f.severity, "MEDIUM")},
        "Title": _cut(f"{f.id} {f.title}", _TITLE_MAX),
        "Description": _cut(mask(f.evidence) if f.evidence else f.title, _TEXT_MAX),
        "Resources": [{"Type": "Other", "Id": _cut(resource_id, 512), "Details": {"Other": other}}],
        "Compliance": {"Status": "FAILED"},
        "Workflow": {"Status": "SUPPRESSED" if accepted or f.suppression is not None else "NEW"},
        "RecordState": "ACTIVE",
        "ProductFields": {"aws-arch-agent/Repo": repo, "aws-arch-agent/RuleId": f.id},
    }
    reqs = _requirements(f, fsbp or {})
    if reqs:
        out["Compliance"]["RelatedRequirements"] = reqs
    if f.recommendation:
        out["Remediation"] = {"Recommendation": {"Text": _cut(f.recommendation, 512)}}
    return out


def render_asff(
    ctx: RepoContext, findings: Sequence[Finding], *, account: str, region: str,
    accepted: Sequence[bool] | None = None, now: datetime | None = None,
) -> list[dict[str, Any]]:
    """The findings as ASFF dicts, one per finding. accepted: one baseline flag per finding."""
    from aws_arch_agent.rules.account import ACCOUNT_CONTROLS

    if not (account.isdigit() and len(account) == 12):
        raise AsffError(f"ASFF needs a 12-digit AWS account id, got {account!r}")
    if not region:
        raise AsffError("ASFF needs an AWS Region")
    stamp = (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    fsbp = {c.id: c.control for c in ACCOUNT_CONTROLS if c.control}
    flags = list(accepted) if accepted is not None else [False] * len(findings)
    repo = repo_name(ctx)
    return [
        to_asff(f, repo=repo, account=account, region=region, now=stamp, accepted=flag, fsbp=fsbp)
        for f, flag in zip(findings, flags)
    ]


def dumps(asff: list[dict[str, Any]]) -> str:
    """The file `--format asff` writes: the BatchImportFindings request body."""
    return json.dumps({"Findings": asff}, indent=2)


def import_findings(
    client: Any, asff: list[dict[str, Any]], *, repo: str, account: str, region: str,
    now: Callable[[], str] | None = None, archive: bool = True,
) -> tuple[int, int, list[str]]:
    """Import into Security Hub; archive this repo's earlier findings that are gone.

    Returns (imported, archived, failure messages). Earlier findings are those of the custom
    product whose ProductFields name this repo and whose record is still ACTIVE. archive=False
    skips that step: after a rule crashed, its findings are missing, not fixed."""
    stamp = now() if now else datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    current = {item["Id"] for item in asff}
    gone: list[dict[str, Any]] = []
    pages = client.get_paginator("get_findings").paginate(Filters={
        "ProductArn": [{"Value": product_arn(account, region), "Comparison": "EQUALS"}],
        "ProductFields": [{"Key": "aws-arch-agent/Repo", "Value": repo, "Comparison": "EQUALS"}],
        "RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}],
    }) if archive else []
    for page in pages:
        for old in page.get("Findings", []):
            if old.get("Id") not in current:
                gone.append({**_importable(old), "RecordState": "ARCHIVED", "UpdatedAt": stamp})
    failures: list[str] = []
    imported = _batches(client, asff, failures)
    archived = _batches(client, gone, failures)
    return imported, archived, failures


# Fields BatchImportFindings accepts back from a GetFindings result. Security Hub adds others
# (FindingProviderFields, ProcessedAt, ...) that an import must not send.
_IMPORT_FIELDS = (
    "SchemaVersion", "Id", "ProductArn", "GeneratorId", "AwsAccountId", "Region", "Types",
    "CreatedAt", "UpdatedAt", "Severity", "Title", "Description", "Resources", "Compliance",
    "Workflow", "RecordState", "ProductFields", "Remediation",
)


def _importable(found: dict[str, Any]) -> dict[str, Any]:
    out = {k: found[k] for k in _IMPORT_FIELDS if k in found}
    fields = out.get("ProductFields")
    if isinstance(fields, dict):  # Security Hub adds its own aws/securityhub/* keys
        out["ProductFields"] = {k: v for k, v in fields.items() if not k.startswith("aws/")}
    return out


def _batches(client: Any, items: Iterable[dict[str, Any]], failures: list[str]) -> int:
    items = list(items)
    done = 0
    for start in range(0, len(items), BATCH):
        resp = client.batch_import_findings(Findings=items[start:start + BATCH])
        done += int(resp.get("SuccessCount", 0))
        for failed in resp.get("FailedFindings", []) or []:
            failures.append(f"{failed.get('Id')}: {failed.get('ErrorCode')} {failed.get('ErrorMessage')}")
    return done
