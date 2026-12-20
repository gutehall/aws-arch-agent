"""Tests for baseline suppressions."""
import json
from pathlib import Path

import pytest

from aws_arch_agent.baseline import (
    BaselineError,
    Fingerprint,
    filter_new_findings,
    finding_fingerprint,
    is_baselined,
    load_baseline,
    merge_into_baseline,
    save_baseline,
)
from aws_arch_agent.models import Finding


def test_baseline_roundtrip(tmp_path: Path) -> None:
    f = Finding(id="SEC-001", title="t", severity="High", recommendation="r", file="a.ts", line=1)
    fp = finding_fingerprint(f)
    path = tmp_path / "baseline.json"
    save_baseline(path, {fp})
    loaded = load_baseline(path)
    assert fp in loaded


def test_filter_new_findings() -> None:
    f1 = Finding(id="SEC-001", title="t", severity="High", recommendation="r", file="a.ts", line=1)
    f2 = Finding(id="SEC-002", title="t2", severity="High", recommendation="r2", file="b.ts", line=2)
    baseline = {finding_fingerprint(f1)}
    new_only = filter_new_findings([f1, f2], baseline)
    assert len(new_only) == 1
    assert new_only[0].id == "SEC-002"


def test_merge_into_baseline() -> None:
    f = Finding(id="SEC-001", title="t", severity="High", recommendation="r")
    merged = merge_into_baseline(set(), [f])
    assert finding_fingerprint(f) in merged


def test_baseline_matches_ripgrep_path_prefix() -> None:
    """Ripgrep reports ./file.ts; baseline stores file.ts — both must match."""
    finding = Finding(
        id="SEC-001",
        title="t",
        severity="High",
        recommendation="r",
        file="./src/a.ts",
        line=15,
        evidence="const bucket = new s3.Bucket()",
    )
    moved = finding.model_copy(update={"line": 40})
    baseline = {finding_fingerprint(finding)._replace(file="src/a.ts")}
    assert filter_new_findings([moved], baseline) == []


def test_load_baseline_missing_file_is_empty(tmp_path: Path) -> None:
    assert load_baseline(tmp_path / "missing.json") == set()


def test_load_baseline_corrupt_raises(tmp_path: Path) -> None:
    path = tmp_path / "baseline.json"
    path.write_text("{not json", encoding="utf-8")
    with pytest.raises(BaselineError):
        load_baseline(path)


def test_load_baseline_coerces_numeric_line_string(tmp_path: Path) -> None:
    path = tmp_path / "baseline.json"
    path.write_text(
        json.dumps({"accepted": [{"id": "SEC-001", "file": "a.ts", "line": "15"}]}),
        encoding="utf-8",
    )
    loaded = load_baseline(path)
    assert loaded == {Fingerprint("SEC-001", "a.ts", None, None, True)}
    moved = Finding(
        id="SEC-001",
        title="t",
        severity="High",
        recommendation="r",
        file="a.ts",
        line=40,
        evidence="changed",
    )
    assert filter_new_findings([moved], loaded) == []


def test_same_evidence_ignores_line_number() -> None:
    first = Finding(
        id="SEC-001",
        title="t",
        severity="High",
        recommendation="r",
        file="a.ts",
        line=10,
        evidence="Action: \"*\"",
    )
    moved = first.model_copy(update={"line": 11})
    other = first.model_copy(update={"line": 12, "evidence": "Action: \"s3:*\""})
    assert finding_fingerprint(first) == finding_fingerprint(moved)
    assert finding_fingerprint(first) != finding_fingerprint(other)
    assert filter_new_findings([moved, other], {finding_fingerprint(first)}) == [other]


def test_save_baseline_writes_evidence_hash_not_line(tmp_path: Path) -> None:
    path = tmp_path / "baseline.json"
    bare = Finding(id="SEC-001", title="t", severity="High", recommendation="r", file="a.ts", line=1)
    detailed = bare.model_copy(update={"evidence": "bucket"})
    save_baseline(path, {finding_fingerprint(bare), finding_fingerprint(detailed)})
    saved = json.loads(path.read_text(encoding="utf-8"))
    assert all("line" not in item for item in saved["accepted"])
    assert load_baseline(path) == {finding_fingerprint(bare), finding_fingerprint(detailed)}


def test_save_baseline_replace_failure_keeps_original(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "baseline.json"
    original = '{"accepted": []}\n'
    path.write_text(original, encoding="utf-8")

    def boom(src: object, dst: object) -> None:
        raise OSError("disk full")

    monkeypatch.setattr("aws_arch_agent.baseline.os.replace", boom)
    with pytest.raises(OSError):
        save_baseline(path, {Fingerprint("SEC-001", "a.ts", None)})
    assert path.read_text(encoding="utf-8") == original
    assert list(tmp_path.glob("*.tmp")) == []


def _cf_finding(evidence: str, file: str = "cdk.out/stack.template.json") -> Finding:
    return Finding(
        id="CF-S3-001",
        title="t",
        severity="High",
        recommendation="r",
        file=file,
        line=None,
        evidence=evidence,
    )


def test_cf_fingerprint_includes_evidence_and_roundtrips(tmp_path: Path) -> None:
    bucket_a = _cf_finding("BucketA (AWS::S3::Bucket)")
    bucket_b = _cf_finding("BucketB (AWS::S3::Bucket)")
    fp_a = finding_fingerprint(bucket_a)
    fp_b = finding_fingerprint(bucket_b)
    assert fp_a != fp_b
    assert fp_a[3] == "BucketA (AWS::S3::Bucket)"

    path = tmp_path / "baseline.json"
    save_baseline(path, {fp_a, fp_b})
    assert load_baseline(path) == {fp_a, fp_b}
    saved = json.loads(path.read_text(encoding="utf-8"))
    assert {item["logical_id"] for item in saved["accepted"]} == {
        "BucketA (AWS::S3::Bucket)",
        "BucketB (AWS::S3::Bucket)",
    }


def test_relative_paths_do_not_match_by_suffix() -> None:
    finding = Finding(
        id="SEC-001",
        title="t",
        severity="High",
        recommendation="r",
        file="lib/app.py",
        line=10,
    )
    baseline = {Fingerprint("SEC-001", "app.py", None, None, True)}
    assert filter_new_findings([finding], baseline) == [finding]
    nested = _cf_finding("BucketA (AWS::S3::Bucket)", file="cdk.out/mystack.template.json")
    short = {finding_fingerprint(nested)._replace(file="mystack.template.json")}
    assert filter_new_findings([nested], short) == [nested]


def _write_baseline(path: Path, entries: list[dict]) -> None:
    path.write_text(json.dumps({"accepted": entries}), encoding="utf-8")


def test_absolute_baseline_path_in_the_repo_matches_relative_finding(tmp_path: Path) -> None:
    finding = _cf_finding("BucketA (AWS::S3::Bucket)")
    stored = finding_fingerprint(finding)
    path = tmp_path / "baseline.json"
    _write_baseline(path, [{"id": stored.rule_id, "file": str(tmp_path / stored.file),
                            "evidence_hash": stored.evidence_hash}])
    accepted = load_baseline(path, tmp_path)
    assert filter_new_findings([finding], accepted) == []
    other = _cf_finding("BucketB (AWS::S3::Bucket)")
    assert filter_new_findings([other], accepted) == [other]


def test_absolute_baseline_path_elsewhere_does_not_match_by_suffix(tmp_path: Path) -> None:
    """/x/stack/a.ts is not the repo's root-level a.ts: a different file's finding stays new."""
    finding = Finding(id="SEC-001", title="t", recommendation="r", file="a.ts", line=3, evidence="e")
    stored = finding_fingerprint(finding)
    path = tmp_path / "baseline.json"
    _write_baseline(path, [{"id": "SEC-001", "file": "/x/stack/a.ts", "evidence_hash": stored.evidence_hash}])
    accepted = load_baseline(path, tmp_path / "repo")
    assert filter_new_findings([finding], accepted) == [finding]
    rewritten = merge_into_baseline(accepted, [finding])  # --update-baseline drops the stale entry
    assert rewritten == {stored}


def test_save_baseline_keeps_the_file_mode(tmp_path: Path) -> None:
    path = tmp_path / "baseline.json"
    path.write_text('{"accepted": []}', encoding="utf-8")
    path.chmod(0o644)
    save_baseline(path, {Fingerprint("SEC-001", "a.ts", None)})
    assert path.stat().st_mode & 0o777 == 0o644
    path.chmod(0o640)
    save_baseline(path, {Fingerprint("SEC-001", "a.ts", None)})
    assert path.stat().st_mode & 0o777 == 0o640


def test_save_baseline_new_file_follows_the_umask(tmp_path: Path) -> None:
    import os

    previous = os.umask(0o022)
    try:
        save_baseline(tmp_path / "new.json", {Fingerprint("SEC-001", "a.ts", None)})
    finally:
        os.umask(previous)
    assert (tmp_path / "new.json").stat().st_mode & 0o777 == 0o644


def test_large_baseline_matches_many_findings_fast() -> None:
    import time

    findings = [
        Finding(id=f"R-{i % 50}", title="t", recommendation="r", file=f"f{i % 200}.ts", line=i,
                evidence=f"evidence {i}")
        for i in range(5000)
    ]
    accepted = {finding_fingerprint(f)._replace(logical_id=None) for f in findings[:2500]}
    accepted |= {Fingerprint(f"X-{i}", f"g{i}.ts", f"{i:016x}") for i in range(20000)}
    accepted.add(Fingerprint("R-7", "f7.ts", None, None, True))  # a line-only entry
    start = time.perf_counter()
    new = filter_new_findings(findings, accepted)
    assert time.perf_counter() - start < 1.0  # was findings x entries: minutes at this size
    expected = [f for f in findings[2500:] if not (f.id == "R-7" and f.file == "f7.ts")]
    assert new == expected


def test_legacy_logical_id_matches_without_evidence_hash(tmp_path: Path) -> None:
    path = tmp_path / "baseline.json"
    path.write_text(
        json.dumps(
            {
                "accepted": [
                    {
                        "id": "CF-S3-001",
                        "file": "cdk.out/stack.template.json",
                        "line": None,
                        "logical_id": "BucketA (AWS::S3::Bucket)",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    bucket_a = _cf_finding("BucketA (AWS::S3::Bucket)")
    bucket_b = _cf_finding("BucketB (AWS::S3::Bucket)")
    loaded = load_baseline(path)
    assert filter_new_findings([bucket_a, bucket_b], loaded) == [bucket_b]


def test_baseline_without_logical_id_does_not_suppress_every_bucket() -> None:
    bucket_a = _cf_finding("BucketA (AWS::S3::Bucket)")
    bucket_b = _cf_finding("BucketB (AWS::S3::Bucket)")
    baseline = {Fingerprint("CF-S3-001", "cdk.out/stack.template.json", None)}
    assert filter_new_findings([bucket_a, bucket_b], baseline) == [bucket_a, bucket_b]



def test_legacy_line_only_entry_warns_and_is_rewritten_on_update(tmp_path: Path) -> None:
    from aws_arch_agent.baseline import legacy_entries, legacy_warning

    path = tmp_path / "b.json"
    path.write_text(json.dumps({"accepted": [{"id": "SEC-001", "file": "lib/sec.ts", "line": 3}]}), encoding="utf-8")
    old = Finding(id="SEC-001", title="t", severity="High", recommendation="r", file="lib/sec.ts", line=3, evidence="a")
    new = Finding(id="SEC-001", title="t", severity="High", recommendation="r", file="lib/sec.ts", line=9, evidence="b")
    accepted = load_baseline(path)
    assert legacy_entries(accepted) == 1
    assert "accepts every finding of its rule in its file" in (legacy_warning(1) or "")
    assert legacy_warning(0) is None
    # Before the rewrite the line-only entry hides the new finding too, and the warning says so.
    assert is_baselined(new, accepted)
    save_baseline(path, merge_into_baseline(accepted, [old]))
    rewritten = load_baseline(path)
    assert legacy_entries(rewritten) == 0
    assert is_baselined(old, rewritten)
    assert not is_baselined(new, rewritten)


def test_cli_prints_the_legacy_baseline_warning(tmp_path: Path) -> None:
    from typer.testing import CliRunner

    from aws_arch_agent.cli import app

    (tmp_path / "lib").mkdir()
    (tmp_path / "lib" / "s.ts").write_text("export {};", encoding="utf-8")
    base = tmp_path / "b.json"
    base.write_text(json.dumps({"accepted": [["SEC-001", "lib/s.ts", 3]]}), encoding="utf-8")
    result = CliRunner().invoke(app, ["--repo", str(tmp_path), "--no-llm", "--baseline", str(base),
                                      "--enforce-baseline", "--out", str(tmp_path / "r.md")])
    assert result.exit_code == 0, result.output
    assert "Run --update-baseline" in result.output


def _git(repo: Path, *args: str) -> None:
    import subprocess

    subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True,
                   env={"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com", "GIT_COMMITTER_NAME": "t",
                        "GIT_COMMITTER_EMAIL": "t@example.com", "HOME": str(repo), "PATH": __import__("os").environ["PATH"]})


_TEMPLATE = '{"Resources": {"%s": {"Type": "AWS::S3::Bucket", "Properties": {}}}}'


def test_delta_lists_only_the_finding_new_since_the_baseline(tmp_path: Path) -> None:
    from typer.testing import CliRunner

    from aws_arch_agent.cli import app

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.json").write_text(_TEMPLATE % "Old", encoding="utf-8")
    base = tmp_path / "b.json"
    common = ["--repo", str(repo), "--no-llm", "--iac", "cloudformation", "--baseline", str(base)]
    assert CliRunner().invoke(app, [*common, "--update-baseline", "--out", str(tmp_path / "x.md")]).exit_code == 0
    (repo / "b.json").write_text(_TEMPLATE % "New", encoding="utf-8")
    out = tmp_path / "r.json"
    result = CliRunner().invoke(app, [*common, "--enforce-baseline", "--format", "json", "--out", str(out)])
    assert result.exit_code == 0, result.output
    delta = json.loads(out.read_text(encoding="utf-8"))["delta"]
    assert delta["scope"] == "since the baseline"
    files = {f["file"] for f in delta["findings"]}
    # The new bucket's findings; repo-wide ones whose evidence counts the buckets are new too.
    assert "b.json" in files and "a.json" not in files
    md = tmp_path / "r.md"
    CliRunner().invoke(app, [*common, "--enforce-baseline", "--out", str(md)])
    head = md.read_text(encoding="utf-8").split("\n# ", 1)[0]
    assert head.startswith("## New: since the baseline") and "b.json" in head and "a.json" not in head


def test_changed_since_gates_only_changed_files(tmp_path: Path) -> None:
    from typer.testing import CliRunner

    from aws_arch_agent.cli import app

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.json").write_text(_TEMPLATE % "Old", encoding="utf-8")
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "base")
    args = ["--repo", str(repo), "--no-llm", "--iac", "cloudformation", "--fail-on", "low",
            "--changed-since", "main", "--format", "json", "--out", str(tmp_path / "r.json")]
    clean = CliRunner().invoke(app, args)
    assert clean.exit_code == 0, clean.output  # a.json findings are not in a changed file
    (repo / "b.json").write_text(_TEMPLATE % "New", encoding="utf-8")
    dirty = CliRunner().invoke(app, args)
    assert dirty.exit_code == 1, dirty.output
    delta = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))["delta"]
    assert {f["file"] for f in delta["findings"]} == {"b.json"}
    (repo / "é.json").write_text(_TEMPLATE % "Accent", encoding="utf-8")
    CliRunner().invoke(app, args)
    delta = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))["delta"]
    assert "é.json" in {f["file"] for f in delta["findings"]}
    dash = CliRunner().invoke(app, [*args[:-4], "--changed-since", "--output=x"])
    assert dash.exit_code == 1 and "not a git ref" in dash.output
    bad = CliRunner().invoke(app, [*args[:-4], "--changed-since", "no-such-ref"])
    assert bad.exit_code == 1 and "--changed-since no-such-ref" in bad.output
