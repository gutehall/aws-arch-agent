"""Integration test for V2 graph (no LLM)."""
import json
import subprocess
from pathlib import Path

from aws_arch_agent.agent.v2_graph import analyze_v2, node_synth
from aws_arch_agent.models import Finding


def test_v2_returns_report_and_findings(tmp_path: Path) -> None:
    """V2 with --no-llm returns report string, ctx, and findings."""
    (tmp_path / "package.json").write_text("{}", encoding="utf-8")
    (tmp_path / "lib").mkdir()
    (tmp_path / "lib" / "stack.ts").write_text('new s3.Bucket(this, "B");', encoding="utf-8")
    report, ctx, findings, warnings = analyze_v2(tmp_path, use_llm=False)
    assert "AWS Architecture Review Report" in report or "Architecture Review" in report
    assert ctx.repo_path == str(tmp_path)
    assert ctx.language in ("typescript", "python", "java", "go", "csharp", "unknown")
    # May have SEC-005 or other findings
    assert isinstance(findings, list)
    assert all(hasattr(f, "id") and hasattr(f, "severity") for f in findings)


def test_v2_with_templates_path_runs_cf_rules(tmp_path: Path) -> None:
    """V2 with templates_path skips synth and runs CF rules on provided templates."""
    template = {
        "Resources": {
            "MyBucket": {
                "Type": "AWS::S3::Bucket",
                "Properties": {},
            }
        }
    }
    (tmp_path / "templates").mkdir()
    (tmp_path / "templates" / "stack.template.json").write_text(
        json.dumps(template), encoding="utf-8"
    )
    report, ctx, findings, warnings = analyze_v2(
        tmp_path,
        use_llm=False,
        templates_path=str(tmp_path / "templates"),
        skip_synth=False,
    )
    assert "Templates: provided" in report or "provided (no synth)" in report
    assert any(f.id == "CF-S3-001" for f in findings)


def test_v2_with_no_synth_static_only(tmp_path: Path) -> None:
    """V2 with skip_synth and no templates runs static analysis only."""
    (tmp_path / "package.json").write_text("{}", encoding="utf-8")
    (tmp_path / "lib").mkdir()
    (tmp_path / "lib" / "stack.ts").write_text('new s3.Bucket(this, "B");', encoding="utf-8")
    report, ctx, findings, warnings = analyze_v2(tmp_path, use_llm=False, skip_synth=True)
    assert "CDK synth: skipped" in report or "Synth skipped" in report
    assert isinstance(findings, list)


def test_synth_timeout_is_a_warning(tmp_path: Path, monkeypatch) -> None:
    def timed_out(*args, **kwargs):
        raise subprocess.TimeoutExpired(cmd=["npx", "cdk", "synth"], timeout=180)

    monkeypatch.setattr("aws_arch_agent.agent.v2_graph.run_cdk_synth", timed_out)
    out = node_synth({"repo_path": str(tmp_path), "rule_warnings": ["kept"]})
    assert out["synth_ok"] is False
    assert "kept" in out["rule_warnings"]
    assert any("timed out" in warning for warning in out["rule_warnings"])


def _finding(rule_id: str) -> Finding:
    return Finding(id=rule_id, title=rule_id, recommendation="fix")


_BUCKET_AND_VPC = {
    "Resources": {
        "MyBucket": {"Type": "AWS::S3::Bucket", "Properties": {}},
        "Disabled": {
            "Type": "AWS::S3::Bucket",
            "Properties": {
                "BucketEncryption": {
                    "ServerSideEncryptionConfiguration": [
                        {"ServerSideEncryptionByDefault": {"SSEAlgorithm": "UNENCRYPTED"}}
                    ]
                }
            },
        },
        "Vpc": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": "10.0.0.0/16"}},
    }
}


def test_templates_drop_static_rules_cf_already_reported(tmp_path: Path) -> None:
    templates = tmp_path / "templates"
    templates.mkdir()
    (templates / "stack.template.json").write_text(json.dumps(_BUCKET_AND_VPC), encoding="utf-8")
    out = node_synth(
        {
            "repo_path": str(tmp_path),
            "templates_path": str(templates),
            "raw_findings": [
                _finding("SEC-005"),
                _finding("SEC-006"),
                _finding("SEC-022"),
                _finding("OPS-002"),
                _finding("SEC-001"),
            ],
            "rule_warnings": [],
        }
    )
    ids = {finding.id for finding in out["raw_findings"]}
    assert {"SEC-005", "SEC-006", "SEC-022", "OPS-002"}.isdisjoint(ids)
    assert "SEC-001" in ids
    assert {"CF-S3-001", "CF-S3-002", "CF-VPC-001", "CF-FL-001"} <= ids


def test_synth_success_drops_static_rule_cf_already_reported(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(
        "aws_arch_agent.agent.v2_graph.run_cdk_synth",
        lambda *_args, **_kwargs: (0, "ok", ""),
    )
    cdk_out = tmp_path / "cdk.out"
    cdk_out.mkdir()
    (cdk_out / "stack.template.json").write_text(json.dumps(_BUCKET_AND_VPC), encoding="utf-8")
    out = node_synth(
        {
            "repo_path": str(tmp_path),
            "raw_findings": [_finding("SEC-005"), _finding("SEC-001")],
            "rule_warnings": [],
        }
    )
    ids = {finding.id for finding in out["raw_findings"]}
    assert "SEC-005" not in ids
    assert "SEC-001" in ids
    assert "CF-S3-001" in ids


def _bucket_repo(root: Path) -> None:
    (root / "package.json").write_text("{}", encoding="utf-8")
    lib = root / "lib"
    lib.mkdir()
    (lib / "stack.ts").write_text('new s3.Bucket(this, "B");', encoding="utf-8")


def test_skipped_synth_keeps_static_s3_finding(tmp_path: Path) -> None:
    _bucket_repo(tmp_path)
    _report, _ctx, findings, _warnings = analyze_v2(tmp_path, use_llm=False, skip_synth=True)
    assert any(finding.id == "SEC-005" for finding in findings)


def test_failed_synth_keeps_static_s3_finding(tmp_path: Path, monkeypatch) -> None:
    _bucket_repo(tmp_path)
    monkeypatch.setattr(
        "aws_arch_agent.agent.v2_graph.run_cdk_synth",
        lambda *_args, **_kwargs: (1, "", "synth failed"),
    )
    _report, _ctx, findings, warnings = analyze_v2(tmp_path, use_llm=False)
    assert any(finding.id == "SEC-005" for finding in findings)
    assert not any(finding.id == "CF-S3-001" for finding in findings)
    assert any("exited 1" in warning for warning in warnings)


def test_no_synth_warns_static_only_and_marks_template_rules_not_run(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text("{}", encoding="utf-8")
    (tmp_path / "lib").mkdir()
    (tmp_path / "lib" / "stack.ts").write_text('new s3.Bucket(this, "B");', encoding="utf-8")
    report, ctx, _findings, _w = analyze_v2(tmp_path, use_llm=False, skip_synth=True)
    assert "> **Warning:** Static analysis only (Synth skipped (--no-synth)" in report
    assert ctx.notes["templates_scanned"] == 0
    assert "may not match the synthesised stack" in ctx.notes["static_only"]
    assert not any(r.startswith("CF-") for r in ctx.rules_run)


def test_templates_count_as_scanned_and_are_not_static_only(tmp_path: Path) -> None:
    (tmp_path / "t").mkdir()
    (tmp_path / "t" / "s.template.json").write_text(
        json.dumps({"Resources": {"B": {"Type": "AWS::S3::Bucket", "Properties": {}}}}), encoding="utf-8")
    report, ctx, _findings, _w = analyze_v2(tmp_path, use_llm=False, templates_path=str(tmp_path / "t"))
    assert ctx.notes["templates_scanned"] == 1
    assert "static_only" not in ctx.notes and "Static analysis only" not in report
    assert any(r.startswith("CF-") for r in ctx.rules_run)


def test_a_failed_template_check_is_static_only_but_synth_ok(tmp_path: Path, monkeypatch) -> None:
    (tmp_path / "t").mkdir()
    (tmp_path / "t" / "s.template.json").write_text(
        json.dumps({"Resources": {"B": {"Type": "AWS::S3::Bucket", "Properties": {}}}}), encoding="utf-8")

    def boom(*_a, **_k):
        raise RuntimeError("boom")

    monkeypatch.setattr("aws_arch_agent.agent.v2_graph.run_cf_rules_from_paths", boom)
    out = node_synth({"repo_path": str(tmp_path), "templates_path": str(tmp_path / "t"), "rule_warnings": []})
    assert out["synth_ok"] is True and out["templates_scanned"] == 0


def _fake_app_synth(calls: list):
    def synth(app_dir: Path, language: str = "typescript", stacks=None, **_k):
        calls.append((app_dir.name, tuple(stacks or ())))
        out = app_dir / "cdk.out"
        out.mkdir(exist_ok=True)
        bucket = {"Resources": {f"{app_dir.name}Bucket": {"Type": "AWS::S3::Bucket", "Properties": {}}}}
        (out / f"{app_dir.name}.template.json").write_text(json.dumps(bucket), encoding="utf-8")
        return 0, "", ""

    return synth


def test_two_cdk_apps_are_synthesised_in_one_scan(tmp_path: Path, monkeypatch) -> None:
    for app in ("api", "web"):
        (tmp_path / "packages" / app).mkdir(parents=True)
        (tmp_path / "packages" / app / "cdk.json").write_text('{"app": "npx ts-node bin/app.ts"}', encoding="utf-8")
    calls: list = []
    monkeypatch.setattr("aws_arch_agent.agent.v2_graph.run_cdk_synth", _fake_app_synth(calls))
    _report, ctx, findings, warnings = analyze_v2(
        tmp_path, use_llm=False, synth_apps=["packages/api", "packages/web"], synth_stacks=["Prod"])
    assert calls == [("api", ("Prod",)), ("web", ("Prod",))]
    assert ctx.notes["templates_scanned"] == 2
    files = {f.file for f in findings if f.id == "CF-S3-001"}
    assert files == {"packages/api/cdk.out/api.template.json", "packages/web/cdk.out/web.template.json"}
    assert warnings == [] or not any("synth" in w.lower() for w in warnings)


def test_a_failed_app_is_a_warning_and_the_other_app_is_still_checked(tmp_path: Path, monkeypatch) -> None:
    (tmp_path / "ok").mkdir()
    calls: list = []
    good = _fake_app_synth(calls)
    monkeypatch.setattr("aws_arch_agent.agent.v2_graph.run_cdk_synth",
                        lambda app_dir, **k: (1, "", "boom") if app_dir.name == "bad" else good(app_dir, **k))
    (tmp_path / "bad").mkdir()
    _report, ctx, findings, warnings = analyze_v2(tmp_path, use_llm=False, synth_apps=["bad", "ok", "../outside"])
    assert any(w.startswith("bad: CDK synth exited 1") for w in warnings)
    assert any("../outside" in w and "not a directory under the repo" in w for w in warnings)
    assert ctx.notes["templates_scanned"] == 1
    assert any(f.file == "ok/cdk.out/ok.template.json" for f in findings)


def test_the_ai_rule_rerun_uses_the_repo_languages(tmp_path: Path, monkeypatch) -> None:
    from aws_arch_agent.agent import v2_graph
    from aws_arch_agent.models import RepoContext

    seen: list[list[str]] = []
    monkeypatch.setattr(v2_graph.ai_gate, "active", lambda: True)
    monkeypatch.setattr(v2_graph, "run_all_rules", lambda _p, _r, langs: (seen.append(langs) or ([], [])))
    ctx = RepoContext(repo_path=str(tmp_path), language="java")
    v2_graph._with_ai_repo_findings([], {"repo_path": str(tmp_path)}, ctx)  # type: ignore[typeddict-item]
    assert seen == [["java"]]
