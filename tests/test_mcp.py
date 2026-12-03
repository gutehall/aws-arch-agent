"""The MCP tools, called as functions: no editor, no stdio.

The tool logic (aws_arch_agent.mcp.tools) does not need the MCP SDK. The server tests at the
end need the mcp extra and talk to the server in-process.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from aws_arch_agent.baseline import DEFAULT_BASELINE_NAME, finding_fingerprint, save_baseline
from aws_arch_agent.mcp import tools
from aws_arch_agent.mcp.server import INSTRUCTIONS, _client_roots, _roots_from

FIXTURE = Path(__file__).parent / "fixtures" / "minimal-cdk"
WILDCARD = """import * as iam from 'aws-cdk-lib/aws-iam';
export class S {
  f() {
    new iam.PolicyStatement({ actions: ['*'], resources: ['*'] });
  }
}
"""

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="needs git")


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-c", "user.email=t@example.com", "-c", "user.name=t", *args],
                   cwd=repo, check=True, capture_output=True)


@pytest.fixture(scope="module")
def repo(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """The minimal-cdk fixture with two stacks that grant iam:*. Only lib/stack.ts is changed
    since the last commit."""
    root = tmp_path_factory.mktemp("mcp") / "app"
    shutil.copytree(FIXTURE, root, ignore=shutil.ignore_patterns("node_modules", "cdk.out"))
    (root / "lib").mkdir()
    (root / "lib" / "stack.ts").write_text(WILDCARD)
    (root / "lib" / "old.ts").write_text(WILDCARD)
    _git(root, "init", "-q")
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "init")
    (root / "lib" / "stack.ts").write_text(WILDCARD + "// changed\n")
    return root


@pytest.fixture(scope="module")
def scanned(repo: Path) -> tools.ScanState:
    state = tools.ScanState()
    tools.run_scan(state, repo, "v1", False)
    return state


def _result(state: tools.ScanState, **kwargs) -> dict:
    assert state.last is not None
    return tools.scan_result(state.last, False, roots_sent=False, **kwargs)


def _row(result: dict, rule_id: str, file: str) -> dict:
    return next(r for r in result["findings"] if r["id"] == rule_id and r["file"] == file)


def test_scan_returns_a_known_finding_with_file_line_and_summary(scanned):
    result = _result(scanned)
    row = _row(result, "SEC-001", "lib/stack.ts")
    assert row["line"] == 4
    assert row["severity"] == "High"
    assert result["summary"]["by_severity"]["High"] >= 1
    assert result["summary"]["findings"] == result["total"]
    assert result["mode"] == "v1"
    assert result["pricing"] == "off"
    assert result["org_rules"] is False
    assert result["files_truncated"] is False
    json.dumps(result)  # the payload is JSON as is


def test_short_finding_leaves_out_the_long_fields(scanned):
    for row in _result(scanned, scope="repo")["findings"]:
        assert set(row) == {"id", "severity", "file", "line", "title", "baselined"}


def test_default_scope_is_changed_files_and_repo_scope_keeps_the_rest(scanned):
    changed = _result(scanned)
    assert changed["scope"] == "changed"
    assert {r["file"] for r in changed["findings"]} == {"lib/stack.ts"}
    assert changed["outside_scope"] > 0
    whole = _result(scanned, scope="repo", limit=200)
    assert _row(whole, "SEC-001", "lib/old.ts")["line"] == 4


def test_filters_apply_after_the_scan(scanned):
    result = _result(scanned, scope="repo", rule="sec-00", path="lib/old.ts", severity="high", limit=200)
    assert result["findings"]
    assert all(r["file"] == "lib/old.ts" and r["id"].startswith("SEC-00") for r in result["findings"])
    assert _result(scanned, scope="repo", path="li")["findings"] == []  # a path prefix, not a string prefix
    limited = _result(scanned, scope="repo", limit=1)
    assert len(limited["findings"]) == 1
    assert limited["truncated"] == limited["total"] - 1


def test_bad_filter_is_an_error(scanned):
    with pytest.raises(tools.ToolError, match="scope"):
        _result(scanned, scope="all")
    with pytest.raises(tools.ToolError, match="theme"):
        _result(scanned, theme="nope")


def test_new_only_drops_a_baselined_finding_and_counts_it(scanned, repo):
    assert scanned.last is not None
    accepted = next(f for f in scanned.last.findings if f.id == "SEC-001" and f.file == "lib/stack.ts")
    baseline = repo / DEFAULT_BASELINE_NAME
    save_baseline(baseline, {finding_fingerprint(accepted)})
    try:
        new = _result(scanned)
        assert not any(r["id"] == "SEC-001" and r["file"] == "lib/stack.ts" for r in new["findings"])
        assert new["baselined_count"] == 1
        every = _result(scanned, new_only=False)
        assert _row(every, "SEC-001", "lib/stack.ts")["baselined"] is True
        assert every["baselined_count"] == 1
    finally:
        baseline.unlink()


def test_get_finding_returns_the_full_row_without_scanning(scanned, monkeypatch):
    monkeypatch.setattr(tools, "analyze_v1", lambda *a, **k: pytest.fail("get_finding scanned"))
    found = tools.get_finding(scanned, "SEC-001", "lib/stack.ts", 4)
    assert found["recommendation"]
    assert "suggested_code" in found and "evidence" in found
    assert found["file"] == "lib/stack.ts" and found["line"] == 4
    assert found["baselined"] is False
    with pytest.raises(tools.ToolError, match="No finding"):
        tools.get_finding(scanned, "SEC-001", "lib/nope.ts", 4)


def test_get_finding_before_any_scan_is_an_error():
    with pytest.raises(tools.ToolError, match="No scan yet"):
        tools.get_finding(tools.ScanState(), "SEC-001", "lib/stack.ts", 4)


def test_default_scan_does_not_configure_a_network_price_provider(repo, monkeypatch):
    sources = []
    real = tools.pricing.configure
    monkeypatch.setattr(tools.pricing, "configure", lambda source, *a, **k: sources.append(source) or real(source, *a, **k))
    tools.run_scan(tools.ScanState(), repo, "v1", False)
    assert sources == ["off"]


def test_same_arguments_and_content_reuse_the_scan(repo, monkeypatch):
    state = tools.ScanState()
    calls = []
    real = tools.analyze_v1
    monkeypatch.setattr(tools, "analyze_v1", lambda *a, **k: calls.append(1) or real(*a, **k))
    first, cached = tools.run_scan(state, repo, "v1", False)
    assert not cached
    second, cached = tools.run_scan(state, repo, "v1", False)
    assert cached and second is first and len(calls) == 1

    target = repo / "lib" / "stack.ts"
    before = target.read_text()
    target.write_text(before + "// edited again\n")
    try:
        _, cached = tools.run_scan(state, repo, "v1", False)
    finally:
        target.write_text(before)
    assert not cached and len(calls) == 2


def test_progress_is_forwarded_and_cancel_drops_the_result(repo):
    messages: list[str] = []
    state = tools.ScanState()
    tools.run_scan(state, repo, "v1", False, progress=messages.append)
    assert any(m.startswith("Checking rules") for m in messages)

    state = tools.ScanState()
    with pytest.raises(tools.ScanCancelled):
        tools.run_scan(state, repo, "v1", False, cancelled=lambda: True)
    assert state.last is None


def test_repo_outside_the_client_roots_is_an_error(repo, tmp_path):
    with pytest.raises(tools.ToolError, match="outside the client's workspace roots"):
        tools.resolve_repo(str(repo), [tmp_path])
    assert tools.resolve_repo(".", [repo]) == repo.resolve()
    assert tools.resolve_repo(str(repo / "lib"), [repo]) == (repo / "lib").resolve()


def test_missing_repo_is_an_error(tmp_path):
    with pytest.raises(tools.ToolError, match="does not exist"):
        tools.resolve_repo(str(tmp_path / "missing"), None)
    (tmp_path / "file.txt").write_text("x")
    with pytest.raises(tools.ToolError, match="not a directory"):
        tools.resolve_repo(str(tmp_path / "file.txt"), None)


def test_outside_git_scope_falls_back_to_the_repo_and_says_so(tmp_path):
    (tmp_path / "lib").mkdir()
    (tmp_path / "lib" / "stack.ts").write_text(WILDCARD)
    (tmp_path / "cdk.json").write_text('{"app": "npx ts-node bin/app.ts"}')
    if tools.changed_files(tmp_path) is not None:
        pytest.skip("tmp_path is inside a git work tree")
    state = tools.ScanState()
    tools.run_scan(state, tmp_path, "v1", False)
    result = _result(state)
    assert result["scope"].startswith("repo (not a git work tree")
    assert _row(result, "SEC-001", "lib/stack.ts")


def test_scan_repo_never_reaches_v2(repo, monkeypatch):
    monkeypatch.setattr(tools, "_run_v2", lambda *a, **k: pytest.fail("scan_repo ran V2"))
    monkeypatch.setattr(tools, "synth_ready", lambda *a, **k: pytest.fail("scan_repo checked synth"))
    record, _ = tools.run_scan(tools.ScanState(), repo, "v1", False)
    assert record.mode == "v1"


def test_scan_synth_without_the_v2_extra_is_an_error_not_a_v1_scan(repo, monkeypatch):
    monkeypatch.setitem(sys.modules, "aws_arch_agent.agent.v2_graph", None)  # import fails
    monkeypatch.setattr(tools, "analyze_v1", lambda *a, **k: pytest.fail("fell back to V1"))
    with pytest.raises(tools.ToolError, match=r"v2 extra"):
        tools.run_scan(tools.ScanState(), repo, "v2", False)


def test_scan_synth_calls_v2_and_returns_the_same_shape(repo, monkeypatch, scanned):
    pytest.importorskip("langgraph")
    assert scanned.last is not None
    monkeypatch.setattr(tools.shutil, "which", lambda name: "/usr/bin/" + name)
    monkeypatch.setattr(tools, "analyze_v1", lambda *a, **k: pytest.fail("scan_synth ran V1"))
    last = scanned.last
    seen = {}

    def fake_v2(repo_path, cfg, iac):
        seen["iac"] = iac
        return last.ctx, last.findings, []

    monkeypatch.setattr(tools, "_run_v2", fake_v2)
    state = tools.ScanState()
    record, _ = tools.run_scan(state, repo, "v2", False)
    result = tools.scan_result(record, False, roots_sent=False)
    assert seen == {"iac": "auto"}
    assert result["mode"] == "v2"
    assert _row(result, "SEC-001", "lib/stack.ts")["line"] == 4
    assert set(result) == set(_result(scanned))


def test_get_rule_answers_a_static_id_and_a_template_check():
    rule = tools.get_rule("sec-001")
    assert rule["id"] == "SEC-001" and rule["kind"] == "static"
    assert rule["recommendation"] and rule["severity"] and rule["category"]
    assert rule["themes"] and "question" in rule and "best_practices" in rule

    check = tools.get_rule("CF-ALARM-001")
    assert check["kind"] == "template check"
    assert check["covers"] == ["OPS-010"]
    assert check["themes"]
    assert "recommendation" not in check

    with pytest.raises(tools.ToolError, match="Unknown rule id"):
        tools.get_rule("NOPE-1")


def test_list_rules_needs_a_filter_and_caps_the_list():
    with pytest.raises(tools.ToolError, match="needs pillar, theme, or prefix"):
        tools.list_rules()
    by_prefix = tools.list_rules(prefix="sec-00")
    assert by_prefix["rules"] and all(r["id"].startswith("SEC-00") for r in by_prefix["rules"])
    assert set(by_prefix["rules"][0]) == {"id", "title", "severity", "category"}
    security = tools.list_rules(pillar="security", limit=5)
    assert len(security["rules"]) == 5 and security["truncated"] == security["total"] - 5
    assert all(r["category"] == "Security" for r in security["rules"])
    assert tools.list_rules(theme="finops", prefix="CF-")["rules"]
    with pytest.raises(tools.ToolError, match="pillar must be one of"):
        tools.list_rules(pillar="nope")


def test_instructions_say_what_a_clean_scan_means():
    for point in ("scan_repo", "file:line", "org_rules", "baselined_count", "pricing", "mode",
                  "files_truncated", "get_finding", "scan_synth", "runs the repo's own CDK app"):
        assert point in INSTRUCTIONS, point


def test_roots_are_read_from_file_uris():
    assert _roots_from(["file:///tmp/a%20b", "https://example.com/x"]) == [Path("/tmp/a b").resolve()]


def test_client_roots_come_from_the_session(repo):
    pytest.importorskip("anyio")
    import anyio

    async def list_roots():
        return SimpleNamespace(roots=[SimpleNamespace(uri=repo.as_uri())])

    with_roots = SimpleNamespace(client_capabilities=SimpleNamespace(roots=object()),
                                 session=SimpleNamespace(list_roots=list_roots))
    without = SimpleNamespace(client_capabilities=SimpleNamespace(roots=None))
    assert anyio.run(_client_roots, with_roots) == [repo.resolve()]
    assert anyio.run(_client_roots, without) is None


# --- The server, in-process (needs the mcp extra) ---------------------------------------------


def test_server_sends_instructions_tools_progress_and_errors(repo):
    pytest.importorskip("mcp")
    import anyio
    from mcp.client.client import Client

    from aws_arch_agent.mcp.server import build_server

    async def main() -> None:
        progress: list[str] = []

        async def on_progress(value, total, message):
            progress.append(message)

        async with Client(build_server()) as client:
            assert client.instructions == INSTRUCTIONS
            listed = {t.name: t for t in (await client.list_tools()).tools}
            assert set(listed) == {"scan_repo", "scan_synth", "get_finding", "get_rule", "list_rules"}
            assert listed["scan_repo"].annotations.read_only_hint is True
            assert listed["scan_synth"].annotations.read_only_hint is False
            assert "mode" not in listed["scan_repo"].input_schema["properties"]
            assert "cdk.json" in (listed["scan_synth"].description or "")

            result = await client.call_tool("scan_repo", {"repo": str(repo)}, progress_callback=on_progress)
            assert not result.is_error
            assert _row(result.structured_content, "SEC-001", "lib/stack.ts")["line"] == 4
            assert any(m and m.startswith("Checking rules") for m in progress)

            found = await client.call_tool("get_finding", {"id": "SEC-001", "file": "lib/stack.ts", "line": 4})
            assert not found.is_error and found.structured_content["recommendation"]

            missing = await client.call_tool("scan_repo", {"repo": str(repo / "missing")})
            assert missing.is_error and "does not exist" in missing.content[0].text
            unfiltered = await client.call_tool("list_rules", {})
            assert unfiltered.is_error

    anyio.run(main)


def test_server_imports_without_the_sdk():
    code = ("import sys; sys.modules['mcp'] = None; "
            "import aws_arch_agent, aws_arch_agent.mcp.server as s; assert s.INSTRUCTIONS")
    subprocess.run([sys.executable, "-c", code], check=True)
