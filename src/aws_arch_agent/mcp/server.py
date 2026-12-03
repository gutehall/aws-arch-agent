"""The stdio MCP server: `aws-arch-agent-mcp`, from the `mcp` extra.

The MCP SDK is imported in build_server(), so this module (and INSTRUCTIONS) imports without
it. Stdout is the JSON-RPC stream: logs go to stderr, and scan progress goes out as MCP
progress notifications. Nothing here imports aws_arch_agent.cli or installs its Rich reporter.
"""

import logging
import sys
import threading
import warnings
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any, Literal
from urllib.parse import urlparse
from urllib.request import url2pathname

from aws_arch_agent import __version__
from aws_arch_agent.mcp import tools

if TYPE_CHECKING:
    from mcp.server.mcpserver import Context, MCPServer

INSTRUCTIONS = """\
aws-arch-agent reviews AWS infrastructure code (CDK, CloudFormation, Terraform) against \
Well-Architected rules, on this machine, without calling a model.

- Call scan_repo before you claim a stack is fine. Do not judge from reading the code alone.
- Cite file:line from the result for every finding you mention.
- Zero findings is not all clear. Read org_rules, baselined_count, pricing, mode, and \
files_truncated before you treat a zero as clean: org rules may be off, the baseline may hide \
accepted findings, pricing may be off, V1 (mode v1) does not price CDK source, and a truncated \
file walk did not scan every file. By default scan_repo returns new findings in changed files \
only: pass scope=repo for the whole repo, and new_only=false to include baselined findings.
- scan_repo returns a short list. Call get_finding with the id, file, and line for the \
recommendation, evidence, and suggested code before you fix one.
- Call scan_synth only when the user asks for synth or for CDK stack prices. Synth runs the \
repo's own CDK app (the cdk.json app command) on this machine.
- get_rule explains a rule id; list_rules looks rules up by pillar, theme, or prefix.
"""

_STATE = tools.ScanState()

Scope = Literal["changed", "repo"]
Severity = Literal["high", "medium", "low"]


def _roots_from(uris: list[str]) -> list[Path]:
    paths = []
    for uri in uris:
        parsed = urlparse(uri)
        if parsed.scheme == "file":
            paths.append(Path(url2pathname(parsed.path)).resolve())
    return paths


async def _client_roots(ctx: "Context") -> list[Path] | None:
    """The client's workspace roots as directories, or None when it sent none."""
    caps = ctx.client_capabilities
    if caps is None or caps.roots is None:
        return None
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")  # roots are deprecated in newer specs, still sent
            result = await ctx.session.list_roots()
    except Exception as exc:  # a client that advertised roots and then failed: say so on stderr
        logging.getLogger(__name__).info("roots/list failed: %s", exc)
        return None
    return _roots_from([str(root.uri) for root in result.roots]) or None


async def _scan(
    ctx: "Context", mode: tools.Mode, repo: str, pricing: bool, new_only: bool, scope: str,
    severity: str | None, theme: str | None, rule: str | None, path: str | None, limit: int,
) -> dict[str, Any]:
    import anyio
    import anyio.from_thread
    import anyio.to_thread
    from mcp.server.mcpserver.exceptions import ToolError

    roots = await _client_roots(ctx)
    cancel = threading.Event()
    step = 0

    def progress(message: str) -> None:
        nonlocal step
        step += 1
        anyio.from_thread.run(ctx.report_progress, step, None, message)

    def work() -> dict[str, Any]:
        repo_path = tools.resolve_repo(repo, roots)
        record, cached = tools.run_scan(
            _STATE, repo_path, mode, pricing, progress=progress, cancelled=cancel.is_set,
        )
        return tools.scan_result(
            record, cached, roots_sent=roots is not None, new_only=new_only, scope=scope,
            severity=severity, theme=theme, rule=rule, path=path, limit=limit,
        )

    try:
        return await anyio.to_thread.run_sync(work, abandon_on_cancel=True)
    except anyio.get_cancelled_exc_class():
        cancel.set()  # the worker stops at its next progress step; no result is returned
        raise
    except tools.ToolError as exc:
        raise ToolError(str(exc)) from None


def build_server() -> "MCPServer":
    """The server with its tools. Imports the MCP SDK."""
    from mcp.server.mcpserver import Context, MCPServer
    from mcp.server.mcpserver.exceptions import ToolError
    from mcp.types import ToolAnnotations
    from pydantic import Field

    server = MCPServer(name="aws-arch-agent", version=__version__, instructions=INSTRUCTIONS)

    Repo = Annotated[str, Field(description="Repo directory. Relative paths start at the first workspace root.")]
    Pricing = Annotated[bool, Field(description="Price findings (config pricing source, else auto). Off by default: no network.")]
    NewOnly = Annotated[bool, Field(description="Drop findings accepted in .aws-arch-agent-baseline.json.")]
    ScopeArg = Annotated[Scope, Field(description="changed: findings in files changed in git (tree, index, untracked). repo: every finding. Rules always search the whole repo.")]
    SeverityArg = Annotated[Severity | None, Field(description="Minimum severity to keep.")]
    ThemeArg = Annotated[str | None, Field(description="Keep findings in this theme, such as finops or identity.")]
    RuleArg = Annotated[str | None, Field(description="Rule id or id prefix, such as SEC- or CF-S3.")]
    PathArg = Annotated[str | None, Field(description="Repo-relative path prefix. Filters the result; the scan still covers the repo.")]
    Limit = Annotated[int, Field(description="Most findings in the short list.", ge=1, le=tools.MAX_LIMIT)]

    @server.tool(annotations=ToolAnnotations(
        title="Scan repo (rules only)", read_only_hint=True, destructive_hint=False,
        idempotent_hint=True, open_world_hint=False,
    ))
    async def scan_repo(
        ctx: Context, repo: Repo = ".", pricing: Pricing = False, new_only: NewOnly = True,
        scope: ScopeArg = "changed", severity: SeverityArg = None, theme: ThemeArg = None,
        rule: RuleArg = None, path: PathArg = None, limit: Limit = tools.DEFAULT_LIMIT,
    ) -> dict[str, Any]:
        """Scan the repo's infrastructure code with the static rules (V1). Never calls a model,
        never runs cdk synth, and does not price unless pricing is true. Honors the repo's
        aws-arch-agent config. Returns the summary, notes that say what a zero means, and a
        short finding list (id, severity, file, line, title). Call get_finding for one in full."""
        return await _scan(ctx, "v1", repo, pricing, new_only, scope, severity, theme, rule, path, limit)

    @server.tool(annotations=ToolAnnotations(
        title="Scan with cdk synth (runs the repo's CDK app)", read_only_hint=False,
        destructive_hint=False, idempotent_hint=True, open_world_hint=True,
    ))
    async def scan_synth(
        ctx: Context, repo: Repo = ".", pricing: Pricing = False, new_only: NewOnly = True,
        scope: ScopeArg = "changed", severity: SeverityArg = None, theme: ThemeArg = None,
        rule: RuleArg = None, path: PathArg = None, limit: Limit = tools.DEFAULT_LIMIT,
    ) -> dict[str, Any]:
        """Synthesise the CDK app and scan the templates (V2). This executes the repo's cdk.json
        app command on this machine as the user: call it only when the user asks for synth or
        CDK stack prices. Needs the v2 extra and Node.js; never falls back to V1. Never calls a
        model. Same arguments and result as scan_repo, with mode v2."""
        return await _scan(ctx, "v2", repo, pricing, new_only, scope, severity, theme, rule, path, limit)

    @server.tool(annotations=ToolAnnotations(title="Get one finding", read_only_hint=True, open_world_hint=False))
    def get_finding(
        id: Annotated[str, Field(description="Rule id from the short list, such as SEC-001.")],
        file: Annotated[str | None, Field(description="File from the short list (null for a repo-level finding).")] = None,
        line: Annotated[int | None, Field(description="Line from the short list.")] = None,
    ) -> dict[str, Any]:
        """One finding from the last scan in this session, in full: evidence, recommendation,
        suggested code, effort, themes, Well-Architected question and best practices. Does not
        scan."""
        try:
            return tools.get_finding(_STATE, id, file, line)
        except tools.ToolError as exc:
            raise ToolError(str(exc)) from None

    @server.tool(annotations=ToolAnnotations(title="Get a rule", read_only_hint=True, open_world_hint=False))
    def get_rule(id: Annotated[str, Field(description="Rule id, such as SEC-001 or CF-S3-001.")]) -> dict[str, Any]:
        """A rule's title, severity, pillar, recommendation, themes, and Well-Architected
        question. For a template check (CF-*), its themes and the CDK rules it covers."""
        try:
            return tools.get_rule(id)
        except tools.ToolError as exc:
            raise ToolError(str(exc)) from None

    @server.tool(annotations=ToolAnnotations(title="List rules", read_only_hint=True, open_world_hint=False))
    def list_rules(
        pillar: Annotated[str | None, Field(description="Pillar, such as Security or Cost.")] = None,
        theme: Annotated[str | None, Field(description="Theme, such as finops or identity.")] = None,
        prefix: Annotated[str | None, Field(description="Id prefix, such as SEC- or CF-S3.")] = None,
        limit: Annotated[int, Field(ge=1, le=tools.LIST_RULES_MAX)] = tools.LIST_RULES_LIMIT,
    ) -> dict[str, Any]:
        """Compact rule rows (id, title, severity, pillar). Needs pillar, theme, or prefix."""
        try:
            return tools.list_rules(pillar, theme, prefix, limit)
        except tools.ToolError as exc:
            raise ToolError(str(exc)) from None

    return server


def main() -> None:
    """Run the server on stdio."""
    logging.basicConfig(stream=sys.stderr, level=logging.WARNING)
    try:
        server = build_server()
    except ImportError as exc:
        print(f"aws-arch-agent-mcp needs the mcp extra: pip install 'aws-arch-agent[mcp]' ({exc})",
              file=sys.stderr)
        raise SystemExit(1) from None
    server.run("stdio")


if __name__ == "__main__":
    main()
