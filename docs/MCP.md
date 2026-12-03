# MCP server for editors

`aws-arch-agent-mcp` is a local [Model Context Protocol](https://modelcontextprotocol.io) server on stdio. Cursor, Kiro, Claude Code and VS Code start it as a command. The editor's agent can then scan the repo and read findings with file and line, in the same process, without the CLI's console output.

It is an optional extra, so a normal install does not pull in the MCP SDK:

```bash
pip install "aws-arch-agent[mcp]"
```

To work on the scanner, install it from a checkout with `pip install -e ".[mcp]"`.

If the editor's `PATH` does not include the environment `aws-arch-agent-mcp` was installed into, run it with `uvx`. `uvx` installs it into its own cached environment:

```bash
uvx --from 'aws-arch-agent[mcp]' aws-arch-agent-mcp
```

In the snippets below, use `"command": "uvx"` with `"args": ["--from", "aws-arch-agent[mcp]", "aws-arch-agent-mcp"]` for the same effect.

## Editor setup

Each snippet is a project file at the repo root, so the editor starts the server with the repo as its workspace. Nothing here writes to `~/.cursor`, `~/.kiro` or other user config. Copy a snippet yourself.

### Cursor: `.cursor/mcp.json`

```json
{
  "mcpServers": {
    "aws-arch-agent": {
      "command": "aws-arch-agent-mcp"
    }
  }
}
```

### Kiro: `.kiro/settings/mcp.json`

```json
{
  "mcpServers": {
    "aws-arch-agent": {
      "command": "aws-arch-agent-mcp"
    }
  }
}
```

### Claude Code: `.mcp.json`

```json
{
  "mcpServers": {
    "aws-arch-agent": {
      "command": "aws-arch-agent-mcp"
    }
  }
}
```

### VS Code (Copilot): `.vscode/mcp.json`

VS Code uses the key `servers`, not `mcpServers`, and needs `type`:

```json
{
  "servers": {
    "aws-arch-agent": {
      "type": "stdio",
      "command": "aws-arch-agent-mcp"
    }
  }
}
```

## Tools

| Tool | What it does |
|------|--------------|
| `scan_repo` | Scans the repo with the static rules (V1). Returns the summary (severity counts, pillars, top fixes), the notes below, and a short finding list: id, severity, file, line, title. Marked read-only. |
| `get_finding` | One finding from the last scan in this session, in full: evidence, recommendation, suggested code, effort, themes, Well-Architected question and best practices. Takes the id, file and line from the short list. Does not scan again. |
| `scan_synth` | Runs `cdk synth`, then scans the templates (V2). Same arguments and result as `scan_repo`, with `mode` `v2`. Not marked read-only. |
| `get_rule` | One rule: title, severity, pillar, recommendation, themes, Well-Architected question. For a template check (`CF-*`), its themes and the CDK rules it covers. |
| `list_rules` | Compact rule rows (id, title, severity, pillar). Needs `pillar`, `theme` or `prefix`. An unfiltered call is an error, not a dump of every rule. |

### `scan_repo` defaults

- **No LLM.** The scan never calls a model. There is no `mode` argument: `scan_repo` is always V1, and never runs `cdk synth`.
- **Pricing off.** No price provider is configured and nothing goes to the network. `pricing: true` prices with the config's `pricing.source`, else `auto`.
- **New findings only.** Findings accepted in `.aws-arch-agent-baseline.json` are dropped, and `baselined_count` says how many. `new_only: false` returns them too, each with `baselined: true`. Findings an active inline suppression covers are left out, and `suppressed_count` says how many.
- **Changed files.** `scope` defaults to `changed`: findings in files that are changed in the git working tree or index, or untracked. `scope: "repo"` keeps every finding. The rules always search the whole repo; the scope filters the result. Outside a git work tree the scope is the repo, and the result says so.
- **Repo config honored.** `aws-arch-agent.yaml` or `.json` in the repo applies: rule include and exclude, `rules.org`, the tag policy, environments, themes, severity threshold.

Other arguments filter the result after the scan: `severity` (minimum), `theme`, `rule` (id or prefix), `path` (repo-relative prefix). `limit` caps the short list (default 40). `repo` defaults to `.`, the directory the editor starts the server in (the project, for the snippets above). When the editor sends workspace roots, a relative `repo` starts at the first root, and a repo outside every root is an error. Clients on MCP protocol 2026-07-28 or later send no roots (the spec deprecated them): the server then accepts the resolved directory, and the result's `roots` field says so.

The scan is cached for the session. The same repo, tool and `pricing` with no file change since (git HEAD, the diff, untracked files, and the files the scan walks) return the cached scan, with `cached: true`. Progress goes to the editor as MCP progress notifications. A cancelled call stops at the next step and returns nothing.

### What a zero means

Each result carries the notes that keep zero findings from reading as all clear: `org_rules`, `baselined_count`, `suppressed_count`, `pricing`, `mode`, `files_truncated`, `scope`, `outside_scope`, `total`, `truncated`, `warnings`, and the detected `source`.

The server also sends instructions on initialize. They tell the model to call `scan_repo` before saying a stack is fine, to cite `file:line`, to read those notes before treating a zero as clean, to call `get_finding` for the fix, and to call `scan_synth` only when the user wants synth.

### `scan_synth` runs repo code

`scan_synth` is a separate tool because `cdk synth` executes the scanned repo's CDK app (the `app` command in its `cdk.json`) on your machine, as you. Allow it only for a repo you trust. See [CDK synth runs repo code](REFERENCE.md#cdk-synth-runs-repo-code).

It needs the `v2` extra and Node.js (`npx`) or the CDK CLI. Without them, it returns an error that names what to install, and does not fall back to a V1 scan. A repo config with `no_synth: true` makes it an error too. `pricing` still defaults off, and it never calls a model.

## Limits

- No live AWS account reads, no baseline writes, no suppressions. Use the CLI for those.
- The server reads only the local repo. Logs go to stderr; stdout is the protocol stream.
