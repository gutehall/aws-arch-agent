# AWS Arch Agent

Local-first AWS Well-Architected review for **CDK** (TypeScript, Python, Java, Go, C#), **CloudFormation**, and **Terraform**. It reports security, reliability, operational, performance, cost, and sustainability issues, with file and line. AI workloads (Bedrock, SageMaker, AgentCore) also get the four AI lenses.

No AWS credentials needed. Price lookups are the only network calls unless you pass `--live-account` or opt in to an LLM. `--pricing-source off` skips prices; `--no-llm` skips the model. Amazon Bedrock is used only with `LLM_PROVIDER=bedrock` ([LLM providers](docs/REFERENCE.md#llm-providers)).

## Install

Needs Python 3.11+, git, and [ripgrep](https://github.com/BurntSushi/ripgrep#installation). Latest release: [v1.5.1](https://github.com/gutehall/aws-arch-agent/releases/tag/v1.5.1).

```bash
pip install "aws-arch-agent==1.5.1"
# or from GitHub:
pip install "git+https://github.com/gutehall/aws-arch-agent@v1.5.1"
```

| Extra | Adds |
|-------|------|
| `v2` | LangGraph mode and `cdk synth` (also needs Node.js) |
| `mcp` | `aws-arch-agent-mcp`, an MCP server for editors ([docs/MCP.md](docs/MCP.md)) |
| `aws` | Prices from the AWS Price List Query API |
| `account` | `--live-account`: read-only checks of account services |
| `bedrock` | LLM review through Amazon Bedrock |
| `rag` | Embedding search over `--rag` |

## Usage

```bash
aws-arch-agent --repo ./my-project                                   # report.html
aws-arch-agent --repo . --out report.md                              # Markdown
aws-arch-agent --repo . --no-llm --format sarif --out results.sarif  # GitHub Code Scanning
aws-arch-agent --repo . --no-llm --fail-on high                      # fail on High findings
```

The source is detected (`--iac` forces one). The terminal prints progress, then severity counts, the top fixes, and the report path.

**Modes.** `--mode auto` (the default) uses V2 for a CDK app when the `v2` extra and Node.js are installed, and V1 otherwise.

- **V1:** static rules only.
- **V2:** `cdk synth` runs the repo's CDK app, then six reviewers check the findings and the templates. `--rag ./docs/waf-snippets.md` adds doc search. See [V2 pipeline](docs/V2_LANGGRAPH.md).

Every flag is in [docs/REFERENCE.md](docs/REFERENCE.md).

## What it checks

534 static rules and 344 template checks. 141 of the 534 CDK rules (26%) have a template check; those run on CloudFormation, Terraform, and synthesised CDK. Full list: [docs/CF_RULES.md](docs/CF_RULES.md). Coverage: [docs/COVERAGE.md](docs/COVERAGE.md).

| Pillar | Rules |
|--------|------:|
| **Security** | 146 |
| **Reliability** | 91 |
| **Operational Excellence** | 129 |
| **Performance Efficiency** | 45 |
| **Cost Optimization** | 79 |
| **Sustainability** | 39 |
| **Best Practices** | 5 |

The report answers each Well-Architected question from the findings. Account-level rules stay off until `rules.org: true`.

## Cost

Each template and synthesised stack gets an estimated monthly cost from the AWS Price List. CDK source is priced only in V2. Budgets and cost diffs:

```bash
aws-arch-agent --repo . --no-llm --max-monthly-cost 500
aws-arch-agent --repo . --no-llm --compare-cost .aws-arch-agent-baseline.json --max-cost-increase 10%
```

To price usage-based resources, add `.aws-arch-agent-usage.yaml`. See [Prices](docs/REFERENCE.md#prices).

## CI

Record current findings once, then fail only on new ones:

```bash
aws-arch-agent --repo . --no-llm --update-baseline
aws-arch-agent --repo . --no-llm --fail-on high --enforce-baseline
```

On a pull request, `--changed-since origin/main` counts only findings in changed files. To accept one finding inline, add `# aws-arch-agent: ignore <RULE_ID> reason="..."` ([inline suppressions](docs/CONFIG.md#inline-suppressions)).

```yaml
- uses: gutehall/aws-arch-agent/.github/actions/aws-arch-agent@v1.5.1
  with:
    repo: .
    fail-on: high
    format: sarif
    no-llm: "true"
    enforce-baseline: "true"
```

Other CI systems use the image `ghcr.io/gutehall/aws-arch-agent:v1.5.1` (`-v2` adds Node). See [GitHub Action](docs/REFERENCE.md#github-action), [Other CI systems](docs/REFERENCE.md#other-ci-systems), and [pre-commit hook](docs/REFERENCE.md#pre-commit-hook).

Pin a release tag: a minor release can add checks.

## Editors (MCP)

`pip install "aws-arch-agent[mcp]"` adds `aws-arch-agent-mcp`, a local stdio MCP server. Cursor, Kiro, Claude Code and VS Code can run a scan and read findings with file and line. It never calls a model, prices nothing unless asked, and runs `cdk synth` only through its separate `scan_synth` tool. Setup snippets: [docs/MCP.md](docs/MCP.md).

## Documentation

- [docs/REFERENCE.md](docs/REFERENCE.md): CLI, sources, LLM, prices, CI
- [docs/CONFIG.md](docs/CONFIG.md): `aws-arch-agent.yaml`
- [docs/MCP.md](docs/MCP.md): MCP server for Cursor, Kiro, Claude Code and VS Code
- [docs/CF_RULES.md](docs/CF_RULES.md): every rule
- [docs/V2_LANGGRAPH.md](docs/V2_LANGGRAPH.md): V2 pipeline
- [docs/report-schema.json](docs/report-schema.json): JSON report
- [CONTRIBUTING.md](CONTRIBUTING.md) · [CHANGELOG.md](CHANGELOG.md)

## License

MIT. See [LICENSE](LICENSE).
