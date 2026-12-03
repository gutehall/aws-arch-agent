# Version 2 – LangGraph / Multi-agent

V2 uses a LangGraph StateGraph. Synth is the CDK path. Raw CloudFormation and Terraform are scanned by V1 (see `--iac` in [REFERENCE.md](REFERENCE.md)). For raw CloudFormation in V2, pass `--templates`. For Terraform in V2, pass `--iac terraform`: collect runs the same HCL scan as V1 (root modules, local child modules, and `--tf-plan` values), synth is skipped, and the six pillar reviewers, hypotheses and report run on those findings. `--iac cloudformation` without `--templates` (flag or config) exits 1. When `--iac auto` detects Terraform and no `--templates` is set, V2 runs as with `--iac terraform` and prints a note. When it detects CloudFormation or both (`mixed`) and no `--templates` is set, the scan falls back to V1, which reads them, and prints a note. V2 never runs the CDK path on a repo whose IaC it would not read.

- **collect**: walks the repo up to `--max-files`, resolves `--iac` (from the CLI, an explicit source with no matching files exits 1), runs the CDK static rules on those files, and loads RAG once when `--rag` or `rag.path` is set.
- **synth**: runs `npx cdk synth` and then the CloudFormation rules on `cdk.out/*.template.json`. With the LLM on, it then sizes the scan's one Ollama context for the longest verdict or hypothesis prompt to come. With `synth.apps` or `--synth-app`, synth runs in each app directory and the rules read every app's `cdk.out`. `--templates` skips synth and reads the JSON or YAML templates you pass. `--no-synth` stays on the static rules.
- **Six pillar reviewers** in parallel: Operational Excellence (observability), Security, Reliability, Performance Efficiency, Cost Optimization, Sustainability. With the LLM on, each judges its pillar's findings in batches, highest severity first, up to 100 findings, with up to three RAG chunks for that pillar. They share one LLM client for the scan. Their Ollama calls take turns, `OLLAMA_CONCURRENCY` at a time (one by default; match the server's `OLLAMA_NUM_PARALLEL` to run pillars side by side). Self-hosted (`LLM_PROVIDER=selfhosted`) and Bedrock (`LLM_PROVIDER=bedrock`) calls run in parallel across the six pillars; `Reviewing <pillar>` prints when that pillar's call starts.
- **merge**: joins the six pillars' notes. With the LLM on it makes no call, except that `--llm-mode compact` judges all findings here in batches (up to 100) with a broader RAG query.
- **hypotheses**: with the LLM on, one call that may name catalog rules the scanner missed in files with no finding. The catalog holds IaC rules only (no `REPO-*` checks, no AI-lens rules when the AI lenses are off, nothing that fired in `cdk.out`). It also gets the synth summary.
- **report**: writes the final report.

## Verdicts and hypotheses

A verdict labels a finding and does not change the exit code, unless `--fail-on-verdict` asks for it. A hypothesis cites a catalog rule id and is unverified. It is not a finding, so it never reaches fail-on, the baseline, or SARIF. The rules for both are in [LLM review](REFERENCE.md#llm-review).

A pillar stops at its first batch that does not answer. The pillars that answered keep their labels, and `llm.status` is `partial`. `Verdicts: X of Y findings judged` shows how many were not labelled. The hypothesis call is apart from that: it runs only when the verdict calls did not fail, and its own failure leaves the labels alone.

## RAG

RAG is optional. With no path, the prompts have no reference block.

Collect builds one instance. Pillars and merge reuse it. They do not reload the file or re-embed the chunks.

The default is keyword overlap. Set `rag.use_embeddings` and `rag.embedding_provider` to `sentence-transformers` for vectors. That needs the `rag` extra (`pip install -e ".[rag]"` from a checkout, or the `rag` extra on a release install). It runs locally. Chunk vectors stay on the instance, and each retrieve embeds only the query.

A failed load or retrieve is a warning. The scan continues. The config examples point at [waf-snippets.md](waf-snippets.md).

## CloudFormation rules

Template rules run after a successful synth, or on `--templates`. A skipped or failed synth keeps the static findings. `context.notes.templates_scanned` counts the templates the template rules read, apart from whether synth ran. When it is 0 (no synth, a failed synth, or template rules that failed), the run is static only: the console, the report head and `context.notes.static_only` say so, and the Well-Architected answers count the CF-* rules as not run.

When a template finding covers the same control, the static finding is dropped (`CF_COVERS_STATIC` in `rules/cf_template.py`). The full map is [COVERAGE.md](COVERAGE.md). Examples:

| Template finding | Static finding dropped |
|------------------|------------------------|
| CF-S3-001 | SEC-005 |
| CF-S3-002 | SEC-006 |
| CF-VPC-001 | SEC-022 |
| CF-FL-001 | OPS-002 |

S3 encryption is a finding only when the template sets the algorithm to none, disabled, or unencrypted. Omitting encryption is the SSE-S3 default, not a finding.

Rule IDs are in [CF_RULES.md](CF_RULES.md).

## Prerequisites for synth

- **TypeScript CDK**: Node and CDK dependencies installed (`npm i` / `pnpm i` / `yarn`). The agent runs `npx cdk synth` in the repo.
- **Python CDK**: the same CLI. The app command comes from `cdk.json`, or from `app.py` / `main.py` / `cdk_app.py` as `--app "python app.py"`.
- **Java, Go and C# CDK**: a JDK with Maven or Gradle, Go, or the .NET SDK, and the CDK CLI on `PATH` (`npm install -g aws-cdk`). The app command comes from `cdk.json`, or is `mvn -e -q compile exec:java` (or `gradle run`), `go run .`, or `dotnet run --project <the *.csproj that references Amazon.CDK>`.
- A timeout or a missing `npx` is a failed synth. Analysis continues with the static findings.
