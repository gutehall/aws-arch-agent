# Contributing to AWS Arch Agent

Thanks for your interest in contributing. This document covers local setup, running tests and linting, and PR expectations.

## Development setup

1. **Clone and create a virtual environment**

   ```bash
   python3 -m venv .venv
   source .venv/bin/activate   # or .venv\Scripts\activate on Windows
   pip install -U pip
   pip install -e ".[dev]"
   ```

2. **Optional: a self-hosted LLM**

   Run Ollama, or set `LLM_PROVIDER`, `LLM_BASE_URL`, and `LLM_MODEL` for an OpenAI-compatible server. Amazon Bedrock (`LLM_PROVIDER=bedrock`, with the `bedrock` extra) is the only cloud provider, and only when opted in.

3. **External tools**

   - [ripgrep](https://github.com/BurntSushi/ripgrep): `brew install ripgrep` (macOS), `sudo apt install ripgrep` (Debian/Ubuntu), or `winget install BurntSushi.ripgrep.MSVC` (Windows).
   - For V2 CDK synth: Node.js and a CDK project with dependencies installed.

4. **Windows (optional bootstrap)**

   From an elevated PowerShell in the repo:

   ```powershell
   Set-ExecutionPolicy -Scope Process Bypass
   .\scripts\windows-dev-setup.ps1
   ```

   That installs Git, Python 3.12, ripgrep, and Node.js LTS via winget, plus AWS CLI, Terraform, Windows Terminal, VS Code, and GitHub CLI. Use `-SkipOptional` for the core tools only. Open a new terminal afterward, then create the venv as in step 1.

## Running tests and linting

- **Tests:** `pytest tests/ -v` (includes coverage gate at 70%)
- **Lint (ruff):** `ruff check src tests`
- **Type check (mypy):** `mypy src`

CI runs all of these on push/PR to `main` or `master`, plus V1/V2 dogfood scans.

### Optional pre-commit hooks

To use the scan as a hook in another repo, see [pre-commit hook](docs/REFERENCE.md#pre-commit-hook) in the reference. `.pre-commit-hooks.yaml` defines it.

A [`.pre-commit-config.yaml`](.pre-commit-config.yaml) is included. It runs the scan before each commit and rejects commit messages that contain a DM3 tracker ID such as `DM3-123`. Install and enable both:

```bash
pip install pre-commit
pre-commit install
```

Or run manually:

```bash
aws-arch-agent --repo . --no-llm --fail-on high --enforce-baseline
```

## Pull requests

- Keep changes focused; prefer smaller PRs.
- Ensure tests pass and `ruff check src tests` and `mypy src` succeed.
- Update docs (README, REFERENCE, CONFIG, or this file) if you change behavior or CLI.
- For new rules or pillars, add tests under `tests/` and consider documenting in `docs/`.
- Map every new rule to the Well-Architected best practices it checks in `src/aws_arch_agent/rules/wa_map.py` (one question per rule). When it covers a best practice listed in `NOT_CHECKED`, remove it from that list in the same change; `tests/test_well_architected.py` enforces both.

## Releases

Releases let consumers pin a rule set. These rules are settled; follow them rather than re-deciding at each cut.

- **First release:** `v0.1.0`, covering everything on `main` at the time it is cut.
- **Version bumps after that:**
  - **Major** — a CLI flag change or a report schema change (`docs/report-schema.json`).
  - **Minor** — a new check.
  - **Patch** — fixes only.
  - If a release mixes these, the largest bump wins.
- **Where releases come from:** always `main`, as a `vX.Y.Z` tag plus GitHub release notes. Not every merge gets a release; cut one when there is something worth pinning.
- **One number everywhere:** the tag and the package version must match. The version lives only in `__version__` in `src/aws_arch_agent/__init__.py`; `pyproject.toml` reads it from there, and `aws-arch-agent --version` prints it. Bump it in a PR before tagging.
- **Cutting one:** add the `## vX.Y.Z` section to `CHANGELOG.md`, bump the version, and update the `@vX.Y.Z`, `==X.Y.Z` and image `:vX.Y.Z` pins in `README.md` and `docs/REFERENCE.md` in one PR (tests fail until all match). After it merges, tag the merged `main` and push the tag (`git switch main && git pull --ff-only && git tag -a vX.Y.Z -m vX.Y.Z && git push origin vX.Y.Z`). The `Release` workflow then publishes the GitHub release with that changelog section as notes, builds the sdist and wheel, checks that the built version equals the tag, pushes the `ghcr.io/gutehall/aws-arch-agent:vX.Y.Z` and `:vX.Y.Z-v2` images (skipping one that already exists), and, only when the repository variable `PUBLISH_TO_PYPI` is `true`, uploads both to PyPI through trusted publishing (the `pypi` environment; no token is stored). That job is off until the PyPI project has this repository, workflow and environment registered as a trusted publisher; then set the variable. It never creates a tag and skips a tag that already has a release.
- **Tags are immutable:** never force-push or move a tag. If a release is wrong, fix it on `main` and cut the next patch.
- PyPI publishing runs from the `Release` workflow because the repository variable `PUBLISH_TO_PYPI` is `true`; v0.3.1 was the first version uploaded.

## Code style

- Line length: 100 (ruff).
- Python 3.11+.
- Use the existing patterns: rule classes in `rules/`, tools in `tools/`, agents in `agent/`.

## Questions

Open an issue for bugs, feature ideas, or documentation improvements.
