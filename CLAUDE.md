# CLAUDE.md

## Release & Versioning

- Follow CONTRIBUTING.md semver rules strictly. Any change to the report schema or another public contract is a MINOR bump, not a patch. Before tagging, check the change type against CONTRIBUTING.md and confirm with me if it is ambiguous.
- Not every merge gets a release; cut one only when there is something worth pinning (CONTRIBUTING.md "Releases").
- Release flow: merge feature PR → one release PR that adds the `## vX.Y.Z` section to CHANGELOG.md, bumps `__version__` in `src/aws_arch_agent/__init__.py`, and updates the `@vX.Y.Z`, `==X.Y.Z` and `:vX.Y.Z` pins in README.md and docs/REFERENCE.md → wait for ALL CI checks to pass (repo has no required checks, so never rely on auto-merge) → tag the merged `main` as in CONTRIBUTING.md "Cutting one" → verify PyPI publish.

## Workflows

### Linear Issue Grind Workflow

- Pull issues in 'Ready for build' state from the named project. Implement them on a single branch and PR, then run the full gate (tests, ruff, reviewer subagent) before opening the PR.
- When a run ends with work unfinished, move parked issues back to 'Ready for build', not 'In Progress', so the next grind picks them up.
- After merge, mark issues Done in Linear and confirm the README and docs reflect the new features without waiting to be asked.

## Environment Notes

- Machine is NixOS: ruff and some tools may not be on PATH. Use `nix shell nixpkgs#ruff -c ruff ...` or rely on CI.
- Docker is not available locally; Docker images are validated in CI only.
- New/demo repos may lack a git identity. Run `git config user.email`/`user.name` checks before committing.
- If writes fail with read-only errors, check `dmesg`/`mount` for host filesystem issues before assuming the sandbox is the cause.
- Never run the full test suite unbounded; use `pytest -x -q --timeout=300`.
