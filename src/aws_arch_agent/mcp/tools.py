"""What the MCP tools do, without the MCP SDK.

Each tool returns a JSON-ready dict. A problem the model should read raises ToolError, and the
server turns it into an error result: stdout is the JSON-RPC stream, so no traceback goes there.

A scan here never calls a model and never writes the baseline or a suppression. scan_repo is V1
only; scan_synth is the one path to V2 and cdk synth, which runs the repo's own CDK app.
"""
from __future__ import annotations

import hashlib
import shutil
import subprocess
import threading
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from aws_arch_agent import pricing, suppressions
from aws_arch_agent.agent.v1 import IacError, analyze_v1, resolve_source
from aws_arch_agent.baseline import (
    DEFAULT_BASELINE_NAME,
    BaselineError,
    is_baselined,
    legacy_entries,
    legacy_warning,
    load_baseline,
)
from aws_arch_agent.config import ConfigError, RunConfig, load_config
from aws_arch_agent.models import Finding, RepoContext
from aws_arch_agent.progress import use_progress
from aws_arch_agent.report.scan_notes import scan_notes
from aws_arch_agent.report.summary import build_summary
from aws_arch_agent.rules.themes import THEMES
from aws_arch_agent.tools.files import iter_files, walk_files
from aws_arch_agent.tools.paths import normalize_rel_path, to_repo_relative

Mode = Literal["v1", "v2"]
Progress = Callable[[str], None]

MAX_FILES = 400  # the CLI's --max-files default
DEFAULT_LIMIT = 40
MAX_LIMIT = 200
LIST_RULES_LIMIT = 50
LIST_RULES_MAX = 200
SCOPES = ("changed", "repo")
_SEVERITY_RANK = {"High": 0, "Medium": 1, "Low": 2}
# severity is a threshold, as in the config's severity_threshold: medium keeps High and Medium.
_AT_LEAST = {"high": {"High"}, "medium": {"High", "Medium"}, "low": {"High", "Medium", "Low"}}


class ToolError(Exception):
    """A problem the model should read as the tool's result."""


class ScanCancelled(BaseException):
    """The client cancelled the call.

    A BaseException, so a rule's `except Exception` cannot catch it and carry on."""


# --- Repo and workspace roots ---------------------------------------------------------------


def resolve_repo(repo: str, roots: list[Path] | None) -> Path:
    """The directory to scan. A relative path is taken from the first client root, when the
    client sent roots; a path outside every root is refused."""
    raw = Path(repo or ".").expanduser()
    if not raw.is_absolute() and roots:
        raw = roots[0] / raw
    try:
        path = raw.resolve(strict=True)
    except (OSError, RuntimeError):
        raise ToolError(f"repo does not exist: {repo}") from None
    if not path.is_dir():
        raise ToolError(f"repo is not a directory: {repo}")
    if roots and not any(path.is_relative_to(root) for root in roots):
        listed = ", ".join(str(root) for root in roots)
        raise ToolError(f"repo {path} is outside the client's workspace roots ({listed})")
    return path


# --- Git: changed files and the content stamp -----------------------------------------------


def _git(repo: Path, *args: str) -> bytes | None:
    """git's stdout, or None when git is missing, fails, or this is not a git work tree."""
    try:
        proc = subprocess.run(
            ["git", "-c", "core.quotePath=false", *args],
            cwd=repo, capture_output=True, check=False, timeout=60,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return proc.stdout if proc.returncode == 0 else None


def _names(output: bytes | None) -> list[str]:
    return [n for n in (output or b"").decode("utf-8", "replace").split("\0") if n]


def _has_head(repo: Path) -> bool:
    return _git(repo, "rev-parse", "--verify", "-q", "HEAD") is not None


def changed_files(repo: Path) -> set[str] | None:
    """Repo-relative paths changed in the working tree or the index, untracked files included.
    None when repo is not in a git work tree."""
    prefix_out = _git(repo, "rev-parse", "--show-prefix")
    if prefix_out is None:
        return None
    prefix = prefix_out.decode("utf-8", "replace").strip()
    diffs = [["HEAD"]] if _has_head(repo) else [["--cached"], []]  # no commit yet: index and tree
    names: list[str] = []
    for base in diffs:
        names += _names(_git(repo, "diff", "--name-only", "-z", "--diff-filter=ACMR", *base, "--", "."))
    names += _names(_git(repo, "ls-files", "-z", "--others", "--exclude-standard", "--full-name", "--", "."))
    return {n[len(prefix):] if prefix and n.startswith(prefix) else n for n in names}


def _stat_lines(repo: Path, paths: list[Path]) -> list[str]:
    out = []
    for path in paths:
        try:
            st = path.stat()
        except OSError:
            continue
        out.append(f"{path.relative_to(repo).as_posix()}\0{st.st_mtime_ns}\0{st.st_size}")
    return out


def content_stamp(repo: Path) -> str:
    """A hash that changes when a file the scan reads changes.

    In git: HEAD, the diff of the tree and index against it, and the untracked files. Always:
    the files the scan walks, with mtime and size (this also catches ignored files such as
    cdk.out templates, and is the whole stamp outside git)."""
    h = hashlib.sha256()
    if _git(repo, "rev-parse", "--show-prefix") is not None:
        h.update(_git(repo, "rev-parse", "-q", "--verify", "HEAD") or b"no-head")
        diffs = [["HEAD"]] if _has_head(repo) else [["--cached"], []]
        for base in diffs:
            h.update(_git(repo, "diff", "--binary", "--no-ext-diff", *base, "--", ".") or b"")
        untracked = _names(_git(repo, "ls-files", "-z", "--others", "--exclude-standard", "--", "."))
        h.update("\n".join(_stat_lines(repo, [repo / n for n in untracked])).encode())
    files, _ = walk_files(repo, MAX_FILES)
    h.update("\n".join(_stat_lines(repo, files)).encode())
    return h.hexdigest()


# --- The scan and its cache -----------------------------------------------------------------


@dataclass
class ScanRecord:
    """One finished scan: every finding before the baseline, scope, and filters."""

    key: tuple[str, str, str]
    stamp: str
    repo: Path
    mode: Mode
    cfg: RunConfig
    pricing: str
    findings: list[Finding]
    ctx: RepoContext
    warnings: list[str]


class ScanState:
    """The last finished scan of this server process. get_finding reads it; a scan with the
    same key and content stamp returns it instead of scanning again."""

    def __init__(self) -> None:
        self.last: ScanRecord | None = None
        # One scan at a time. Scan settings live in module globals set by context managers
        # (price provider, Regions, environments, llm settings, tag policy and others), so two
        # scans at once would read each other's. Keep every scan behind this lock.
        self.lock = threading.Lock()


def _reporter(progress: Progress | None, cancelled: Callable[[], bool] | None) -> Progress:
    def report(message: str) -> None:
        if cancelled is not None and cancelled():
            raise ScanCancelled
        if progress is not None:
            progress(message)

    return report


def _load_cfg(repo: Path) -> RunConfig:
    try:
        return load_config(repo)
    except ConfigError as exc:
        raise ToolError(f"repo config: {exc}") from None


def _run_v1(repo: Path, cfg: RunConfig) -> tuple[RepoContext, list[Finding], list[str]]:
    _, ctx, findings, warnings = analyze_v1(
        repo,
        max_files=MAX_FILES,
        use_llm=False,
        rules_include=cfg.rules_include,
        rules_exclude=cfg.rules_exclude,
        rules_org=cfg.rules_org,
        severity_threshold=cfg.severity_threshold,
        price_region=cfg.region,
        tag_policy=cfg.tag_policy,
        environment_map=cfg.environments,
        nonprod_max_size=cfg.nonprod_max_size,
        dashboards_min_resources=cfg.dashboards_min_resources,
        theme_filter=cfg.themes,
        lenses_ai=cfg.lenses_ai,
        rules_exclude_paths=cfg.rules_exclude_paths,
    )
    return ctx, findings, warnings


def synth_ready(repo: Path, cfg: RunConfig) -> str:
    """The --iac value for a synth scan, or ToolError naming what is missing. Never falls back
    to V1."""
    try:
        import aws_arch_agent.agent.v2_graph  # noqa: F401
    except ImportError as exc:
        raise ToolError(
            f"scan_synth needs the v2 extra: pip install 'aws-arch-agent[v2]' ({exc}). "
            "It does not fall back to V1; call scan_repo for a scan without synth."
        ) from None
    if cfg.no_synth:
        raise ToolError("The repo config sets no_synth: true, so scan_synth will not run cdk synth here.")
    if cfg.templates:
        return "cloudformation"
    try:
        source = resolve_source(repo, "auto", iter_files(repo, max_files=MAX_FILES))
    except IacError as exc:
        raise ToolError(str(exc)) from None
    if source == "terraform":
        return "terraform"
    if source != "cdk":
        raise ToolError(f"scan_synth synthesises CDK apps, and this repo is {source}: call scan_repo.")
    if shutil.which("npx") is None and shutil.which("cdk") is None:
        raise ToolError("scan_synth needs Node.js (npx) or the CDK CLI on PATH to run cdk synth.")
    return "auto"


def _run_v2(repo: Path, cfg: RunConfig, iac: str) -> tuple[RepoContext, list[Finding], list[str]]:
    from aws_arch_agent.agent.v2_graph import analyze_v2

    _, ctx, findings, warnings = analyze_v2(
        repo,
        max_files=MAX_FILES,
        use_llm=False,
        rules_include=cfg.rules_include,
        rules_exclude=cfg.rules_exclude,
        rules_org=cfg.rules_org,
        severity_threshold=cfg.severity_threshold,
        templates_path=cfg.templates,
        skip_synth=False,
        iac=iac,
        price_region=cfg.region,
        tag_policy=cfg.tag_policy,
        environment_map=cfg.environments,
        nonprod_max_size=cfg.nonprod_max_size,
        dashboards_min_resources=cfg.dashboards_min_resources,
        theme_filter=cfg.themes,
        lenses_ai=cfg.lenses_ai,
        rules_exclude_paths=cfg.rules_exclude_paths,
        synth_apps=cfg.synth_apps,
        synth_stacks=cfg.synth_stacks,
    )
    return ctx, findings, warnings


def run_scan(
    state: ScanState,
    repo: Path,
    mode: Mode,
    price: bool,
    *,
    progress: Progress | None = None,
    cancelled: Callable[[], bool] | None = None,
) -> tuple[ScanRecord, bool]:
    """Scan repo, or return the cached scan when the key and content stamp match.

    Returns (record, cached). Raises ScanCancelled when cancelled() turns true at a progress
    step; a cancelled scan is not cached."""
    cfg = _load_cfg(repo)
    iac = synth_ready(repo, cfg) if mode == "v2" else "auto"
    source = cfg.pricing_source if price else "off"
    key = (mode, str(repo), source)
    with state.lock:
        stamp = content_stamp(repo)
        last = state.last
        if last is not None and last.key == key and last.stamp == stamp:
            return last, True
        provider = pricing.configure(source, cfg.price_cache_ttl_hours)
        with use_progress(_reporter(progress, cancelled)), pricing.use_provider(provider):
            if mode == "v2":
                ctx, findings, warnings = _run_v2(repo, cfg, iac)
            else:
                ctx, findings, warnings = _run_v1(repo, cfg)
        if cancelled is not None and cancelled():
            raise ScanCancelled  # a step may finish after the cancel; drop its result
        record = ScanRecord(key, stamp, repo, mode, cfg, source, findings, ctx, warnings)
        state.last = record
        return record, False


# --- Result shapes --------------------------------------------------------------------------


def _rel(record: ScanRecord, f: Finding) -> str | None:
    return normalize_rel_path(to_repo_relative(f.file, record.repo)) if f.file else None


def _baseline(record: ScanRecord) -> tuple[set, str | None]:
    try:
        accepted = load_baseline(record.repo / DEFAULT_BASELINE_NAME, record.repo)
    except BaselineError as exc:
        raise ToolError(str(exc)) from None
    return accepted, legacy_warning(legacy_entries(accepted))


def _in_path(rel: str | None, prefix: str) -> bool:
    want = normalize_rel_path(prefix.strip()) or ""
    want = want.rstrip("/")
    if not want:
        return True
    return rel is not None and (rel == want or rel.startswith(want + "/"))


def _check_filters(scope: str, severity: str | None, theme: str | None, limit: int) -> None:
    if scope not in SCOPES:
        raise ToolError(f"scope must be changed or repo, got {scope!r}")
    if severity is not None and severity.lower() not in _AT_LEAST:
        raise ToolError(f"severity must be high, medium, or low, got {severity!r}")
    if theme is not None and theme not in THEMES:
        raise ToolError(f"theme must be one of {', '.join(THEMES)}, got {theme!r}")
    if limit < 1:
        raise ToolError(f"limit must be at least 1, got {limit}")


def scan_result(
    record: ScanRecord,
    cached: bool,
    *,
    roots_sent: bool,
    new_only: bool = True,
    scope: str = "changed",
    severity: str | None = None,
    theme: str | None = None,
    rule: str | None = None,
    path: str | None = None,
    limit: int = DEFAULT_LIMIT,
) -> dict[str, Any]:
    """The summary, the notes that say what a zero means, and the short finding list."""
    _check_filters(scope, severity, theme, limit)
    limit = min(limit, MAX_LIMIT)
    accepted, legacy = _baseline(record)
    warnings = list(record.warnings) + scan_notes(record.ctx.notes)
    if record.ctx.notes.get("cost_hint"):
        warnings.append(str(record.ctx.notes["cost_hint"]))
    if legacy:
        warnings.append(legacy)

    active = suppressions.active(record.findings)
    rows = [(f, _rel(record, f), is_baselined(f, accepted)) for f in active]
    baselined_count = sum(1 for _, _, b in rows if b)
    if new_only:
        rows = [r for r in rows if not r[2]]

    scope_note = scope
    outside_scope = 0
    if scope == "changed":
        changed = changed_files(record.repo)
        if changed is None:
            scope_note = "repo (not a git work tree, so changed files are unknown)"
        else:
            kept = [r for r in rows if r[1] is not None and r[1] in changed]
            outside_scope = len(rows) - len(kept)
            rows = kept
    if severity is not None:
        rows = [r for r in rows if r[0].severity in _AT_LEAST[severity.lower()]]
    if theme is not None:
        rows = [r for r in rows if theme in r[0].themes]
    if rule:
        want = rule.strip().upper()
        rows = [r for r in rows if r[0].id.upper().startswith(want)]
    if path:
        rows = [r for r in rows if _in_path(r[1], path)]
    rows.sort(key=lambda r: (_SEVERITY_RANK.get(r[0].severity, 3), r[1] or "", r[0].line or 0, r[0].id))

    return {
        "repo": str(record.repo),
        "mode": record.mode,
        "source": record.ctx.source,
        "cached": cached,
        "roots": "checked against the client's workspace roots" if roots_sent
        else "the client sent no workspace roots: the resolved directory was accepted",
        "org_rules": record.cfg.rules_org,
        "pricing": record.pricing,
        "new_only": new_only,
        "baselined_count": baselined_count,
        "suppressed_count": len(record.findings) - len(active),
        "files_truncated": bool(record.ctx.notes.get("files_truncated")),
        "scope": scope_note,
        "outside_scope": outside_scope,
        "total": len(rows),
        "truncated": max(0, len(rows) - limit),
        "warnings": warnings,
        "summary": build_summary([r[0] for r in rows]),
        "findings": [
            {"id": f.id, "severity": f.severity, "file": rel, "line": f.line, "title": f.title,
             "baselined": baselined}
            for f, rel, baselined in rows[:limit]
        ],
    }


def get_finding(state: ScanState, rule_id: str, file: str | None, line: int | None) -> dict[str, Any]:
    """One finding from the last scan, in full. Never scans."""
    record = state.last
    if record is None:
        raise ToolError("No scan yet in this session: call scan_repo first.")
    want_file = normalize_rel_path(file) if file else None
    matches = [
        f for f in record.findings
        if f.id == rule_id and _rel(record, f) == want_file and (line is None or f.line == line)
    ]
    if not matches:
        where = f"{file}:{line}" if line is not None else (file or "no file")
        raise ToolError(f"No finding {rule_id} at {where} in the last scan of {record.repo}.")
    f = matches[0]
    accepted, _ = _baseline(record)
    return {
        "repo": str(record.repo),
        "id": f.id,
        "title": f.title,
        "severity": f.severity,
        "category": f.category,
        "file": _rel(record, f),
        "line": f.line,
        "evidence": f.evidence,
        "recommendation": f.recommendation,
        "suggested_code": f.suggested_code,
        "effort": f.effort,
        "themes": list(f.themes),
        "question": f.question,
        "best_practices": list(f.best_practices),
        "baselined": is_baselined(f, accepted),
        "matches": len(matches),
    }


# --- Rules ----------------------------------------------------------------------------------


def get_rule(rule_id: str) -> dict[str, Any]:
    """A static rule's text, or a template check's themes and the CDK rules it covers."""
    from aws_arch_agent.rules.cards import STATIC_CARDS
    from aws_arch_agent.rules.cf_template import CF_COVERS_STATIC, CF_THEMES, CF_TITLES
    from aws_arch_agent.rules.registry import ALL_RULES
    from aws_arch_agent.rules.well_architected import best_practices_of, question_of

    want = (rule_id or "").strip().upper()
    if want in STATIC_CARDS:
        rule = next(r for r in ALL_RULES if r.id == want)
        return {
            "id": rule.id,
            "kind": "static",
            "title": rule.title,
            "severity": rule.severity,
            "category": rule.category,
            "recommendation": rule.recommendation,
            "themes": list(rule.themes),
            "question": rule.question,
            "best_practices": list(rule.best_practices),
        }
    if want in CF_THEMES:
        return {
            "id": want,
            "kind": "template check",
            "title": CF_TITLES.get(want),
            "themes": list(CF_THEMES[want]),
            "covers": list(CF_COVERS_STATIC.get(want, ())),
            "question": question_of(want),
            "best_practices": list(best_practices_of(want)),
            "note": "A template check sets severity and recommendation per resource: read them on "
                    "the finding (get_finding).",
        }
    raise ToolError(f"Unknown rule id: {rule_id!r}. Use list_rules with a pillar, theme, or prefix.")


def list_rules(
    pillar: str | None = None,
    theme: str | None = None,
    prefix: str | None = None,
    limit: int = LIST_RULES_LIMIT,
) -> dict[str, Any]:
    """Compact rows for the rules that match every filter given. At least one filter is required."""
    from aws_arch_agent.rules.cf_template import CF_THEMES, CF_TITLES
    from aws_arch_agent.rules.registry import ALL_RULES

    if not (pillar or theme or prefix):
        raise ToolError("list_rules needs pillar, theme, or prefix: the full catalog is too large to list.")
    if theme is not None and theme not in THEMES:
        raise ToolError(f"theme must be one of {', '.join(THEMES)}, got {theme!r}")
    if limit < 1:
        raise ToolError(f"limit must be at least 1, got {limit}")
    limit = min(limit, LIST_RULES_MAX)
    pillars = sorted({r.category for r in ALL_RULES})
    category = None
    if pillar:
        wanted = pillar.strip().lower()
        category = next((p for p in pillars if p.lower() == wanted), None) or next(
            (p for p in pillars if p.lower().startswith(wanted)), None)
        if category is None:
            raise ToolError(f"pillar must be one of {', '.join(pillars)}, got {pillar!r}")

    rows: list[dict[str, Any]] = [
        {"id": r.id, "title": r.title, "severity": r.severity, "category": r.category,
         "themes": r.themes}
        for r in ALL_RULES
    ]
    rows += [
        {"id": cid, "title": CF_TITLES.get(cid), "severity": None, "category": None, "themes": themes}
        for cid, themes in CF_THEMES.items()
    ]
    if category is not None:
        rows = [r for r in rows if r["category"] == category]
    if theme is not None:
        rows = [r for r in rows if theme in r["themes"]]
    if prefix:
        want = prefix.strip().upper()
        rows = [r for r in rows if r["id"].startswith(want)]
    rows.sort(key=lambda r: r["id"])
    return {
        "total": len(rows),
        "truncated": max(0, len(rows) - limit),
        "rules": [{k: r[k] for k in ("id", "title", "severity", "category")} for r in rows[:limit]],
    }
