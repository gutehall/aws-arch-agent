"""V2 LangGraph multi-agent pipeline: collect, synth, six pillars, merge, report."""
from __future__ import annotations

import logging
import operator
import subprocess
from pathlib import Path
from typing import Annotated, Literal, TypedDict, List

from aws_arch_agent import suppressions
from aws_arch_agent.models import Finding, Hypothesis, IacSource, RepoContext, Verdict
from aws_arch_agent.agent.hypotheses import find_hypotheses, hypothesis_catalog
from aws_arch_agent.agent.hypotheses import prompt_need as hypothesis_prompt_need
from aws_arch_agent.agent.verdicts import (
    MAX_REFERENCE_CHARS,
    VerdictCache,
    apply_verdicts,
    judge_batches,
)
from aws_arch_agent.agent.verdicts import prompt_need as verdict_prompt_need
from aws_arch_agent.agent.v1 import (
    context_limit,
    ORG_RULE_IDS,
    _collect_findings,
    _filter_rules,
    _languages_to_scan,
    active_titles,
    detect_language,
    iac_files,
    resolve_source,
)
from aws_arch_agent.progress import report
from aws_arch_agent.tools.files import resolves_inside, truncation_notes, walk_files
from aws_arch_agent.tools.llm import NO_LLM, LLMClient, LLMResult, activity, aggregate_results
from aws_arch_agent.rules.fix_snippets import attach_cdk_fixes, attach_fixes
from aws_arch_agent.rules.registry import ALL_RULES
from aws_arch_agent.rules.repo_practices import AI_REPO_RULES
from aws_arch_agent.rules.runner import filter_by_severity, run_all_rules
from aws_arch_agent.rules import account, cf_template, effort, environments, nonprod, regions, stack_cost, themes
from aws_arch_agent.rules import ai_gate, usage_signals, well_architected
from aws_arch_agent.rules.tag_policy import TagPolicy, use_tag_policy
from aws_arch_agent.report.markdown import render_markdown
from aws_arch_agent.tools.cdk_synth import (
    list_cf_templates,
    list_templates_from_path,
    run_cdk_synth,
    summarize_templates_from_paths,
)
from aws_arch_agent.tools.rg import limit_to_files
from aws_arch_agent.rules.cf_template import (
    drop_static_covered_by_cf,
    run_cf_rules_from_paths,
)

from langgraph.graph import StateGraph, END

logger = logging.getLogger(__name__)

LLMMode = Literal["full", "compact"]
# Keyed on the verdict prompt. Holds only ok outcomes, so a failure is asked again next run.
_pillar_cache: VerdictCache = {}


def _first_verdict_wins(
    left: dict[str, Verdict], right: dict[str, Verdict]
) -> dict[str, Verdict]:
    """Merge the pillars' verdicts; a finding judged twice keeps its first verdict."""
    return {**right, **left}


class State(TypedDict, total=False):
    repo_path: str
    max_files: int
    ctx: RepoContext
    raw_findings: List[Finding]
    rule_warnings: List[str]
    use_llm: bool
    llm_mode: str
    llm: LLMClient  # one client for the scan: one session, one model, one context
    rules_include: List[str] | None
    rules_exclude: List[str] | None
    rules_exclude_paths: dict[str, List[str]] | None
    rules_org: bool
    severity_threshold: str
    templates_path: str
    skip_synth: bool
    rag_path: str
    rag_use_embeddings: bool
    rag_embedding_provider: str
    rag_embedding_model: str
    iac: str
    tf_plan: str
    price_region: str | None
    theme_filter: List[str] | None
    group_by: str
    rag: object
    synth_ok: bool
    # Templates the CF-* checks ran on. Apart from synth_ok: a synth can succeed and the
    # template checks still fail, and --templates reads templates with no synth.
    templates_scanned: int
    synth_apps: List[str]  # CDK app dirs under the repo (synth.apps); empty: the repo root
    synth_stacks: List[str]  # stack ids passed to cdk synth (synth.stacks); empty: all
    synth_stdout: str
    synth_stderr: str
    synth_summary: str
    security_notes: str
    cost_notes: str
    reliability_notes: str
    observability_notes: str
    performance_efficiency_notes: str
    sustainability_notes: str
    merged_notes: str
    final_report: str
    # Pillars run in parallel, so every call's result is appended rather than overwritten.
    llm_results: Annotated[List[LLMResult], operator.add]
    verdicts: Annotated[dict[str, Verdict], _first_verdict_wins]
    # Findings before the severity threshold and theme filter, which must not make a file
    # with findings look as if no rule fired there.
    unfiltered_findings: Annotated[List[Finding], operator.add]
    hypotheses: List[Hypothesis]
    # Apart from llm_results: a label needs every verdict batch ok, and this call is not one.
    hypothesis_result: LLMResult


# Map pillar node names to finding categories (static rules use "Operational Excellence", not "Observability")
PILLAR_CATEGORIES: dict[str, list[str]] = {
    "Observability": ["Observability", "Operational Excellence"],
    "Cost": ["Cost", "Cost Optimization"],
}


def _build_rag(state: State) -> object | None:
    """Load the RAG doc once. Pillars and merge reuse this instance."""
    rag_path = state.get("rag_path")
    if not rag_path:
        return None
    try:
        from aws_arch_agent.rag import get_rag

        use_emb = state.get("rag_use_embeddings", False)
        provider = state.get("rag_embedding_provider") or None
        model = state.get("rag_embedding_model") or None
        rag = get_rag(
            Path(rag_path),
            use_embeddings=use_emb,
            embedding_provider=provider,
            embedding_model=model,
        )
        warm = getattr(rag, "ensure_chunk_embeddings", None)
        if warm is not None:
            warm()
        return rag
    except Exception as e:
        logger.warning("RAG load failed for %s: %s", rag_path, e)
        return None


def _rag_block(state: State, query: str | None = None) -> str:
    rag = state.get("rag")
    retrieve = getattr(rag, "retrieve", None)
    if retrieve is None:
        return ""
    try:
        q = query or "operational excellence security reliability performance cost sustainability"
        text = str(retrieve(q, k=3))
        return "\n\n## Reference (RAG)\n" + text
    except Exception as e:
        logger.warning("RAG retrieve failed: %s", e)
        return ""


def _summarize_role(
    role: str,
    findings: List[Finding],
    synth_summary: str,
    llm: LLMClient,
    repo_path: Path,
    use_llm: bool = True,
    rag_block: str = "",
) -> tuple[str, list[LLMResult], dict[str, Verdict]]:
    """Return the pillar notes, the LLM results (none when none was asked) and the verdicts."""
    categories = PILLAR_CATEGORIES.get(role, [role])
    rel = [f for f in findings if f.category.lower() in [c.lower() for c in categories]]
    if not rel:
        return f"## {role}\n\nNo findings in this pillar.\n", [], {}
    snippet = "\n".join([f"- [{x.id}] {x.title}: {x.recommendation}" for x in rel[:12]])
    if not use_llm:
        notes = f"## {role}\n(skipped LLM)\n\n{snippet}\n\nSynth summary: {synth_summary[:500]}"
        return notes, [], {}
    verdicts, results = judge_batches(llm, rel, repo_path, reference=rag_block, cache=_pillar_cache)
    return f"## {role}\n\n{snippet}\n", results, verdicts


def _parts_under(path: Path, root: Path) -> tuple[str, ...]:
    """Path parts below root (all parts when path is outside it)."""
    try:
        return path.resolve().relative_to(root.resolve()).parts
    except ValueError:
        return path.parts


def _shown(findings: List[Finding], state: State) -> List[Finding]:
    """The findings the report shows: not skipped by rules.exclude_paths, at or above
    severity_threshold, in the --theme themes."""
    findings = suppressions.exclude_by_path(findings, state.get("rules_exclude_paths"))
    return _in_themes(filter_by_severity(findings, state.get("severity_threshold")), state)


def _in_themes(findings: List[Finding], state: State) -> List[Finding]:
    """Keep only findings in the --theme themes, before the pillar notes and the LLM see
    them, so a finops scan reports and reasons about finops findings alone."""
    wanted = state.get("theme_filter")
    if not wanted:
        return findings
    themes.annotate(findings)
    return themes.select(findings, wanted)


def node_collect(state: State) -> State:
    repo_path = Path(state["repo_path"])
    max_files = state.get("max_files") or 400
    report("Reading files")
    files, truncated = walk_files(repo_path, max_files=max_files)
    iac = state.get("iac") or "auto"
    if iac == "cloudformation" and state.get("templates_path"):
        source: IacSource = "cloudformation"  # templates may sit outside the repo
    else:
        source = resolve_source(repo_path, iac, files)
    report(f"Read {len(files)} files ({source})")
    root_warnings: list[str] = []
    try:
        top_level = sorted(p.name for p in repo_path.iterdir() if p.is_dir())
    except OSError as exc:
        top_level = []
        _note(root_warnings, f"Could not list the repo root {repo_path}: {exc}")
    ctx = RepoContext(
        repo_path=str(repo_path),
        language=detect_language(repo_path),
        source=source,
        files_scanned=len(files),
        key_files=[p.name for p in files if p.name in {"cdk.json", "package.json", "requirements.txt"}],
        notes={
            "top_level": top_level,
            "prices": regions.note(),  # replaced in node_report once stacks are priced
            **truncation_notes(truncated, max_files),
        },
    )

    if iac == "terraform":
        # The Terraform path: the same HCL scan V1 runs, then the pillar reviewers. No cdk synth.
        tf_ctx, tf_findings, tf_warnings = _collect_findings(
            repo_path, max_files, state.get("rules_include"), state.get("rules_exclude"), None,
            bool(state.get("rules_org")), "terraform",
            Path(state["tf_plan"]) if state.get("tf_plan") else None,
            state.get("rules_exclude_paths"),
        )
        tf_ctx.notes.update(ctx.notes)
        return {
            "ctx": tf_ctx,
            "raw_findings": _shown(tf_findings, state),
            "unfiltered_findings": tf_findings,
            "rule_warnings": [*root_warnings, *tf_warnings],
            "rag": _build_rag(state),
        }

    rules = _filter_rules(
        ALL_RULES,
        state.get("rules_include"),
        state.get("rules_exclude"),
        org=bool(state.get("rules_org")),
    )
    language = ctx.language
    if ctx.source == "cdk":
        ai_gate.observe_cdk_source(files, repo_path)
    with limit_to_files(repo_path, files):
        findings, warnings = run_all_rules(repo_path, rules, _languages_to_scan(language))
    findings = account.apply(
        findings, ctx.notes, state.get("rules_include"), state.get("rules_exclude"), bool(state.get("rules_org")),
        ORG_RULE_IDS)
    unfiltered = findings
    findings = _shown(findings, state)

    return {
        "ctx": ctx,
        "raw_findings": findings,
        "unfiltered_findings": unfiltered,
        "rule_warnings": [*root_warnings, *warnings],
        "rag": _build_rag(state),
    }


def _note(warnings: list[str], message: str) -> None:
    warnings.append(message)
    logger.warning(message)


def node_synth(state: State) -> State:
    """Synth and the template checks, then the scan's one LLM context, now that every
    finding and the AI gate are known."""
    out = _synth(state)
    if state.get("use_llm", True) and "llm" in state:  # the scan's client, from analyze_v2
        _size_llm({**state, **out})
    return out


def _llm(state: State) -> LLMClient:
    """The scan's client. analyze_v2 puts one in the state; a node run alone builds its own."""
    return state.get("llm") or LLMClient()


def _hypothesis_titles(state: State) -> dict[str, str]:
    return hypothesis_catalog(
        active_titles(state.get("rules_include"), state.get("rules_exclude"), bool(state.get("rules_org"))),
        _hypothesis_findings(state),
        state.get("rules_include"),
        ai_gate.active(),
    )


def _hypothesis_findings(state: State) -> List[Finding]:
    return [*state.get("raw_findings", []), *(state.get("unfiltered_findings") or [])]


def _size_llm(state: State) -> None:
    """Size the context once, for the longest prompt the scan will send, before any call.
    The pillars run in parallel, so no call of theirs can do it."""
    repo_path = Path(state["repo_path"])
    reference = MAX_REFERENCE_CHARS if state.get("rag") is not None else 0
    state["llm"].size_context(max(
        verdict_prompt_need(state.get("raw_findings", []), repo_path) + reference,
        hypothesis_prompt_need(
            _hypothesis_findings(state),
            repo_path,
            iac_files(repo_path, state["ctx"].source, state.get("max_files", 400)),
            synth_summary=state.get("synth_summary", ""),
            titles=_hypothesis_titles(state),
        ),
    ))


def _synth(state: State) -> State:
    repo_path = Path(state["repo_path"])
    ctx = state.get("ctx")
    templates_path = state.get("templates_path") or ""
    skip_synth = state.get("skip_synth") or False
    warnings = list(state.get("rule_warnings") or [])

    if state.get("iac") == "terraform":
        notes = ctx.notes if ctx else {}
        summary = (
            f"Terraform: {len(notes.get('terraform_modules', []))} root module(s) and "
            f"{len(notes.get('terraform_child_modules', []))} local child module(s) read from HCL "
            "(no synth)."
        )
        return {"synth_ok": True, "synth_stdout": "", "synth_stderr": "", "synth_summary": summary}

    if templates_path:
        report("Reading CloudFormation templates")
        tpath = Path(templates_path).expanduser().resolve()
        out_findings = list(state.get("raw_findings", []))
        if not tpath.exists():
            message = f"Template path does not exist: {tpath}"
            _note(warnings, message)
            return {
                "synth_ok": False,
                "synth_stdout": "",
                "synth_stderr": message,
                "synth_summary": message,
                "raw_findings": out_findings,
                "rule_warnings": warnings,
            }
        # real_only, like V1: workflow YAML and other non-templates are not CF-checked.
        template_paths = list_templates_from_path(tpath, real_only=True)
        if not template_paths:
            message = f"No template files found at {tpath}."
            _note(warnings, message)
            return {
                "synth_ok": False,
                "synth_stdout": "",
                "synth_stderr": message,
                "synth_summary": message,
                "raw_findings": out_findings,
                "rule_warnings": warnings,
            }
        synth_summary = summarize_templates_from_paths(template_paths)
        cf_warnings: list[str] = []
        cf_failed = False
        try:
            cf_findings = run_cf_rules_from_paths(
                template_paths, repo_path=repo_path, warnings=cf_warnings
            )
            # --templates points at templates the user edits; synth output (cdk.out) keeps CDK hints.
            if not any("cdk.out" in _parts_under(p, repo_path) for p in template_paths):
                attach_fixes(cf_findings, "cloudformation")
            else:
                attach_cdk_fixes(cf_findings, ctx.language if ctx else "unknown")
            out_findings.extend(cf_findings)
            unfiltered = drop_static_covered_by_cf(out_findings)
            out_findings = _shown(unfiltered, state)
        except Exception as exc:
            cf_failed = True
            unfiltered = []
            _note(warnings, f"CF template rules failed: {exc}")
        warnings.extend(cf_warnings)
        return {
            "synth_ok": True,
            "templates_scanned": 0 if cf_failed else len(template_paths),
            "synth_stdout": "",
            "synth_stderr": "",
            "synth_summary": synth_summary,
            "raw_findings": out_findings,
            "unfiltered_findings": unfiltered,
            "rule_warnings": warnings,
        }

    if skip_synth:
        report("Skipping cdk synth")
        synth_summary = "Synth skipped (--no-synth). Static analysis only."
        logger.info("Synth skipped; continuing with static analysis only")
        return {
            "synth_ok": False,
            "synth_stdout": "",
            "synth_stderr": "",
            "synth_summary": synth_summary,
        }

    language = ctx.language if ctx else "typescript"
    apps = state.get("synth_apps") or ["."]
    stacks = state.get("synth_stacks") or None
    templates: list[Path] = []
    stdout_parts: list[str] = []
    stderr_parts: list[str] = []
    failures: list[str] = []
    for app in apps:
        # Each app runs its own `cdk synth` into its own cdk.out. A failed app is a warning; the
        # other apps' templates are still checked.
        label = "" if len(apps) == 1 else f"{app}: "
        app_dir = (repo_path / app).resolve()
        if not resolves_inside(app_dir, repo_path.resolve()) or not app_dir.is_dir():
            failures.append(f"{label}synth app {app} is not a directory under the repo")
            continue
        report(f"Running cdk synth{f' ({app})' if len(apps) > 1 else ''}")
        try:
            rc, out, err = run_cdk_synth(app_dir, language=language, stacks=stacks)
        except subprocess.TimeoutExpired as exc:
            failures.append(f"{label}CDK synth timed out after {exc.timeout}s")
            continue
        except Exception as exc:
            failures.append(f"{label}CDK synth failed: {exc}")
            continue
        stdout_parts.append(out or "")
        stderr_parts.append(err or "")
        if rc != 0:
            detail = (err or out or "").strip()
            failures.append(f"{label}CDK synth exited {rc}" + (f": {detail[-500:]}" if detail else ""))
            continue
        found = list_cf_templates(app_dir / "cdk.out")
        if not found:
            failures.append(f"{label}CDK synth produced no template files.")
        templates.extend(found)
    for message in failures:
        _note(warnings, message)
    synth_stdout = "\n".join(stdout_parts)[-4000:]
    synth_stderr = "\n".join(stderr_parts)[-4000:]

    out_findings = list(state.get("raw_findings", []))
    if not templates:
        message = failures[0] if len(failures) == 1 else "; ".join(failures) or "CDK synth produced no template files."
        return {
            "synth_ok": False,
            "synth_stdout": synth_stdout,
            "synth_stderr": synth_stderr or message,
            "synth_summary": message,
            "raw_findings": out_findings,
            "rule_warnings": warnings,
        }

    synth_summary = summarize_templates_from_paths(templates)
    report("Checking synthesized templates")
    cf_warnings = []
    cf_failed = False
    try:
        cf_findings = run_cf_rules_from_paths(templates, repo_path=repo_path, warnings=cf_warnings)
        attach_cdk_fixes(cf_findings, language)
        out_findings.extend(cf_findings)
        unfiltered = drop_static_covered_by_cf(out_findings)
        out_findings = _shown(unfiltered, state)
    except Exception as exc:
        cf_failed = True
        unfiltered = []
        _note(warnings, f"CF template rules failed: {exc}")
    warnings.extend(cf_warnings)
    return {
        "synth_ok": True,
        "templates_scanned": 0 if cf_failed else len(templates),
        "synth_stdout": synth_stdout,
        "synth_stderr": synth_stderr,
        "synth_summary": synth_summary,
        "raw_findings": out_findings,
        "unfiltered_findings": unfiltered,
        "rule_warnings": warnings,
    }


def _pillar_node(role: str, state_key: str):
    def _node(state: State) -> State:
        use_llm = state.get("use_llm", True)
        llm_mode = state.get("llm_mode", "full")
        findings = state.get("raw_findings", [])
        synth_summary = state.get("synth_summary", "")
        rag_block = _rag_block(state, query=f"{role} AWS Well-Architected best practices")
        results: list[LLMResult] = []
        verdicts: dict[str, Verdict] = {}
        if llm_mode == "compact":
            categories = PILLAR_CATEGORIES.get(role, [role])
            rel = [f for f in findings if f.category.lower() in [c.lower() for c in categories]]
            snippet = "\n".join([f"- [{x.id}] {x.title}" for x in rel[:8]]) or "No findings."
            # With an LLM the block goes in the verdict prompt, and these notes reach the report.
            notes = f"## {role}\n\n{snippet}\n{'' if use_llm else rag_block}\n"
        else:
            llm = _llm(state)
            # The pillars run in parallel but their calls take turns, so the line is printed
            # when this pillar's call starts, not when the node does.
            with activity(f"Reviewing {role}"):
                notes, results, verdicts = _summarize_role(
                    role,
                    findings,
                    synth_summary,
                    llm,
                    Path(state["repo_path"]),
                    use_llm=use_llm,
                    rag_block=rag_block,
                )
        out: State = {}
        out[state_key] = notes  # type: ignore[literal-required]
        if results:
            out["llm_results"] = results
        if verdicts:
            out["verdicts"] = verdicts
        return out

    return _node


node_security = _pillar_node("Security", "security_notes")
node_cost = _pillar_node("Cost", "cost_notes")
node_reliability = _pillar_node("Reliability", "reliability_notes")
node_observability = _pillar_node("Observability", "observability_notes")
node_performance_efficiency = _pillar_node("Performance Efficiency", "performance_efficiency_notes")
node_sustainability = _pillar_node("Sustainability", "sustainability_notes")


def _joined_notes(state: State) -> str:
    return "\n".join(
        [
            state.get("observability_notes", ""),
            state.get("security_notes", ""),
            state.get("reliability_notes", ""),
            state.get("performance_efficiency_notes", ""),
            state.get("cost_notes", ""),
            state.get("sustainability_notes", ""),
        ]
    )


def node_merge(state: State) -> State:
    use_llm = state.get("use_llm", True)
    llm_mode = state.get("llm_mode", "full")
    findings = state.get("raw_findings", [])

    if use_llm:
        report("Merging review")
        out: State = {"merged_notes": _joined_notes(state)}
        if llm_mode == "compact" and findings:
            verdicts, results = judge_batches(
                _llm(state), findings, Path(state["repo_path"]), reference=_rag_block(state)
            )
            out["llm_results"] = results
            out["verdicts"] = verdicts
        return out

    # In compact mode each pillar's notes already hold the block.
    rag_block = "" if llm_mode == "compact" else _rag_block(state)
    return {"merged_notes": _joined_notes(state) + rag_block}


def node_hypotheses(state: State) -> State:
    """Ask about the files with no finding, counting the findings the filters removed."""
    if not state.get("use_llm", True):
        return {}
    # A model that did not answer, even one pillar of it, gets no second wait.
    if aggregate_results(state.get("llm_results") or []).status not in ("ok", "skipped"):
        return {}
    repo_path = Path(state["repo_path"])
    hypotheses, result = find_hypotheses(
        _llm(state),
        _hypothesis_findings(state),
        repo_path,
        iac_files(repo_path, state["ctx"].source, state.get("max_files", 400)),
        synth_summary=state.get("synth_summary", ""),
        titles=_hypothesis_titles(state),
    )
    out: State = {"hypotheses": hypotheses}
    if result is not None:
        out["hypothesis_result"] = result
    return out


def _with_ai_repo_findings(findings: List[Finding], state: State, ctx: RepoContext) -> List[Finding]:
    """Run the AI repo-note rules once synth has shown whether this is an AI workload.

    node_collect runs every repo rule before node_synth sees a resource, so on a CDK scan the
    gate was off for them. A rule that already ran (the Terraform path) is not run again."""
    if not ai_gate.active():
        return findings
    have = {f.id for f in findings}
    rules = [r for r in _filter_rules(AI_REPO_RULES, state.get("rules_include"),
                                      state.get("rules_exclude"), org=bool(state.get("rules_org")))
             if r.id not in have]
    if not rules:
        return findings
    new, _warned = run_all_rules(Path(state["repo_path"]), rules, _languages_to_scan(ctx.language))
    return [*findings, *_shown(new, state)]


def node_report(state: State) -> State:
    ctx = state["ctx"]
    ctx.hypotheses = state.get("hypotheses") or []
    findings = state.get("raw_findings", [])
    warnings = state.get("rule_warnings") or []
    findings = _with_ai_repo_findings(findings, state, ctx)
    effort.annotate(findings)  # the summary's quick wins need it
    themes.annotate(findings)
    well_architected.annotate(findings)
    wanted = state.get("theme_filter")
    if wanted:
        findings = themes.select(findings, wanted)
        ctx.notes["themes"] = list(wanted)
    # The CDK source rules always run; the template checks only when they read a template
    # (from synth or --templates) or the Terraform HCL.
    templates_checked = state.get("iac") == "terraform" or bool(state.get("templates_scanned"))
    if state.get("iac") != "terraform":
        ctx.notes["templates_scanned"] = state.get("templates_scanned") or 0
    static_only = None if templates_checked else static_only_message(state.get("synth_summary", ""))
    if static_only:
        ctx.notes["static_only"] = static_only
    ctx.ai_lenses = ai_gate.active()
    ctx.rules_run = well_architected.rules_run(
        active_titles(state.get("rules_include"), state.get("rules_exclude"),
                      bool(state.get("rules_org"))),
        cdk=state.get("iac") != "terraform",
        templates=templates_checked,
        theme_filter=wanted,
        severity_threshold=state.get("severity_threshold"),
        usage_stated=usage_signals.stated(Path(state["repo_path"])),
    )
    cost = stack_cost.summary(findings, Path(state["repo_path"]))
    if cost is not None:
        ctx.notes["cost"] = cost
    ctx.notes["prices"] = regions.note()
    # The pillars that answered keep their verdicts when another one did not (partial).
    if aggregate_results(state.get("llm_results") or [], allow_partial=True).status in ("ok", "partial"):
        apply_verdicts(findings, state.get("verdicts") or {})
    warnings = [*warnings, *suppressions.apply(findings, Path(state["repo_path"]))]
    base_report = render_markdown(ctx, findings, warnings=warnings, group_by=state.get("group_by") or "severity")
    synth_block = state.get("synth_summary", "")
    if state.get("iac") == "terraform":
        synth_status = "Terraform: read from HCL (no synth)"
    elif state.get("templates_path"):
        synth_status = "Templates: provided (no synth)"
    elif state.get("skip_synth"):
        synth_status = "CDK synth: skipped"
    else:
        synth_status = "success" if state.get("synth_ok") else "failed/skip"
        synth_status = f"CDK synth: {synth_status}"
    static_block = f"\n> **Warning:** {static_only}\n" if static_only else ""
    final = f"""# AWS Architecture Review Report (V2 Multi-Agent)

**{synth_status}**
{static_block}
{state.get("merged_notes","")}

---

{synth_block}

---

{base_report}
"""
    # ctx carries the cost section
    return {"final_report": final, "ctx": ctx, "raw_findings": findings, "rule_warnings": warnings}


def static_only_message(reason: str) -> str:
    """The warning for a V2 run whose template checks read no template."""
    why = reason.strip().rstrip(".") or "no template was read"
    return (
        f"Static analysis only ({why}). No template check ran, so the findings come from "
        "matching CDK source text and may not match the synthesised stack."
    )


def build_graph():
    """Build and compile the LangGraph StateGraph (collect -> synth -> 6 pillars -> merge -> hypotheses -> report)."""
    g = StateGraph(State)
    g.add_node("collect", node_collect)
    g.add_node("synth", node_synth)
    g.add_node("security", node_security)
    g.add_node("cost", node_cost)
    g.add_node("reliability", node_reliability)
    g.add_node("observability", node_observability)
    g.add_node("performance_efficiency", node_performance_efficiency)
    g.add_node("sustainability", node_sustainability)
    g.add_node("merge", node_merge)
    g.add_node("hypotheses", node_hypotheses)
    g.add_node("report", node_report)

    g.set_entry_point("collect")
    g.add_edge("collect", "synth")

    g.add_edge("synth", "security")
    g.add_edge("synth", "cost")
    g.add_edge("synth", "reliability")
    g.add_edge("synth", "observability")
    g.add_edge("synth", "performance_efficiency")
    g.add_edge("synth", "sustainability")

    g.add_edge("security", "merge")
    g.add_edge("cost", "merge")
    g.add_edge("reliability", "merge")
    g.add_edge("observability", "merge")
    g.add_edge("performance_efficiency", "merge")
    g.add_edge("sustainability", "merge")

    g.add_edge("merge", "hypotheses")
    g.add_edge("hypotheses", "report")
    g.add_edge("report", END)
    return g.compile()


def analyze_v2(
    repo_path: Path,
    max_files: int = 400,
    use_llm: bool = True,
    rules_include: List[str] | None = None,
    rules_exclude: List[str] | None = None,
    severity_threshold: str | None = None,
    templates_path: str | None = None,
    skip_synth: bool = False,
    rag_path: str | None = None,
    rag_use_embeddings: bool = False,
    rag_embedding_provider: str | None = None,
    rag_embedding_model: str | None = None,
    llm_mode: LLMMode = "full",
    rules_org: bool = False,
    iac: str = "auto",
    tf_plan: Path | None = None,
    price_region: str | None = None,
    tag_policy: TagPolicy | None = None,
    environment_map: dict[str, str] | None = None,
    nonprod_max_size: str | None = None,
    dashboards_min_resources: int | None = None,
    theme_filter: List[str] | None = None,
    group_by: str = "severity",
    account_facts: account.AccountFacts | None = None,
    lenses_ai: bool | None = None,
    rules_exclude_paths: dict[str, List[str]] | None = None,
    finops: stack_cost.FinOps | None = None,
    synth_apps: List[str] | None = None,
    synth_stacks: List[str] | None = None,
) -> tuple[str, RepoContext, List[Finding], List[str]]:
    """Run V2 graph; return (final_report_md, ctx, findings, warnings)."""
    filter_by_severity([], severity_threshold)  # an unknown threshold fails before the scan
    graph = build_graph()
    initial: State = {
        "repo_path": str(repo_path),
        "max_files": max_files,
        "use_llm": use_llm,
        "llm_mode": llm_mode,
        "llm": LLMClient(),  # building a client probes nothing
        "rules_include": rules_include if rules_include else None,
        "rules_exclude": rules_exclude if rules_exclude else None,
        "rules_exclude_paths": rules_exclude_paths if rules_exclude_paths else None,
        "rules_org": rules_org,
        "severity_threshold": severity_threshold or "",
        "templates_path": templates_path or "",
        "skip_synth": skip_synth,
        "rag_path": rag_path or "",
        "rag_use_embeddings": rag_use_embeddings,
        "rag_embedding_provider": rag_embedding_provider or "",
        "rag_embedding_model": rag_embedding_model or "",
        "iac": iac,
        "tf_plan": str(tf_plan) if tf_plan is not None else "",
        "price_region": price_region,
        "theme_filter": theme_filter,
        "group_by": group_by,
        "synth_apps": list(synth_apps or []),
        "synth_stacks": list(synth_stacks or []),
    }
    with (
        regions.use_regions(price_region),
        use_tag_policy(tag_policy),
        stack_cost.collect(finops),
        environments.use_environments(environment_map, repo_path),
        nonprod.use_max_size(nonprod_max_size),
        cf_template.use_dashboard_min_resources(dashboards_min_resources),
        account.use_facts(account_facts),
        ai_gate.use(lenses_ai, account_checks=ai_gate.account_checks_flag(rules_org, rules_include)),
    ):
        out = graph.invoke(initial)
    report = out.get("final_report") or "No report produced."
    ctx = out.get("ctx")
    findings = out.get("raw_findings") or []
    warnings = out.get("rule_warnings") or []
    if account_facts is not None:
        warnings = [*warnings, *account_facts.warnings]
    if ctx is None:
        ctx = RepoContext(repo_path=str(repo_path), language="unknown")
    ctx.llm = aggregate_results(out.get("llm_results") or [], allow_partial=True) if use_llm else NO_LLM
    if use_llm:
        ctx.llm_context_limit = context_limit(initial["llm"])
    ctx.hypothesis_llm = aggregate_results([out["hypothesis_result"]] if "hypothesis_result" in out else [])
    return report, ctx, findings, warnings
