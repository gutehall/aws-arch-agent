"""Optional config file and resolved options for the analyzer."""
from __future__ import annotations

import json
import math
import re
from pathlib import Path
from typing import Any, Literal, cast

import yaml

from aws_arch_agent.pricing.providers import SOURCES as PRICING_SOURCES
from aws_arch_agent.rules.estimates import SIZES
from aws_arch_agent.rules.tag_policy import TagPolicy
from aws_arch_agent.rules.themes import THEMES
from aws_arch_agent.rules.themes import parse as parse_themes
from aws_arch_agent.tools.llm import LLMSettings

SeverityThreshold = Literal["high", "medium", "low", "none"]
OutputFormat = Literal["markdown", "json", "sarif", "html", "codequality", "asff"]
LLMMode = Literal["full", "compact"]

_FORMATS = ("markdown", "json", "sarif", "html", "codequality", "asff")
_FORMAT_SUFFIXES = {"markdown": "md", "json": "json", "sarif": "sarif", "html": "html",
                    "codequality": "codequality.json", "asff": "asff.json"}
_SUFFIX_FORMATS = {".md": "markdown", ".markdown": "markdown", ".json": "json", ".sarif": "sarif",
                   ".html": "html", ".htm": "html"}
_FAIL_ON = ("high", "medium", "low", "none")
_LLM_MODES = ("full", "compact")
_SEVERITY = {"high": "High", "medium": "Medium", "low": "Low"}
_TRUE = {"1", "true", "yes", "on"}
_FALSE = {"0", "false", "no", "off"}
_CONFIG_NAMES = (
    ".aws-arch-agent.json",
    "aws-arch-agent.json",
    ".aws-arch-agent.yaml",
    "aws-arch-agent.yaml",
    ".aws-arch-agent.yml",
    "aws-arch-agent.yml",
)


class ConfigError(ValueError):
    """Config file is missing, unreadable, or invalid."""


def _as_bool(value: Any, key: str) -> bool:
    """Parse a config boolean. Quoted YAML "false" stays false."""
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        token = value.strip().lower()
        if token in _TRUE:
            return True
        if token in _FALSE:
            return False
    raise ConfigError(f"{key} must be a boolean, got {value!r}")


def _as_string_list(value: Any, key: str) -> list[str] | None:
    """Require a list of strings. None means the key is unset."""
    if value is None:
        return None
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return list(value)
    raise ConfigError(f"{key} must be a list of strings, got {value!r}")


def _choice(value: Any, allowed: tuple[str, ...], key: str) -> str:
    if isinstance(value, str):
        token = value.strip().lower()
        if token in allowed:
            return token
    allowed_text = ", ".join(allowed)
    raise ConfigError(f"{key} must be one of {allowed_text}, got {value!r}")


def _severity_threshold(value: Any) -> str | None:
    if value is None or value == "":
        return None
    if isinstance(value, str):
        mapped = _SEVERITY.get(value.strip().lower())
        if mapped is not None:
            return mapped
    raise ConfigError(f"severity_threshold must be high, medium, or low, got {value!r}")


def _optional_str(value: Any, key: str) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        return value
    raise ConfigError(f"{key} must be a string, got {value!r}")


# us-east-1, us-gov-west-1, cn-north-1, eusc-de-east-1, us-isob-east-1
_REGION = re.compile(r"[a-z]{2,4}(?:-[a-z]+)+-[0-9]{1,2}")


def price_region(value: Any, key: str = "region") -> str:
    """An AWS region code for prices, such as eu-north-1."""
    if isinstance(value, str) and _REGION.fullmatch(value.strip().lower()):
        return value.strip().lower()
    raise ConfigError(f"{key} must be an AWS region code such as us-east-1, got {value!r}")


def environments_from(value: Any) -> dict[str, str] | None:
    """Config `environments`: {glob or "tag:<value>": prod|staging|dev}, in match order."""
    if value is None:
        return None
    if not isinstance(value, dict):
        raise ConfigError(f"environments must be a mapping of match to prod, staging or dev, got {value!r}")
    out: dict[str, str] = {}
    for key, env in value.items():
        if not isinstance(key, str) or not key.strip():
            raise ConfigError(f"environments keys must be path globs or tag:<value>, got {key!r}")
        if env not in ("prod", "staging", "dev"):
            raise ConfigError(f"environments.{key} must be prod, staging or dev, got {env!r}")
        match = key.strip()
        if not match.startswith("tag:"):
            # Globs match repo-relative paths: ./infra/** and /infra/** mean infra/**.
            while match.startswith("./"):
                match = match[2:]
            match = match.lstrip("/")
        out[match] = env
    return out




_DRIVE = re.compile(r"[A-Za-z]:[\\/]")


def exclude_paths_from(value: Any) -> dict[str, list[str]] | None:
    """Config `rules.exclude_paths`: {repo-relative glob: [rule IDs]} to skip in matching files."""
    if value is None:
        return None
    if not isinstance(value, dict):
        raise ConfigError(
            f"rules.exclude_paths must be a mapping of path glob to a list of rule IDs, got {value!r}"
        )
    out: dict[str, list[str]] = {}
    for key, ids in value.items():
        if not isinstance(key, str) or not key.strip():
            raise ConfigError(f"rules.exclude_paths keys must be non-empty path globs, got {key!r}")
        match = key.strip().replace("\\", "/")
        if match.startswith("/") or _DRIVE.match(match):
            raise ConfigError(f"rules.exclude_paths keys must be repo-relative globs, got {key!r}")
        while match.startswith("./"):
            match = match[2:]
        if not match:
            raise ConfigError(f"rules.exclude_paths keys must be non-empty path globs, got {key!r}")
        if not isinstance(ids, list) or not all(isinstance(i, str) and i.strip() for i in ids):
            raise ConfigError(f"rules.exclude_paths.{key} must be a list of rule IDs, got {ids!r}")
        out.setdefault(match, []).extend(i.strip() for i in ids)
    return out


def nonprod_max_size(value: Any) -> str | None:
    """Config `nonprod.max_instance_size`: the largest size not flagged in dev and staging."""
    if value is None:
        return None
    if not isinstance(value, dict) or set(value) - {"max_instance_size"}:
        raise ConfigError(f"nonprod must be a mapping with max_instance_size, got {value!r}")
    size = value.get("max_instance_size")
    if size is None:
        return None
    if size not in SIZES:
        raise ConfigError(f"nonprod.max_instance_size must be one of {', '.join(SIZES)}, got {size!r}")
    return str(size)


def lenses_ai_setting(value: Any) -> bool | None:
    """Config `lenses.ai`: true forces the four AI lenses on, false forces them off, omitted is auto."""
    if value is None:
        return None
    if not isinstance(value, dict):
        raise ConfigError(f"lenses must be a mapping with ai, got {value!r}")
    unknown = set(value) - {"ai"}
    if unknown:
        raise ConfigError(f"lenses has unknown keys: {', '.join(sorted(unknown))} (use ai)")
    return _as_bool(value["ai"], "lenses.ai") if "ai" in value else None


def dashboards_min_resources(value: Any) -> int | None:
    """Config `dashboards.min_resources`: a stack with more resources and no dashboard is reported."""
    if value is None:
        return None
    if not isinstance(value, dict) or set(value) - {"min_resources"}:
        raise ConfigError(f"dashboards must be a mapping with min_resources, got {value!r}")
    limit = value.get("min_resources")
    if limit is None:
        return None
    if type(limit) is not int or limit <= 0:
        raise ConfigError(f"dashboards.min_resources must be a positive integer, got {limit!r}")
    return limit


def themes_from(value: Any, key: str = "themes") -> list[str] | None:
    """Config `themes` (or --theme): theme names a scan is limited to. None: every theme."""
    if value is None:
        return None
    items = [value] if isinstance(value, str) else value
    if not isinstance(items, list) or not all(isinstance(v, str) for v in items):
        raise ConfigError(f"{key} must be a list of theme names, got {value!r}")
    try:
        names = parse_themes(items)
    except ValueError as exc:
        raise ConfigError(f"{key}: {exc}") from exc
    if not names:
        raise ConfigError(f"{key} names no theme; use one of {', '.join(THEMES)}, or leave it out")
    return names


def tag_policy_from(value: Any) -> TagPolicy | None:
    """Config `tags`: {required: [keys], allowed: {key: [values]}}. None when unset."""
    if value is None:
        return None
    if not isinstance(value, dict):
        raise ConfigError(f"tags must be a mapping, got {value!r}")
    unknown = set(value) - {"required", "allowed"}
    if unknown:
        raise ConfigError(f"tags has unknown keys: {', '.join(sorted(unknown))} (use required, allowed)")
    required = _as_string_list(value.get("required"), "tags.required") or []
    allowed_raw = value.get("allowed")
    if allowed_raw is None:
        allowed_raw = {}
    if not isinstance(allowed_raw, dict):
        raise ConfigError(f"tags.allowed must be a mapping of tag key to values, got {allowed_raw!r}")
    allowed: dict[str, tuple[str, ...]] = {}
    for key, values in allowed_raw.items():
        listed = _as_string_list(values, f"tags.allowed.{key}")
        if not isinstance(key, str) or not listed:
            raise ConfigError(f"tags.allowed.{key} must be a non-empty list of strings")
        allowed[key] = tuple(listed)
    if not required:
        return None  # no required tags: the check is off
    return TagPolicy(required=tuple(dict.fromkeys(required)), allowed=allowed)


def _number(value: Any, key: str, positive: bool = False) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise ConfigError(f"{key} must be a number")
    if value < 0 or (positive and value == 0):
        raise ConfigError(f"{key} must be {'above zero' if positive else 'zero or more'}")
    return float(value)


def pricing_from(value: Any) -> tuple[str | None, float | None]:
    """config pricing: {source: auto|api|bulk|off, cache_ttl_hours: N} -> (source, ttl)."""
    if value is None:
        return None, None
    if not isinstance(value, dict):
        raise ConfigError("pricing must be a mapping with source and/or cache_ttl_hours")
    unknown = sorted(set(map(str, value)) - {"source", "cache_ttl_hours"})
    if unknown:
        raise ConfigError(f"pricing: unknown key(s) {', '.join(unknown)}")
    source = _choice(value["source"], PRICING_SOURCES, "pricing.source") if "source" in value else None
    ttl = _number(value["cache_ttl_hours"], "pricing.cache_ttl_hours") if "cache_ttl_hours" in value else None
    return source, ttl


_BUDGET_KEYS = ("max_monthly_usd", "max_monthly_increase_usd", "max_increase_percent")


def budget_from(value: Any) -> dict[str, float]:
    """config budget: the limits set, by key (max_monthly_usd, max_monthly_increase_usd, max_increase_percent)."""
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ConfigError(f"budget must be a mapping with {', '.join(_BUDGET_KEYS)}")
    unknown = sorted(set(map(str, value)) - set(_BUDGET_KEYS))
    if unknown:
        raise ConfigError(f"budget: unknown key(s) {', '.join(unknown)}; allowed: {', '.join(_BUDGET_KEYS)}")
    return {str(k): _number(v, f"budget.{k}") for k, v in value.items() if v is not None}


_LLM_KEYS = ("think", "num_ctx", "timeout_s", "keep_alive", "concurrency")
# Where prompts go is env-only: a config file in a scanned repo must not send its source to
# a server the repo names.
_LLM_ROUTING_KEYS = (
    "host", "base_url", "provider", "model", "ollama_host", "llm_base_url", "llm_provider",
    "region", "bedrock_model", "bedrock_region",
)


def _positive_int(value: Any, key: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ConfigError(f"{key} must be a whole number above zero, got {value!r}")
    return value


def llm_from(value: Any) -> LLMSettings:
    """config llm: tuning only (think, num_ctx, timeout_s, keep_alive, concurrency).

    Env vars win over these. Routing keys are refused, so an untrusted repo's config cannot
    redirect the prompts that carry its source: OLLAMA_HOST, LLM_BASE_URL, LLM_PROVIDER,
    BEDROCK_MODEL and BEDROCK_REGION are set in the environment only.
    """
    if value is None:
        return LLMSettings()
    if not isinstance(value, dict):
        raise ConfigError(f"llm must be a mapping with {', '.join(_LLM_KEYS)}")
    keys = set(map(str, value))
    routing = sorted(k for k in keys if k.lower() in _LLM_ROUTING_KEYS)
    if routing:
        raise ConfigError(
            f"llm: {', '.join(routing)} cannot be set in a config file; set OLLAMA_HOST, "
            "OLLAMA_MODEL, LLM_BASE_URL, LLM_MODEL, LLM_PROVIDER, BEDROCK_MODEL or BEDROCK_REGION "
            "in the environment"
        )
    unknown = sorted(keys - set(_LLM_KEYS))
    if unknown:
        raise ConfigError(f"llm: unknown key(s) {', '.join(unknown)}; allowed: {', '.join(_LLM_KEYS)}")
    think: bool | None = None
    if "think" in value:
        raw = value["think"]
        if isinstance(raw, str) and raw.strip().lower() == "auto":
            think = None
        elif isinstance(raw, bool):
            think = raw
        else:
            raise ConfigError(f"llm.think must be true, false or auto, got {raw!r}")
    keep_alive = value.get("keep_alive")
    if keep_alive is not None:
        if isinstance(keep_alive, bool) or not isinstance(keep_alive, (str, int)) or not str(keep_alive).strip():
            raise ConfigError(f"llm.keep_alive must be a duration such as 10m, got {keep_alive!r}")
        keep_alive = str(keep_alive).strip()
    timeout = value.get("timeout_s")
    return LLMSettings(
        think=think,
        num_ctx=_positive_int(value["num_ctx"], "llm.num_ctx") if "num_ctx" in value else None,
        timeout_s=_number(timeout, "llm.timeout_s", positive=True) if timeout is not None else None,
        keep_alive=keep_alive,
        concurrency=_positive_int(value["concurrency"], "llm.concurrency") if "concurrency" in value else None,
    )


def cost_increase(value: str) -> tuple[float | None, float | None]:
    """--max-cost-increase: "50" (USD a month) or "10%" -> (usd, percent)."""
    text = value.strip()
    try:
        if text.endswith("%"):
            return None, _number(float(text[:-1]), "--max-cost-increase")
        return _number(float(text.lstrip("$")), "--max-cost-increase"), None
    except ValueError as exc:
        raise ConfigError("--max-cost-increase must be an amount in USD (50) or a percentage (10%)") from exc


def _load_config_file(path: Path) -> dict[str, Any]:
    """Load config from JSON or YAML file."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"Failed to read config {path}: {exc}") from exc
    suffix = path.suffix.lower()
    try:
        if suffix in (".yaml", ".yml"):
            data = yaml.safe_load(text)
        else:
            data = json.loads(text)
    except (json.JSONDecodeError, yaml.YAMLError) as exc:
        raise ConfigError(f"Invalid config {path}: {exc}") from exc
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ConfigError(f"Config {path} must be a mapping")
    return dict(data)


def _find_config(repo_path: Path, config_path: Path | None) -> Path | None:
    """Locate config file: explicit path, otherwise a file in the repo root.

    An explicit path that is missing raises ConfigError. A same-named file in
    the current working directory is not used.
    """
    if config_path is not None:
        path = Path(config_path).expanduser().resolve()
        if not path.is_file():
            raise ConfigError(f"Config file not found: {path}")
        return path
    for name in _CONFIG_NAMES:
        in_repo = repo_path / name
        if in_repo.is_file():
            return in_repo
    return None


def _pick_choice(
    file_cfg: dict[str, Any],
    key: str,
    override: str | None,
    default: str,
    allowed: tuple[str, ...],
) -> str:
    if override is not None:
        return _choice(override, allowed, key)
    if key in file_cfg:
        return _choice(file_cfg[key], allowed, key)
    return default


def _pick_bool(file_cfg: dict[str, Any], key: str, override: bool | None, default: bool) -> bool:
    if override is not None:
        return override
    if key in file_cfg:
        return _as_bool(file_cfg[key], key)
    return default


def load_config(
    repo_path: Path,
    config_path: Path | None = None,
    *,
    format: OutputFormat | None = None,
    fail_on: SeverityThreshold | None = None,
    no_llm: bool | None = None,
    out: str | None = None,
    templates: str | None = None,
    no_synth: bool | None = None,
    rag_path: str | None = None,
    llm_mode: LLMMode | None = None,
    region: str | None = None,
    themes: list[str] | None = None,
    group_by: str | None = None,
    pricing_source: str | None = None,
    price_cache_ttl_hours: float | None = None,
    usage_file: str | None = None,
    max_monthly_cost: float | None = None,
    max_cost_increase: str | None = None,
    synth_apps: list[str] | None = None,
) -> "RunConfig":
    """Load config from file and override with CLI flags that were passed.

    A None argument means the flag was not passed, so the file value applies.
    """
    cfg_path = _find_config(repo_path, config_path)
    file_cfg: dict[str, Any] = {}
    if cfg_path:
        file_cfg = _load_config_file(cfg_path)

    file_rag = file_cfg.get("rag")
    if isinstance(file_rag, dict):
        resolved_rag = _optional_str(file_rag.get("path"), "rag.path")
        rag_use_embeddings = _as_bool(file_rag.get("use_embeddings", False), "rag.use_embeddings")
        rag_embedding_provider = file_rag.get("embedding_provider") or None
        if rag_embedding_provider is not None:
            if not isinstance(rag_embedding_provider, str):
                raise ConfigError(
                    f"rag.embedding_provider must be a string, got {rag_embedding_provider!r}"
                )
            rag_embedding_provider = rag_embedding_provider.strip().lower() or None
            if rag_embedding_provider not in (None, "sentence-transformers"):
                raise ConfigError(
                    "rag.embedding_provider must be sentence-transformers, "
                    f"got {rag_embedding_provider!r}"
                )
        rag_embedding_model = file_rag.get("embedding_model") or None
        if rag_embedding_model is not None and not isinstance(rag_embedding_model, str):
            raise ConfigError(f"rag.embedding_model must be a string, got {rag_embedding_model!r}")
    elif file_rag is None:
        resolved_rag = None
        rag_use_embeddings = False
        rag_embedding_provider = None
        rag_embedding_model = None
    else:
        raise ConfigError(f"rag must be a mapping, got {file_rag!r}")
    if rag_path is not None:
        resolved_rag = rag_path

    file_rules = file_cfg.get("rules", {})
    if file_rules is None:
        file_rules = {}
    if not isinstance(file_rules, dict):
        raise ConfigError(f"rules must be a mapping, got {file_rules!r}")
    rules_include = (
        _as_string_list(file_rules["include"], "rules.include") if "include" in file_rules else None
    )
    rules_exclude = (
        _as_string_list(file_rules["exclude"], "rules.exclude") if "exclude" in file_rules else None
    )
    rules_org = _as_bool(file_rules["org"], "rules.org") if "org" in file_rules else False
    rules_exclude_paths = exclude_paths_from(file_rules.get("exclude_paths"))

    lenses_ai = lenses_ai_setting(file_cfg.get("lenses"))

    if "severity_threshold" in file_cfg:
        severity_threshold = _severity_threshold(file_cfg["severity_threshold"])
    else:
        severity_threshold = None

    named_out = out if out is not None else file_cfg.get("out")
    if named_out is not None and (not isinstance(named_out, str) or not named_out):
        raise ConfigError(f"out must be a string, got {named_out!r}")
    # The format: the flag, else config, else the --out file's suffix, else HTML.
    if format is not None or "format" in file_cfg:
        resolved_format = _pick_choice(file_cfg, "format", format, "html", _FORMATS)
    else:
        resolved_format = (
            "codequality" if named_out.lower().endswith(".codequality.json")
            else "asff" if named_out.lower().endswith(".asff.json")
            else _SUFFIX_FORMATS.get(Path(named_out).suffix.lower(), "html")
        ) if named_out else "html"
    resolved_out = named_out or f"report.{_FORMAT_SUFFIXES[resolved_format]}"

    file_synth = file_cfg.get("synth") or {}
    if not isinstance(file_synth, dict):
        raise ConfigError(f"synth must be a mapping, got {file_synth!r}")
    resolved_apps = synth_apps if synth_apps else (
        _as_string_list(file_synth["apps"], "synth.apps") if "apps" in file_synth else None
    )
    resolved_stacks = _as_string_list(file_synth["stacks"], "synth.stacks") if "stacks" in file_synth else None
    file_pricing = pricing_from(file_cfg.get("pricing"))
    file_budget = budget_from(file_cfg.get("budget"))
    increase = cost_increase(max_cost_increase) if max_cost_increase is not None else (None, None)
    # A usage file named in the config is relative to the repo; one passed by flag, to the
    # working directory.
    if usage_file is not None:
        resolved_usage: str | None = str(Path(usage_file).expanduser().resolve())
    elif file_cfg.get("usage_file") is not None:
        named = Path(str(_optional_str(file_cfg.get("usage_file"), "usage_file"))).expanduser()
        resolved_usage = str(named if named.is_absolute() else (repo_path / named).resolve())
    else:
        resolved_usage = None
    return RunConfig(
        format=cast(OutputFormat, resolved_format),
        fail_on=cast(SeverityThreshold, _pick_choice(file_cfg, "fail_on", fail_on, "none", _FAIL_ON)),
        no_llm=_pick_bool(file_cfg, "no_llm", no_llm, False),
        out=resolved_out,
        rules_include=rules_include,
        rules_exclude=rules_exclude,
        rules_exclude_paths=rules_exclude_paths,
        rules_org=rules_org,
        lenses_ai=lenses_ai,
        severity_threshold=severity_threshold,
        templates=_optional_str(
            templates if templates is not None else file_cfg.get("templates"),
            "templates",
        ),
        no_synth=_pick_bool(file_cfg, "no_synth", no_synth, False),
        rag_path=resolved_rag,
        rag_use_embeddings=rag_use_embeddings,
        rag_embedding_provider=rag_embedding_provider,
        rag_embedding_model=rag_embedding_model,
        llm_mode=_pick_choice(file_cfg, "llm_mode", llm_mode, "full", _LLM_MODES),
        region=(
            price_region(region, "--region") if region is not None
            else price_region(file_cfg["region"]) if "region" in file_cfg
            else None  # detected per stack (rules/regions.py)
        ),
        tag_policy=tag_policy_from(file_cfg.get("tags")),
        environments=environments_from(file_cfg.get("environments")),
        nonprod_max_size=nonprod_max_size(file_cfg.get("nonprod")),
        dashboards_min_resources=dashboards_min_resources(file_cfg.get("dashboards")),
        themes=themes_from(themes, "--theme") if themes is not None else themes_from(file_cfg.get("themes")),
        group_by=_pick_choice(file_cfg, "group_by", group_by, "severity", ("severity", "theme")),
        pricing_source=(
            _choice(pricing_source, PRICING_SOURCES, "--pricing-source") if pricing_source is not None
            else file_pricing[0] or "auto"
        ),
        price_cache_ttl_hours=(
            _number(price_cache_ttl_hours, "--price-cache-ttl") if price_cache_ttl_hours is not None
            else file_pricing[1] if file_pricing[1] is not None else 24.0
        ),
        usage_file=resolved_usage,
        budget_max_monthly_usd=(
            _number(max_monthly_cost, "--max-monthly-cost") if max_monthly_cost is not None
            else file_budget.get("max_monthly_usd")
        ),
        budget_max_increase_usd=increase[0] if max_cost_increase is not None else file_budget.get("max_monthly_increase_usd"),
        budget_max_increase_percent=(
            increase[1] if max_cost_increase is not None else file_budget.get("max_increase_percent")
        ),
        synth_apps=resolved_apps or None,
        synth_stacks=resolved_stacks or None,
        llm=llm_from(file_cfg.get("llm")),
    )


class RunConfig:
    """Resolved run options (file + CLI)."""

    __slots__ = (
        "format",
        "fail_on",
        "no_llm",
        "out",
        "rules_include",
        "rules_exclude",
        "rules_exclude_paths",
        "rules_org",
        "lenses_ai",
        "severity_threshold",
        "templates",
        "no_synth",
        "rag_path",
        "rag_use_embeddings",
        "rag_embedding_provider",
        "rag_embedding_model",
        "llm_mode",
        "region",
        "tag_policy",
        "environments",
        "nonprod_max_size",
        "dashboards_min_resources",
        "themes",
        "group_by",
        "pricing_source",
        "price_cache_ttl_hours",
        "usage_file",
        "budget_max_monthly_usd",
        "budget_max_increase_usd",
        "budget_max_increase_percent",
        "synth_apps",
        "synth_stacks",
        "llm",
    )

    def __init__(
        self,
        *,
        format: OutputFormat = "html",
        fail_on: SeverityThreshold = "none",
        no_llm: bool = False,
        out: str = "report.html",
        rules_include: list[str] | None = None,
        rules_exclude: list[str] | None = None,
        rules_exclude_paths: dict[str, list[str]] | None = None,
        rules_org: bool = False,
        lenses_ai: bool | None = None,
        severity_threshold: str | None = None,
        templates: str | None = None,
        no_synth: bool = False,
        rag_path: str | None = None,
        rag_use_embeddings: bool = False,
        rag_embedding_provider: str | None = None,
        rag_embedding_model: str | None = None,
        llm_mode: str = "full",
        region: str | None = None,
        tag_policy: TagPolicy | None = None,
        environments: dict[str, str] | None = None,
        nonprod_max_size: str | None = None,
        dashboards_min_resources: int | None = None,
        themes: list[str] | None = None,
        group_by: str = "severity",
        pricing_source: str = "auto",
        price_cache_ttl_hours: float = 24.0,
        usage_file: str | None = None,
        budget_max_monthly_usd: float | None = None,
        budget_max_increase_usd: float | None = None,
        budget_max_increase_percent: float | None = None,
        synth_apps: list[str] | None = None,
        synth_stacks: list[str] | None = None,
        llm: LLMSettings | None = None,
    ):
        self.format = format
        self.fail_on = fail_on
        self.no_llm = no_llm
        self.out = out
        self.rules_include = rules_include
        self.rules_exclude = rules_exclude
        self.rules_exclude_paths = rules_exclude_paths  # config rules.exclude_paths: glob -> rule IDs
        self.rules_org = rules_org
        self.lenses_ai = lenses_ai  # config lenses.ai: true/false forces the AI lenses; None is auto
        self.severity_threshold = severity_threshold
        self.templates = templates
        self.no_synth = no_synth
        self.rag_path = rag_path
        self.rag_use_embeddings = rag_use_embeddings
        self.rag_embedding_provider = rag_embedding_provider
        self.rag_embedding_model = rag_embedding_model
        self.llm_mode = llm_mode
        self.region = region  # price region set by hand; None: detected per stack
        self.tag_policy = tag_policy  # config tags.required; None turns the check off
        self.environments = environments  # config environments: match -> prod|staging|dev
        self.nonprod_max_size = nonprod_max_size  # config nonprod.max_instance_size
        self.dashboards_min_resources = dashboards_min_resources  # config dashboards.min_resources
        self.themes = themes  # config themes / --theme: limit the scan to these themes
        self.group_by = group_by  # config group_by / --group-by: severity or theme
        self.pricing_source = pricing_source  # config pricing.source / --pricing-source
        self.price_cache_ttl_hours = price_cache_ttl_hours  # config pricing.cache_ttl_hours / --price-cache-ttl
        self.usage_file = usage_file  # config usage_file / --usage-file; None: .aws-arch-agent-usage.yaml if present
        self.budget_max_monthly_usd = budget_max_monthly_usd  # config budget.max_monthly_usd / --max-monthly-cost
        self.budget_max_increase_usd = budget_max_increase_usd  # budget.max_monthly_increase_usd
        self.budget_max_increase_percent = budget_max_increase_percent  # budget.max_increase_percent
        self.synth_apps = synth_apps  # config synth.apps / --synth-app: CDK app dirs; None: the repo root
        self.synth_stacks = synth_stacks  # config synth.stacks: stack ids passed to cdk synth
        self.llm = llm or LLMSettings()  # config llm: tuning only; env vars win
