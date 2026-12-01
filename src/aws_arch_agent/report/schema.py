"""JSON Schema for aws-arch-agent report output."""
from __future__ import annotations

import json

_USD = {"type": "number"}
_NULLABLE_USD = {"type": ["number", "null"]}
_DATE = {"type": ["string", "null"], "description": "YYYY-MM-DD publication date of the AWS prices used."}
_DIFF_ITEM = {
    "type": "object",
    "properties": {"stack": {"type": "string"}, "name": {"type": "string"}, "type": {"type": "string"},
                   "monthly_usd": _USD},
}
_PRICE_REGION = {
    "type": "object",
    "properties": {
        "region": {"type": "string"},
        "source": {"type": "string", "description": "How the region was chosen (--region / config, CDK stack env, ...)."},
        "snapshot_date": _DATE,
        "pricing_source": {"type": ["string", "null"],
                           "description": "Where the prices came from: AWS Price List Query API or bulk API."},
        "fetched_at": {"type": ["string", "null"], "description": "Newest fetch time (UTC) of the prices used."},
        "stale": {"type": "boolean", "description": "Some prices came from an expired cache (offline)."},
    },
}
_PRICES_NOTE = {
    "type": "object",
    "description": "The regions cost estimates priced in, and where their live prices came from.",
    "properties": {
        "region": {"type": "string"},
        "snapshot_date": _DATE,
        "regions": {"type": "array", "items": _PRICE_REGION},
        "warnings": {"type": "array", "items": {"type": "string"},
                     "description": "What pricing could not do (offline, expired cache)."},
    },
}
_COST_NOTE = {
    "type": "object",
    "description": "Estimated monthly cost per template or Terraform root module.",
    "properties": {
        "region": {"type": "string"},
        "snapshot_date": _DATE,
        "basis": {"type": "string"},
        "stacks": {"type": "array", "items": {"type": "object", "properties": {
            "name": {"type": "string"}, "region": {"type": "string"}, "snapshot_date": _DATE,
            "resources_priced": {"type": "integer", "minimum": 0}, "monthly_usd": _USD,
            "fixed_monthly_usd": _USD, "usage_monthly_usd": _USD, "illustrated_monthly_usd": _USD,
        }}},
        "total_monthly_usd": {**_USD, "description": "fixed_monthly_usd + usage_monthly_usd."},
        "fixed_monthly_usd": {**_USD, "description": "Cost the IaC states: instance hours, sizes, counts."},
        "usage_monthly_usd": {**_USD, "description": "Cost of the usage a usage profile states (usage assumed)."},
        "usage_file": {"type": "string", "description": "The usage profile read, when one was."},
        "illustrated_monthly_usd": {**_USD, "description": (
            "Without a usage file: the cost of an assumed low-traffic usage. An illustration, not a bill; "
            "not in total_monthly_usd, budgets or --compare-cost.")},
        "headline_monthly_usd": {**_USD, "description": "total_monthly_usd + illustrated_monthly_usd."},
        "prices_unavailable": {"type": "string", "description": "Why no AWS price was used, when one was needed."},
        "not_modelled": {"type": "string", "description": "Costs no model covers yet."},
        "top_resources": {"type": "array", "items": {"type": "object", "properties": {
            "name": {"type": "string"}, "type": {"type": "string"}, "stack": {"type": "string"},
            "file": {"type": "string"}, "line": {"type": ["integer", "null"]}, "monthly_usd": _USD,
            "basis": {"type": "string"}, "usage_assumed": {"type": "boolean"}, "illustrated": {"type": "boolean"},
        }}},
        "resources": {"type": "array", "description": "Every priced resource; --compare-cost reads these.",
                      "items": {"type": "object", "properties": {
                          "stack": {"type": "string"}, "name": {"type": "string"}, "type": {"type": "string"},
                          "monthly_usd": _USD, "usage_assumed": {"type": "boolean"}}}},
        "savings_monthly_usd": _USD,
        "savings_findings": {"type": "integer", "minimum": 0},
        "not_priced": {"type": "object", "additionalProperties": {"type": "integer"}},
        "diff": {
            "type": "object",
            "description": "The change against --compare-cost (a baseline cost_snapshot or an earlier report).",
            "properties": {
                "source": {"type": "string"},
                "previous_monthly_usd": _USD, "current_monthly_usd": _USD, "delta_monthly_usd": _USD,
                "delta_percent": {"type": ["number", "null"], "description": "None when the earlier cost was zero."},
                "added": {"type": "array", "items": _DIFF_ITEM},
                "removed": {"type": "array", "items": _DIFF_ITEM},
                "changed": {"type": "array", "items": {"type": "object", "properties": {
                    "stack": {"type": "string"}, "name": {"type": "string"}, "type": {"type": "string"},
                    "previous_monthly_usd": _USD, "current_monthly_usd": _USD, "delta_monthly_usd": _USD,
                }}},
            },
        },
        "budget": {
            "type": "object",
            "description": "The CI budget check; passed false makes the run exit 1.",
            "properties": {
                "max_monthly_usd": _NULLABLE_USD, "max_increase_usd": _NULLABLE_USD,
                "max_increase_percent": {"type": ["number", "null"]},
                "passed": {"type": "boolean"},
                "breaches": {"type": "array", "items": {"type": "string"}},
                "not_checked": {"type": "array", "items": {"type": "string"}},
            },
        },
    },
}

REPORT_SCHEMA: dict = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "title": "AWS Arch Agent Report",
    "type": "object",
    "required": ["context", "findings"],
    "properties": {
        "context": {
            "type": "object",
            "required": ["repo_path", "language"],
            "properties": {
                "repo_path": {"type": "string"},
                "language": {"type": "string", "enum": ["typescript", "python", "java", "go", "csharp", "unknown"]},
                "source": {
                    "type": "string",
                    "enum": ["cdk", "cloudformation", "terraform", "mixed"],
                },
                "files_scanned": {"type": "integer", "minimum": 0},
                "key_files": {"type": "array", "items": {"type": "string"}},
                "notes": {
                    "type": "object",
                    "properties": {
                        "prices": _PRICES_NOTE,
                        "cost": _COST_NOTE,
                        "cost_hint": {"type": "string",
                                      "description": "Why nothing was priced (CDK source in V1)."},
                    },
                },
            },
        },
        "findings": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["id", "title", "severity", "category", "recommendation"],
                "properties": {
                    "id": {"type": "string"},
                    "title": {"type": "string"},
                    "severity": {"type": "string", "enum": ["High", "Medium", "Low"]},
                    "category": {"type": "string"},
                    "file": {"type": ["string", "null"]},
                    "line": {"type": ["integer", "null"]},
                    "evidence": {"type": ["string", "null"]},
                    "recommendation": {"type": "string"},
                    "suggested_code": {"type": ["string", "null"]},
                    "monthly_cost_usd": {
                        "type": ["number", "null"],
                        "minimum": 0,
                        "description": "Estimated on-demand cost per month in USD (730 hours). "
                        "Null when the finding has too little to price.",
                    },
                    "monthly_savings_usd": {
                        "type": ["number", "null"],
                        "minimum": 0,
                        "description": "Estimated saving per month in USD if the recommendation "
                        "is applied. A separate number: never subtracted from monthly_cost_usd.",
                    },
                    "environment": {
                        "type": ["string", "null"],
                        "enum": ["prod", "staging", "dev", "unknown", None],
                        "description": "The environment of the stack the finding came from. "
                        "unknown is judged as prod. Null for findings not tied to a template.",
                    },
                    "effort": {
                        "type": "string",
                        "enum": ["low", "medium", "high"],
                        "description": "How much work the fix is: low = one property changed "
                        "in place; high = the resource is replaced or redesigned.",
                    },
                    "estimate_basis": {
                        "type": ["string", "null"],
                        "description": "How the estimate was worked out: quantities, unit "
                        "prices, region, price list date, and what it excludes.",
                    },
                    "question": {
                        "type": ["string", "null"],
                        "description": "The Well-Architected question the rule answers, such "
                        "as SEC 8. Null for an id no rule defines.",
                    },
                    "best_practices": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "The Well-Architected best practices the rule checks, "
                        "such as SEC08-BP02.",
                    },
                    "verdict": {
                        "type": "object",
                        "description": "The model's opinion of this finding. It labels the "
                        "finding and changes nothing else: not the severity, the exit code, "
                        "the baseline, or SARIF. Absent unless llm.status is ok.",
                        "required": ["verdict", "why"],
                        "properties": {
                            "verdict": {
                                "type": "string",
                                "enum": ["confirm", "false_positive", "unsure"],
                            },
                            "why": {"type": "string"},
                        },
                    },
                    "suppression": {
                        "type": ["object", "null"],
                        "description": "Set when an active inline comment directive "
                        "(aws-arch-agent: ignore) or the resource's Metadata aws-arch-agent.ignore "
                        "suppresses the finding. A suppressed finding stays in the report and does "
                        "not count for --fail-on. Null when not suppressed; an expired suppression "
                        "is null and the scan warns.",
                        "required": ["kind"],
                        "properties": {
                            "kind": {"type": "string", "enum": ["inline", "metadata"]},
                            "reason": {"type": ["string", "null"]},
                            "expires": {
                                "type": ["string", "null"],
                                "description": "ISO date (YYYY-MM-DD); active through this day.",
                            },
                        },
                    },
                },
            },
        },
        "summary": {
            "type": "object",
            "description": "Opening summary built from the findings: top fixes (one rule "
            "each, ranked by severity, then saving, then resources covered), one row per "
            "pillar, and quick wins. Pillar counts and savings add up to the findings.",
            "properties": {
                "findings": {"type": "integer", "minimum": 0},
                "by_severity": {"type": "object"},
                "monthly_savings_usd": {"type": "number", "minimum": 0},
                "top_fixes": {"type": "array", "items": {"type": "object"}},
                "pillars": {"type": "array", "items": {"type": "object"}},
                "quick_wins": {"type": "array", "items": {"type": "object"}},
            },
        },
        "answers": {
            "type": "array",
            "description": "One answer per Well-Architected question, in framework order, "
            "computed from the findings. met means every best practice of the question has a "
            "rule and no finding falls under it. Nobody is asked, and the LLM does not change it.",
            "items": {
                "type": "object",
                "required": ["question", "pillar", "title", "status", "findings", "not_checked"],
                "properties": {
                    "question": {"type": "string"},
                    "pillar": {"type": "string"},
                    "title": {"type": "string"},
                    "status": {"type": "string", "enum": ["met", "not met"]},
                    "findings": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "The rule id of each finding under the question.",
                    },
                    "not_checked": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Best practices of the question that this scan did not "
                        "check: no rule checks them, or their rules did not run.",
                    },
                    "needs_org": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "The part of not_checked whose rules are all "
                        "account-level and off unless rules.org is true.",
                    },
                },
            },
        },
        "lens_answers": {
            "type": "array",
            "description": "One answer per question of the four AI Well-Architected lenses "
            "(machine-learning, generative-ai, responsible-ai, agentic-ai), computed the same "
            "way as answers. Empty unless the scan is of an AI workload: a Bedrock, SageMaker, "
            "or AgentCore resource, or lenses.ai: true in the config. answers stays the 57 "
            "core questions.",
            "items": {
                "type": "object",
                "required": [
                    "lens", "question", "pillar", "title", "status", "findings", "not_checked"
                ],
                "properties": {
                    "lens": {
                        "type": "string",
                        "enum": ["machine-learning", "generative-ai", "responsible-ai",
                                 "agentic-ai"],
                    },
                    "question": {"type": "string"},
                    "pillar": {
                        "type": "string",
                        "description": "The pillar, or for the responsible-ai lens the focus "
                        "area name.",
                    },
                    "title": {"type": "string"},
                    "status": {"type": "string", "enum": ["met", "not met"]},
                    "findings": {"type": "array", "items": {"type": "string"}},
                    "not_checked": {"type": "array", "items": {"type": "string"}},
                    "needs_org": {"type": "array", "items": {"type": "string"}},
                },
            },
        },
        "llm": {
            "type": "object",
            "description": "What the verdict calls did. A connection failure is fallback, and "
            "no finding then has a verdict.",
            "properties": {
                "status": {"type": "string", "enum": ["ok", "fallback", "skipped", "invalid", "partial"]},
                "provider": {"type": ["string", "null"]},
                "model": {"type": ["string", "null"]},
                "reason": {"type": ["string", "null"]},
            },
        },
        "hypotheses_llm": {
            "type": "object",
            "description": "What the hypothesis call did, apart from llm. Absent when no call "
            "was made.",
            "properties": {
                "status": {"type": "string", "enum": ["ok", "fallback", "skipped", "invalid", "partial"]},
                "provider": {"type": ["string", "null"]},
                "model": {"type": ["string", "null"]},
                "reason": {"type": ["string", "null"]},
            },
        },
        "hypotheses": {
            "type": "array",
            "description": "Catalog rules the model named in files with no finding. Each cites "
            "a catalog rule id and is unverified: no check confirmed it. They are not findings "
            "and do not affect the exit code, the baseline, or SARIF. Absent when there are none.",
            "items": {
                "type": "object",
                "required": ["rule_id", "title", "file", "line", "why", "unverified"],
                "properties": {
                    "rule_id": {"type": "string"},
                    "title": {"type": "string"},
                    "file": {"type": "string"},
                    "line": {"type": "integer", "minimum": 1},
                    "why": {"type": "string"},
                    "unverified": {"const": True},
                },
            },
        },
        "warnings": {
            "type": "array",
            "items": {"type": "string"},
        },
        "delta": {
            "description": "With --enforce-baseline or --changed-since: the findings this change adds.",
            "type": "object",
            "required": ["scope", "findings"],
            "properties": {
                "scope": {"type": "string"},
                "findings": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["id", "title", "severity", "file", "line", "evidence"],
                        "properties": {
                            "id": {"type": "string"},
                            "title": {"type": "string"},
                            "severity": {"enum": ["High", "Medium", "Low"]},
                            "file": {"type": ["string", "null"]},
                            "line": {"type": ["integer", "null"]},
                            "evidence": {"type": ["string", "null"]},
                        },
                    },
                },
            },
        },
    },
}


def schema_json() -> str:
    return json.dumps(REPORT_SCHEMA, indent=2)
