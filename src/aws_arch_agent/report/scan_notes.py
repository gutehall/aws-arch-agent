"""Lines that say what a scan could not cover, for the console and every report format."""
from __future__ import annotations

import shutil
from typing import Any

from aws_arch_agent.rules.terraform_model import coverage_messages
from aws_arch_agent.tools.files import truncation_message


def sam_message(notes: dict[str, Any]) -> str | None:
    """How AWS SAM templates were read, or None when the scan found none."""
    sam = notes.get("sam_templates")
    if not sam:
        return None
    cli = ("SAM CLI found: `sam build` output is a template too."
           if shutil.which("sam") else "SAM CLI not found; it is not needed for the scan.")
    return (
        f"AWS SAM: {len(sam)} template(s) with the {notes.get('sam_transform', 'SAM')} transform, "
        "scanned as CloudFormation. AWS::Serverless::* resources are not expanded, so the template "
        f"checks read only their plain AWS:: resources. {cli}"
    )


def scan_notes(notes: dict[str, Any]) -> list[str]:
    """Every coverage note for this scan, most important first. Empty when it covered all."""
    lines = [notes["static_only"]] if notes.get("static_only") else []
    truncated = truncation_message(notes)
    if truncated:
        lines.append(truncated)
    lines.extend(coverage_messages(notes))
    sam = sam_message(notes)
    if sam:
        lines.append(sam)
    return lines
