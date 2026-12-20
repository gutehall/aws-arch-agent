"""Baseline / suppression support for gradual CI adoption."""
from __future__ import annotations

import hashlib
import json
import os
import stat
import tempfile
from pathlib import Path
from typing import Any, NamedTuple

from aws_arch_agent.models import Finding
from aws_arch_agent.tools.files import FileTooLargeError, read_text_capped
from aws_arch_agent.tools.paths import normalize_rel_path, to_repo_relative

DEFAULT_BASELINE_NAME = ".aws-arch-agent-baseline.json"
BASELINE_MAX_CHARS = 50_000_000  # tens of thousands of accepted findings fit well under this


class Fingerprint(NamedTuple):
    """Identity of an accepted finding.

    ``evidence_hash`` distinguishes two findings in one file. ``match_file`` is
    set only when loading an older entry that stored a line and no evidence, so
    that entry still matches after the line moves.
    """

    rule_id: str
    file: str | None
    evidence_hash: str | None
    logical_id: str | None = None
    match_file: bool = False


class BaselineError(ValueError):
    """Baseline file is unreadable or invalid."""


def _evidence_hash(evidence: str | None) -> str | None:
    if not evidence:
        return None
    return hashlib.sha256(evidence.encode()).hexdigest()[:16]


def finding_fingerprint(f: Finding) -> Fingerprint:
    """Stable key for baseline matching. The line number is not part of the key."""
    evidence = f.evidence if isinstance(f.evidence, str) and f.evidence else None
    return Fingerprint(
        f.id,
        normalize_rel_path(f.file),
        _evidence_hash(evidence),
        evidence,
    )


def _coerce_line(value: Any) -> int | None:
    """Accept int, numeric string, or null. "15" matches 15."""
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        raise BaselineError(f"baseline line must be an integer or null, got {value!r}")
    if isinstance(value, int):
        return value
    text = value.strip()
    try:
        return int(text)
    except ValueError as exc:
        raise BaselineError(f"baseline line must be an integer or null, got {value!r}") from exc


def _sort_key(fp: Fingerprint) -> tuple[str, str, str, str, bool]:
    return (
        fp.rule_id,
        fp.file or "",
        fp.evidence_hash or "",
        fp.logical_id or "",
        fp.match_file,
    )


def _logical_id(value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value:
        raise BaselineError(f"baseline logical_id must be a string, got {value!r}")
    return value


def _stored_hash(value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value:
        raise BaselineError(f"baseline evidence_hash must be a string, got {value!r}")
    return value


def _fingerprint_from_parts(
    rule_id: str,
    file_path: str | None,
    line: int | None,
    logical_id: str | None,
    evidence_hash: str | None,
    *,
    has_evidence_hash: bool,
) -> Fingerprint:
    if has_evidence_hash:
        return Fingerprint(rule_id, file_path, evidence_hash, logical_id)
    if logical_id is not None:
        return Fingerprint(rule_id, file_path, _evidence_hash(logical_id), logical_id)
    # Older static entries stored a line and no evidence. Match the file, not the line.
    if line is not None:
        return Fingerprint(rule_id, file_path, None, None, True)
    return Fingerprint(rule_id, file_path, None)


def _stored_file(file_path: str, repo_path: Path | None) -> str | None:
    """A stored path as findings carry it. An older absolute path inside repo_path becomes
    repo-relative; any other absolute path stays as is, so it matches only that exact path."""
    if repo_path is not None and Path(file_path).is_absolute():
        file_path = to_repo_relative(file_path, repo_path)
    return normalize_rel_path(file_path)


def _entry_fingerprint(item: Any, repo_path: Path | None = None) -> Fingerprint:
    logical_value: Any = None
    evidence_value: Any = None
    has_evidence_hash = False
    if isinstance(item, dict):
        rule_id = item.get("id", "")
        file_path = item.get("file")
        line_value = item.get("line") if "line" in item else None
        if "logical_id" in item:
            logical_value = item.get("logical_id")
        if "evidence_hash" in item:
            has_evidence_hash = True
            evidence_value = item.get("evidence_hash")
    elif isinstance(item, list) and item:
        rule_id = item[0]
        file_path = item[1] if len(item) > 1 else None
        line_value = item[2] if len(item) > 2 else None
        if len(item) > 3:
            logical_value = item[3]
    else:
        raise BaselineError(f"baseline accepted entry is invalid: {item!r}")
    if not isinstance(rule_id, str):
        raise BaselineError(f"baseline id must be a string, got {rule_id!r}")
    if file_path is not None:
        if not isinstance(file_path, str):
            raise BaselineError(f"baseline file must be a string or null, got {file_path!r}")
        file_path = _stored_file(file_path, repo_path)
    return _fingerprint_from_parts(
        rule_id,
        file_path,
        _coerce_line(line_value),
        _logical_id(logical_value),
        _stored_hash(evidence_value) if has_evidence_hash else None,
        has_evidence_hash=has_evidence_hash,
    )


def load_baseline(path: Path, repo_path: Path | None = None) -> set[Fingerprint]:
    """Load accepted finding fingerprints from a baseline JSON file.

    A missing file is an empty set. A corrupt file raises BaselineError.
    Older files that stored a line number still load. The line is not used as a key.
    An older absolute path under repo_path is read as the repo-relative path.
    """
    if not path.exists():
        return set()
    try:
        text = read_text_capped(path, BASELINE_MAX_CHARS)
    except FileTooLargeError as exc:
        raise BaselineError(f"Refused baseline {path}: {exc}") from exc
    except (OSError, UnicodeError) as exc:
        raise BaselineError(f"Failed to read baseline {path}: {exc}") from exc
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise BaselineError(f"Corrupt baseline {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise BaselineError(f"Corrupt baseline {path}: expected a JSON object")
    entries = data.get("accepted", [])
    if not isinstance(entries, list):
        raise BaselineError(f"Corrupt baseline {path}: accepted must be a list")
    return {_entry_fingerprint(item, repo_path) for item in entries}


def load_cost_snapshot(path: Path) -> dict[str, Any] | None:
    """The baseline's cost_snapshot, or None (no file, an older baseline, or no priced scan)."""
    try:
        data = json.loads(read_text_capped(path, BASELINE_MAX_CHARS))
    except (OSError, ValueError):  # FileTooLargeError, UnicodeError, JSONDecodeError
        return None
    snapshot = data.get("cost_snapshot") if isinstance(data, dict) else None
    return dict(snapshot) if isinstance(snapshot, dict) else None


def save_baseline(path: Path, fingerprints: set[Fingerprint], cost_snapshot: dict[str, Any] | None = None) -> None:
    """Write baseline file atomically. A failed write leaves the previous file intact.

    cost_snapshot (cost_diff.snapshot) is stored for --compare-cost; None keeps the file's
    existing snapshot, if any."""
    if cost_snapshot is None:
        cost_snapshot = load_cost_snapshot(path)
    accepted = []
    for fp in sorted(fingerprints, key=_sort_key):
        entry: dict[str, Any] = {
            "id": fp.rule_id,
            "file": fp.file,
            "evidence_hash": fp.evidence_hash,
        }
        if fp.logical_id is not None:
            entry["logical_id"] = fp.logical_id
        accepted.append(entry)
    body: dict[str, Any] = {"accepted": accepted}
    if cost_snapshot is not None:
        body["cost_snapshot"] = cost_snapshot
    payload = json.dumps(body, indent=2)
    directory = path.parent
    directory.mkdir(parents=True, exist_ok=True)
    mode = _file_mode(path)
    fd, tmp_name = tempfile.mkstemp(dir=directory, prefix=f".{path.name}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        # mkstemp makes the file 0600; the baseline is committed and read by other users and CI.
        os.chmod(tmp_path, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def _file_mode(path: Path) -> int:
    """The permission bits for a rewrite of path: its own, else what a new file gets."""
    try:
        return stat.S_IMODE(path.stat().st_mode)
    except OSError:
        umask = os.umask(0)
        os.umask(umask)
        return 0o666 & ~umask


def is_baselined(finding: Finding, baseline: set[Fingerprint]) -> bool:
    """True when this finding was accepted.

    An entry that only stored a line matches the same id and file at any line. An entry
    with no evidence does not match a finding that has evidence, so one accepted bucket
    cannot hide every other bucket in the template. Each check is a set lookup, so a large
    baseline costs no more per finding than a small one.
    """
    fp = finding_fingerprint(finding)
    if fp in baseline:
        return True
    if Fingerprint(fp.rule_id, fp.file, None, None, True) in baseline:  # a line-only entry
        return True
    # The same evidence hash stored without its logical_id.
    return fp.evidence_hash is not None and fp._replace(logical_id=None) in baseline


def filter_new_findings(
    findings: list[Finding],
    baseline: set[Fingerprint],
) -> list[Finding]:
    """Return findings not present in the baseline."""
    return [f for f in findings if not is_baselined(f, baseline)]


def merge_into_baseline(
    existing: set[Fingerprint],
    findings: list[Finding],
) -> set[Fingerprint]:
    """Add all current findings to the baseline set.

    A legacy entry (``match_file``) is replaced by the fingerprints of the current findings it
    matched, so the rewritten file accepts those findings and no others. So is an older absolute
    path outside the scanned repo (one inside it was made repo-relative on load): it is kept only
    when a current finding still has that path."""
    updated = {fp for fp in existing if not fp.match_file and not (fp.file or "").startswith("/")}
    for f in findings:
        updated.add(finding_fingerprint(f))
    return updated


def legacy_entries(baseline: set[Fingerprint]) -> int:
    """How many entries are the older line-only form, which accepts every finding of its rule
    in its file."""
    return sum(1 for fp in baseline if fp.match_file)


def legacy_warning(count: int) -> str | None:
    """The load-time warning for line-only baseline entries, or None when there are none."""
    if not count:
        return None
    return (
        f"Baseline: {count} entr{'y' if count == 1 else 'ies'} stored a line and no evidence, so "
        "each accepts every finding of its rule in its file, new ones too. Run --update-baseline "
        "to rewrite them with evidence hashes (only the findings they accept now are kept)."
    )
