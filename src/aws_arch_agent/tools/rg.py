"""Ripgrep wrapper for pattern search in the repo."""
from __future__ import annotations
import contextvars
import re
import subprocess
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import List, Tuple

from aws_arch_agent.rules.base import DEFAULT_EXCLUDE_GLOBS
from aws_arch_agent.tools.paths import normalize_rel_path

RG_TIMEOUT_S = 30
FALLBACK_MAX_CHARS = 2_000_000  # the Python fallback skips source files larger than this
Hit = tuple[str, int, str]
_scan_files: contextvars.ContextVar[frozenset[str] | None] = contextvars.ContextVar(
    "aws_arch_agent_scan_files",
    default=None,
)


class RipgrepTimeout(RuntimeError):
    """Ripgrep did not finish. Callers record this as a rule warning."""


def _glob_match(path: str, pattern: str) -> bool:
    """Match a repo-relative path. `**` may cross directories. `*` does not."""
    path = path.strip("/")
    pattern = pattern.strip("/")
    regex: list[str] = []
    i = 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            regex.append("(?:.*/)?")
            i += 3
        elif pattern.startswith("**", i):
            regex.append(".*")
            i += 2
        elif pattern[i] == "*":
            regex.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            regex.append("[^/]")
            i += 1
        else:
            regex.append(re.escape(pattern[i]))
            i += 1
    return re.fullmatch("".join(regex), path) is not None


def _path_excluded(rel: str, exclude_globs: tuple[str, ...] | list[str]) -> bool:
    """Return True if rel path matches any exclude glob."""
    path = normalize_rel_path(rel) or rel
    return any(_glob_match(path, pattern) for pattern in exclude_globs)


@contextmanager
def limit_to_files(repo_path: Path, files: list[Path]) -> Iterator[None]:
    """Search only these files until the block exits. Rules call ``rg`` unchanged."""
    root = repo_path.resolve()
    allowed: set[str] = set()
    for path in files:
        try:
            rel = path.resolve().relative_to(root).as_posix()
        except ValueError:
            continue
        norm = normalize_rel_path(rel)
        if norm:
            allowed.add(norm)
    token = _scan_files.set(frozenset(allowed))
    try:
        yield
    finally:
        _scan_files.reset(token)


# code_glob() values the fallback filters by their own suffix (TypeScript also takes .tsx).
_SUFFIX_GLOBS = {"**/*.py": ".py", "**/*.java": ".java", "**/*.go": ".go", "**/*.cs": ".cs"}


def _fallback_search(
    repo_path: Path,
    pattern: str,
    glob: str | None,
    max_hits: int,
    exclude_globs: tuple[str, ...] | list[str],
    allowed: frozenset[str] | None = None,
) -> List[Tuple[str, int, str]]:
    """Pure-Python fallback when ripgrep is missing or returns no match (e.g. regex dialect)."""
    try:
        regex = re.compile(pattern)
    except re.error:
        return []

    # Import iter_files to respect exclusions
    from aws_arch_agent.tools.files import FileTooLargeError, iter_files, read_text_capped

    hits: List[Tuple[str, int, str]] = []

    # Get files respecting exclusions (node_modules, .git, etc.)
    if allowed is not None:
        all_files = [repo_path / rel for rel in sorted(allowed)]
    else:
        # Same walk and cap as a scan, so a run without ripgrep sees the same files.
        all_files = iter_files(repo_path)

    # Filter by extension based on glob
    if glob == "**/*.ts":
        files = [f for f in all_files if f.suffix in {".ts", ".tsx"}]
    elif glob in _SUFFIX_GLOBS:
        files = [f for f in all_files if f.suffix == _SUFFIX_GLOBS[glob]]
    else:
        files = [f for f in all_files if f.suffix in {".ts", ".tsx", ".py"}]

    for fp in sorted(files):
        try:
            text = read_text_capped(fp, FALLBACK_MAX_CHARS, errors="replace")
        except (OSError, FileTooLargeError):
            continue  # unreadable, or too large to search in memory
        try:
            rel = fp.relative_to(repo_path)
        except ValueError:
            continue
        rel_str = normalize_rel_path(str(rel).replace("\\", "/")) or ""
        if _path_excluded(rel_str, exclude_globs):
            continue
        for i, line in enumerate(text.splitlines(), start=1):
            if regex.search(line):
                hits.append((rel_str, i, line.strip()))
                if len(hits) >= max_hits:
                    return _stable_hits(hits, max_hits)
    return _stable_hits(hits, max_hits)


def _stable_hits(hits: list[Hit], max_hits: int) -> list[Hit]:
    """Same tree, same first hit. Order is path, then line."""
    return sorted(hits, key=lambda hit: (hit[0], hit[1]))[:max_hits]


def rg(
    repo_path: Path,
    pattern: str,
    glob: str | None = None,
    max_hits: int = 50,
    exclude_globs: tuple[str, ...] | list[str] | None = None,
) -> List[Tuple[str, int, str]]:
    """Run ripgrep in repo_path; return list of (file, line_number, line_text) up to max_hits.

    Exit 1 is a clean miss and returns no hits. The Python walk runs only when
    ripgrep is missing or exits with a real failure. Inside ``limit_to_files``,
    only that allowlist is searched.
    """
    effective_excludes = DEFAULT_EXCLUDE_GLOBS if exclude_globs is None else exclude_globs
    allowed = _scan_files.get()
    if allowed is not None and glob:
        allowed = frozenset(rel for rel in allowed if _glob_match(rel, glob))
    if allowed is not None and not allowed:
        return []
    # --null ends each path with NUL, so a ":" in a file name cannot shift the line number.
    cmd = ["rg", "--line-number", "--with-filename", "--no-heading", "--null", "--hidden", "--glob", "!.git/*"]
    if glob:
        cmd += ["--glob", glob]
    for ex in effective_excludes:
        cmd += ["--glob", f"!{ex}"]
    cmd += ["-e", pattern, "--"]  # -e: a pattern starting with "-" is not read as a flag
    cmd += sorted(allowed) if allowed is not None else ["."]
    try:
        p = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            # ripgrep prints UTF-8; the locale default on Windows is often cp1252.
            encoding="utf-8",
            errors="replace",
            check=False,
            cwd=str(repo_path),
            timeout=RG_TIMEOUT_S,
        )
    except FileNotFoundError:
        return _fallback_search(repo_path, pattern, glob, max_hits, effective_excludes, allowed)
    except subprocess.TimeoutExpired as exc:
        raise RipgrepTimeout(f"ripgrep timed out after {RG_TIMEOUT_S}s") from exc
    if p.returncode not in (0, 1):
        return _fallback_search(repo_path, pattern, glob, max_hits, effective_excludes, allowed)
    hits: List[Tuple[str, int, str]] = []
    for line in p.stdout.splitlines():
        f, sep, rest = line.partition("\0")
        ln, colon, txt = rest.partition(":")
        if not sep or not colon:
            continue
        rel = normalize_rel_path(f) or f
        if allowed is not None and (rel not in allowed or (glob and not _glob_match(rel, glob))):
            continue
        if _path_excluded(rel, effective_excludes):
            continue
        try:
            lni = int(ln)
        except ValueError:
            continue
        hits.append((rel, lni, txt.strip()))
    return _stable_hits(hits, max_hits)
