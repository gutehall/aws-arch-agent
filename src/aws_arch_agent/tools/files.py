"""File iteration and safe read helpers for scanning a repo."""
from __future__ import annotations
import stat
from pathlib import Path
from typing import Any, Dict, List, Tuple

DEFAULT_EXCLUDES = [
    ".git",
    "node_modules",
    "cdk.out",
    "dist",
    "build",
    ".venv",
]
# .NET writes builds to bin/Debug and bin/Release; bin/ itself holds a TypeScript CDK entrypoint.
_BIN_OUTPUT = {"Debug", "Release"}
_JAVA_BUILD_FILES = ("pom.xml", "build.gradle", "build.gradle.kts")


def is_build_output(dir_path: Path) -> bool:
    """A Maven, Gradle or .NET build directory: bin/Debug or bin/Release, target/ next to a
    pom.xml or build.gradle, obj/ next to a *.csproj. A target/ or obj/ anywhere else is code."""
    name, parent = dir_path.name, dir_path.parent
    if name in _BIN_OUTPUT:
        return parent.name == "bin"
    try:
        if name == "target":
            return any((parent / build).is_file() for build in _JAVA_BUILD_FILES)
        if name == "obj":
            return any(parent.glob("*.csproj"))
    except OSError:
        return False
    return False


SCANNED_SUFFIXES = {
    ".ts", ".js", ".py", ".json", ".yaml", ".yml", ".md", ".template", ".tf",
    # CDK apps in Java, Go and C#.
    ".java", ".go", ".cs",
}


DEFAULT_MAX_FILES = 400

# Bytes read from a file to tell whether it is infrastructure code, when the walk is over the cap.
_SNIFF_BYTES = 65_536
_IAC_NAMES = {"cdk.json", "samconfig.toml", "template.yaml", "template.yml"}
_IAC_SUFFIXES = {".tf", ".template"}
_TEMPLATE_MARKERS = ("AWSTemplateFormatVersion", "AWS::")
_CDK_MARKERS = ("aws-cdk-lib", "@aws-cdk/", "aws_cdk", "software.amazon.awscdk", "github.com/aws/aws-cdk-go",
                "Amazon.CDK")


def is_iac_path(path: Path) -> bool:
    """True when path looks like infrastructure code: Terraform, a CloudFormation template, or a CDK app."""
    suffix = path.suffix.lower()
    if suffix in _IAC_SUFFIXES or path.name.lower() in _IAC_NAMES:
        return True
    if suffix in {".yaml", ".yml", ".json"}:
        markers: tuple[str, ...] = _TEMPLATE_MARKERS
    elif suffix in {".ts", ".js", ".py", ".java", ".go", ".cs"}:
        markers = _CDK_MARKERS
    else:
        return False
    try:
        with path.open("rb") as handle:
            head = handle.read(_SNIFF_BYTES).decode("utf-8", errors="replace")
    except OSError:
        return False
    return any(marker in head for marker in markers)


def walk_files(repo_path: Path, max_files: int = DEFAULT_MAX_FILES) -> Tuple[List[Path], bool]:
    """Relevant files under repo_path, up to max_files, and whether the limit left files out.

    Entries are sorted by name at every directory level, so the same repo yields the same
    files on every OS and filesystem. When the repo has more than max_files, infrastructure
    code (``is_iac_path``) is kept first and the rest of the budget is filled in name order,
    so a template or stack that sorts late is still scanned.
    """
    files: List[Path] = []

    def should_skip_dir(dir_path: Path) -> bool:
        dir_name = dir_path.name
        return dir_name in DEFAULT_EXCLUDES or dir_name.startswith(".") or is_build_output(dir_path)

    def walk(path: Path) -> None:
        try:
            entries = sorted(path.iterdir(), key=lambda p: p.name)
        except (PermissionError, OSError):
            return  # skip directories we can't read
        for p in entries:
            try:
                is_dir = p.is_dir()
                is_link = p.is_symlink()
            except OSError:
                continue
            if is_link and (is_dir or not resolves_inside(p, root)):
                # A symlinked dir can loop forever; any link can point outside the repo.
                continue
            if is_dir:
                if not should_skip_dir(p):
                    walk(p)
                continue
            if p.suffix.lower() in SCANNED_SUFFIXES:
                files.append(p)

    root = repo_path.resolve()
    walk(repo_path)
    if len(files) <= max_files:
        return files, False
    preferred = [p for p in files if is_iac_path(p)][:max_files]
    keep = set(preferred)
    for p in files:
        if len(keep) >= max_files:
            break
        keep.add(p)
    return [p for p in files if p in keep], True


def resolves_inside(path: Path, root: Path) -> bool:
    """True when path, with symlinks resolved, is root or lies under it."""
    try:
        path.resolve().relative_to(root)
    except (OSError, RuntimeError, ValueError):
        return False
    return True


def iter_files(repo_path: Path, max_files: int = DEFAULT_MAX_FILES) -> List[Path]:
    """Relevant files (TS, JS, PY, Java, Go, C#, JSON, YAML, MD, CloudFormation, Terraform) under repo_path, up to max_files."""
    return walk_files(repo_path, max_files)[0]


def truncation_notes(truncated: bool, max_files: int) -> Dict[str, Any]:
    """RepoContext notes recording that the file walk stopped at max_files; empty when it did not."""
    return {"files_truncated": True, "max_files": max_files} if truncated else {}


def truncation_message(notes: Dict[str, Any]) -> str | None:
    """One line telling the user the file walk was truncated, or None when it was not."""
    if not notes.get("files_truncated"):
        return None
    limit = notes.get("max_files")
    return (
        f"File walk stopped at --max-files {limit}: infrastructure code was kept first, "
        "and the other files past that were not scanned. Raise --max-files to scan the whole repo."
    )


class FileTooLargeError(ValueError):
    """A file passed the size cap of read_text_capped; it was not parsed."""


def read_text_capped(path: Path, max_chars: int, errors: str = "strict") -> str:
    """Read path as UTF-8 text, like Path.read_text, but refuse files over max_chars.

    Only a regular file is read: a FIFO would block and a device such as /dev/zero never
    ends, so both raise OSError. The read itself is bounded, so a huge file cannot exhaust
    memory. Raises FileTooLargeError when the file is over the cap, and OSError or
    UnicodeDecodeError as Path.read_text would.
    """
    if not stat.S_ISREG(path.stat().st_mode):
        raise OSError(f"{path.name} is not a regular file")
    with path.open(encoding="utf-8", errors=errors) as handle:
        text = handle.read(max_chars + 1)
    if len(text) > max_chars:
        raise FileTooLargeError(f"{path.name} is larger than the {max_chars:,}-character limit")
    return text


def read_text_safe(path: Path, max_bytes: int = 200_000) -> str:
    """Read path as UTF-8 text, truncating at max_bytes; return empty string on error.

    Only the first max_bytes are read, so a huge file is never loaded whole."""
    try:
        with path.open("rb") as handle:
            data = handle.read(max_bytes)
        return data.decode("utf-8", errors="replace")
    except Exception:
        return ""
