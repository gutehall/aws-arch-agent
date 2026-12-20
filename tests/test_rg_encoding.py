"""ripgrep output is decoded as UTF-8 regardless of the OS locale."""
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from aws_arch_agent.tools import rg as rg_mod


def test_rg_decodes_output_as_utf8(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, object] = {}

    def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        seen.update(kwargs)
        return subprocess.CompletedProcess(cmd, 0, "lib\\stack.ts\x003:const név = 1;\n", "")

    monkeypatch.setattr(rg_mod.subprocess, "run", fake_run)
    hits = rg_mod.rg(tmp_path, "név")
    assert seen["encoding"] == "utf-8"
    assert seen["errors"] == "replace"
    # Windows ripgrep prints backslash paths; they are normalized to forward slashes.
    assert hits == [("lib/stack.ts", 3, "const név = 1;")]


def test_rg_reads_non_ascii_source(tmp_path: Path) -> None:
    if shutil.which("rg") is None:  # pragma: no cover
        pytest.skip("ripgrep not installed")
    (tmp_path / "stack.ts").write_text("// Ångström café\nnew s3.Bucket(this, 'B');\n", encoding="utf-8")
    hits = rg_mod.rg(tmp_path, "Ångström")
    assert hits == [("stack.ts", 1, "// Ångström café")]


# Windows forbids ":" in file names; there the leading-dash part still runs.
COLON_NAME = "a.ts" if sys.platform == "win32" else "a:1:b.ts"


def test_rg_passes_a_leading_dash_pattern_with_e(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        seen.append(cmd)
        return subprocess.CompletedProcess(cmd, 1, "", "")

    monkeypatch.setattr(rg_mod.subprocess, "run", fake_run)
    rg_mod.rg(tmp_path, "--files")
    cmd = seen[0]
    assert cmd[cmd.index("-e") + 1] == "--files"


@pytest.mark.skipif(shutil.which("rg") is None, reason="ripgrep not installed")
def test_rg_leading_dash_pattern_and_colon_in_file_name(tmp_path: Path) -> None:
    (tmp_path / COLON_NAME).write_text("x\n-flag here\n", encoding="utf-8")
    assert rg_mod.rg(tmp_path, "-flag") == [(COLON_NAME, 2, "-flag here")]


def test_fallback_matches_rg_for_leading_dash_and_colon(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / COLON_NAME).write_text("x\n-flag here\n", encoding="utf-8")

    def missing(*_args: object, **_kwargs: object) -> None:
        raise FileNotFoundError("rg")

    monkeypatch.setattr(rg_mod.subprocess, "run", missing)
    assert rg_mod.rg(tmp_path, "-flag") == [(COLON_NAME, 2, "-flag here")]
