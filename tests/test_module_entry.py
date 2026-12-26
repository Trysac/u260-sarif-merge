"""`python -m` must run the command line, not only the installed script."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path


def _run(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "sarif_merge", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )


def test_module_run_succeeds(tmp_path: Path) -> None:
    (tmp_path / "a.sarif").write_text(
        '{"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "x"}}, "results": []}]}',
        encoding="utf-8",
    )
    result = _run(tmp_path, *["merge", "a.sarif", "--output", "out.sarif"])
    assert result.returncode == 0, result.stderr
    assert (tmp_path / "out.sarif").read_text(encoding="utf-8")


def test_module_run_reports_errors(tmp_path: Path) -> None:
    result = _run(tmp_path, *[])
    assert result.returncode == 2
    assert "Usage:" in result.stderr
