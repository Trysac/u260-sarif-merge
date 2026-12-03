"""Tests for the standalone script shipped with the agent skill (skill/sarif-merge)."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from sarif_merge import compare_baseline, merge

SCRIPT = (
    Path(__file__).resolve().parents[1] / "skill" / "sarif-merge" / "scripts" / "sarif_merge.py"
)


def _load_script() -> ModuleType:
    spec = importlib.util.spec_from_file_location("skill_sarif_merge", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _log(tool: str, line: int, rule: str = "R1") -> dict[str, Any]:
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": tool, "rules": [{"id": rule}]}},
                "results": [
                    {
                        "ruleId": rule,
                        "message": {"text": "m"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "a.py"},
                                    "region": {"startLine": line},
                                }
                            }
                        ],
                    }
                ],
            }
        ],
    }


def _write(path: Path, data: dict[str, Any]) -> str:
    path.write_text(json.dumps(data), encoding="utf-8")
    return str(path)


def test_script_merge_matches_package(tmp_path: Path) -> None:
    script = _load_script()
    a = _write(tmp_path / "a.sarif", _log("tool", 1))
    b = _write(tmp_path / "b.sarif", _log("tool", 1))
    out = tmp_path / "out.sarif"
    assert script.main(["merge", a, b, "--output", str(out)]) == 0
    expected = merge([_log("tool", 1), _log("tool", 1)])
    assert json.loads(out.read_text(encoding="utf-8")) == expected


def test_script_baseline_matches_package_and_fails_on_new(tmp_path: Path) -> None:
    script = _load_script()
    current = _write(tmp_path / "c.sarif", _log("tool", 1))
    baseline = _write(tmp_path / "b.sarif", _log("tool", 2))
    out = tmp_path / "out.sarif"
    code = script.main(["baseline", current, baseline, "--output", str(out), "--fail-on-new"])
    assert code == 1
    expected = compare_baseline(_log("tool", 1), _log("tool", 2))
    assert json.loads(out.read_text(encoding="utf-8")) == expected


@pytest.mark.parametrize(
    "argv",
    [[], ["merge"], ["merge", "x.sarif"], ["baseline", "a", "--output", "o"], ["other"]],
)
def test_script_usage_errors(argv: list[str]) -> None:
    assert _load_script().main(argv) == 2


def test_script_reports_invalid_input(tmp_path: Path) -> None:
    bad = tmp_path / "bad.sarif"
    bad.write_text("not json", encoding="utf-8")
    out = tmp_path / "out.sarif"
    assert _load_script().main(["merge", str(bad), "--output", str(out)]) == 2
    assert _load_script().main(["merge", str(tmp_path / "missing"), "--output", str(out)]) == 2
