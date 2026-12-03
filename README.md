# trysac-sarif-merge

Merge SARIF 2.1.0 logs from multiple scanners into one de-duplicated log with baseline states.

[![CI](https://github.com/Trysac/u260-sarif-merge/workflows/CI/badge.svg)](https://github.com/Trysac/u260-sarif-merge/actions)
[![PyPI version](https://badge.fury.io/py/trysac-sarif-merge.svg)](https://badge.fury.io/py/trysac-sarif-merge)

## Installation

Not published to PyPI yet. Install it from GitHub:

```bash
pip install "git+https://github.com/Trysac/u260-sarif-merge"
```

## Usage

### Python API

```python
from sarif_merge import load_sarif, merge, compare_baseline

with open("a.sarif") as f:
    log_a = load_sarif(f.read())
with open("b.sarif") as f:
    log_b = load_sarif(f.read())
merged = merge([log_a, log_b])
print(merged["runs"][0]["properties"]["sarifMerge"])
```

### Command line

```bash
sarif-merge merge a.sarif b.sarif --output merged.sarif
sarif-merge baseline current.sarif baseline.sarif --output compared.sarif --fail-on-new
```

## Agent skill

`skill/sarif-merge/` is an Agent Skill (`SKILL.md`) for Claude Code, Codex and Cursor. It lets an agent merge SARIF files and compare them with a baseline using a single standard-library script (`scripts/sarif_merge.py`), without installing this package. Copy the folder into your agent's skills directory.

Consult the [documentation](docs/) for further details.
