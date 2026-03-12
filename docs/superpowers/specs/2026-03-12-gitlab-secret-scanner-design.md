# GitLab Secret Scanner — Design Spec

**Date:** 2026-03-12
**Status:** Approved

---

## Overview

A Python CLI tool that scans GitLab repositories for leaked secrets using gitleaks as the detection engine. It crawls projects via the GitLab API, clones them locally for scanning, reports findings, and optionally remediates by creating GitLab issues and masking CI/CD variables.

---

## Architecture

Five loosely coupled modules orchestrated by a `click` CLI entry point:

1. **CLI (`cli.py`)** — Entry point. Parses flags, validates inputs, wires modules together.
2. **Crawler (`crawler.py`)** — Uses `python-gitlab` to enumerate projects by scope (single project, group+subgroups recursively, or full instance). Clones each repo to a temp directory; each clone is deleted immediately after its scan completes to avoid disk exhaustion on large scans. Projects are scanned sequentially.
3. **Scanner (`scanner.py`)** — Invokes `gitleaks` as a subprocess on each cloned repo. Parses gitleaks JSON output into internal `Finding` objects. Supports full git history scan and optional `--since` constraint.
4. **Remediator (`remediator.py`)** — For each finding: deduplicates against prior runs, optionally creates a confidential GitLab issue, optionally masks the matching CI/CD variable.
5. **Reporter (`reporter.py`)** — Renders findings to the terminal using `rich` (colored, hierarchical). Writes JSON or CSV when requested.

---

## CLI Interface

```
gitlab-scan [SCOPE] [OPTIONS]
```

### Scope flags (mutually exclusive, one required)

| Flag | Description |
|---|---|
| `--project PROJECT_ID_OR_URL` | Scan a single project |
| `--group GROUP_ID_OR_PATH` | Scan all projects in a group (recursive) |
| `--instance` | Scan all accessible projects on the instance (requires admin-level token) |

### Connection flags

| Flag | Description |
|---|---|
| `--gitlab-url URL` | GitLab instance URL (default: `https://gitlab.com`, or `GITLAB_URL` env var) |
| `--token TOKEN` | GitLab personal access token (or `GITLAB_TOKEN` env var) |

### Output flags

| Flag | Description |
|---|---|
| `--json [FILE]` | Output findings as JSON to file or stdout |
| `--csv [FILE]` | Output findings as CSV to file or stdout |
| `--quiet` | Suppress rich terminal output only; `--json`/`--csv` output is unaffected |

### Remediation flags

| Flag | Description |
|---|---|
| `--create-issues` | Create a confidential GitLab issue on each affected project |
| `--mask-variables` | Attempt to mask matching CI/CD variables via API |
| `--dry-run` | Show remediation actions without executing them |
| `--state-file FILE` | Path to deduplication state file (default: `.scan-state.json` in current working directory) |

### Scanner flags

| Flag | Description |
|---|---|
| `--gitleaks-config FILE` | Path to a custom `.gitleaks.toml` config |
| `--since COMMIT_OR_DATE` | Only scan history since a given commit SHA or ISO 8601 date (e.g. `2024-01-01`). If a SHA is given and does not exist in a repo, that repo is scanned in full with a warning. |

### Example

```bash
# Scan a group, create issues, export JSON
gitlab-scan --group my-org/backend \
  --token $GITLAB_TOKEN \
  --create-issues \
  --json findings.json

# Dry-run instance scan
gitlab-scan --instance --dry-run --quiet --json results.json
```

---

## Data Model

### Finding

```python
@dataclass
class Finding:
    rule_id: str           # gitleaks rule ID (e.g. "gitlab-pat")
    description: str       # human-readable rule name
    secret: str            # matched secret value (truncated in output)
    file: str              # file path within repo
    line: int              # line number
    commit: str            # commit SHA
    author: str            # commit author email
    date: str              # commit ISO timestamp
    project_id: int        # GitLab project ID
    project_path: str      # GitLab project path (e.g. "my-org/backend/api")
    project_url: str       # full GitLab project URL
```

---

## Remediation Flow

For each finding (in order):

1. **Deduplicate** — hash `(project_id, file, line, rule_id)` and compare against `.scan-state.json` stored in the directory where the CLI is invoked (i.e. the user's current working directory). A `--state-file PATH` flag overrides the location. The state file is a JSON object mapping hash strings to timestamps. Skip if already reported.
2. **Create issue** (if `--create-issues`) — opens a confidential issue on the affected project with rule name, file, line, commit, and remediation guidance. Labels: `security`, `secret-detected`.
3. **Mask CI/CD variable** (if `--mask-variables`) — searches project CI/CD variables for a key whose value matches the secret. **Note:** GitLab's API does not return the values of already-masked variables — only their keys. The tool can only match against unmasked variables. For each finding: if a matching unmasked variable is found, sets `masked: true` via API; if no match is found (variable may already be masked or not stored as a CI var), logs "not found / possibly already masked". Logs result: masked / not found.

---

## Exit Codes

| Code | Meaning |
|---|---|
| `0` | No findings |
| `1` | Findings detected |
| `2` | Scan error (bad token, gitleaks not found, API failure) |

---

## Project Structure

```
gitlab_secret_scanner/
├── gitlab_secret_scanner/
│   ├── __init__.py
│   ├── cli.py          # click entry point
│   ├── crawler.py      # GitLab API — enumerate and clone projects
│   ├── scanner.py      # gitleaks subprocess wrapper + output parser
│   ├── remediator.py   # issue creation + variable masking
│   ├── reporter.py     # rich terminal output + JSON/CSV export
│   └── models.py       # Finding dataclass
├── tests/
├── pyproject.toml
└── README.md
```

---

## Dependencies

- `python-gitlab` — GitLab API client
- `click` — CLI framework
- `rich` — terminal output
- `gitleaks` (external binary) — secret detection engine; checked at startup with a clear error if not found

---

## Testing Strategy

- Unit tests for crawler (mock `python-gitlab` responses), scanner (mock gitleaks subprocess output), remediator (mock GitLab API calls), reporter (snapshot tests for output format)
- Integration test using a local GitLab instance (Docker) with seeded repos containing known secrets
- All tests via `pytest`
