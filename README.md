# gitlab-secret-scanner

Scans GitLab repositories for leaked secrets using [gitleaks](https://github.com/gitleaks/gitleaks).

## Prerequisites

- Python 3.11+
- [gitleaks](https://github.com/gitleaks/gitleaks/releases) binary on your PATH

## Install

```bash
pip install -e .
```

## Usage

```bash
# Scan a single project
gitlab-scan --project 123 --token $GITLAB_TOKEN

# Scan a group, create issues, export JSON
gitlab-scan --group my-org/backend --token $GITLAB_TOKEN --create-issues --json findings.json

# Dry-run full instance scan
gitlab-scan --instance --token $GITLAB_TOKEN --dry-run --quiet --json results.json
```

## Required GitLab Token Scopes

| Scope | Purpose |
|---|---|
| `read_api` + `read_repository` | Crawling projects and cloning repos |
| `api` | Creating issues and masking CI/CD variables |

`--instance` requires an admin-level token.

## Exit Codes

| Code | Meaning |
|---|---|
| `0` | No findings |
| `1` | Findings detected |
| `2` | Scan error |
