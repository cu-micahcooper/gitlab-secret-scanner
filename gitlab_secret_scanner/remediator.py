import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path

import gitlab

from .models import Finding


class StateFile:
    """Tracks previously reported findings to avoid duplicate issues."""

    def __init__(self, path: Path):
        self.path = path
        self._data: dict[str, str] = {}
        if path.exists():
            try:
                self._data = json.loads(path.read_text())
            except (json.JSONDecodeError, OSError):
                # Corrupt or unreadable state file — start fresh
                import warnings
                warnings.warn(f"State file {path} is unreadable; starting fresh.")

    def seen(self, fingerprint: str) -> bool:
        return fingerprint in self._data

    def mark(self, fingerprint: str) -> None:
        self._data[fingerprint] = datetime.now(timezone.utc).isoformat()

    def save(self) -> None:
        content = json.dumps(self._data, indent=2)
        dir_ = self.path.parent
        with tempfile.NamedTemporaryFile("w", dir=dir_, delete=False, suffix=".tmp") as f:
            f.write(content)
            tmp_path = f.name
        os.replace(tmp_path, self.path)


def create_issue(gl: gitlab.Gitlab, finding: Finding, dry_run: bool = False) -> str:
    """Create a confidential GitLab issue for a finding. Returns issue URL."""
    title = f"[Secret Detected] {finding.description} in {finding.file}"
    body = (
        f"## Secret Detected\n\n"
        f"**Rule:** `{finding.rule_id}` — {finding.description}\n"
        f"**File:** `{finding.file}` (line {finding.line})\n"
        f"**Commit:** `{finding.commit}` by {finding.author} on {finding.date}\n\n"
        f"## Remediation\n\n"
        f"1. Rotate the secret immediately in the issuing service\n"
        f"2. Remove it from git history using `git filter-repo` or BFG Repo Cleaner\n"
        f"3. Revoke the old credential\n"
    )
    if dry_run:
        return f"[dry-run] would create issue: {title}"

    project = gl.projects.get(finding.project_id)
    issue = project.issues.create({
        "title": title,
        "description": body,
        "confidential": True,
        "labels": ["security", "secret-detected"],
    })
    return issue.web_url


def mask_variable(gl: gitlab.Gitlab, finding: Finding, dry_run: bool = False) -> str:
    """Find and mask the CI/CD variable whose value matches the secret."""
    if dry_run:
        return f"[dry-run] would search CI/CD variables for match and mask if found"

    project = gl.projects.get(finding.project_id)
    variables = project.variables.list(all=True)
    for var in variables:
        if var.value == finding.secret:
            var.masked = True
            var.save()
            return f"masked: {var.key}"
    return "not found / possibly already masked"
