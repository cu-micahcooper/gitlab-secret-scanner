import json
from pathlib import Path
from unittest.mock import MagicMock, call

import pytest

from gitlab_secret_scanner.models import Finding
from gitlab_secret_scanner.remediator import StateFile, create_issue, mask_variable


def make_finding(**overrides) -> Finding:
    defaults = dict(
        rule_id="gitlab-pat",
        description="GitLab Personal Access Token",
        secret="glpat-xxxxxxxxxxxxxxxxxxxx",
        file="config/settings.py",
        line=42,
        commit="a3f9c12",
        author="dev@example.com",
        date="2024-11-03T14:22:00Z",
        project_id=1234,
        project_path="my-org/backend/api",
        project_url="https://gitlab.com/my-org/backend/api",
    )
    return Finding(**{**defaults, **overrides})


# --- StateFile ---

def test_state_file_new_fingerprint_is_not_seen(tmp_path):
    sf = StateFile(tmp_path / ".scan-state.json")
    assert not sf.seen("abc123")


def test_state_file_mark_and_seen(tmp_path):
    sf = StateFile(tmp_path / ".scan-state.json")
    sf.mark("abc123")
    assert sf.seen("abc123")


def test_state_file_persists_after_save_and_reload(tmp_path):
    path = tmp_path / ".scan-state.json"
    sf = StateFile(path)
    sf.mark("abc123")
    sf.save()

    sf2 = StateFile(path)
    assert sf2.seen("abc123")


def test_state_file_loads_existing(tmp_path):
    path = tmp_path / ".scan-state.json"
    path.write_text(json.dumps({"deadbeef": "2024-01-01T00:00:00Z"}))
    sf = StateFile(path)
    assert sf.seen("deadbeef")
    assert not sf.seen("unknown")


def test_state_file_handles_corrupt_file_gracefully(tmp_path):
    import warnings
    path = tmp_path / ".scan-state.json"
    path.write_text("not valid json {{{")
    with warnings.catch_warnings(record=True) as w:
        warnings.simplefilter("always")
        sf = StateFile(path)
    assert not sf.seen("any-fingerprint")  # starts fresh
    assert len(w) == 1
    assert "unreadable" in str(w[0].message).lower()


# --- create_issue ---

def test_create_issue_dry_run_returns_description():
    gl = MagicMock()
    finding = make_finding()
    result = create_issue(gl, finding, dry_run=True)
    assert "[dry-run]" in result
    assert "GitLab Personal Access Token" in result
    gl.projects.get.assert_not_called()


def test_create_issue_creates_confidential_issue():
    gl = MagicMock()
    project = MagicMock()
    issue = MagicMock()
    issue.web_url = "https://gitlab.com/my-org/backend/api/-/issues/1"
    project.issues.create.return_value = issue
    gl.projects.get.return_value = project

    finding = make_finding()
    result = create_issue(gl, finding, dry_run=False)

    gl.projects.get.assert_called_once_with(1234)
    create_args = project.issues.create.call_args[0][0]
    assert create_args["confidential"] is True
    assert "security" in create_args["labels"]
    assert "secret-detected" in create_args["labels"]
    assert result == "https://gitlab.com/my-org/backend/api/-/issues/1"


def test_create_issue_body_contains_required_fields():
    gl = MagicMock()
    project = MagicMock()
    issue = MagicMock()
    issue.web_url = "https://gitlab.com/my-org/backend/api/-/issues/1"
    project.issues.create.return_value = issue
    gl.projects.get.return_value = project

    finding = make_finding()
    create_issue(gl, finding, dry_run=False)

    create_args = project.issues.create.call_args[0][0]
    body = create_args["description"]
    assert "gitlab-pat" in body
    assert "config/settings.py" in body
    assert "42" in body
    assert "a3f9c12" in body
    assert "Rotate" in body  # remediation guidance present


# --- mask_variable ---

def test_mask_variable_dry_run_returns_description():
    gl = MagicMock()
    finding = make_finding()
    result = mask_variable(gl, finding, dry_run=True)
    assert "[dry-run]" in result
    gl.projects.get.assert_not_called()


def test_mask_variable_masks_matching_unmasked_variable():
    gl = MagicMock()
    project = MagicMock()
    var = MagicMock()
    var.key = "GITLAB_TOKEN"
    var.value = "glpat-xxxxxxxxxxxxxxxxxxxx"
    var.masked = False
    project.variables.list.return_value = [var]
    gl.projects.get.return_value = project

    finding = make_finding(secret="glpat-xxxxxxxxxxxxxxxxxxxx")
    result = mask_variable(gl, finding, dry_run=False)

    assert var.masked is True
    var.save.assert_called_once()
    assert "masked" in result
    assert "GITLAB_TOKEN" in result


def test_mask_variable_returns_not_found_when_no_match():
    gl = MagicMock()
    project = MagicMock()
    var = MagicMock()
    var.key = "OTHER_VAR"
    var.value = "something-else"
    project.variables.list.return_value = [var]
    gl.projects.get.return_value = project

    finding = make_finding(secret="glpat-xxxxxxxxxxxxxxxxxxxx")
    result = mask_variable(gl, finding, dry_run=False)

    var.save.assert_not_called()
    assert "not found" in result
