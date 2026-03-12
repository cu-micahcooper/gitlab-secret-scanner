import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner

from gitlab_secret_scanner.cli import main
from gitlab_secret_scanner.models import Finding


def make_finding(**overrides) -> Finding:
    defaults = dict(
        rule_id="gitlab-pat",
        description="GitLab Personal Access Token",
        secret="glpat-xxxxxxxxxxxxxxxxxxxx",
        file="config/settings.py",
        line=42,
        commit="a3f9c12deadbeef",
        author="dev@example.com",
        date="2024-11-03T14:22:00Z",
        project_id=1234,
        project_path="my-org/backend/api",
        project_url="https://gitlab.com/my-org/backend/api",
    )
    return Finding(**{**defaults, **overrides})


runner = CliRunner()


def test_requires_exactly_one_scope():
    result = runner.invoke(main, ["--token", "tok"])
    assert result.exit_code == 2
    assert "one of --project" in result.output


def test_mutually_exclusive_scopes_rejected():
    result = runner.invoke(main, [
        "--project", "123", "--group", "my-group", "--token", "tok",
    ])
    assert result.exit_code == 2


def test_missing_token_returns_error():
    result = runner.invoke(main, ["--project", "123"])
    assert result.exit_code == 2


def test_gitleaks_missing_exits_with_code_2(mocker):
    mocker.patch(
        "gitlab_secret_scanner.cli.check_gitleaks",
        side_effect=RuntimeError("gitleaks binary not found"),
    )
    result = runner.invoke(main, ["--project", "123", "--token", "tok"])
    assert result.exit_code == 2


def _setup_scan(mocker, tmp_path, findings=None, token="tok"):
    """Shared helper: mock check_gitleaks, gitlab, get_projects, clone_repo, scan_repo."""
    from contextlib import contextmanager

    mocker.patch("gitlab_secret_scanner.cli.check_gitleaks")
    mocker.patch("gitlab_secret_scanner.cli.gitlab.Gitlab")

    project = MagicMock()
    project.id = 123
    project.path_with_namespace = "org/repo"
    project.http_url_to_repo = "https://gitlab.com/org/repo.git"
    mocker.patch("gitlab_secret_scanner.cli.get_projects", return_value=iter([project]))

    @contextmanager
    def fake_clone(url, token):
        yield tmp_path

    mocker.patch("gitlab_secret_scanner.cli.clone_repo", fake_clone)
    mocker.patch(
        "gitlab_secret_scanner.cli.scan_repo",
        return_value=(findings or [], None),
    )
    return project


def test_no_findings_exits_zero(mocker, tmp_path):
    _setup_scan(mocker, tmp_path, findings=[])
    result = runner.invoke(main, ["--project", "123", "--token", "tok"])
    assert result.exit_code == 0


def test_findings_exits_one(mocker, tmp_path):
    _setup_scan(mocker, tmp_path, findings=[make_finding()])
    result = runner.invoke(main, ["--project", "123", "--token", "tok", "--quiet"])
    assert result.exit_code == 1


def test_scan_warning_is_surfaced(mocker, tmp_path):
    _setup_scan(mocker, tmp_path, findings=[])
    mocker.patch(
        "gitlab_secret_scanner.cli.scan_repo",
        return_value=([], "commit abc123 not found; scanned full history"),
    )
    result = runner.invoke(main, ["--project", "123", "--token", "tok"])
    assert "not found" in result.output


def test_create_issues_flag_calls_create_issue(mocker, tmp_path):
    _setup_scan(mocker, tmp_path, findings=[make_finding()])
    create_issue_mock = mocker.patch(
        "gitlab_secret_scanner.cli.create_issue",
        return_value="https://gitlab.com/org/repo/-/issues/1",
    )
    result = runner.invoke(main, [
        "--project", "123", "--token", "tok", "--create-issues", "--quiet",
    ])
    assert result.exit_code == 1
    create_issue_mock.assert_called_once()
    _, call_kwargs = create_issue_mock.call_args
    assert call_kwargs.get("dry_run") is False


def test_mask_variables_flag_calls_mask_variable(mocker, tmp_path):
    _setup_scan(mocker, tmp_path, findings=[make_finding()])
    mask_mock = mocker.patch(
        "gitlab_secret_scanner.cli.mask_variable",
        return_value="masked: GITLAB_TOKEN",
    )
    result = runner.invoke(main, [
        "--project", "123", "--token", "tok", "--mask-variables", "--quiet",
    ])
    assert result.exit_code == 1
    mask_mock.assert_called_once()
    _, call_kwargs = mask_mock.call_args
    assert call_kwargs.get("dry_run") is False


def test_dry_run_passes_flag_to_remediator(mocker, tmp_path):
    _setup_scan(mocker, tmp_path, findings=[make_finding()])
    create_issue_mock = mocker.patch(
        "gitlab_secret_scanner.cli.create_issue",
        return_value="[dry-run] would create issue: ...",
    )
    runner.invoke(main, [
        "--project", "123", "--token", "tok", "--create-issues", "--dry-run", "--quiet",
    ])
    _, call_kwargs = create_issue_mock.call_args
    assert call_kwargs.get("dry_run") is True
