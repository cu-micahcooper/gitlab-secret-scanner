import json
from pathlib import Path
from unittest.mock import Mock, patch

import pytest

from gitlab_secret_scanner.scanner import check_gitleaks, scan_repo, _parse_finding
from gitlab_secret_scanner.models import Finding

SAMPLE_GITLEAKS_OUTPUT = [
    {
        "RuleID": "gitlab-pat",
        "Description": "GitLab Personal Access Token",
        "Secret": "glpat-xxxxxxxxxxxxxxxxxxxx",
        "File": "config/settings.py",
        "StartLine": 42,
        "Commit": "a3f9c12",
        "Author": "dev@example.com",
        "Date": "2024-11-03T14:22:00Z",
    }
]


def fake_gitleaks_run(report_content: str):
    """Returns a subprocess.run side_effect that writes report_content to --report-path."""
    def _run(cmd, **kwargs):
        idx = cmd.index("--report-path")
        Path(cmd[idx + 1]).write_text(report_content)
        return Mock(returncode=0, stderr="")
    return _run


def test_check_gitleaks_raises_when_missing(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda _: None)
    with pytest.raises(RuntimeError, match="gitleaks binary not found"):
        check_gitleaks()


def test_check_gitleaks_passes_when_present(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda _: "/usr/local/bin/gitleaks")
    check_gitleaks()  # should not raise


def test_scan_repo_returns_findings(tmp_path, mocker):
    mocker.patch(
        "subprocess.run",
        side_effect=fake_gitleaks_run(json.dumps(SAMPLE_GITLEAKS_OUTPUT)),
    )
    findings, warning = scan_repo(
        tmp_path,
        project_id=1234,
        project_path="my-org/backend/api",
        project_url="https://gitlab.com/my-org/backend/api",
    )
    assert len(findings) == 1
    assert findings[0].rule_id == "gitlab-pat"
    assert findings[0].line == 42
    assert findings[0].project_id == 1234
    assert warning is None


def test_scan_repo_returns_empty_on_no_findings(tmp_path, mocker):
    mocker.patch(
        "subprocess.run",
        side_effect=fake_gitleaks_run("null"),
    )
    findings, warning = scan_repo(tmp_path, project_id=1, project_path="org/repo", project_url="https://gitlab.com/org/repo")
    assert findings == []
    assert warning is None


def test_scan_repo_includes_since_as_log_opts_date(tmp_path, mocker):
    run_mock = mocker.patch(
        "subprocess.run",
        side_effect=fake_gitleaks_run("[]"),
    )
    scan_repo(tmp_path, project_id=1, project_path="org/repo", project_url="u", since="2024-01-01")
    cmd = run_mock.call_args[0][0]
    assert "--log-opts" in cmd
    idx = cmd.index("--log-opts")
    assert "--since=2024-01-01" in cmd[idx + 1]


def test_scan_repo_includes_since_as_sha_range(tmp_path, mocker):
    run_mock = mocker.patch(
        "subprocess.run",
        side_effect=fake_gitleaks_run("[]"),
    )
    scan_repo(tmp_path, project_id=1, project_path="org/repo", project_url="u", since="abc123f")
    cmd = run_mock.call_args[0][0]
    idx = cmd.index("--log-opts")
    assert "abc123f..HEAD" in cmd[idx + 1]


def test_scan_repo_sha_fallback_rescans_full_history_with_warning(tmp_path, mocker):
    """When SHA not found in repo, retries without --log-opts and returns a warning."""
    call_count = 0

    def selective_run(cmd, **kwargs):
        nonlocal call_count
        call_count += 1
        if call_count == 1:
            # First call (with SHA range) — fail as if SHA not found
            return Mock(returncode=126, stderr="unknown revision abc123f")
        else:
            # Retry (full scan) — succeed with empty findings
            idx = cmd.index("--report-path")
            Path(cmd[idx + 1]).write_text("[]")
            return Mock(returncode=0, stderr="")

    mocker.patch("subprocess.run", side_effect=selective_run)
    findings, warning = scan_repo(tmp_path, project_id=1, project_path="org/repo", project_url="u", since="abc123f")
    assert findings == []
    assert warning is not None
    assert "not found" in warning
    assert call_count == 2


def test_scan_repo_raises_on_gitleaks_error(tmp_path, mocker):
    mocker.patch(
        "subprocess.run",
        return_value=Mock(returncode=126, stderr="permission denied"),
    )
    with pytest.raises(RuntimeError, match="gitleaks failed"):
        scan_repo(tmp_path, project_id=1, project_path="org/repo", project_url="u")


def test_parse_finding_maps_fields():
    raw = {
        "RuleID": "aws-access-key",
        "Description": "AWS Access Key",
        "Secret": "AKIAIOSFODNN7EXAMPLE",
        "File": "deploy.sh",
        "StartLine": 5,
        "Commit": "deadbeef",
        "Author": "alice@example.com",
        "Date": "2025-01-01T00:00:00Z",
    }
    f = _parse_finding(raw, project_id=99, project_path="org/infra", project_url="https://gitlab.com/org/infra")
    assert f.rule_id == "aws-access-key"
    assert f.file == "deploy.sh"
    assert f.line == 5
    assert f.project_id == 99
