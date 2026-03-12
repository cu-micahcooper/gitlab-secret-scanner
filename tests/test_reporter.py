import csv
import io
import json

import pytest
from rich.console import Console

from gitlab_secret_scanner.models import Finding
from gitlab_secret_scanner.reporter import write_json, write_csv, print_findings, print_summary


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


def test_write_json_to_stdout(capsys):
    findings = [make_finding()]
    write_json(findings, dest=None)
    out = capsys.readouterr().out
    data = json.loads(out)
    assert len(data) == 1
    assert data[0]["rule_id"] == "gitlab-pat"
    assert data[0]["line"] == 42


def test_write_json_to_file(tmp_path):
    findings = [make_finding(), make_finding(rule_id="aws-access-key")]
    dest = str(tmp_path / "out.json")
    write_json(findings, dest=dest)
    data = json.loads((tmp_path / "out.json").read_text())
    assert len(data) == 2


def test_write_csv_to_stdout(capsys):
    findings = [make_finding()]
    write_csv(findings, dest=None)
    out = capsys.readouterr().out
    reader = csv.DictReader(io.StringIO(out))
    rows = list(reader)
    assert len(rows) == 1
    assert rows[0]["rule_id"] == "gitlab-pat"
    assert rows[0]["line"] == "42"


def test_write_csv_to_file(tmp_path):
    findings = [make_finding()]
    dest = str(tmp_path / "out.csv")
    write_csv(findings, dest=dest)
    content = (tmp_path / "out.csv").read_text()
    assert "gitlab-pat" in content
    assert "rule_id" in content  # header present


def test_print_findings_quiet_produces_no_output(capsys):
    findings = [make_finding()]
    # Use a Console that writes to a string buffer to isolate from rich
    buf = io.StringIO()
    print_findings(findings, quiet=True, console=Console(file=buf, highlight=False))
    assert buf.getvalue() == ""


def test_print_findings_shows_project_and_rule(capsys):
    findings = [make_finding()]
    buf = io.StringIO()
    print_findings(findings, quiet=False, console=Console(file=buf, highlight=False))
    output = buf.getvalue()
    assert "my-org/backend/api" in output
    assert "gitlab-pat" in output


def test_print_summary_shows_clean_message_when_no_findings():
    buf = io.StringIO()
    print_summary(total_projects=5, findings=[], quiet=False, console=Console(file=buf, highlight=False))
    output = buf.getvalue()
    assert "No secrets found" in output
    assert "5" in output


def test_print_summary_quiet_produces_no_output():
    buf = io.StringIO()
    print_summary(total_projects=3, findings=[], quiet=True, console=Console(file=buf, highlight=False))
    assert buf.getvalue() == ""
