# GitLab Secret Scanner Implementation Plan

> **For agentic workers:** REQUIRED: Use superpowers:subagent-driven-development (if subagents available) or superpowers:executing-plans to implement this plan. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a Python CLI tool that scans GitLab repositories for leaked secrets via the GitLab API, using gitleaks for detection, and optionally remediates by creating issues and masking CI/CD variables.

**Architecture:** Python CLI (`click`) orchestrates five modules — Crawler enumerates GitLab projects via `python-gitlab` and clones them; Scanner invokes `gitleaks` subprocess and parses findings; Remediator deduplicates, creates issues, and masks variables; Reporter renders rich terminal output and structured exports.

**Tech Stack:** Python 3.11+, python-gitlab, click, rich, gitleaks (external binary), pytest, pytest-mock

---

## Chunk 1: Scaffold, Models, and Scanner

### Task 1: Project scaffold

**Files:**
- Create: `pyproject.toml`
- Create: `gitlab_secret_scanner/__init__.py`
- Create: `tests/__init__.py`
- Create: `tests/conftest.py`

- [ ] **Step 1: Create `pyproject.toml`**

```toml
[build-system]
requires = ["setuptools>=68"]
build-backend = "setuptools.backends.legacy:build"

[project]
name = "gitlab-secret-scanner"
version = "0.1.0"
requires-python = ">=3.11"
dependencies = [
    "python-gitlab>=4.0",
    "click>=8.0",
    "rich>=13.0",
]

[project.scripts]
gitlab-scan = "gitlab_secret_scanner.cli:main"

[project.optional-dependencies]
dev = [
    "pytest>=8.0",
    "pytest-mock>=3.0",
]

[tool.pytest.ini_options]
testpaths = ["tests"]
```

- [ ] **Step 2: Create `gitlab_secret_scanner/__init__.py`**

```python
__version__ = "0.1.0"
```

- [ ] **Step 3: Create empty `tests/__init__.py` and `tests/conftest.py`**

`tests/__init__.py` — empty file.

`tests/conftest.py`:
```python
# Shared fixtures go here as needed
```

- [ ] **Step 4: Install in editable mode**

```bash
pip install -e ".[dev]"
```

Expected: installs without errors, `gitlab-scan` command available.

- [ ] **Step 5: Commit**

```bash
git add pyproject.toml gitlab_secret_scanner/ tests/
git commit -m "feat: scaffold project structure"
```

---

### Task 2: Finding data model

**Files:**
- Create: `gitlab_secret_scanner/models.py`
- Create: `tests/test_models.py`

- [ ] **Step 1: Write the failing test**

`tests/test_models.py`:
```python
import hashlib
from gitlab_secret_scanner.models import Finding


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


def test_finding_fingerprint_is_deterministic():
    f1 = make_finding()
    f2 = make_finding()
    assert f1.fingerprint() == f2.fingerprint()


def test_finding_fingerprint_differs_on_different_line():
    f1 = make_finding(line=1)
    f2 = make_finding(line=2)
    assert f1.fingerprint() != f2.fingerprint()


def test_finding_fingerprint_differs_on_different_rule():
    f1 = make_finding(rule_id="gitlab-pat")
    f2 = make_finding(rule_id="aws-access-key")
    assert f1.fingerprint() != f2.fingerprint()


def test_finding_to_dict_contains_all_fields():
    f = make_finding()
    d = f.to_dict()
    assert d["rule_id"] == "gitlab-pat"
    assert d["project_id"] == 1234
    assert d["line"] == 42
```

- [ ] **Step 2: Run test to verify it fails**

```bash
pytest tests/test_models.py -v
```

Expected: `ImportError: cannot import name 'Finding'`

- [ ] **Step 3: Implement `gitlab_secret_scanner/models.py`**

```python
import hashlib
from dataclasses import dataclass, asdict


@dataclass
class Finding:
    rule_id: str
    description: str
    secret: str
    file: str
    line: int
    commit: str
    author: str
    date: str
    project_id: int
    project_path: str
    project_url: str

    def fingerprint(self) -> str:
        """Stable deduplication hash based on location and rule."""
        key = f"{self.project_id}:{self.file}:{self.line}:{self.rule_id}"
        return hashlib.sha256(key.encode()).hexdigest()

    def to_dict(self) -> dict:
        return asdict(self)
```

- [ ] **Step 4: Run tests to verify they pass**

```bash
pytest tests/test_models.py -v
```

Expected: 4 tests PASSED.

- [ ] **Step 5: Commit**

```bash
git add gitlab_secret_scanner/models.py tests/test_models.py
git commit -m "feat: add Finding data model with fingerprint and serialization"
```

---

### Task 3: Scanner — gitleaks subprocess wrapper

**Files:**
- Create: `gitlab_secret_scanner/scanner.py`
- Create: `tests/test_scanner.py`

- [ ] **Step 1: Write the failing tests**

`tests/test_scanner.py`:
```python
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
```

- [ ] **Step 2: Run tests to verify they fail**

```bash
pytest tests/test_scanner.py -v
```

Expected: `ImportError: cannot import name 'check_gitleaks'`

- [ ] **Step 3: Implement `gitlab_secret_scanner/scanner.py`**

```python
import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from .models import Finding


def check_gitleaks() -> None:
    """Raise RuntimeError if gitleaks binary is not on PATH."""
    if shutil.which("gitleaks") is None:
        raise RuntimeError(
            "gitleaks binary not found. Install it from: https://github.com/gitleaks/gitleaks/releases"
        )


def scan_repo(
    repo_path: Path,
    project_id: int,
    project_path: str,
    project_url: str,
    config_file: Path | None = None,
    since: str | None = None,
) -> tuple[list[Finding], str | None]:
    """Run gitleaks on a local clone. Returns (findings, warning).

    warning is set when a SHA given via `since` was not found in this repo
    and the scan fell back to full history.
    """
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
        report_path = Path(f.name)

    is_sha_since = bool(since and not re.match(r"^\d{4}-\d{2}-\d{2}", since))

    base_cmd = [
        "gitleaks",
        "detect",
        "--source", str(repo_path),
        "--report-format", "json",
        "--report-path", str(report_path),
        "--no-banner",
        "--exit-code", "0",
    ]
    if config_file:
        base_cmd += ["--config", str(config_file)]

    cmd = list(base_cmd)
    if since:
        if is_sha_since:
            cmd += ["--log-opts", f"{since}..HEAD"]
        else:
            cmd += ["--log-opts", f"--since={since}"]

    result = subprocess.run(cmd, capture_output=True, text=True)

    sha_fallback_warning: str | None = None
    if result.returncode not in (0, 1):
        if is_sha_since:
            # SHA does not exist in this repo — retry with full history
            result = subprocess.run(base_cmd, capture_output=True, text=True)
            sha_fallback_warning = (
                f"commit {since} not found in this repo; scanned full history"
            )
            if result.returncode not in (0, 1):
                raise RuntimeError(f"gitleaks failed: {result.stderr}")
        else:
            raise RuntimeError(f"gitleaks failed: {result.stderr}")

    try:
        raw = json.loads(report_path.read_text())
    except (json.JSONDecodeError, FileNotFoundError):
        raw = []
    finally:
        report_path.unlink(missing_ok=True)

    findings = [
        _parse_finding(item, project_id, project_path, project_url)
        for item in (raw or [])
    ]
    return findings, sha_fallback_warning


def _parse_finding(
    item: dict,
    project_id: int,
    project_path: str,
    project_url: str,
) -> Finding:
    return Finding(
        rule_id=item.get("RuleID", ""),
        description=item.get("Description", ""),
        secret=item.get("Secret", ""),
        file=item.get("File", ""),
        line=item.get("StartLine", 0),
        commit=item.get("Commit", ""),
        author=item.get("Author", ""),
        date=item.get("Date", ""),
        project_id=project_id,
        project_path=project_path,
        project_url=project_url,
    )
```

- [ ] **Step 4: Run tests to verify they pass**

```bash
pytest tests/test_scanner.py -v
```

Expected: 9 tests PASSED.

- [ ] **Step 5: Commit**

```bash
git add gitlab_secret_scanner/scanner.py tests/test_scanner.py
git commit -m "feat: add gitleaks subprocess scanner with since support and SHA fallback"
```

---

## Chunk 2: Crawler and Reporter

### Task 4: Crawler — enumerate projects and clone repos

**Files:**
- Create: `gitlab_secret_scanner/crawler.py`
- Create: `tests/test_crawler.py`

- [ ] **Step 1: Write the failing tests**

`tests/test_crawler.py`:
```python
from unittest.mock import MagicMock, patch, call
from gitlab_secret_scanner.crawler import get_projects, clone_repo


def make_project(id=1, path="org/repo", http_url="https://gitlab.com/org/repo.git"):
    p = MagicMock()
    p.id = id
    p.path_with_namespace = path
    p.http_url_to_repo = http_url
    return p


def test_get_projects_single_project(mocker):
    gl = MagicMock()
    project = make_project(id=42, path="org/repo")
    gl.projects.get.return_value = project

    result = list(get_projects(gl, scope="project", value="42"))

    gl.projects.get.assert_called_once_with("42")
    assert result == [project]


def test_get_projects_group_lists_all_recursively(mocker):
    gl = MagicMock()
    p1 = make_project(id=1)
    p2 = make_project(id=2)
    group = MagicMock()
    group.projects.list.return_value = [p1, p2]
    gl.groups.get.return_value = group

    result = list(get_projects(gl, scope="group", value="my-group"))

    gl.groups.get.assert_called_once_with("my-group")
    group.projects.list.assert_called_once_with(all=True, iterator=True, include_subgroups=True)
    assert result == [p1, p2]


def test_get_projects_instance_lists_all(mocker):
    gl = MagicMock()
    p1 = make_project(id=1)
    p2 = make_project(id=2)
    gl.projects.list.return_value = [p1, p2]

    result = list(get_projects(gl, scope="instance"))

    gl.projects.list.assert_called_once_with(all=True, iterator=True)
    assert result == [p1, p2]


def test_clone_repo_injects_token_and_cleans_up(tmp_path, mocker):
    run_mock = mocker.patch("subprocess.run", return_value=MagicMock(returncode=0))

    with clone_repo("https://gitlab.com/org/repo.git", token="mytoken") as path:
        assert path.exists()
        run_mock.assert_called_once()
        cmd = run_mock.call_args[0][0]
        assert "oauth2:mytoken@gitlab.com" in cmd[2]

    # After context exits, the temp dir is cleaned up
    assert not path.parent.exists()
```

- [ ] **Step 2: Run tests to verify they fail**

```bash
pytest tests/test_crawler.py -v
```

Expected: `ImportError: cannot import name 'get_projects'`

- [ ] **Step 3: Implement `gitlab_secret_scanner/crawler.py`**

```python
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

import gitlab


def get_projects(gl: gitlab.Gitlab, scope: str, value: str | None = None):
    """Yield GitLab project objects based on scope."""
    if scope == "project":
        yield gl.projects.get(value)
    elif scope == "group":
        group = gl.groups.get(value)
        yield from group.projects.list(all=True, iterator=True, include_subgroups=True)
    elif scope == "instance":
        yield from gl.projects.list(all=True, iterator=True)


@contextmanager
def clone_repo(http_url: str, token: str) -> Iterator[Path]:
    """Clone a repo into a temp directory, yield the path, then delete it."""
    authed_url = http_url.replace("https://", f"https://oauth2:{token}@")
    with tempfile.TemporaryDirectory() as tmpdir:
        repo_path = Path(tmpdir) / "repo"
        subprocess.run(
            ["git", "clone", "--quiet", authed_url, str(repo_path)],
            check=True,
            capture_output=True,
            text=True,
        )
        yield repo_path
```

- [ ] **Step 4: Run tests to verify they pass**

```bash
pytest tests/test_crawler.py -v
```

Expected: 4 tests PASSED.

- [ ] **Step 5: Commit**

```bash
git add gitlab_secret_scanner/crawler.py tests/test_crawler.py
git commit -m "feat: add GitLab project crawler and repo cloner"
```

---

### Task 5: Reporter — terminal output and structured export

**Files:**
- Create: `gitlab_secret_scanner/reporter.py`
- Create: `tests/test_reporter.py`

- [ ] **Step 1: Write the failing tests**

`tests/test_reporter.py`:
```python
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
```

- [ ] **Step 2: Run tests to verify they fail**

```bash
pytest tests/test_reporter.py -v
```

Expected: `ImportError: cannot import name 'write_json'`

- [ ] **Step 3: Implement `gitlab_secret_scanner/reporter.py`**

```python
import csv
import io
import json
import sys
from pathlib import Path

from rich.console import Console

from .models import Finding

_default_console = Console()


def print_findings(
    findings: list[Finding],
    quiet: bool = False,
    console: Console | None = None,
) -> None:
    """Print findings grouped by project to the terminal."""
    if quiet or not findings:
        return
    con = console or _default_console

    by_project: dict[str, list[Finding]] = {}
    for f in findings:
        by_project.setdefault(f.project_path, []).append(f)

    for project_path, pfindings in by_project.items():
        con.print(
            f"\n[bold red]● {project_path}[/bold red]  "
            f"[dim]{pfindings[0].project_url}[/dim]"
        )
        for f in pfindings:
            con.print(
                f"  [yellow]{f.rule_id}[/yellow]  "
                f"{f.file}:{f.line}  "
                f"[dim]{f.commit[:8]}[/dim]  "
                f"{f.author}"
            )

    con.print(
        f"\n[bold]Found {len(findings)} secret(s) across "
        f"{len(by_project)} project(s)[/bold]"
    )


def print_summary(
    total_projects: int,
    findings: list[Finding],
    quiet: bool = False,
    console: Console | None = None,
) -> None:
    if quiet:
        return
    con = console or _default_console
    if not findings:
        con.print(f"[green]✓ No secrets found in {total_projects} project(s)[/green]")


def write_json(findings: list[Finding], dest: str | None) -> None:
    data = [f.to_dict() for f in findings]
    text = json.dumps(data, indent=2)
    if dest:
        Path(dest).write_text(text)
    else:
        print(text)


def write_csv(findings: list[Finding], dest: str | None) -> None:
    fields = [
        "rule_id", "description", "secret", "file", "line",
        "commit", "author", "date", "project_id", "project_path", "project_url",
    ]
    if dest:
        with open(dest, "w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=fields)
            writer.writeheader()
            for finding in findings:
                writer.writerow(finding.to_dict())
    else:
        # Use StringIO to ensure consistent newline handling across platforms
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=fields)
        writer.writeheader()
        for finding in findings:
            writer.writerow(finding.to_dict())
        print(buf.getvalue(), end="")
```

- [ ] **Step 4: Run tests to verify they pass**

```bash
pytest tests/test_reporter.py -v
```

Expected: 8 tests PASSED.

- [ ] **Step 5: Commit**

```bash
git add gitlab_secret_scanner/reporter.py tests/test_reporter.py
git commit -m "feat: add reporter with rich terminal output and JSON/CSV export"
```

---

## Chunk 3: Remediator and CLI

### Task 6: Remediator — deduplication, issue creation, variable masking

**Files:**
- Create: `gitlab_secret_scanner/remediator.py`
- Create: `tests/test_remediator.py`

- [ ] **Step 1: Write the failing tests**

`tests/test_remediator.py`:
```python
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
```

- [ ] **Step 2: Run tests to verify they fail**

```bash
pytest tests/test_remediator.py -v
```

Expected: `ImportError: cannot import name 'StateFile'`

- [ ] **Step 3: Implement `gitlab_secret_scanner/remediator.py`**

```python
import json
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
            self._data = json.loads(path.read_text())

    def seen(self, fingerprint: str) -> bool:
        return fingerprint in self._data

    def mark(self, fingerprint: str) -> None:
        self._data[fingerprint] = datetime.now(timezone.utc).isoformat()

    def save(self) -> None:
        self.path.write_text(json.dumps(self._data, indent=2))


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
```

- [ ] **Step 4: Run tests to verify they pass**

```bash
pytest tests/test_remediator.py -v
```

Expected: 10 tests PASSED.

- [ ] **Step 5: Commit**

```bash
git add gitlab_secret_scanner/remediator.py tests/test_remediator.py
git commit -m "feat: add remediator with state file, issue creation, and variable masking"
```

---

### Task 7: CLI — wire all modules together

**Files:**
- Create: `gitlab_secret_scanner/cli.py`
- Create: `tests/test_cli.py`

- [ ] **Step 1: Write the failing tests**

`tests/test_cli.py`:
```python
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
```

- [ ] **Step 2: Run tests to verify they fail**

```bash
pytest tests/test_cli.py -v
```

Expected: `ImportError: cannot import name 'main'`

- [ ] **Step 3: Implement `gitlab_secret_scanner/cli.py`**

```python
import sys
from pathlib import Path

import click
import gitlab

from .crawler import get_projects, clone_repo
from .models import Finding
from .remediator import StateFile, create_issue, mask_variable
from .reporter import print_findings, print_summary, write_json, write_csv
from .scanner import check_gitleaks, scan_repo


def _resolve_scope(project, group, instance) -> tuple[str, str | None]:
    """Return (scope, value) or raise UsageError."""
    chosen = [
        ("project", project),
        ("group", group),
        ("instance", None),
    ]
    active = [(s, v) for s, v in chosen if (s == "instance" and instance) or (s != "instance" and v)]
    if len(active) != 1:
        raise click.UsageError("Exactly one of --project, --group, or --instance is required.")
    return active[0]


@click.command()
# Scope
@click.option("--project", default=None, metavar="PROJECT_ID_OR_URL", help="Scan a single project")
@click.option("--group", default=None, metavar="GROUP_ID_OR_PATH", help="Scan a group recursively")
@click.option("--instance", is_flag=True, default=False, help="Scan all accessible projects (requires admin token)")
# Connection
@click.option("--gitlab-url", default=None, envvar="GITLAB_URL", show_envvar=True, help="GitLab instance URL (default: https://gitlab.com)")
@click.option("--token", required=True, envvar="GITLAB_TOKEN", show_envvar=True, help="GitLab personal access token")
# Output
@click.option("--json", "json_dest", default=None, is_flag=False, flag_value="-", metavar="FILE", help="Write findings as JSON (omit FILE for stdout)")
@click.option("--csv", "csv_dest", default=None, is_flag=False, flag_value="-", metavar="FILE", help="Write findings as CSV (omit FILE for stdout)")
@click.option("--quiet", is_flag=True, default=False, help="Suppress rich terminal output")
# Remediation
@click.option("--create-issues", is_flag=True, default=False, help="Create a GitLab issue per finding")
@click.option("--mask-variables", is_flag=True, default=False, help="Mask matching CI/CD variables")
@click.option("--dry-run", is_flag=True, default=False, help="Show remediation actions without executing")
@click.option("--state-file", default=".scan-state.json", show_default=True, help="Path to deduplication state file")
# Scanner
@click.option("--gitleaks-config", default=None, type=click.Path(exists=True), help="Custom .gitleaks.toml config file")
@click.option("--since", default=None, metavar="COMMIT_OR_DATE", help="Scan history since a commit SHA or ISO 8601 date")
def main(
    project, group, instance,
    gitlab_url, token,
    json_dest, csv_dest, quiet,
    create_issues, mask_variables, dry_run, state_file,
    gitleaks_config, since,
):
    """Scan GitLab repositories for leaked secrets using gitleaks."""
    # Validate scope — click.UsageError propagates naturally (exit code 2)
    scope, scope_value = _resolve_scope(project, group, instance)

    # Check gitleaks
    try:
        check_gitleaks()
    except RuntimeError as e:
        click.echo(f"Error: {e}", err=True)
        sys.exit(2)

    # Connect to GitLab
    gl = gitlab.Gitlab(gitlab_url or "https://gitlab.com", private_token=token)

    state = StateFile(Path(state_file))
    all_findings: list[Finding] = []
    total_projects = 0

    for proj in get_projects(gl, scope=scope, value=scope_value):
        total_projects += 1
        if not quiet:
            click.echo(f"Scanning {proj.path_with_namespace} ...", err=True)

        try:
            with clone_repo(proj.http_url_to_repo, token=token) as repo_path:
                findings, scan_warning = scan_repo(
                    repo_path,
                    project_id=proj.id,
                    project_path=proj.path_with_namespace,
                    project_url=proj.http_url_to_repo.replace(".git", ""),
                    config_file=Path(gitleaks_config) if gitleaks_config else None,
                    since=since,
                )
            if scan_warning and not quiet:
                click.echo(f"  Warning: {scan_warning}", err=True)
        except Exception as e:
            click.echo(f"  Warning: failed to scan {proj.path_with_namespace}: {e}", err=True)
            continue

        for finding in findings:
            fp = finding.fingerprint()
            if state.seen(fp):
                continue
            state.mark(fp)
            all_findings.append(finding)

            if create_issues or mask_variables:
                if create_issues:
                    result = create_issue(gl, finding, dry_run=dry_run)
                    if not quiet:
                        click.echo(f"  Issue: {result}", err=True)
                if mask_variables:
                    result = mask_variable(gl, finding, dry_run=dry_run)
                    if not quiet:
                        click.echo(f"  Variable: {result}", err=True)

    state.save()

    print_findings(all_findings, quiet=quiet)
    print_summary(total_projects, all_findings, quiet=quiet)

    if json_dest:
        write_json(all_findings, dest=None if json_dest == "-" else json_dest)
    if csv_dest:
        write_csv(all_findings, dest=None if csv_dest == "-" else csv_dest)

    sys.exit(1 if all_findings else 0)
```

- [ ] **Step 4: Run tests to verify they pass**

```bash
pytest tests/test_cli.py -v
```

Expected: 10 tests PASSED.

- [ ] **Step 5: Run the full test suite**

```bash
pytest -v
```

Expected: All tests PASSED (no failures).

- [ ] **Step 6: Commit**

```bash
git add gitlab_secret_scanner/cli.py tests/test_cli.py
git commit -m "feat: add CLI entry point wiring all modules together"
```

---

### Task 8: Final wiring check and README

**Files:**
- Create: `README.md`

- [ ] **Step 1: Verify the CLI is installed and shows help**

```bash
gitlab-scan --help
```

Expected: help text listing all flags.

- [ ] **Step 2: Create `README.md`**

```markdown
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
```

- [ ] **Step 3: Run the full test suite one final time**

```bash
pytest -v
```

Expected: All tests PASSED. Verify total count matches sum across all tasks.

- [ ] **Step 4: Commit**

```bash
git add README.md
git commit -m "docs: add README with install and usage instructions"
```
