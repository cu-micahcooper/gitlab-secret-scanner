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
