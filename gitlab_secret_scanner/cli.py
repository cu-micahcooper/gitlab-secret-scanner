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
                    project_url=proj.http_url_to_repo.removesuffix(".git"),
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
