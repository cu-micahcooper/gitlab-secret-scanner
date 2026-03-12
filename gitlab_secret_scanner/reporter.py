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
