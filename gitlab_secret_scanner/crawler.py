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
        try:
            subprocess.run(
                ["git", "clone", "--quiet", authed_url, str(repo_path)],
                check=True,
                capture_output=True,
                text=True,
            )
        except subprocess.CalledProcessError as e:
            raise RuntimeError(
                f"git clone failed for {http_url}: exit {e.returncode}"
            ) from None
        yield repo_path
