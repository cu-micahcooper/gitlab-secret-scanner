from pathlib import Path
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
    def mock_run(cmd, **kwargs):
        # Create the repo directory that git clone would create
        # cmd is ["git", "clone", authed_url, repo_path, "--quiet"]
        repo_path = Path(cmd[3])
        repo_path.mkdir(parents=True, exist_ok=True)
        return MagicMock(returncode=0)

    run_mock = mocker.patch("gitlab_secret_scanner.crawler.subprocess.run", side_effect=mock_run)

    with clone_repo("https://gitlab.com/org/repo.git", token="mytoken") as path:
        assert path.exists()
        run_mock.assert_called_once()
        cmd = run_mock.call_args[0][0]
        assert "oauth2:mytoken@gitlab.com" in cmd[2]

    # After context exits, the temp dir is cleaned up
    assert not path.parent.exists()
