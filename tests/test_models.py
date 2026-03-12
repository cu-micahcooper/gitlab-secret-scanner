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
    expected_keys = {
        "rule_id", "description", "secret", "file", "line",
        "commit", "author", "date", "project_id", "project_path", "project_url",
    }
    assert set(d.keys()) == expected_keys
    assert d["rule_id"] == "gitlab-pat"
    assert d["project_id"] == 1234
    assert d["line"] == 42
