import json
import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).parent.parent))

from deploy import heroku_publish


class FakeResponse:
    def __init__(self, value):
        self.value = value

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return None

    def read(self):
        return json.dumps(self.value).encode()


def setup_repo(path):
    (path / "Dockerfile").write_text("FROM python:3.12-slim", encoding="utf-8")
    (path / "heroku.yml").write_text("build: {}", encoding="utf-8")


def test_heroku_deploy_requires_postgres_before_setting_config(tmp_path, monkeypatch):
    setup_repo(tmp_path)
    responses = iter([
        FakeResponse({"stack": {"name": "container"}}),
        FakeResponse({}),
    ])
    requests = []
    monkeypatch.setattr(heroku_publish, "urlopen",
                        lambda request, timeout: (requests.append(request) or next(responses)))

    try:
        heroku_publish.deploy_heroku(
            "my-bot", "api-key", {"API_ID": "1"}, tmp_path)
        raise AssertionError("a missing DATABASE_URL should stop deployment")
    except ValueError as exc:
        assert "Heroku Postgres" in str(exc)

    assert len(requests) == 2
    assert not any(request.method == "PATCH" for request in requests)


def test_heroku_deploy_sets_config_and_pushes_worker(tmp_path, monkeypatch):
    setup_repo(tmp_path)
    responses = iter([
        FakeResponse({"stack": {"name": "container"}}),
        FakeResponse({"DATABASE_URL": "postgres://private"}),
        FakeResponse({"API_ID": "1"}),
    ])
    requests = []
    commands = []
    monkeypatch.setattr(heroku_publish, "urlopen",
                        lambda request, timeout: (requests.append(request) or next(responses)))

    def fake_run(args, **kwargs):
        commands.append(args)
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(heroku_publish.subprocess, "run", fake_run)

    message = heroku_publish.deploy_heroku(
        "my-bot", "api-key", {"API_ID": "1"}, tmp_path)

    assert requests[2].method == "PATCH"
    assert json.loads(requests[2].data) == {"API_ID": "1"}
    assert commands[-1] == ["git", "push", "heroku", "HEAD:main"]
    assert "Scale one worker dyno" in message


def test_verify_heroku_account_checks_entered_email(monkeypatch):
    requests = []

    def fake_api_request(method, path, api_key, payload=None, secrets=None):
        requests.append((method, path, api_key, payload))
        return {"email": "owner@example.com"}

    monkeypatch.setattr(heroku_publish, "_api_request", fake_api_request)

    assert heroku_publish.verify_heroku_account(
        " api-key ", "OWNER@example.com") == "owner@example.com"
    assert requests == [("GET", "/account", "api-key", None)]

    try:
        heroku_publish.verify_heroku_account("api-key", "other@example.com")
        raise AssertionError("an email mismatch should be rejected")
    except ValueError as exc:
        assert "does not belong" in str(exc)


def test_create_heroku_app_supports_personal_and_team_apps(monkeypatch):
    requests = []

    def fake_api_request(method, path, api_key, payload=None, secrets=None):
        requests.append((method, path, payload))
        return {"name": payload.get("name", "generated-app")}

    monkeypatch.setattr(heroku_publish, "_api_request", fake_api_request)

    assert heroku_publish.create_heroku_app("", "eu", "", "api-key") == "generated-app"
    assert heroku_publish.create_heroku_app(
        "my-app", "us", "my-team", "api-key") == "my-app"
    assert requests == [
        ("POST", "/apps", {"region": "eu", "stack": "container"}),
        ("POST", "/teams/apps", {
            "region": "us", "stack": "container", "name": "my-app", "team": "my-team",
        }),
    ]


def test_create_heroku_app_rejects_invalid_name_before_api_call(monkeypatch):
    monkeypatch.setattr(
        heroku_publish, "_api_request",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("API should not be called")),
    )

    try:
        heroku_publish.create_heroku_app("Bad Name", "us", "", "api-key")
        raise AssertionError("invalid app names should be rejected")
    except ValueError as exc:
        assert "app name" in str(exc)
