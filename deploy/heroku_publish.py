"""Publish this repository to an existing Heroku container-stack app."""

from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

API_BASE = "https://api.heroku.com"
ACCEPT = "application/vnd.heroku+json; version=3"


def _redact(message: str, secrets: list[str]) -> str:
    for secret in secrets:
        if secret:
            message = message.replace(secret, "[redacted]")
    return message


def _api_request(method: str, path: str, api_key: str,
                 payload: dict | None = None,
                 secrets: list[str] | None = None) -> dict:
    body = json.dumps(payload).encode("utf-8") if payload is not None else None
    request = Request(
        API_BASE + path,
        data=body,
        headers={
            "Accept": ACCEPT,
            "Authorization": "Bearer " + api_key,
            "Content-Type": "application/json",
        },
        method=method,
    )
    try:
        with urlopen(request, timeout=60) as response:
            raw = response.read()
    except HTTPError as exc:
        message = f"Heroku API returned HTTP {exc.code}."
        try:
            response_body = json.loads(exc.read().decode("utf-8"))
            detail = response_body.get("message") if isinstance(response_body, dict) else None
            if detail:
                message += " " + _redact(str(detail), secrets or [])
        except (UnicodeDecodeError, json.JSONDecodeError):
            pass
        raise RuntimeError(message) from None
    except (TimeoutError, URLError):
        if method == "POST":
            raise RuntimeError("Heroku app creation timed out; check the dashboard before retrying.") from None
        raise RuntimeError("Could not reach the Heroku API; check the connection and retry.") from None

    if not raw:
        return {}
    try:
        result = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise RuntimeError("Heroku API returned invalid JSON.") from None
    if not isinstance(result, dict):
        raise RuntimeError("Heroku API returned an unexpected response.")
    return result


def verify_heroku_account(api_key: str, expected_email: str) -> str:
    api_key = api_key.strip()
    expected_email = expected_email.strip()
    if not api_key or not expected_email:
        raise ValueError("Enter both the Heroku email and API key.")
    if "\n" in api_key or "\r" in api_key or "\n" in expected_email or "\r" in expected_email:
        raise ValueError("Heroku credentials must not contain line breaks.")

    account = _api_request("GET", "/account", api_key, secrets=[api_key])
    account_email = account.get("email")
    if not isinstance(account_email, str) or not account_email:
        raise RuntimeError("Heroku did not return an account email for this API key.")
    if account_email.casefold() != expected_email.casefold():
        raise ValueError("The Heroku API key does not belong to the email address entered.")
    return account_email


def create_heroku_app(app_name: str, region: str, team_name: str, api_key: str) -> str:
    app_name = app_name.strip()
    region = region.strip().lower()
    team_name = team_name.strip()
    api_key = api_key.strip()
    if app_name and not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,28}[a-z0-9])?", app_name):
        raise ValueError("Heroku app name must be 1-30 lowercase letters, digits, or internal hyphens.")
    if region not in {"eu", "us"}:
        raise ValueError("Choose the Heroku region eu or us.")
    if not api_key:
        raise ValueError("Enter a Heroku API key.")
    if "\n" in api_key or "\r" in api_key or "\n" in team_name or "\r" in team_name:
        raise ValueError("Heroku app fields must not contain line breaks.")

    payload = {"region": region, "stack": "container"}
    if app_name:
        payload["name"] = app_name
    path = "/apps"
    if team_name:
        payload["team"] = team_name
        path = "/teams/apps"

    created_app = _api_request("POST", path, api_key, payload, secrets=[api_key])
    created_name = created_app.get("name")
    if not isinstance(created_name, str) or not created_name:
        raise RuntimeError("Heroku created no app name in its response.")
    return created_name


def _git_run(args: list[str], repo_path: Path, env: dict[str, str],
             secrets: list[str] | None = None) -> None:
    try:
        result = subprocess.run(
            args, cwd=repo_path, env=env, text=True,
            capture_output=True, timeout=1800, check=False,
        )
    except subprocess.TimeoutExpired:
        raise RuntimeError("Heroku Git deployment timed out; check the app's Activity page before retrying.") from None
    if result.returncode:
        detail = _redact((result.stderr or result.stdout or "").strip(), secrets or [])
        suffix = f": {detail[-1500:]}" if detail else ""
        raise RuntimeError(
            f"Heroku Git command failed with exit code {result.returncode}; "
            f"check the app stack, API-key access, and Heroku Activity page{suffix}"
        )


def deploy_heroku(app_name: str, api_key: str, config_vars: dict[str, str],
                  repo_path: str | Path) -> str:
    """Configure an existing Heroku app and push the checked-out repository."""
    app_name = app_name.strip()
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", app_name):
        raise ValueError("Heroku app name must contain lowercase letters, digits, or internal hyphens.")
    if not api_key.strip():
        raise ValueError("Enter a Heroku API key.")
    if "DATABASE_URL" in config_vars:
        raise ValueError("Do not send DATABASE_URL from Colab; attach PostgreSQL to the Heroku app first.")
    if not all(re.fullmatch(r"[A-Z][A-Z0-9_]*", key) for key in config_vars):
        raise ValueError("A Heroku config-variable name is invalid.")

    checkout = Path(repo_path)
    if not (checkout / "heroku.yml").is_file() or not (checkout / "Dockerfile").is_file():
        raise ValueError("The checked-out repository must contain heroku.yml and Dockerfile.")

    api_key = api_key.strip()
    path = "/apps/" + quote(app_name, safe="")
    app = _api_request("GET", path, api_key)
    stack = app.get("stack")
    stack_name = stack.get("name") if isinstance(stack, dict) else stack
    if stack_name != "container":
        raise ValueError(
            "This Heroku app must use the container stack. Set it with "
            f"`heroku stack:set container -a {app_name}`, then retry."
        )

    current_vars = _api_request("GET", path + "/config-vars", api_key)
    database_url = current_vars.get("DATABASE_URL")
    if not isinstance(database_url, str) or not database_url.startswith(
            ("postgres://", "postgresql://")):
        raise ValueError(
            "Attach a Heroku Postgres database to this app first; its DATABASE_URL must be present."
        )

    secret_values = [api_key, *config_vars.values()]
    _api_request(
        "PATCH", path + "/config-vars", api_key, config_vars,
        secrets=secret_values,
    )

    with tempfile.TemporaryDirectory(prefix="heroku-git-auth-") as auth_dir:
        askpass = Path(auth_dir) / "askpass.sh"
        askpass.write_text(
            "#!/bin/sh\n"
            "case \"$1\" in\n"
            "  *sername*) printf '%s\\n' 'heroku' ;;\n"
            "  *assword*) printf '%s\\n' \"$HEROKU_API_KEY\" ;;\n"
            "  *) exit 1 ;;\n"
            "esac\n",
            encoding="utf-8",
        )
        askpass.chmod(0o700)
        git_env = os.environ.copy()
        git_env.update({
            "GIT_ASKPASS": str(askpass),
            "GIT_ASKPASS_REQUIRE": "force",
            "GIT_TERMINAL_PROMPT": "0",
            "HEROKU_API_KEY": api_key,
        })
        if (checkout / ".git" / "shallow").is_file():
            _git_run(["git", "fetch", "--unshallow"], checkout, git_env, secrets=[api_key])
        _git_run(
            ["git", "remote", "add", "heroku",
             f"https://git.heroku.com/{app_name}.git"],
            checkout, git_env, secrets=[api_key],
        )
        _git_run(["git", "push", "heroku", "HEAD:main"], checkout, git_env, secrets=[api_key])

    return (
        f"Heroku build submitted for {app_name}. Scale one worker dyno in the "
        "Heroku dashboard when ready; dyno scaling may incur charges."
    )
