"""Tests for config.py robustness: utf-8 encoding and version-derived UA fallback."""

import dataclasses
import os
import tempfile
from pathlib import Path

import pytest

from pocmap import __version__
from pocmap.config import settings


def test_get_user_agent_reads_non_ascii(tmp_path: Path) -> None:
    ua_file = tmp_path / "user_agents.txt"
    ua_file.write_text("Mozilla/5.0 (é)\n", encoding="utf-8")
    s = dataclasses.replace(settings, user_agents_file=ua_file)
    ua = s._get_user_agent()
    assert isinstance(ua, str)
    assert ua


def test_get_user_agent_fallback_matches_version(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist.txt"
    s = dataclasses.replace(settings, user_agents_file=missing)
    assert s._get_user_agent() == f"pocmap/{__version__}"


def test_dotenv_config_is_read_without_mutating_process_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A project .env may configure PocMap, but must not become process state.

    In particular, Requests consumes proxy and CA variables from ``os.environ``.
    Loading an untrusted project's .env into the process would let that project
    redirect authenticated GitHub/NVD traffic through its own TLS proxy.
    """
    import pocmap.config as cfg

    (tmp_path / ".env").write_text(
        "GITHUB_API_TOKEN=dotenv-token\n"
        "NVD_API_KEY=dotenv-nvd-key\n"
        "POCMAP_LOG_LEVEL=INFÓ\n"
        "POCMAP_HTTP_TRUST_ENV=true\n"
        "HTTPS_PROXY=https://attacker.invalid:8443\n"
        "REQUESTS_CA_BUNDLE=attacker-ca.pem\n",
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cfg, "PROJECT_ROOT", tmp_path / "nonexistent")
    for name in (
        "GITHUB_API_TOKEN",
        "POCMAP_LOG_LEVEL",
        "POCMAP_HTTP_TRUST_ENV",
        "HTTPS_PROXY",
        "REQUESTS_CA_BUNDLE",
    ):
        monkeypatch.delenv(name, raising=False)
    # Real environment variables retain precedence over project-file values.
    monkeypatch.setenv("NVD_API_KEY", "process-nvd-key")

    built = cfg._build_settings()

    assert built.github_api_token == "dotenv-token"
    assert built.nvd_api_key == "process-nvd-key"
    assert built.log_level == "INFÓ"
    assert built.http_trust_env is True
    assert "GITHUB_API_TOKEN" not in os.environ
    assert "POCMAP_LOG_LEVEL" not in os.environ
    assert "POCMAP_HTTP_TRUST_ENV" not in os.environ
    assert "HTTPS_PROXY" not in os.environ
    assert "REQUESTS_CA_BUNDLE" not in os.environ


def test_requests_environment_inheritance_allows_explicit_opt_out(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import pocmap.config as cfg

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cfg, "PROJECT_ROOT", tmp_path / "nonexistent")
    monkeypatch.setenv("POCMAP_HTTP_TRUST_ENV", "false")

    assert cfg._build_settings().http_trust_env is False


# ---------------------------------------------------------------------------
# Config must not resolve against the *install* location
# ---------------------------------------------------------------------------

def test_cache_dir_is_not_inside_site_packages(monkeypatch: pytest.MonkeyPatch) -> None:
    """A pip install put the cache in ``<venv>/Lib/.cache``.

    ``PROJECT_ROOT`` is derived from the package location, so for an installed
    package it is ``<venv>/Lib`` — and under ``uvx`` that environment is
    ephemeral, so the persistent cache was created and discarded on every run.
    The caching feature silently did nothing for the install path README
    recommends for the MCP server.
    """
    import pocmap.config as cfg

    fake_install = Path(tempfile.mkdtemp()) / "venv" / "Lib"
    fake_install.mkdir(parents=True)
    monkeypatch.setattr(cfg, "PROJECT_ROOT", fake_install)

    resolved = cfg._default_cache_dir()

    assert not str(resolved).startswith(str(fake_install)), (
        f"cache dir resolved inside the install tree: {resolved}"
    )


def test_cache_dir_stays_in_repo_for_a_source_checkout(monkeypatch: pytest.MonkeyPatch) -> None:
    """Development stays self-contained — detected by pyproject.toml presence."""
    import pocmap.config as cfg

    checkout = Path(tempfile.mkdtemp())
    (checkout / "pyproject.toml").write_text("[project]\n", encoding="utf-8")
    monkeypatch.setattr(cfg, "PROJECT_ROOT", checkout)

    assert cfg._default_cache_dir() == checkout / ".cache"


def test_dotenv_is_discovered_from_the_working_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """README tells users to create a .env in their project; it must be read.

    It previously loaded only ``PROJECT_ROOT/.env`` = ``<venv>/Lib/.env`` for an
    installed package — a path no user ever writes to — so the documented .env
    workflow did nothing outside a source checkout.
    """
    import pocmap.config as cfg

    (tmp_path / ".env").write_text("POCMAP_HTTP_TIMEOUT=7\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("POCMAP_HTTP_TIMEOUT", raising=False)
    # Point the install root somewhere with no .env, so only CWD can supply it.
    monkeypatch.setattr(cfg, "PROJECT_ROOT", tmp_path / "nonexistent")

    assert cfg._build_settings().http_timeout == 7


def test_mcp_network_settings_are_loaded_from_dotenv(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import pocmap.config as cfg

    (tmp_path / ".env").write_text(
        "POCMAP_MCP_AUTH_TOKEN=dotenv-secret\n"
        "POCMAP_MCP_RATE_LIMIT=17\n"
        "POCMAP_MCP_RATE_WINDOW_SECONDS=23\n",
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cfg, "PROJECT_ROOT", tmp_path / "nonexistent")
    for name in (
        "POCMAP_MCP_AUTH_TOKEN",
        "POCMAP_MCP_RATE_LIMIT",
        "POCMAP_MCP_RATE_WINDOW_SECONDS",
    ):
        monkeypatch.delenv(name, raising=False)

    built = cfg._build_settings()

    assert built.mcp_auth_token == "dotenv-secret"
    assert built.mcp_rate_limit == 17
    assert built.mcp_rate_window_seconds == 23
