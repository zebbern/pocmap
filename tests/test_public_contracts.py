"""Executable checks for release metadata and published usage contracts."""

from __future__ import annotations

import io
import json
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest

import pocmap.utils.http as http_mod
from pocmap.mcp import server as mcp_server_module
from pocmap.mcp_server import mcp
from pocmap.utils.cache import HTTPCache
from scripts import generate_mcp_docs, live_smoke, validate_release
from scripts.validate_public_contracts import (
    _documented_commands,
    _manifest_errors,
    _validate_cli_command,
    _validate_mcp_command,
    _validate_python_snippet,
    validate_repository_contracts,
    validate_workflow_contracts,
)
from scripts.validate_release import ContractError, validate_release_metadata

ROOT = Path(__file__).resolve().parents[1]


def _release_fixture(tmp_path: Path, *, version: str = "2.8.2") -> Path:
    package = tmp_path / "src" / "pocmap"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text(
        f'__version__ = "{version}"\n', encoding="utf-8"
    )
    (tmp_path / "CHANGELOG.md").write_text(
        f"# Changelog\n\n## [Unreleased]\n\n## [{version}] - 2026-08-03\n",
        encoding="utf-8",
    )
    return tmp_path


def _write_distribution_pair(dist: Path, *, wheel_version: str, sdist_version: str) -> None:
    dist.mkdir()
    wheel = dist / f"pocmap-{wheel_version}-py3-none-any.whl"
    with zipfile.ZipFile(wheel, "w") as archive:
        archive.writestr(
            f"pocmap-{wheel_version}.dist-info/METADATA",
            f"Metadata-Version: 2.4\nName: pocmap\nVersion: {wheel_version}\n",
        )

    sdist = dist / f"pocmap-{sdist_version}.tar.gz"
    metadata = (
        f"Metadata-Version: 2.4\nName: pocmap\nVersion: {sdist_version}\n"
    ).encode()
    info = tarfile.TarInfo(f"pocmap-{sdist_version}/PKG-INFO")
    info.size = len(metadata)
    nested_metadata = b"Metadata-Version: 2.4\nName: pocmap\nVersion: 0.0.0\n"
    nested = tarfile.TarInfo(
        f"pocmap-{sdist_version}/src/pocmap.egg-info/PKG-INFO"
    )
    nested.size = len(nested_metadata)
    with tarfile.open(sdist, "w:gz") as archive:
        archive.addfile(info, io.BytesIO(metadata))
        archive.addfile(nested, io.BytesIO(nested_metadata))


def test_release_metadata_accepts_matching_tag_version_and_changelog(tmp_path: Path) -> None:
    root = _release_fixture(tmp_path)

    assert validate_release_metadata(root, tag="v2.8.2") == "2.8.2"


def test_release_metadata_rejects_tag_that_differs_from_package(tmp_path: Path) -> None:
    root = _release_fixture(tmp_path)

    with pytest.raises(ContractError, match="does not match package version"):
        validate_release_metadata(root, tag="v2.8.1")


def test_release_metadata_requires_current_changelog_section(tmp_path: Path) -> None:
    root = _release_fixture(tmp_path)
    (root / "CHANGELOG.md").write_text(
        "# Changelog\n\n## [Unreleased]\n\n## [2.8.1] - 2026-08-03\n",
        encoding="utf-8",
    )

    with pytest.raises(ContractError, match="CHANGELOG.md has no section"):
        validate_release_metadata(root, tag=None)


def test_release_tag_requires_empty_unreleased_section(tmp_path: Path) -> None:
    root = _release_fixture(tmp_path)
    (root / "CHANGELOG.md").write_text(
        "# Changelog\n\n## [Unreleased]\n\n### Fixed\n\n- Pending change.\n\n"
        "## [2.8.2] - 2026-08-03\n",
        encoding="utf-8",
    )

    assert validate_release_metadata(root, tag=None) == "2.8.2"
    with pytest.raises(ContractError, match="Unreleased section must be empty"):
        validate_release_metadata(root, tag="v2.8.2")


def test_release_metadata_rejects_noncanonical_version_and_tag(tmp_path: Path) -> None:
    root = _release_fixture(tmp_path, version="2.8.2junk")

    with pytest.raises(ContractError, match="valid canonical PEP 440"):
        validate_release_metadata(root, tag="v2.8.2junk")


def test_release_artifacts_must_match_package_version(tmp_path: Path) -> None:
    dist = tmp_path / "dist"
    _write_distribution_pair(dist, wheel_version="2.8.1", sdist_version="2.8.2")

    with pytest.raises(ContractError, match="wheel version"):
        validate_release.validate_release_artifacts(dist, expected_version="2.8.2")


def test_release_artifacts_accept_matching_wheel_and_sdist(tmp_path: Path) -> None:
    dist = tmp_path / "dist"
    _write_distribution_pair(dist, wheel_version="2.8.2", sdist_version="2.8.2")

    validate_release.validate_release_artifacts(dist, expected_version="2.8.2")


def test_release_artifacts_report_invalid_filenames_as_contract_errors(
    tmp_path: Path,
) -> None:
    dist = tmp_path / "dist"
    _write_distribution_pair(dist, wheel_version="bad", sdist_version="2.8.2")

    with pytest.raises(ContractError, match="Invalid wheel filename"):
        validate_release.validate_release_artifacts(dist, expected_version="2.8.2")


def test_cli_contract_executes_instead_of_converting_command_to_help() -> None:
    error = _validate_cli_command(
        Path("docs/example.md"),
        "pocmap lookup CVE-2021-44228 --definitely-invalid",
    )

    assert error is not None
    assert "invalid CLI command" in error


def test_cli_contract_isolates_and_restores_shared_http_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    shared_cache = HTTPCache(tmp_path / "shared-cache")

    def fail_if_used(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("public-contract validation leaked into the process cache")

    monkeypatch.setattr(shared_cache, "peek", fail_if_used)
    monkeypatch.setattr(http_mod, "_cache", shared_cache)

    error = _validate_cli_command(
        Path("docs/example.md"),
        "pocmap cpe2cve cpe:2.3:a:apache:log4j:2.0",
    )

    assert error is None
    assert http_mod._cache is shared_cache


def test_mcp_contract_rejects_version_on_uvx_executable() -> None:
    error = _validate_mcp_command(
        Path("docs/example.md"),
        "uvx --from 'pocmap[server]' pocmap-mcp@2.8.2 --help",
    )

    assert error is not None
    assert "--from" in error


def test_mcp_contract_accepts_version_on_uvx_package_requirement() -> None:
    error = _validate_mcp_command(
        Path("docs/example.md"),
        "uvx --from 'pocmap[server]==2.8.2' pocmap-mcp --help",
    )

    assert error is None


def test_mcp_http_alias_and_bind_args_reach_sdk(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: dict[str, object] = {}

    async def fake_serve_network(transport: str, host: str, port: int) -> None:
        seen.update({"transport": transport, "host": host, "port": port})

    monkeypatch.setattr(mcp_server_module, "_serve_network", fake_serve_network)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "pocmap-mcp",
            "--transport",
            "http",
            "--host",
            "127.0.0.2",
            "--port",
            "9123",
        ],
    )

    mcp_server_module.main()

    assert seen == {
        "transport": "streamable-http",
        "host": "127.0.0.2",
        "port": 9123,
    }


def test_documented_commands_preserve_uvx_package_requirement(tmp_path: Path) -> None:
    command = "uvx --from 'pocmap[server]' pocmap-mcp@2.8.2 --help"
    readme = tmp_path / "README.md"
    readme.write_text(f"```bash\n{command}\n```\n", encoding="utf-8")
    (tmp_path / "docs").mkdir()
    (tmp_path / "examples").mkdir()

    assert (readme, command) in list(_documented_commands(tmp_path))


def test_nested_markdown_python_contract_is_discovered_and_resolves_imports(
    tmp_path: Path,
) -> None:
    (tmp_path / "README.md").write_text("# Example\n", encoding="utf-8")
    (tmp_path / "docs").mkdir()
    nested = tmp_path / "examples" / "nested" / "README.md"
    nested.parent.mkdir(parents=True)
    command = 'python -c "from pocmap import definitely_missing"'
    nested.write_text(f"```bash\n{command}\n```\n", encoding="utf-8")

    discovered = list(_documented_commands(tmp_path))

    assert (nested, command) in discovered
    error = _validate_python_snippet(
        *next(item for item in discovered if item == (nested, command))
    )

    assert error is not None
    assert "definitely_missing" in error


def test_documented_commands_include_yaml_examples(tmp_path: Path) -> None:
    (tmp_path / "README.md").write_text("# Example\n", encoding="utf-8")
    (tmp_path / "docs").mkdir()
    examples = tmp_path / "examples"
    examples.mkdir()
    workflow = examples / "consumer.yml"
    workflow.write_text(
        "jobs:\n  scan:\n    steps:\n      - run: pocmap lookup CVE-2021-44228\n",
        encoding="utf-8",
    )

    assert (workflow, "pocmap lookup CVE-2021-44228") in list(
        _documented_commands(tmp_path)
    )


def test_manifest_requires_critical_nullable_and_source_health_semantics(
    tmp_path: Path,
) -> None:
    (tmp_path / "mcp_config.json").write_text(
        (ROOT / "mcp_config.json").read_text(encoding="utf-8"), encoding="utf-8"
    )
    (tmp_path / "pyproject.toml").write_text(
        (ROOT / "pyproject.toml").read_text(encoding="utf-8"), encoding="utf-8"
    )
    manifest_path = tmp_path / "mcp_config.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["tools"]["check_kev_status"]["output_schema"] = (
        "object - {cve_id, in_kev_catalog:boolean}"
    )
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    assert any("check_kev_status output_schema" in error for error in _manifest_errors(tmp_path))


def test_generated_mcp_docs_check_detects_temp_drift(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(generate_mcp_docs, "OUT", tmp_path)
    tools = list(generate_mcp_docs.anyio.run(mcp.list_tools))
    assert generate_mcp_docs.write_tools_page(tools)
    generated = tmp_path / "mcp-tools.md"
    generated.write_text(generated.read_text(encoding="utf-8") + "stale\n", encoding="utf-8")

    assert not generate_mcp_docs.write_tools_page(tools, check=True)


def test_live_smoke_requires_github_itself_to_be_healthy() -> None:
    sources = [
        {"source": "github", "status": "upstream_error"},
        {"source": "nvd", "status": "ok"},
    ]

    with pytest.raises(RuntimeError, match="GitHub source"):
        live_smoke._assert_source_health(
            sources, context="generate_json_report", required_source="github"
        )


def test_live_smoke_requires_log4shell_github_poc_in_report() -> None:
    standalone = [{"url": "https://github.com/example/log4shell-poc"}]
    report = [{"url": "https://example.com/unrelated", "source": "exploitdb"}]

    with pytest.raises(RuntimeError, match="Log4Shell GitHub PoC"):
        live_smoke._assert_known_exploit_retained(standalone, report)


def test_repository_public_contracts_are_executable_and_match_runtime() -> None:
    assert validate_repository_contracts(ROOT) == []


def test_release_and_scheduled_workflows_keep_product_smoke_gates() -> None:
    assert validate_workflow_contracts(ROOT) == []
