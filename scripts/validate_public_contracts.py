#!/usr/bin/env python3
"""Execute public CLI examples and compare the MCP manifest with the live server."""

from __future__ import annotations

import ast
import importlib
import json
import logging
import os
import re
import shlex
import sys
from collections.abc import Iterable, Iterator
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any
from unittest.mock import patch

import anyio
from click import UsageError, unstyle
from typer.testing import CliRunner

import pocmap.utils.http as http_mod
from pocmap import __version__
from pocmap.cli import app
from pocmap.config import settings
from pocmap.mcp import server as mcp_server_module
from pocmap.mcp_server import mcp
from pocmap.utils.exit_codes import ExitCode

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - Python 3.10 CI path
    import tomli as tomllib


ROOT = Path(__file__).resolve().parents[1]
_RUNNER = CliRunner()
_TEMPLATE_RE = re.compile(r"\{\{[^{}]+\}\}")
_COMMENT_RE = re.compile(r"\s+#.*$")
_ACTION_REF_RE = re.compile(r"\buses:\s*([^\s#]+)")
_PINNED_ACTION_RE = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")
_INPUT_TYPES = {"array", "boolean", "integer", "number", "object", "string"}
_CRITICAL_OUTPUT_TERMS = {
    "lookup_cve": (
        "epss_source:{status",
        "kev_status:boolean|null",
        "kev_source:{status",
    ),
    "check_kev_status": (
        "kev_status:boolean|null",
        "in_kev_catalog:boolean|null",
        "available:boolean",
        "source:{status",
        "not a negative",
    ),
    "discover_package_cves": (
        "search_sources[]",
        "kev_status:boolean|null",
        "unavailable/not queried",
        "not a negative",
    ),
    "find_recent_exploits": (
        "complete:boolean",
        "sources[{source,status",
        "has_poc:boolean|null",
        "partial, not a negative",
    ),
    "find_bug_bounty_reports": ("has_poc:boolean|null", "sources[{source,status"),
    "find_practice_labs": ("sources[{source,status",),
    "find_vulhub_docker": ("sources[{source,status", "not found:false"),
    "generate_json_report": ("sources[{source,status", "cisa_kev"),
}


def _walk_commands(value: Any) -> Iterator[str]:
    if isinstance(value, dict):
        command = value.get("command")
        if isinstance(command, str):
            yield command
        for child in value.values():
            yield from _walk_commands(child)
    elif isinstance(value, list):
        for child in value:
            yield from _walk_commands(child)


def _logical_lines(lines: Iterable[str]) -> Iterator[str]:
    pending = ""
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if pending:
            line = f"{pending} {line}"
            pending = ""
        if line.endswith("\\"):
            pending = line[:-1].rstrip()
            continue
        yield line
    if pending:
        yield pending


def _markdown_code_lines(path: Path) -> Iterator[str]:
    """Yield fenced code only, avoiding prose that happens to mention pocmap."""
    in_fence = False
    shell_fence = False
    for raw in path.read_text(encoding="utf-8").splitlines():
        stripped = raw.lstrip()
        if stripped.startswith("```"):
            if in_fence:
                in_fence = False
                shell_fence = False
            else:
                language = stripped[3:].strip().lower()
                in_fence = True
                shell_fence = language in {
                    "",
                    "bash",
                    "console",
                    "powershell",
                    "sh",
                    "shell",
                }
            continue
        if in_fence and shell_fence:
            yield raw


def _yaml_run_lines(path: Path) -> Iterator[str]:
    """Yield shell lines from scalar and block ``run`` steps in example YAML."""
    lines = path.read_text(encoding="utf-8").splitlines()
    index = 0
    while index < len(lines):
        raw = lines[index]
        match = re.match(r"^(?P<indent>\s*)(?:-\s+)?run:\s*(?P<value>.*)$", raw)
        if match is None:
            index += 1
            continue
        value = match.group("value").strip()
        if value not in {"|", ">", "|-", ">-"}:
            if value:
                yield value
            index += 1
            continue

        parent_indent = len(match.group("indent"))
        block: list[str] = []
        index += 1
        while index < len(lines):
            child = lines[index]
            if child.strip() and len(child) - len(child.lstrip()) <= parent_indent:
                break
            if child.strip():
                block.append(child.strip())
            index += 1
        yield from _logical_lines(block)


def _commands_from_lines(path: Path, lines: Iterable[str]) -> Iterator[tuple[Path, str]]:
    for line in _logical_lines(lines):
        if "pocmap-mcp" in line:
            executable_index = line.index("pocmap-mcp")
            uvx_index = line.rfind("uvx", 0, executable_index)
            start = uvx_index if uvx_index >= 0 else executable_index
            yield path, line[start:].strip()
            continue
        python_snippet = re.search(r'(?:^|[|;]\s*)(python\s+-c\s+.+)$', line)
        if python_snippet and "pocmap" in python_snippet.group(1):
            yield path, python_snippet.group(1).strip()
            continue
        match = re.search(
            r"(?:^|[|;]\s*)(python\s+-m\s+pocmap(?:\.mcp_server)?(?:\s+.+)?|"
            r"pocmap(?:-mcp)?(?:\s+.+)?)$",
            line,
        )
        if match:
            yield path, match.group(1).strip()


def _documented_commands(root: Path) -> Iterator[tuple[Path, str]]:
    paths = [
        root / "README.md",
        root / ".claude" / "skills" / "pocmap-agent" / "SKILL.md",
        *sorted((root / "docs").rglob("*.md")),
        *sorted((root / "examples").rglob("*.md")),
        *sorted(
            (root / ".claude" / "skills" / "pocmap-agent" / "references").glob(
                "*.md"
            )
        ),
    ]
    for path in paths:
        if path.is_file():
            yield from _commands_from_lines(path, _markdown_code_lines(path))
    for path in sorted((root / "examples").glob("*.sh")):
        yield from _commands_from_lines(
            path, path.read_text(encoding="utf-8").splitlines()
        )
    yaml_paths = [
        *sorted((root / "examples").glob("*.yml")),
        *sorted((root / "examples").glob("*.yaml")),
    ]
    for path in yaml_paths:
        yield from _commands_from_lines(path, _yaml_run_lines(path))


def _playbook_commands(root: Path) -> Iterator[tuple[Path, str]]:
    playbooks = root / "src" / "pocmap" / "bugbounty" / "playbooks"
    for path in sorted(playbooks.glob("*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        for command in _walk_commands(data):
            yield path, command


def _replace_placeholders(command: str) -> str:
    replacements = {
        "{{CVE_ID}}": "CVE-2021-44228",
        "$CVE": "CVE-2021-44228",
        '"$CVE"': "CVE-2021-44228",
        '"$SINCE"': "24h",
        '"$SEV"': "critical",
        '"$FORMAT"': "json",
    }
    for source, replacement in replacements.items():
        command = command.replace(source, replacement)
    return _TEMPLATE_RE.sub("VALUE", command)


def _command_tokens(command: str) -> list[str]:
    cleaned = _COMMENT_RE.sub("", _replace_placeholders(command)).strip()
    tokens = shlex.split(cleaned, posix=True)
    for marker in ("|", ">", ">>", "&&", ";"):
        if marker in tokens:
            tokens = tokens[: tokens.index(marker)]
    return tokens


def _validate_cli_command(path: Path, command: str) -> str | None:
    try:
        tokens = _command_tokens(command)
    except ValueError as exc:
        return f"{path}: cannot parse {command!r}: {exc}"
    if tokens[:3] == ["python", "-m", "pocmap"]:
        args = tokens[3:]
    elif tokens and tokens[0] == "pocmap":
        args = tokens[1:]
    else:
        return None
    if "--offline" not in args:
        args.insert(0, "--offline")
    if "doctor" in args and "--offline" not in args[args.index("doctor") + 1 :]:
        args.append("--offline")

    original_offline = settings.offline
    original_cache_dir = settings.cache_dir
    original_poc_source_dir = settings.poc_source_dir
    original_http_cache = http_mod._cache
    original_log_disable = logging.root.manager.disable
    original_cwd = Path.cwd()
    try:
        logging.disable(logging.CRITICAL)
        with TemporaryDirectory(prefix="pocmap-contract-") as temp_dir:
            workspace = Path(temp_dir)
            (workspace / "out").mkdir()
            (workspace / "cves.txt").write_text("CVE-2021-44228\n", encoding="utf-8")
            object.__setattr__(settings, "cache_dir", workspace / ".pocmap-cache")
            object.__setattr__(settings, "poc_source_dir", workspace / ".poc-source")
            http_mod._cache = None
            try:
                os.chdir(workspace)
                result = _RUNNER.invoke(app, args, input="")
            finally:
                os.chdir(original_cwd)
    finally:
        logging.disable(original_log_disable)
        object.__setattr__(settings, "offline", original_offline)
        object.__setattr__(settings, "cache_dir", original_cache_dir)
        object.__setattr__(settings, "poc_source_dir", original_poc_source_dir)
        http_mod._cache = original_http_cache

    accepted = {
        int(ExitCode.OK),
        int(ExitCode.NO_RESULTS),
        int(ExitCode.NOT_FOUND),
        int(ExitCode.UPSTREAM_ERROR),
        int(ExitCode.POLICY_FAIL),
    }
    exception: BaseException | None = result.exception
    usage_error = False
    while exception is not None:
        if isinstance(exception, UsageError):
            usage_error = True
            break
        exception = exception.__cause__ or exception.__context__
    raw_output = result.stderr or result.stdout
    usage_output = (
        result.exit_code == 2
        and unstyle(raw_output).lstrip().startswith("Usage:")
    )
    if result.exit_code not in accepted or usage_error or usage_output:
        raw_lines = raw_output.strip().splitlines()
        ascii_lines = [
            line.encode("ascii", errors="ignore").decode().strip(" |")
            for line in raw_lines
        ]
        detail = next((line for line in reversed(ascii_lines) if line), "parse failed")
        return f"{path}: invalid CLI command {command!r}: {detail}"
    return None


def _validate_mcp_command(path: Path, command: str) -> str | None:
    """Run the real MCP argument parser while replacing only server startup."""
    try:
        tokens = _command_tokens(command)
    except ValueError as exc:
        return f"{path}: cannot parse {command!r}: {exc}"
    if tokens[:3] == ["python", "-m", "pocmap.mcp_server"]:
        args = tokens[3:]
    elif any(token.startswith("pocmap-mcp@") for token in tokens):
        return (
            f"{path}: invalid MCP command {command!r}: pin the package with "
            "--from 'pocmap[server]==X.Y.Z'; keep the executable as pocmap-mcp"
        )
    elif "pocmap-mcp" in tokens:
        args = tokens[tokens.index("pocmap-mcp") + 1 :]
    else:
        return None

    async def _skip_network_startup(
        _transport: str, _host: str, _port: int
    ) -> None:
        return None

    output = StringIO()
    try:
        with (
            patch.object(mcp_server_module.mcp, "run"),
            patch.object(
                mcp_server_module,
                "_serve_network",
                _skip_network_startup,
            ),
            patch.object(mcp_server_module.logger, "info"),
            patch.object(sys, "argv", ["pocmap-mcp", *args]),
            redirect_stdout(output),
            redirect_stderr(output),
        ):
            mcp_server_module.main()
    except SystemExit as exc:
        if exc.code in (None, 0):
            return None
        detail = output.getvalue().strip().splitlines()[-1]
        return f"{path}: invalid MCP command {command!r}: {detail}"
    return None


def _validate_python_snippet(path: Path, command: str) -> str | None:
    if not command.startswith("python -c "):
        return None
    try:
        tokens = _command_tokens(command)
        if len(tokens) < 3 or tokens[:2] != ["python", "-c"]:
            return f"{path}: malformed python -c command {command!r}"
        source = tokens[2]
        tree = ast.parse(source, filename=f"{path}:command", mode="exec")
        compile(tree, f"{path}:command", "exec")
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    importlib.import_module(alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module:
                module = importlib.import_module(node.module)
                for alias in node.names:
                    if alias.name != "*" and not hasattr(module, alias.name):
                        raise ImportError(
                            f"cannot import name {alias.name!r} from {node.module!r}"
                        )
    except (ImportError, SyntaxError, ValueError) as exc:
        return f"{path}: invalid python -c command {command!r}: {exc}"
    return None


def _runtime_tools() -> dict[str, Any]:
    return {tool.name: tool for tool in anyio.run(mcp.list_tools)}


def _schema_types(schema: dict[str, Any]) -> set[str]:
    declared = schema.get("type")
    if isinstance(declared, str):
        return {declared}
    variants = schema.get("anyOf")
    if isinstance(variants, list):
        return {
            item["type"]
            for item in variants
            if isinstance(item, dict) and isinstance(item.get("type"), str)
        } - {"null"}
    return set()


def _manifest_errors(root: Path) -> list[str]:
    errors: list[str] = []
    manifest = json.loads((root / "mcp_config.json").read_text(encoding="utf-8"))
    tools = _runtime_tools()
    manifest_tools = manifest.get("tools") or {}
    if manifest.get("version") != __version__:
        errors.append(
            f"mcp_config.json version {manifest.get('version')!r} != package {__version__!r}"
        )
    if set(manifest_tools) != set(tools):
        errors.append("mcp_config.json tool names differ from the registered MCP server")
    for name in sorted(set(manifest_tools) & set(tools)):
        manifest_tool = manifest_tools[name]
        documented_schema = manifest_tool.get("input_schema") or {}
        registered_schema = tools[name].input_schema or {}
        documented = set(documented_schema)
        registered_properties = registered_schema.get("properties") or {}
        registered = set(registered_properties)
        if documented != registered:
            errors.append(
                f"mcp_config.json {name} inputs {sorted(documented)} != live {sorted(registered)}"
            )
        for parameter in sorted(documented & registered):
            description = documented_schema[parameter]
            documented_type = (
                description.split(maxsplit=1)[0].lower()
                if isinstance(description, str) and description.strip()
                else ""
            )
            live_types = _schema_types(registered_properties[parameter])
            if documented_type not in _INPUT_TYPES or documented_type not in live_types:
                errors.append(
                    f"mcp_config.json {name}.{parameter} type {documented_type!r} "
                    f"!= live {sorted(live_types)}"
                )

        output_description = manifest_tool.get("output_schema")
        live_output = tools[name].output_schema or {}
        if not isinstance(output_description, str) or not output_description.startswith(
            f"{live_output.get('type')} -"
        ):
            errors.append(
                f"mcp_config.json {name} output_schema must describe the live "
                f"{live_output.get('type')!r} output type"
            )

    for name, terms in _CRITICAL_OUTPUT_TERMS.items():
        output_description = str(
            (manifest_tools.get(name) or {}).get("output_schema") or ""
        ).lower()
        missing = [term for term in terms if term not in output_description]
        if missing:
            errors.append(
                f"mcp_config.json {name} output_schema omits critical semantics: "
                f"{', '.join(missing)}"
            )

    exploit_resource = str(
        ((manifest.get("resources") or {}).get("exploits://{cve_id}") or {}).get(
            "description"
        )
        or ""
    ).lower()
    if "source health" not in exploit_resource or "incomplete" not in exploit_resource:
        errors.append(
            "mcp_config.json exploits resource must document source health for incomplete lookups"
        )

    for name, entry_point in (manifest.get("entry_points") or {}).items():
        command = entry_point.get("command")
        args = entry_point.get("args") or []
        if not isinstance(command, str) or not isinstance(args, list):
            errors.append(f"mcp_config.json entry point {name!r} is malformed")
            continue
        rendered = shlex.join([command, *(str(arg) for arg in args)])
        parser_error = _validate_mcp_command(root / "mcp_config.json", rendered)
        if parser_error:
            errors.append(parser_error)

    uvx_args = ((manifest.get("entry_points") or {}).get("stdio_uvx") or {}).get("args")
    if not isinstance(uvx_args, list) or "pocmap[server]" not in uvx_args:
        errors.append("mcp_config.json stdio_uvx must install the pocmap[server] extra")

    pyproject = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    project = pyproject["project"]
    requirements = [*project["dependencies"], *project["optional-dependencies"]["server"]]
    package_rows = manifest.get("dependencies", {}).get("packages") or []
    for package in ("pydantic", "mcp"):
        expected = next(req for req in requirements if re.match(rf"^{package}(?:\W|$)", req))
        if expected not in package_rows:
            errors.append(f"mcp_config.json must list the live requirement {expected!r}")
    return errors


def _action_pin_errors(name: str, text: str) -> list[str]:
    errors: list[str] = []
    for match in _ACTION_REF_RE.finditer(text):
        reference = match.group(1)
        if reference.startswith("./"):
            continue
        if _PINNED_ACTION_RE.fullmatch(reference) is None:
            errors.append(f"{name} action {reference!r} is not pinned to a 40-character SHA")

    lines = text.splitlines()
    for index, line in enumerate(lines):
        if "uses: actions/checkout@" not in line:
            continue
        uses_indent = len(line) - len(line.lstrip())
        step_indent = uses_indent if line.lstrip().startswith("- ") else uses_indent - 2
        block: list[str] = []
        for following in lines[index + 1 :]:
            indent = len(following) - len(following.lstrip())
            if following.strip() and indent <= step_indent and following.lstrip().startswith("- "):
                break
            block.append(following)
        if not any(re.fullmatch(r"\s*persist-credentials:\s*false\s*", row) for row in block):
            errors.append(f"{name} checkout step must set persist-credentials: false")
    return errors


def _job_block(text: str, job_name: str) -> str:
    match = re.search(rf"^  {re.escape(job_name)}:\s*$", text, re.MULTILINE)
    if match is None:
        return ""
    following = text[match.end() :]
    next_job = re.search(r"^  [A-Za-z0-9_-]+:\s*$", following, re.MULTILINE)
    return following[: next_job.start()] if next_job else following


def validate_workflow_contracts(root: Path) -> list[str]:
    """Validate provenance, privilege separation, and release/live workflow gates."""
    contract_paths = {
        "ci.yml": root / ".github" / "workflows" / "ci.yml",
        "release.yml": root / ".github" / "workflows" / "release.yml",
        "upstream-urls.yml": root / ".github" / "workflows" / "upstream-urls.yml",
        "examples/ci-github-actions.yml": root / "examples" / "ci-github-actions.yml",
    }
    texts = {
        name: path.read_text(encoding="utf-8") for name, path in contract_paths.items()
    }
    provenance_paths = [
        *sorted((root / ".github" / "workflows").glob("*.yml")),
        *sorted((root / ".github" / "workflows").glob("*.yaml")),
        root / "examples" / "ci-github-actions.yml",
    ]
    errors = [
        error
        for path in provenance_paths
        for error in _action_pin_errors(
            str(path.relative_to(root)), path.read_text(encoding="utf-8")
        )
    ]

    ci = texts["ci.yml"]
    live = texts["upstream-urls.yml"]
    example = texts["examples/ci-github-actions.yml"]
    for name, workflow in (("ci.yml", ci), ("upstream-urls.yml", live)):
        if re.search(r"^permissions:\s*\n\s{2}contents:\s*read\s*$", workflow, re.MULTILINE) is None:
            errors.append(f"{name} must declare top-level contents: read permissions")

    required: dict[str, tuple[str, ...]] = {
        "ci.yml": (
            "workflow_call:",
            "python tests/test_e2e.py",
            "python tests/test_new_features_edge.py",
            "python -m build --sdist",
            "python -m pip wheel --no-cache-dir --no-deps",
            "scripts/validate_release.py --dist dist",
            '"${wheel}[server]"',
            "scripts/smoke_wheel.py",
            "scripts/validate_public_contracts.py",
            "scripts/generate_mcp_docs.py --check",
            "--resolution lowest-direct",
            '".[${{ matrix.extras }}]"',
        ),
        "release.yml": (
            "uses: ./.github/workflows/ci.yml",
            "needs: quality",
            "id-token: write",
            "name: dist",
        ),
        "upstream-urls.yml": (
            "schedule:",
            'python -m pip install "pocmap[server]"',
            "python scripts/live_smoke.py",
        ),
    }
    for name, needles in required.items():
        for needle in needles:
            if needle not in texts[name]:
                errors.append(f"{name} is missing required release/live contract {needle!r}")
    for profile, extras in (("CLI base", "dev"), ("MCP server", "dev,server")):
        profile_pattern = rf"- profile:[ \t]*{re.escape(profile)}[ \t]*\n[ \t]+extras:[ \t]*{re.escape(extras)}[ \t]*$"
        if re.search(profile_pattern, ci, re.MULTILINE) is None:
            errors.append(
                f"ci.yml lowest-direct matrix is missing {profile!r} with extras {extras!r}"
            )

    scan = _job_block(example, "scan")
    upload = _job_block(example, "upload-sarif")
    if not scan or not upload:
        errors.append("Consumer example must separate scan and upload-sarif jobs")
    expected_install = f'python -m pip install "pocmap=={__version__}"'
    if expected_install not in scan:
        errors.append(
            f"Consumer scan example must install the pinned pocmap=={__version__} release"
        )
    if "contents: read" not in scan or "security-events: write" in scan:
        errors.append("Consumer scan job must have contents: read and no security-events write")
    if "GITHUB_API_TOKEN" in scan or "secrets.GITHUB_TOKEN" in scan:
        errors.append("Consumer scan job must not expose a GitHub token to PocMap")
    if "security-events: write" not in upload or "pocmap bulk" in upload:
        errors.append("Consumer upload job alone must hold security-events: write")
    return errors


def validate_repository_contracts(root: Path) -> list[str]:
    """Return every executable public-contract mismatch under *root*."""
    errors = [*_manifest_errors(root), *validate_workflow_contracts(root)]
    pin_contracts = [
        root / "README.md",
        root / "CLAUDE.md",
        root / "mcp_config.json",
        root / ".claude" / "skills" / "pocmap-agent" / "SKILL.md",
        *sorted((root / ".claude" / "skills" / "pocmap-agent" / "references").glob("*.md")),
        *sorted((root / "docs").rglob("*.md")),
        *sorted((root / "examples").rglob("*.md")),
        *sorted((root / "examples").rglob("*.json")),
    ]
    for path in pin_contracts:
        if path.is_file() and "pocmap-mcp@" in path.read_text(encoding="utf-8"):
            errors.append(
                f"{path.relative_to(root)} pins the executable; pin the --from "
                "package as pocmap[server]==X.Y.Z instead"
            )
    commands: Iterable[tuple[Path, str]] = (
        *_documented_commands(root),
        *_playbook_commands(root),
    )
    for path, command in commands:
        cli_error = _validate_cli_command(path, command)
        if cli_error:
            errors.append(cli_error)
        mcp_error = _validate_mcp_command(path, command)
        if mcp_error:
            errors.append(mcp_error)
        snippet_error = _validate_python_snippet(path, command)
        if snippet_error:
            errors.append(snippet_error)
    return errors


def main() -> int:
    errors = validate_repository_contracts(ROOT)
    if errors:
        for error in errors:
            print(f"ERROR: {error}")
        return 1
    print("Public commands, MCP manifest, and release/live workflows are in sync")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
