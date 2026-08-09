#!/usr/bin/env python3
"""Bounded live smoke for the installed CLI and MCP source-health paths."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from typing import Any, cast

import anyio
from mcp import Client
from mcp.client.stdio import StdioServerParameters, stdio_client

import pocmap

_CVE = "CVE-2021-44228"
_COMMAND_TIMEOUT_SECONDS = 240


def _run_cli(*args: str) -> dict[str, Any]:
    executable = shutil.which("pocmap")
    if executable is None:
        raise RuntimeError("Installed pocmap console script is not on PATH")
    completed = subprocess.run(  # noqa: S603 - fixed installed executable, fixed smoke args
        [executable, *args],
        check=False,
        capture_output=True,
        text=True,
        timeout=_COMMAND_TIMEOUT_SECONDS,
    )
    if completed.returncode != 0:
        raise RuntimeError(
            f"pocmap {' '.join(args)} exited {completed.returncode}: {completed.stderr.strip()}"
        )
    try:
        payload = json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"CLI did not emit JSON: {completed.stdout[:500]!r}") from exc
    if not isinstance(payload, dict):
        raise RuntimeError("CLI JSON payload was not an object")
    return cast("dict[str, Any]", payload)


def _tool_payload(result: Any) -> dict[str, Any]:
    structured = getattr(result, "structured_content", None)
    if isinstance(structured, dict):
        return structured
    return cast("dict[str, Any]", json.loads(result.content[0].text))


def _assert_source_health(
    sources: Any, *, context: str, required_source: str | None = None
) -> None:
    if not isinstance(sources, list) or not sources:
        raise RuntimeError(f"{context} returned no per-source health")
    if required_source is not None:
        matching = [
            source
            for source in sources
            if isinstance(source, dict)
            and str(source.get("source", "")).lower() == required_source.lower()
        ]
        if not matching or str(matching[0].get("status")) != "ok":
            status = matching[0].get("status") if matching else "missing"
            source_label = "GitHub" if required_source.lower() == "github" else required_source
            raise RuntimeError(
                f"{context} {source_label} source was not healthy: {status}"
            )
        return
    statuses = {str(source.get("status")) for source in sources if isinstance(source, dict)}
    if "ok" not in statuses:
        raise RuntimeError(f"{context} had no healthy source: {sorted(statuses)}")


def _assert_known_exploit_retained(
    standalone_pocs: Any, report_exploits: Any
) -> None:
    if not isinstance(standalone_pocs, list) or not isinstance(report_exploits, list):
        raise RuntimeError("Log4Shell exploit results were not lists")
    known_urls = {
        str(item.get("url", "")).rstrip("/").lower()
        for item in standalone_pocs
        if isinstance(item, dict) and item.get("url")
    }
    report_github_urls = {
        str(item.get("url", "")).rstrip("/").lower()
        for item in report_exploits
        if isinstance(item, dict)
        and str(item.get("source", "")).lower() == "github"
        and item.get("url")
    }
    if not known_urls.intersection(report_github_urls):
        raise RuntimeError("Full report did not retain a known Log4Shell GitHub PoC")


async def _run_mcp() -> tuple[int, int]:
    executable = shutil.which("pocmap-mcp")
    if executable is None:
        raise RuntimeError("Installed pocmap-mcp console script is not on PATH")
    token = os.environ.get("GITHUB_API_TOKEN")
    params = StdioServerParameters(
        command=executable,
        env={"GITHUB_API_TOKEN": token} if token else None,
    )
    with anyio.fail_after(600):
        async with Client(
            stdio_client(params),
            mode="legacy",
            read_timeout_seconds=300,
        ) as client:
            tools = await client.list_tools()
            if len(tools.tools) != 22:
                raise RuntimeError(
                    f"Installed MCP registered {len(tools.tools)} tools, expected 22"
                )

            github = _tool_payload(
                await client.call_tool(
                    "find_github_pocs", {"cve_id": _CVE, "limit": 5}
                )
            )
            _assert_source_health(
                github.get("sources"),
                context="find_github_pocs",
                required_source="github",
            )
            if int(github.get("total_count") or 0) < 1:
                raise RuntimeError("Known Log4Shell GitHub PoC recall regressed to zero")

            report = _tool_payload(
                await client.call_tool(
                    "generate_json_report",
                    {
                        "cve_ids": _CVE,
                        "max_github": 3,
                        "include_index_repos": False,
                    },
                )
            )
            entries = report.get("entries") or []
            if len(entries) != 1:
                raise RuntimeError(
                    f"Full report returned {len(entries)} entries: {report.get('errors')}"
                )
            _assert_source_health(
                entries[0].get("sources"),
                context="generate_json_report",
                required_source="github",
            )
            report_exploits = entries[0].get("exploits") or []
            _assert_known_exploit_retained(github.get("pocs"), report_exploits)
            return int(github["total_count"]), len(report_exploits)


def main() -> int:
    lookup = _run_cli("lookup", _CVE, "--format", "json", "--quiet")
    if (lookup.get("cve") or {}).get("id") != _CVE:
        raise RuntimeError("Installed CLI lookup did not return the requested CVE")

    package = _run_cli(
        "package",
        "PyPI",
        "django",
        "--version",
        "3.2.0",
        "--limit",
        "5",
        "--format",
        "json",
        "--quiet",
    )
    if not (package.get("vulnerabilities") or []):
        raise RuntimeError("Known vulnerable PyPI/django 3.2.0 lookup returned no advisories")

    github_count, report_exploits = anyio.run(_run_mcp)
    print(
        f"Installed pocmap {pocmap.__version__}: live CLI/MCP smoke passed "
        f"({github_count} GitHub PoCs, {report_exploits} report exploits)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
