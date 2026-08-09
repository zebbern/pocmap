#!/usr/bin/env python3
"""Smoke the installed wheel, its package data, and its MCP protocol surface."""

from __future__ import annotations

import json
import os
import sys
from importlib.metadata import version as distribution_version
from importlib.resources import files
from pathlib import Path
from typing import Any, cast
from unittest.mock import patch

import anyio
from mcp import Client
from mcp.client.stdio import StdioServerParameters, stdio_client

import pocmap
from pocmap.mcp import resources as resource_module
from pocmap.mcp_server import mcp

_PACKAGE_FILES = (
    "py.typed",
    "data/user_agents.txt",
    "data/sarif-2.1.0-schema.json",
    "templates/report.html",
    "bugbounty/playbooks/cve-assessment-playbook.json",
    "bugbounty/playbooks/rapid-response-playbook.json",
    "bugbounty/playbooks/bb-submission-playbook.json",
)


def _verify_package_data() -> None:
    repository_source = (Path(__file__).resolve().parents[1] / "src").resolve()
    installed_module = Path(pocmap.__file__).resolve()
    if repository_source in installed_module.parents:
        raise RuntimeError(f"Smoke imported the checkout, not the wheel: {installed_module}")
    installed_version = distribution_version("pocmap")
    if installed_version != pocmap.__version__:
        raise RuntimeError(
            f"Installed metadata version {installed_version!r} != module {pocmap.__version__!r}"
        )

    package = files("pocmap")
    for relative in _PACKAGE_FILES:
        item = package.joinpath(*relative.split("/"))
        if not item.is_file():
            raise RuntimeError(f"Installed wheel is missing package data: {relative}")
        if relative.endswith(".json"):
            json.loads(item.read_text(encoding="utf-8"))


def _tool_payload(result: Any) -> dict[str, Any]:
    structured = getattr(result, "structured_content", None)
    if isinstance(structured, dict):
        return structured
    return cast("dict[str, Any]", json.loads(result.content[0].text))


async def _verify_mcp() -> None:
    fake_cve = {
        "id": "CVE-2021-44228",
        "description": "artifact smoke fixture",
        "cvss": {"score": 10.0, "severity": "CRITICAL", "version": "3.1"},
        "kev_status": True,
        "state": "PUBLISHED",
    }
    resource_service = vars(resource_module)["_svc"]
    with patch.object(resource_service, "lookup_cve", return_value=fake_cve):
        async with Client(mcp, mode="legacy") as client:
            tools = await client.list_tools()
            prompts = await client.list_prompts()
            templates = await client.list_resource_templates()
            if len(tools.tools) != 22:
                raise RuntimeError(f"Expected 22 MCP tools, got {len(tools.tools)}")
            if len(prompts.prompts) != 3 or len(templates.resource_templates) != 3:
                raise RuntimeError("MCP prompts/resource templates are incomplete")

            playbook = _tool_payload(await client.call_tool("get_rapid_response_playbook", {}))
            if not playbook.get("phases"):
                raise RuntimeError("Packaged playbook did not round-trip through MCP")

            resource = await client.read_resource("cve://CVE-2021-44228")
            text = getattr(resource.contents[0], "text", None)
            if not isinstance(text, str):
                raise RuntimeError("Parameterized MCP resource was not text")
            if "CVE-2021-44228" not in text or "artifact smoke fixture" not in text:
                raise RuntimeError("Parameterized MCP resource did not round-trip")


async def _verify_stdio_entry_point() -> None:
    executable = Path(sys.executable).with_name(
        "pocmap-mcp.exe" if os.name == "nt" else "pocmap-mcp"
    )
    if not executable.is_file():
        raise RuntimeError(
            f"pocmap-mcp is not installed beside the smoke interpreter: {executable}"
        )
    params = StdioServerParameters(command=str(executable))
    with anyio.fail_after(45):
        async with Client(
            stdio_client(params),
            mode="legacy",
            read_timeout_seconds=30,
        ) as client:
            tools = await client.list_tools()
            if len(tools.tools) != 22:
                raise RuntimeError(
                    f"STDIO MCP registered {len(tools.tools)} tools, expected 22"
                )
            playbook = _tool_payload(
                await client.call_tool("get_rapid_response_playbook", {})
            )
            if not playbook.get("phases"):
                raise RuntimeError("STDIO MCP could not read packaged playbook data")


def main() -> int:
    _verify_package_data()
    anyio.run(_verify_mcp)
    anyio.run(_verify_stdio_entry_point)
    print(
        f"Installed pocmap {pocmap.__version__}: wheel data, local MCP resources, "
        "and STDIO initialize/list/tool smoke passed"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
