"""MCP resources (text payloads)."""

from __future__ import annotations

import json
from typing import Any

from pocmap.mcp.errors import _format_cve_text
from pocmap.mcp.server import _svc, mcp


@mcp.resource(
    uri="cve://{cve_id}",
    name="cve_info",
    description="Full CVE information including description, CVSS scores, EPSS, nullable KEV status with source health, CWEs, references, and affected vendor/product.",
    mime_type="text/plain",
)
def get_cve_resource(cve_id: str) -> str:
    """Resource: Full CVE information. URI template: cve://{cve_id}"""
    try:
        data = _svc.lookup_cve(cve_id)
        if "error" in data:
            return f"Error: {data['error']}"
        return _format_cve_text(data)
    except Exception as e:
        return f"Error retrieving CVE resource ({type(e).__name__})"


@mcp.resource(
    uri="exploits://{cve_id}",
    name="cve_exploits",
    description="Exploit and PoC results for a CVE from GitHub, Metasploit, ExploitDB, and Nuclei, with explicit warnings when any source is degraded.",
    mime_type="text/plain",
)
def get_exploits_resource(cve_id: str) -> str:
    """Resource: Exploit list for a CVE. URI template: exploits://{cve_id}"""
    try:
        data = _svc.find_exploits_with_sources(cve_id)
        exploits: list[dict[str, Any]] = data["exploits"]
        sources: list[dict[str, Any]] = data["sources"]
        degraded = [
            source
            for source in sources
            if source.get("status") in {"error", "rate_limited"}
        ]

        if not exploits:
            if degraded:
                failed = ", ".join(
                    f"{source.get('source', '?')}={source.get('status', '?')}"
                    for source in degraded
                )
                return (
                    f"Exploit lookup incomplete for {cve_id.upper().strip()}: {failed}. "
                    "No authoritative no-exploit conclusion is available."
                )
            return f"No exploits found for {cve_id.upper().strip()}."

        lines = [f"Exploits for {cve_id.upper().strip()} ({len(exploits)} total):", ""]
        for i, e in enumerate(exploits, 1):
            lines.append(f"{i}. [{e.get('source', 'UNKNOWN').upper()}] {e.get('title', 'Untitled')}")
            lines.append(f"   URL: {e.get('url', 'N/A')}")
            if e.get("language"):
                lines.append(f"   Language: {e['language']}")
            if e.get("stars"):
                lines.append(f"   Stars: {e['stars']}")
            lines.append("")
        if degraded:
            lines.append("Degraded sources:")
            for source in degraded:
                lines.append(
                    f"  - {source.get('source', '?')}: {source.get('status', '?')}"
                )
        return "\n".join(lines)
    except Exception as e:
        return f"Error retrieving exploits resource ({type(e).__name__})"


@mcp.resource(
    uri="report://{cve_id}",
    name="cve_report",
    description="Generated vulnerability report for a CVE including CVE info, exploits, labs, bug bounty reports, and per-source health (JSON format).",
    mime_type="application/json",
)
def get_report_resource(cve_id: str) -> str:
    """Resource: Full vulnerability report. URI template: report://{cve_id}"""
    try:
        # Resources are text, unlike tools — serialize the adapter's object.
        return json.dumps(
            _svc.generate_json_report([cve_id.upper().strip()]), indent=2, default=str
        )
    except Exception as e:
        return json.dumps({"error": f"Report generation failed ({type(e).__name__})"})
