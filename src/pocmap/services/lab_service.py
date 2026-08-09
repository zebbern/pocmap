"""CTF lab and vulnerable environment discovery service.

Searches for pre-built Docker environments (Vulhub) and CTF platforms
(HackTheBox) related to CVE identifiers.

TryHackMe was removed in 2.5.0: it depended on a room index that was never
published, so every lookup returned "no room" — indistinguishable from a real
answer. A source that cannot answer is worse than no source in a security tool.

Example::

    from pocmap.services.lab_service import LabService
    service = LabService()
    labs = service.find_labs("CVE-2021-44228")
    for lab in labs:
        print(f"{lab.platform}: {lab.url}")
"""

from __future__ import annotations

import functools
import logging
import re
from collections.abc import Callable
from typing import Any, NamedTuple

from bs4 import BeautifulSoup

from pocmap.config import HTB_TAGS_URL, VULHUB_TOML_URL, settings
from pocmap.models import LabEnvironment, LabPlatform
from pocmap.utils.http import (
    HTTPClient,
    HTTPError,
    OfflineError,
    SourceStatus,
    collect_source,
    fetch_text,
    is_programming_error,
)
from pocmap.utils.registry import PluginRegistry
from pocmap.utils.validators import validate_cve_id

logger = logging.getLogger(__name__)

_MISSING_CATALOGUE = "__pocmap_missing_lab_catalogue__"

# 0xdf titles a machine writeup "HTB: <MachineName>"; anything else under a CVE
# heading (a "Beyond Root" follow-up, a non-HTB target) is not a machine.
_HTB_MACHINE_RE = re.compile(r"^HTB:\s+(\S+)")


def _call_lab_plugin(
    plugin: Callable[[LabService, str], LabEnvironment | None],
    service: LabService,
    cve_id: str,
) -> list[LabEnvironment]:
    """Adapt a single-result lab plugin to the status collector contract."""
    lab = plugin(service, cve_id)
    return [lab] if lab is not None else []


class LabFindResult(NamedTuple):
    """Lab environments plus the health of each queried source."""

    labs: list[LabEnvironment]
    sources: list[SourceStatus]


class LabService:
    """Service for discovering CTF labs and vulnerable environments.

    Searches Vulhub (Docker) and HackTheBox for labs related to a CVE.

    Example::

        service = LabService()
        labs = service.find_labs("CVE-2021-44228")

        # Search specific platforms
        vulhub = service.search_vulhub("CVE-2021-44228")
        htb = service.search_hackthebox("CVE-2021-44228")
    """

    def __init__(self, http_client: HTTPClient | None = None) -> None:
        self._client = http_client or HTTPClient(headers=settings.default_headers)

    def _collect(self, cve_id: str) -> LabFindResult:
        """Query each built-in lab source with independent health."""
        labs: list[LabEnvironment] = []
        statuses: list[SourceStatus] = []
        builtins = {
            "vulhub": self._query_vulhub,
            "hackthebox": self._query_hackthebox,
        }
        for name in _lab_platform_registry.list():
            query = builtins.get(name)
            if query is not None:
                rows, status = collect_source(
                    name, functools.partial(query, cve_id)
                )
            else:
                plugin = _lab_platform_registry.get(name)
                if plugin is None:
                    continue

                rows, status = collect_source(
                    name, functools.partial(_call_lab_plugin, plugin, self, cve_id)
                )
            labs.extend(rows)
            statuses.append(status)
        return LabFindResult(labs=labs, sources=statuses)

    def find_labs(self, cve_id: str) -> list[LabEnvironment]:
        """Search all registered platforms for labs related to a CVE.

        Iterates over the :data:`_lab_platform_registry` and aggregates
        results from every registered platform.

        Args:
            cve_id: The CVE identifier.

        Returns:
            Combined list of :class:`LabEnvironment` objects from all sources.
        """
        cve_id = validate_cve_id(cve_id)

        results: list[LabEnvironment] = []
        for name in _lab_platform_registry.list():
            fn = _lab_platform_registry.get(name)
            if fn is not None:
                lab = fn(self, cve_id)
                if lab is not None:
                    results.append(lab)

        logger.info("Found %d labs for %s", len(results), cve_id)
        return results

    def find_labs_with_status(self, cve_id: str) -> LabFindResult:
        """Find labs while retaining independent source health."""
        cve_id = validate_cve_id(cve_id)
        result = self._collect(cve_id)
        logger.info("Found %d labs for %s", len(result.labs), cve_id)
        return result

    def search_vulhub(self, cve_id: str) -> LabEnvironment | None:
        """Search Vulhub for a pre-built vulnerable Docker environment.

        Args:
            cve_id: The CVE identifier.

        Returns:
            A :class:`LabEnvironment` with setup instructions, or *None*.
        """
        return self._search_vulhub(cve_id)

    def _search_vulhub(self, cve_id: str) -> LabEnvironment | None:
        """Internal: search Vulhub for a pre-built vulnerable Docker environment."""
        try:
            labs = self._query_vulhub(cve_id)
            return labs[0] if labs else None
        except Exception as exc:
            if is_programming_error(exc) or isinstance(exc, OfflineError):
                raise
            logger.warning("Vulhub search failed for %s: %s", cve_id, exc)

        return None

    def _query_vulhub(self, cve_id: str) -> list[LabEnvironment]:
        """Fetch and parse Vulhub without degrading upstream failures."""
        try:
            import tomllib
        except ImportError:
            import tomli as tomllib

        text = fetch_text(
            VULHUB_TOML_URL,
            headers=settings.default_headers,
            default=_MISSING_CATALOGUE,
        )
        if text == _MISSING_CATALOGUE or not text.strip():
            raise HTTPError(
                "Vulhub catalogue is missing or empty",
                status_code=404 if text == _MISSING_CATALOGUE else None,
                url=VULHUB_TOML_URL,
            )

        config = tomllib.loads(text)
        environments = config.get("environment")
        if not isinstance(environments, list) or not environments:
            raise HTTPError(
                "Vulhub catalogue is malformed",
                url=VULHUB_TOML_URL,
            )

        for env in environments:
            env_cves = env.get("cve", [])
            if isinstance(env_cves, list) and any(
                isinstance(env_cve, str)
                and env_cve.strip().casefold() == cve_id.casefold()
                for env_cve in env_cves
            ):
                path = env.get("path", "")
                instructions = (
                    "1. Clone: git clone --depth 1 https://github.com/vulhub/vulhub.git\n"
                    f"2. Navigate: cd vulhub/{path}\n"
                    "3. Start: docker compose up -d\n"
                    f"4. Guide: https://github.com/vulhub/vulhub/tree/master/{path}\n"
                    "5. Cleanup: docker compose down"
                )
                return [
                    LabEnvironment(
                        platform=LabPlatform.VULHUB,
                        name=path.split("/")[-1] if path else cve_id,
                        url=f"https://github.com/vulhub/vulhub/tree/master/{path}",
                        setup_instructions=instructions,
                    )
                ]
        return []

    def search_hackthebox(self, cve_id: str) -> LabEnvironment | None:
        """Search HackTheBox for machines related to a CVE.

        Uses the 0xdf GitLab blog tags page to find HTB machines.

        Args:
            cve_id: The CVE identifier.

        Returns:
            A :class:`LabEnvironment`, or *None* if not found.
        """
        return self._search_hackthebox(cve_id)

    def _search_hackthebox(self, cve_id: str) -> LabEnvironment | None:
        """Internal: search HackTheBox for machines related to a CVE."""
        try:
            labs = self._query_hackthebox(cve_id)
            return labs[0] if labs else None
        except Exception as exc:
            if is_programming_error(exc) or isinstance(exc, OfflineError):
                raise
            logger.debug("HackTheBox search failed for %s: %s", cve_id, exc)

        return None

    def _query_hackthebox(self, cve_id: str) -> list[LabEnvironment]:
        """Fetch and parse HackTheBox without degrading upstream failures."""
        resp_text = fetch_text(
            HTB_TAGS_URL,
            headers=settings.default_headers,
            default=_MISSING_CATALOGUE,
        )
        if resp_text == _MISSING_CATALOGUE or not resp_text.strip():
            raise HTTPError(
                "HackTheBox tags catalogue is missing or empty",
                status_code=404 if resp_text == _MISSING_CATALOGUE else None,
                url=HTB_TAGS_URL,
            )

        soup = BeautifulSoup(resp_text, "html.parser")
        if not any(
            re.fullmatch(r"CVE-\d{4}-\d+", str(tag.get("id") or ""), re.I)
            for tag in soup.find_all("h2")
        ):
            raise HTTPError(
                "HackTheBox tags catalogue is malformed",
                url=HTB_TAGS_URL,
            )
        cve_selector = soup.select(f'h2[id="{cve_id}" i] + ul')
        if cve_selector:
            # Take the first link that is actually an "HTB: <Machine>" post.
            # Blindly reading ``select("a")[0].text.split()[1]`` assumed every
            # first link had that shape; when it does not — a "Beyond Root"
            # follow-up, a writeup for a non-HTB target — the second token is
            # not a machine name, and the URL built from it 404s. Inventing a
            # plausible-looking lab link is worse than reporting none.
            for link in cve_selector[0].select("a"):
                match = _HTB_MACHINE_RE.match(link.text.strip())
                if match:
                    machine_name = match.group(1)
                    return [
                        LabEnvironment(
                            platform=LabPlatform.HACKTHEBOX,
                            name=machine_name,
                            url=f"https://www.hackthebox.com/machines/{machine_name.lower()}",
                        )
                    ]
            logger.debug("0xdf lists %s but no 'HTB: <machine>' post under it", cve_id)
        return []

    def close(self) -> None:
        """Release the underlying HTTP client."""
        self._client.close()

    def __enter__(self) -> LabService:
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()


# ---------------------------------------------------------------------------
# Plugin registry
# ---------------------------------------------------------------------------

_lab_platform_registry: PluginRegistry[Callable[[LabService, str], LabEnvironment | None]] = PluginRegistry()


def _register_default_platforms() -> None:
    """Register default lab platform providers at module import time."""
    _lab_platform_registry.register("vulhub", LabService._search_vulhub)
    _lab_platform_registry.register("hackthebox", LabService._search_hackthebox)


_register_default_platforms()
