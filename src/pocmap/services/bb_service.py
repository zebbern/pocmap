"""Bug bounty report discovery service.

Searches bug bounty write-up platforms for reports related to CVE identifiers.
Supports HackerOne, PentesterLand, and Bug Bounty Hunting Search Engine.

Example::

    from pocmap.services.bb_service import BugBountyService
    service = BugBountyService()
    reports = service.find_reports("CVE-2021-44228")
    for report in reports:
        print(f"{report.source}: {report.url} (PoC: {report.has_poc})")
"""

from __future__ import annotations

import csv
import functools
import logging
import re
from typing import Any, NamedTuple

from pocmap.config import (
    BB_HUNTING_URL,
    H1_POC_FLAGS_URL,
    H1_REPORTS_URL,
    PENTESTERLAND_URL,
    settings,
)
from pocmap.models import BugBountyReport, BugBountySource
from pocmap.utils.http import (
    FetchStatus,
    HTTPClient,
    HTTPError,
    OfflineError,
    RateLimitError,
    SourceStatus,
    categorize_exception,
    collect_source,
    fetch_json,
    fetch_text,
    is_programming_error,
)
from pocmap.utils.validators import validate_cve_id

logger = logging.getLogger(__name__)

_MISSING_TEXT = "__pocmap_missing_bug_bounty_catalogue__"
_MISSING_JSON = object()


def _cve_token_pattern(cve_id: str) -> re.Pattern[str]:
    """Match one exact CVE token without accepting a longer numeric suffix."""
    return re.compile(
        rf"(?<![A-Z0-9]){re.escape(cve_id)}(?![0-9])",
        re.IGNORECASE,
    )


class BugBountyFindResult(NamedTuple):
    """Bug bounty reports plus the health of each queried source."""

    reports: list[BugBountyReport]
    sources: list[SourceStatus]


class BugBountyService:
    """Service for discovering bug bounty reports related to CVEs.

    Searches multiple bug bounty platforms for write-ups that mention
    a specific CVE identifier.

    Example::

        service = BugBountyService()
        reports = service.find_reports("CVE-2021-44228")

        # Search individual platforms
        h1 = service.search_hackerone("CVE-2021-44228")
        pl = service.search_pentesterland("CVE-2021-44228")
    """

    def __init__(self, http_client: HTTPClient | None = None) -> None:
        self._client = http_client or HTTPClient(headers=settings.default_headers)

    def _collect(self, cve_id: str) -> BugBountyFindResult:
        """Query each upstream independently without legacy error swallowing."""
        reports: list[BugBountyReport] = []
        statuses: list[SourceStatus] = []
        try:
            h1_reports, h1_status = self._query_hackerone_with_status(cve_id)
        except Exception as exc:
            if is_programming_error(exc):
                raise
            h1_reports = []
            h1_status = self._failed_status("hackerone", exc)
        reports.extend(h1_reports)
        statuses.append(h1_status)

        sources = (
            ("pentesterland", self._query_pentesterland),
            ("bugbounty_hunting", self._query_bugbounty_hunting),
        )
        for name, query in sources:
            rows, status = collect_source(name, functools.partial(query, cve_id))
            reports.extend(rows)
            statuses.append(status)
        return BugBountyFindResult(reports=reports, sources=statuses)

    @staticmethod
    def _failed_status(
        name: str,
        exc: BaseException,
        *,
        count: int = 0,
        detail: str | None = None,
    ) -> SourceStatus:
        category, retryable = categorize_exception(exc)
        return SourceStatus(
            name=name,
            status=(
                FetchStatus.RATE_LIMITED
                if isinstance(exc, RateLimitError)
                else FetchStatus.ERROR
            ),
            count=count,
            category=category,
            retryable=retryable,
            detail=detail or type(exc).__name__,
        )

    def find_reports(self, cve_id: str) -> list[BugBountyReport]:
        """Search all bug bounty platforms for reports.

        Args:
            cve_id: The CVE identifier.

        Returns:
            List of :class:`BugBountyReport` objects.
        """
        cve_id = validate_cve_id(cve_id)

        results: list[BugBountyReport] = []

        h1_reports = self.search_hackerone(cve_id)
        if h1_reports:
            results.extend(h1_reports)

        pl = self.search_pentesterland(cve_id)
        if pl:
            results.append(pl)

        # Both of these are independent write-up indexes, so a hit in one says
        # nothing about the other. Gating Bug Bounty Hunting on PentesterLand
        # missing made the *presence* of one result suppress a second, which is
        # backwards — and doubly so now that PentesterLand's feed has not moved
        # since 2024, so an old hit could permanently hide the other source.
        bbh = self.search_bugbounty_hunting(cve_id)
        if bbh:
            results.append(bbh)

        logger.info("Found %d bug bounty reports for %s", len(results), cve_id)
        return results

    def find_reports_with_status(self, cve_id: str) -> BugBountyFindResult:
        """Find reports while retaining independent source health."""
        cve_id = validate_cve_id(cve_id)
        result = self._collect(cve_id)
        logger.info("Found %d bug bounty reports for %s", len(result.reports), cve_id)
        return result

    def search_hackerone(self, cve_id: str) -> list[BugBountyReport]:
        """Search HackerOne reports for a CVE.

        Args:
            cve_id: The CVE identifier.

        Returns:
            List of :class:`BugBountyReport` objects matching the CVE.
        """
        matches: list[BugBountyReport] = []
        try:
            return self._query_hackerone(cve_id, matches)
        except Exception as exc:
            if is_programming_error(exc) or isinstance(exc, OfflineError):
                raise
            logger.debug("HackerOne search failed for %s: %s", cve_id, exc)

        return matches

    def _query_hackerone(
        self,
        cve_id: str,
        matches: list[BugBountyReport] | None = None,
    ) -> list[BugBountyReport]:
        """Fetch and parse HackerOne without degrading upstream failures."""
        reports, _status = self._query_hackerone_with_status(cve_id, matches)
        return reports

    def _query_hackerone_with_status(
        self,
        cve_id: str,
        matches: list[BugBountyReport] | None = None,
    ) -> tuple[list[BugBountyReport], SourceStatus]:
        """Fetch HackerOne reports, treating PoC flags as optional enrichment."""
        if matches is None:
            matches = []
        # The report CSV is the core data. Fetch it before the optional PoC
        # flags so a flags outage cannot discard known report URLs.
        reports_text = fetch_text(
            H1_REPORTS_URL,
            headers=settings.default_headers,
            default=_MISSING_TEXT,
        )
        if reports_text == _MISSING_TEXT or not reports_text.strip():
            raise HTTPError(
                "HackerOne report catalogue is missing or empty",
                status_code=404 if reports_text == _MISSING_TEXT else None,
                url=H1_REPORTS_URL,
            )

        flag_failure: BaseException | None = None
        poc_flags_data: dict[str, Any] | None = None
        try:
            raw_flags = fetch_json(
                H1_POC_FLAGS_URL,
                headers=settings.default_headers,
                default=_MISSING_JSON,
            )
            if (
                raw_flags is _MISSING_JSON
                or not isinstance(raw_flags, dict)
                or not raw_flags
            ):
                raise HTTPError(
                    "HackerOne PoC-flags catalogue is missing or malformed",
                    status_code=404 if raw_flags is _MISSING_JSON else None,
                    url=H1_POC_FLAGS_URL,
                )
            poc_flags_data = raw_flags
        except Exception as exc:
            if is_programming_error(exc):
                raise
            flag_failure = exc

        reader = csv.DictReader(reports_text.splitlines())
        reports = list(reader)
        if not reports or not {"title", "link"}.issubset(reader.fieldnames or []):
            raise HTTPError(
                "HackerOne report catalogue is empty or malformed",
                url=H1_REPORTS_URL,
            )
        cve_pattern = _cve_token_pattern(cve_id)
        for report in reports:
            if cve_pattern.search(report.get("title", "")):
                report_link = f"https://{report['link']}"
                report_id = report_link.split("/")[-1]

                has_poc: bool | None = None
                if poc_flags_data is not None:
                    try:
                        poc_val = poc_flags_data.get(report_id)
                        if poc_val is not None:
                            has_poc = bool(poc_val)
                    except Exception as exc:
                        if is_programming_error(exc):
                            raise
                        flag_failure = exc
                        poc_flags_data = None

                matches.append(
                    BugBountyReport(
                        source=BugBountySource.HACKERONE,
                        url=report_link,
                        has_poc=has_poc,
                        title=report.get("title"),
                    )
                )
        if flag_failure is not None:
            return matches, self._failed_status(
                "hackerone",
                flag_failure,
                count=len(matches),
                detail=(
                    "HackerOne reports retained; optional PoC flags unavailable "
                    f"({type(flag_failure).__name__})"
                ),
            )
        return matches, SourceStatus(
            name="hackerone",
            status=FetchStatus.OK if matches else FetchStatus.EMPTY,
            count=len(matches),
        )

    def search_pentesterland(self, cve_id: str) -> BugBountyReport | None:
        """Search PentesterLand write-ups for a CVE.

        Args:
            cve_id: The CVE identifier.

        Returns:
            A :class:`BugBountyReport`, or *None* if not found.
        """
        try:
            reports = self._query_pentesterland(cve_id)
            return reports[0] if reports else None
        except Exception as exc:
            if is_programming_error(exc) or isinstance(exc, OfflineError):
                raise
            logger.debug("PentesterLand search failed for %s: %s", cve_id, exc)

        return None

    def _query_pentesterland(self, cve_id: str) -> list[BugBountyReport]:
        """Fetch and parse PentesterLand without degrading upstream failures."""
        data = fetch_json(
            PENTESTERLAND_URL,
            headers=settings.default_headers,
            default=_MISSING_JSON,
        )
        if (
            data is _MISSING_JSON
            or not isinstance(data, dict)
            or not isinstance(data.get("data"), list)
            or not data["data"]
        ):
            raise HTTPError(
                "PentesterLand catalogue is missing or malformed",
                status_code=404 if data is _MISSING_JSON else None,
                url=PENTESTERLAND_URL,
            )

        matches: list[BugBountyReport] = []
        seen: set[tuple[str, str]] = set()
        cve_pattern = _cve_token_pattern(cve_id)
        for writeup in data["data"]:
            links = writeup.get("Links", [])
            if not isinstance(links, list):
                continue
            for link in links:
                if not isinstance(link, dict):
                    continue
                title = str(link.get("Title") or "")
                if not cve_pattern.search(title):
                    continue
                url = str(link.get("Link") or "")
                key = (url.casefold(), title.casefold())
                if key in seen:
                    continue
                seen.add(key)
                matches.append(
                    BugBountyReport(
                        source=BugBountySource.PENTESTERLAND,
                        url=url,
                        has_poc=None,  # Not determinable from this source
                        title=title,
                    )
                )
        return matches

    def search_bugbounty_hunting(self, cve_id: str) -> BugBountyReport | None:
        """Search Bug Bounty Hunting Search Engine for a CVE.

        Args:
            cve_id: The CVE identifier.

        Returns:
            A :class:`BugBountyReport`, or *None* if not found.
        """
        try:
            reports = self._query_bugbounty_hunting(cve_id)
            return reports[0] if reports else None
        except Exception as exc:
            if is_programming_error(exc) or isinstance(exc, OfflineError):
                raise
            logger.debug("BugBountyHunting search failed for %s: %s", cve_id, exc)

        return None

    def _query_bugbounty_hunting(self, cve_id: str) -> list[BugBountyReport]:
        """Fetch and parse Bug Bounty Hunting without degrading failures."""
        text = fetch_text(
            BB_HUNTING_URL,
            headers=settings.default_headers,
            default=_MISSING_TEXT,
        )
        if text == _MISSING_TEXT or not text.strip():
            raise HTTPError(
                "Bug Bounty Hunting catalogue is missing or empty",
                status_code=404 if text == _MISSING_TEXT else None,
                url=BB_HUNTING_URL,
            )
        if not re.search(r"CVE-\d{4}-\d+", text, re.I):
            raise HTTPError(
                "Bug Bounty Hunting catalogue is malformed",
                url=BB_HUNTING_URL,
            )
        if _cve_token_pattern(cve_id).search(text):
            return [
                BugBountyReport(
                    source=BugBountySource.BUGBOUNTY_HUNTING,
                    url=f"https://www.bugbountyhunting.com/?q={cve_id.upper()}",
                    has_poc=None,
                )
            ]
        return []

    def close(self) -> None:
        """Release the underlying HTTP client."""
        self._client.close()

    def __enter__(self) -> BugBountyService:
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()
