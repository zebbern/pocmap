"""Recent CVE exploit discovery service.

Discovers recently published CVEs from the NVD API and enriches them
with exploit/PoC intelligence from multiple sources.

Example::

    from pocmap.services.recent_service import RecentService
    with RecentService() as service:
        # Find CVEs from the last 24 hours
        results = service.find_recent_cves(since="24h")

        # Find high/critical CVEs from the last 7 days with PoCs
        results = service.find_recent_cves(
            since="7d",
            severity=["HIGH", "CRITICAL"],
            only_with_poc=True,
        )
"""

from __future__ import annotations

import logging
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import date, datetime, timedelta, timezone
from itertools import zip_longest
from typing import Any, NamedTuple

from pocmap.clients.cveorg_client import CVEOrgClient
from pocmap.clients.github_client import GitHubClient
from pocmap.clients.nvd_client import NVDClient
from pocmap.config import NVD_API_BASE, settings
from pocmap.models import (
    AffectedProduct,
    CVEInfo,
    CVEState,
    ExploitSource,
    RecentExploitResult,
    Severity,
    SourceHealth,
    SourceHealthStatus,
)
from pocmap.services.cve_service import (
    _affected_from_nvd,
    _pick_primary_affected,
    _prioritize_affected,
)
from pocmap.utils.http import (
    FetchStatus,
    HTTPClient,
    HTTPError,
    OfflineError,
    RateLimitError,
    SourceStatus,
    categorize_exception,
    is_programming_error,
)
from pocmap.utils.product_fallback import infer_vendor_product

logger = logging.getLogger(__name__)

# NVD API request limits
_NVD_MAX_RESULTS_PER_PAGE: int = 2000
_NVD_MAX_DATE_RANGE: timedelta = timedelta(days=120)
_NVD_WINDOW_STEP: timedelta = timedelta(milliseconds=1)
_NVD_MAX_PAGES_PER_QUERY: int = 2
_MAX_RECENT_DATE_RANGE: timedelta = timedelta(days=365)
_MAX_RECENT_CANDIDATES: int = 1000
_MAX_POC_CHECKS: int = 100
_POC_CHECKS_PER_RESULT: int = 10


def _nvd_datetime(value: datetime) -> datetime:
    """Normalize a UTC timestamp to NVD's millisecond precision."""
    if value.tzinfo is not None:
        value = value.astimezone(timezone.utc).replace(tzinfo=None)
    return value.replace(microsecond=(value.microsecond // 1000) * 1000)


def _format_nvd_datetime(value: datetime) -> str:
    """Format a normalized UTC timestamp for NVD's date query parameters."""
    return (
        value.strftime("%Y-%m-%dT%H:%M:%S")
        + f".{value.microsecond // 1000:03d}+00:00"
    )


def _raw_publication_key(cve: dict[str, Any]) -> datetime:
    """Return a comparable UTC publication timestamp for an NVD CVE row."""
    published = cve.get("published")
    if not isinstance(published, str):
        return datetime.min
    try:
        parsed = datetime.fromisoformat(published.replace("Z", "+00:00"))
    except ValueError:
        return datetime.min
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
    return parsed


def _newest_raw_cves(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Order raw NVD candidates newest-first, preserving equal-date order."""
    return sorted(rows, key=_raw_publication_key, reverse=True)


def _nvd_date_windows(
    pub_start: datetime, pub_end: datetime
) -> list[tuple[str, str]]:
    """Split a publication range into non-overlapping NVD-sized windows."""
    start = _nvd_datetime(pub_start)
    end = _nvd_datetime(pub_end)
    if start > end:
        raise ValueError("NVD publication start cannot be after end")
    if end - start > _MAX_RECENT_DATE_RANGE:
        raise ValueError("NVD publication range cannot exceed 365 days")

    windows: list[tuple[str, str]] = []
    cursor = start
    while cursor <= end:
        window_end = min(cursor + _NVD_MAX_DATE_RANGE, end)
        windows.append(
            (_format_nvd_datetime(cursor), _format_nvd_datetime(window_end))
        )
        if window_end == end:
            break
        cursor = window_end + _NVD_WINDOW_STEP
    return windows

# Severity mapping from CLI-friendly strings to NVD API values
_SEVERITY_MAP: dict[str, str] = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
}


class RecentFindResult(NamedTuple):
    """Recent CVEs and the diagnostics produced by that exact call."""

    results: list[RecentExploitResult]
    filter_stats: dict[str, Any]


class RecentService:
    """Service for discovering recent CVEs with exploit intelligence.

    Fetches recently published CVEs from the NVD API, then enriches them
    with CVSS scoring, EPSS filtering, and PoC discovery from GitHub.

    Args:
        nvd_client: Optional NVDClient instance.
        github_client: Optional GitHubClient instance.
        http_client: Optional HTTPClient instance for direct NVD API calls.
        cveorg_client: Optional CVEOrgClient instance (used for EPSS enrichment).

    Example::

        with RecentService() as service:
            results = service.find_recent_cves(since="24h")
            for r in results:
                print(f"{r.cve_info.id}: {r.cve_info.cvss.severity}")
    """

    def __init__(
        self,
        nvd_client: NVDClient | None = None,
        github_client: GitHubClient | None = None,
        http_client: HTTPClient | None = None,
        cveorg_client: CVEOrgClient | None = None,
    ) -> None:
        self._nvd = nvd_client or NVDClient()
        self._github = github_client or GitHubClient()
        self._client = http_client or HTTPClient(headers=settings.nvd_headers)
        self._cveorg = cveorg_client or CVEOrgClient()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def find_recent_cves(
        self,
        since: str | None = None,
        from_date: date | None = None,
        to_date: date | None = None,
        severity: list[str] | None = None,
        kev_only: bool = False,
        min_epss: float | None = None,
        only_with_poc: bool = False,
        sort: str = "cve_date",
        limit: int = 50,
    ) -> list[RecentExploitResult]:
        """Return recent CVEs while preserving the historical list-only API."""
        return self.find_recent_cves_with_stats(
            since=since,
            from_date=from_date,
            to_date=to_date,
            severity=severity,
            kev_only=kev_only,
            min_epss=min_epss,
            only_with_poc=only_with_poc,
            sort=sort,
            limit=limit,
        ).results

    def find_recent_cves_with_stats(
        self,
        since: str | None = None,
        from_date: date | None = None,
        to_date: date | None = None,
        severity: list[str] | None = None,
        kev_only: bool = False,
        min_epss: float | None = None,
        only_with_poc: bool = False,
        sort: str = "cve_date",
        limit: int = 50,
    ) -> RecentFindResult:
        """Find recently published CVEs with exploit intelligence.

        Time window resolution (in order of precedence):
            1. ``since`` -- relative time string (e.g., ``"24h"``, ``"7d"``).
            2. ``from_date`` / ``to_date`` -- explicit date range.
            3. Neither -- defaults to last 24 hours.

        Args:
            since: Relative time string: ``"1h"``, ``"24h"``, ``"7d"``, ``"30d"``,
                or any ``"<int>h"`` / ``"<int>d"`` pattern.
            from_date: Explicit start date (inclusive). Explicit ranges are
                limited to 365 calendar days.
            to_date: Explicit end date (inclusive). Defaults to today.
            severity: Filter by CVSS severity levels
                (e.g., ``["CRITICAL", "HIGH"]``).
            kev_only: Only include CISA KEV entries.
            min_epss: Minimum EPSS score (0--100).
            only_with_poc: Only include CVEs with known PoCs on GitHub.
            sort: Sort order -- ``"cve_date"``, ``"severity"``, or ``"epss"``.
            limit: Maximum number of results to return (1--100).

        Returns:
            A :class:`RecentFindResult` containing the sorted results and the
            filter diagnostics produced by this same call.

        Raises:
            ValueError: If *since* or the explicit date range is invalid.
        """
        # Resolve time window
        if since:
            pub_end = datetime.now(timezone.utc).replace(tzinfo=None)
            pub_start = self._parse_since(since)
        elif from_date:
            effective_to_date = to_date or datetime.now(timezone.utc).date()
            if from_date > effective_to_date:
                raise ValueError(
                    f"Invalid date range: from_date ({from_date}) "
                    f"cannot be after to_date ({effective_to_date})."
                )
            if (effective_to_date - from_date).days >= 365:
                raise ValueError(
                    "Invalid date range. Maximum allowed is 365 days."
                )
            pub_end = (
                datetime.combine(to_date, datetime.max.time())
                if to_date
                else datetime.now(timezone.utc).replace(tzinfo=None)
            )
            pub_start = datetime.combine(from_date, datetime.min.time())
        else:
            # Default: last 24 hours
            pub_end = datetime.now(timezone.utc).replace(tzinfo=None)
            pub_start = pub_end - timedelta(hours=24)

        # Normalize severity filter
        nvd_severities: list[str] | None = None
        if severity:
            nvd_severities = []
            for sev in severity:
                sev_upper = sev.strip().upper()
                normalized_severity: str | None = None
                if sev_upper in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
                    normalized_severity = sev_upper
                elif sev.lower() in _SEVERITY_MAP:
                    normalized_severity = _SEVERITY_MAP[sev.lower()]
                if (
                    normalized_severity is not None
                    and normalized_severity not in nvd_severities
                ):
                    nvd_severities.append(normalized_severity)
            if not nvd_severities:
                raise ValueError(
                    f"Invalid severity values: {severity!r}. "
                    "Expected one or more of: CRITICAL, HIGH, MEDIUM, LOW."
                )

        # Clamp limit
        limit = max(1, min(100, limit))

        # Tail-seeking is authoritative only for pure publication-date ranking.
        # Local filters and non-date rankings inspect a larger, bounded set of
        # the newest candidates before applying the caller's output limit.
        requires_full_scan = bool(
            nvd_severities
            or only_with_poc
            or (min_epss is not None and min_epss > 0)
            or sort != "cve_date"
        )
        fetch_limit = _MAX_RECENT_CANDIDATES if requires_full_scan else limit
        request_limit = fetch_limit + 1 if requires_full_scan else fetch_limit

        logger.info(
            "Fetching recent CVEs from %s to %s (severity=%s, kev_only=%s)",
            pub_start.isoformat(),
            pub_end.isoformat(),
            nvd_severities,
            kev_only,
        )

        # Fetch raw CVEs from NVD
        nvd_partial_statuses: list[SourceStatus] = []
        raw_vulns = self._fetch_recent_from_nvd(
            pub_start=pub_start,
            pub_end=pub_end,
            severity=nvd_severities,
            kev_only=kev_only,
            limit=request_limit,
            partial_statuses=nvd_partial_statuses,
        )
        if requires_full_scan:
            raw_vulns = _newest_raw_cves(raw_vulns)
        candidate_truncated = bool(
            requires_full_scan and len(raw_vulns) > _MAX_RECENT_CANDIDATES
        )
        if candidate_truncated:
            raw_vulns = raw_vulns[:_MAX_RECENT_CANDIDATES]
            nvd_partial_statuses.append(
                SourceStatus(
                    name="nvd",
                    status=FetchStatus.ERROR,
                    count=len(raw_vulns),
                    category="partial",
                    retryable=False,
                    detail=(
                        "NVD candidate budget reached; results cover only the "
                        f"newest {_MAX_RECENT_CANDIDATES} candidates"
                    ),
                )
            )

        source_statuses = [
            self._nvd_source_status(raw_vulns, nvd_partial_statuses)
        ]

        filter_stats: dict[str, Any] = {
            "fetched": len(raw_vulns),
            "after_severity": None,
            "after_epss": None,
            "after_poc": None,
            "returned": 0,
            "poc_check": None,
            "candidate_limit": fetch_limit,
            "candidate_truncated": candidate_truncated,
            "sources": [status.to_dict() for status in source_statuses],
            "complete": not nvd_partial_statuses,
        }

        if not raw_vulns:
            logger.info("No CVEs found in the specified time window")
            return RecentFindResult(results=[], filter_stats=filter_stats)

        # Convert raw NVD data to CVEInfo models, dropping failed conversions.
        # When a severity filter is active, prefer a matching CVSS metric for
        # display (v3 CRITICAL over newer v4 HIGH) so the row's severity agrees
        # with why it was kept — without dropping multi-metric CRITICAL CVEs.
        converted = [
            self._convert_raw_cve(v, prefer_severities=nvd_severities)
            for v in raw_vulns
        ]
        cve_infos: list[CVEInfo] = [c for c in converted if c is not None]
        conversion_failures = len(raw_vulns) - len(cve_infos)
        if conversion_failures:
            previous = source_statuses[0]
            conversion_detail = (
                f"{conversion_failures} of {len(raw_vulns)} NVD CVE rows "
                "could not be converted"
            )
            source_statuses[0] = SourceStatus(
                name="nvd",
                status=(
                    previous.status
                    if previous.status
                    in {FetchStatus.ERROR, FetchStatus.RATE_LIMITED}
                    else FetchStatus.ERROR
                ),
                count=len(cve_infos),
                category=(
                    previous.category
                    if previous.category != "ok"
                    else "invalid_response"
                ),
                retryable=previous.retryable,
                detail=(
                    f"{previous.detail}; {conversion_detail}"
                    if previous.detail
                    else conversion_detail
                ),
            )

        # Keep a CVE if *any* CVSS metric matches the requested severity (recall),
        # not only the newest/displayed band. Drop NVD false positives that have
        # no matching metric on any version.
        if nvd_severities:
            wanted = set(nvd_severities)
            kept: list[CVEInfo] = []
            for raw, info in zip(raw_vulns, converted, strict=False):
                if info is None:
                    continue
                if self._nvd.cvss_severity_labels(raw) & wanted:
                    kept.append(info)
            cve_infos = kept
        filter_stats["after_severity"] = len(cve_infos)

        # NVD returns neither EPSS nor KEV, so both are enriched from pocmap's
        # cached bulk feeds. Done unconditionally: each is ONE cached download
        # for the whole result set, not a call per CVE, and leaving them unset
        # made `epss` null and `kev_status` false on every row — breaking
        # `sort="epss"` and contradicting the documented response shape.
        cve_infos = self._enrich_epss(
            cve_infos,
            required=min_epss is not None and min_epss > 0,
            source_statuses=source_statuses,
        )
        cve_infos = self._enrich_kev(cve_infos)
        source_statuses.append(self._kev_source_status(cve_infos))
        filter_stats["sources"] = [status.to_dict() for status in source_statuses]
        filter_stats["complete"] = all(
            status.status not in {FetchStatus.ERROR, FetchStatus.RATE_LIMITED}
            for status in source_statuses
        )

        if min_epss is not None and min_epss > 0:
            cve_infos = self._filter_by_epss(cve_infos, min_epss)
        filter_stats["after_epss"] = len(cve_infos)

        # Apply PoC filter
        poc_results: dict[str, tuple[bool | None, list[ExploitSource]]] = {}
        if only_with_poc:
            ordered_candidates = self._sort_results(cve_infos, sort)
            poc_budget = min(
                _MAX_POC_CHECKS,
                max(limit, limit * _POC_CHECKS_PER_RESULT),
            )
            candidates_to_check = ordered_candidates[:poc_budget]
            skipped_candidates = len(ordered_candidates) - len(candidates_to_check)
            cve_infos, poc_check, poc_results = self._filter_by_poc(
                candidates_to_check
            )
            poc_check["candidate_count"] = len(ordered_candidates)
            poc_check["checked"] = len(candidates_to_check)
            poc_check["skipped"] = skipped_candidates
            filter_stats["poc_check"] = poc_check
            filter_stats["after_poc"] = len(cve_infos)
            if skipped_candidates:
                source_statuses.append(
                    SourceStatus(
                        name="github_poc_search",
                        status=FetchStatus.ERROR,
                        count=len(candidates_to_check),
                        category="partial",
                        retryable=False,
                        detail=(
                            "PoC lookup budget reached; "
                            f"{skipped_candidates} candidates were not checked"
                        ),
                    )
                )
                filter_stats["sources"] = [
                    status.to_dict() for status in source_statuses
                ]
                filter_stats["complete"] = False
        else:
            filter_stats["poc_check"] = {
                "ok": 0,
                "empty": 0,
                "error": 0,
                "rate_limited": 0,
                "offline": 0,
                "unknown": 0,
            }
            filter_stats["after_poc"] = len(cve_infos)

        # Sort results
        cve_infos = self._sort_results(cve_infos, sort)

        # Build final results with PoC discovery
        results: list[RecentExploitResult] = []
        for cve_info in cve_infos[:limit]:
            if cve_info.id in poc_results:
                has_poc, poc_sources = poc_results[cve_info.id]
            else:
                has_poc, poc_sources = self._check_poc_sources(cve_info.id)
                poc_check = filter_stats["poc_check"]
                if isinstance(poc_check, dict):
                    if has_poc is True:
                        poc_check["ok"] += 1
                    elif has_poc is False:
                        poc_check["empty"] += 1
                    else:
                        poc_check["unknown"] += 1
            results.append(
                RecentExploitResult(
                    cve_info=cve_info,
                    has_poc=has_poc,
                    poc_sources=poc_sources,
                )
            )

        filter_stats["returned"] = len(results)
        final_poc_check = filter_stats.get("poc_check")
        if (
            isinstance(final_poc_check, dict)
            and int(final_poc_check.get("unknown", 0)) > 0
        ):
            filter_stats["complete"] = False
        logger.info("Returning %d recent CVE results", len(results))
        return RecentFindResult(results=results, filter_stats=filter_stats)

    # ------------------------------------------------------------------
    # Time parsing
    # ------------------------------------------------------------------

    @staticmethod
    def _parse_since(since_str: str) -> datetime:
        """Parse a relative time string into an absolute datetime.

        Supports patterns like ``"1h"``, ``"24h"``, ``"7d"``, ``"30d"``.

        Args:
            since_str: Relative time string ending with ``"h"`` (hours)
                or ``"d"`` (days).

        Returns:
            Datetime in the past corresponding to the relative time.

        Raises:
            ValueError: If the format is invalid or the numeric value
                is not a positive integer.
        """
        since_str = since_str.strip().lower()
        match = re.match(r"^(\d+)([hd])$", since_str)
        if not match:
            raise ValueError(
                f"Invalid 'since' format: {since_str!r}. "
                "Expected: '<int>h' or '<int>d' (e.g., '24h', '7d')"
            )
        value = int(match.group(1))
        unit = match.group(2)

        # Validate bounds: minimum 1 hour, maximum 365 days
        max_hours = 365 * 24
        requested_hours = value if unit == "h" else value * 24
        if requested_hours < 1:
            raise ValueError(
                f"Invalid 'since' value: {since_str!r}. "
                "Minimum allowed is 1 hour (\"1h\")."
            )
        if requested_hours > max_hours:
            raise ValueError(
                f"Invalid 'since' value: {since_str!r}. "
                "Maximum allowed is 365 days (\"365d\")."
            )

        delta = timedelta(hours=value) if unit == "h" else timedelta(days=value)
        return datetime.now(timezone.utc).replace(tzinfo=None) - delta

    # ------------------------------------------------------------------
    # NVD API fetching
    # ------------------------------------------------------------------

    def _fetch_recent_from_nvd(
        self,
        pub_start: datetime,
        pub_end: datetime,
        severity: list[str] | None = None,
        kev_only: bool = False,
        limit: int | None = 50,
        partial_statuses: list[SourceStatus] | None = None,
    ) -> list[dict[str, Any]]:
        """Fetch recent CVEs from the NVD API.

        Handles pagination to retrieve all results within the time window.

        Args:
            pub_start: Start of publication date range (UTC).
            pub_end: End of publication date range (UTC).
            severity: Optional list of CVSS severity filters.
            kev_only: Only include CISA KEV entries.
            limit: Maximum candidates to retain for publication-date ranking.
                *None* scans the complete requested window.

        Returns:
            List of raw vulnerability dictionaries from the NVD API.
        """
        windows = _nvd_date_windows(pub_start, pub_end)
        results_per_page = (
            _NVD_MAX_RESULTS_PER_PAGE
            if limit is None
            else max(1, min(_NVD_MAX_RESULTS_PER_PAGE, limit))
        )

        # NVD's cvssV3Severity parameter only accepts a SINGLE severity per
        # request. To honor every requested severity we issue one query per
        # severity and merge the results (de-duplicated by CVE id). A single
        # severity (or none) behaves exactly as a single paginated fetch.
        queries: list[str | None] = list(severity) if severity else [None]

        merged: dict[str, dict[str, Any]] = {}
        # With pure date ranking, newest windows can satisfy the global limit
        # without querying older windows. Full-scan callers retain chronological
        # order here and apply their ranking only after every window is merged.
        ordered_windows = reversed(windows) if limit is not None else iter(windows)
        for pub_start_str, pub_end_str in ordered_windows:
            per_severity = [
                self._fetch_nvd_window(
                    pub_start_str,
                    pub_end_str,
                    sev,
                    kev_only,
                    results_per_page,
                    limit,
                    partial_statuses,
                )
                for sev in queries
            ]
            for group in zip_longest(*per_severity):
                for cve_data in group:
                    if not cve_data:
                        continue
                    cve_id = cve_data.get("id")
                    if isinstance(cve_id, str) and cve_id not in merged:
                        merged[cve_id] = cve_data
            if limit is not None and len(merged) >= limit:
                break

        rows = list(merged.values())
        return rows if limit is None else _newest_raw_cves(rows)[:limit]

    def _fetch_nvd_window(
        self,
        pub_start_str: str,
        pub_end_str: str,
        severity: str | None,
        kev_only: bool,
        results_per_page: int,
        limit: int | None,
        partial_statuses: list[SourceStatus] | None = None,
    ) -> list[dict[str, Any]]:
        """Fetch a single paginated NVD window, optionally filtered by one severity.

        Args:
            pub_start_str: ISO-8601 start of the publication window.
            pub_end_str: ISO-8601 end of the publication window.
            severity: A single CVSS v3 severity (``CRITICAL``/``HIGH``/...),
                or *None* for no severity filter.
            kev_only: Only include CISA KEV entries.
            results_per_page: NVD page size.
            limit: Maximum number of newest CVEs to return, or *None* to scan
                the complete window.

        Returns:
            List of raw CVE dictionaries (at most *limit*).
        """
        all_vulns: list[dict[str, Any]] = []
        start_index = 0
        expected_total: int | None = None
        pages_fetched = 0

        def record_partial(exc: BaseException) -> None:
            if partial_statuses is None:
                return
            category, retryable = categorize_exception(exc)
            partial_statuses.append(
                SourceStatus(
                    name="nvd",
                    status=(
                        FetchStatus.RATE_LIMITED
                        if isinstance(exc, RateLimitError)
                        else FetchStatus.ERROR
                    ),
                    count=len(all_vulns),
                    category=category,
                    retryable=retryable,
                    detail=str(exc),
                )
            )

        while limit is None or len(all_vulns) < limit:
            if pages_fetched >= _NVD_MAX_PAGES_PER_QUERY:
                if partial_statuses is not None:
                    partial_statuses.append(
                        SourceStatus(
                            name="nvd",
                            status=FetchStatus.ERROR,
                            count=len(all_vulns),
                            category="partial",
                            retryable=False,
                            detail=(
                                "NVD page budget reached after "
                                f"{_NVD_MAX_PAGES_PER_QUERY} pages"
                            ),
                        )
                    )
                break
            pages_fetched += 1
            params: dict[str, str] = {
                "pubStartDate": pub_start_str,
                "pubEndDate": pub_end_str,
                "resultsPerPage": str(results_per_page),
                "startIndex": str(start_index),
            }

            # Add severity filter if provided (NVD uses cvssV3Severity)
            if severity:
                params["cvssV3Severity"] = severity

            # Add KEV filter. NVD's boolean parameters are VALUELESS flags —
            # "hasKev=true" returns HTTP 404, which was swallowed and surfaced as
            # "no KEV CVEs in this window" for every query.
            if kev_only:
                params["hasKev"] = ""

            try:
                headers = {**(settings.nvd_headers or {})}
                if settings.nvd_api_key:
                    headers["apiKey"] = settings.nvd_api_key

                data = self._client.get_json(
                    NVD_API_BASE,
                    headers=headers,
                    params=params,
                    raise_on_invalid_json=True,
                )

                if (
                    not isinstance(data, dict)
                    or "vulnerabilities" not in data
                    or not isinstance(data["vulnerabilities"], list)
                ):
                    raise HTTPError(
                        "NVD returned an invalid response payload",
                        url=NVD_API_BASE,
                    )

                vulnerabilities = data["vulnerabilities"]
                total_results = data.get("totalResults")
                if (
                    not isinstance(total_results, int)
                    or isinstance(total_results, bool)
                    or total_results < 0
                ):
                    raise HTTPError(
                        "NVD returned an invalid totalResults value",
                        url=NVD_API_BASE,
                    )
                if expected_total is not None and total_results != expected_total:
                    raise HTTPError(
                        "NVD totalResults changed during pagination",
                        url=NVD_API_BASE,
                    )
                if (
                    start_index > total_results
                    or start_index + len(vulnerabilities) > total_results
                ):
                    raise HTTPError(
                        "NVD vulnerabilities are inconsistent with totalResults",
                        url=NVD_API_BASE,
                    )

                # Validate the complete page before retaining any rows. This
                # keeps a malformed first page fatal and a malformed later page
                # partial without accepting unvalidated rows from that page.
                page_vulns: list[dict[str, Any]] = []
                for wrapper in vulnerabilities:
                    if not isinstance(wrapper, dict):
                        raise HTTPError(
                            "NVD returned an invalid vulnerability wrapper",
                            url=NVD_API_BASE,
                        )
                    cve_data = wrapper.get("cve")
                    if not isinstance(cve_data, dict):
                        raise HTTPError(
                            "NVD returned an invalid vulnerability wrapper",
                            url=NVD_API_BASE,
                        )
                    cve_id = cve_data.get("id")
                    if not isinstance(cve_id, str) or not cve_id:
                        raise HTTPError(
                            "NVD returned an invalid vulnerability wrapper CVE row",
                            url=NVD_API_BASE,
                        )
                    page_vulns.append(cve_data)

                if expected_total is None:
                    expected_total = total_results
                    if limit is not None:
                        newest_start = max(total_results - limit, 0)
                        if newest_start > 0:
                            start_index = newest_start
                            continue

                if not vulnerabilities:
                    if start_index < total_results:
                        raise HTTPError(
                            "NVD pagination ended before totalResults was reached",
                            url=NVD_API_BASE,
                        )
                    break

                all_vulns.extend(page_vulns)
                start_index += len(vulnerabilities)
                if start_index >= total_results:
                    break

            except OfflineError as exc:
                if not all_vulns:
                    raise
                record_partial(exc)
                logger.warning(
                    "NVD cache unavailable after partial fetch (startIndex=%d): %s",
                    start_index,
                    exc,
                )
                break
            except RateLimitError as exc:
                # A throttled upstream must surface as UPSTREAM_ERROR rather than
                # masquerade as an empty window. Only re-raise when nothing has been
                # collected yet; once we have partial pages, degrade gracefully.
                if not all_vulns:
                    raise
                record_partial(exc)
                logger.warning(
                    "NVD API throttled after partial fetch (startIndex=%d): %s",
                    start_index,
                    exc,
                )
                break
            except HTTPError as exc:
                if not all_vulns:
                    raise
                record_partial(exc)
                logger.warning(
                    "NVD API request failed after partial fetch (startIndex=%d): %s",
                    start_index,
                    exc,
                )
                break
            except Exception as exc:
                if is_programming_error(exc):
                    raise
                if not all_vulns:
                    raise
                record_partial(exc)
                logger.error(
                    "Unexpected error after partial NVD fetch: %s",
                    exc,
                )
                break

        return all_vulns if limit is None else all_vulns[:limit]

    @staticmethod
    def _nvd_source_status(
        raw_vulns: list[dict[str, Any]],
        partial_statuses: list[SourceStatus],
    ) -> SourceStatus:
        """Summarize all NVD windows without sharing request state."""
        if not partial_statuses:
            return SourceStatus(
                name="nvd",
                status=FetchStatus.OK if raw_vulns else FetchStatus.EMPTY,
                count=len(raw_vulns),
            )
        primary = next(
            (
                status
                for status in partial_statuses
                if status.status is FetchStatus.RATE_LIMITED
            ),
            partial_statuses[0],
        )
        return SourceStatus(
            name="nvd",
            status=primary.status,
            count=len(raw_vulns),
            category=primary.category,
            retryable=any(status.retryable for status in partial_statuses),
            detail=primary.detail,
        )

    # ------------------------------------------------------------------
    # Filtering
    # ------------------------------------------------------------------

    def _enrich_epss(
        self,
        cves: list[CVEInfo],
        *,
        required: bool = False,
        source_statuses: list[SourceStatus] | None = None,
    ) -> list[CVEInfo]:
        """Populate the EPSS score on each CVE from the EPSS dataset.

        The NVD API does not return EPSS data, so scores are looked up via
        :meth:`CVEOrgClient.get_epss`, which is backed by a single cached
        bulk EPSS dataset (one download shared across all lookups). This is
        invoked for every result set so the documented EPSS field and EPSS
        sorting are populated even when no threshold filter is requested.

        Args:
            cves: List of CVEInfo objects (mutated in place).

        Returns:
            The same list, with ``epss`` populated where available.
        """
        try:
            scores = self._cveorg.epss_scores()
        except Exception as exc:
            if is_programming_error(exc) or required:
                raise
            category, retryable = categorize_exception(exc)
            logger.warning("EPSS catalogue enrichment failed: %s", exc)
            if source_statuses is not None:
                source_statuses.append(
                    SourceStatus(
                        name="epss",
                        status=(
                            FetchStatus.RATE_LIMITED
                            if isinstance(exc, RateLimitError)
                            else FetchStatus.ERROR
                        ),
                        count=sum(item.epss is not None for item in cves),
                        category=category,
                        retryable=retryable,
                        detail=str(exc),
                    )
                )
            return cves
        for cve in cves:
            if cve.epss is None:
                cve.epss = scores.get(cve.id.upper())
        if source_statuses is not None:
            scored = sum(cve.epss is not None for cve in cves)
            source_statuses.append(
                SourceStatus(
                    name="epss",
                    status=FetchStatus.OK if scored else FetchStatus.EMPTY,
                    count=scored,
                )
            )
        return cves

    def _enrich_kev(self, cves: list[CVEInfo]) -> list[CVEInfo]:
        """Populate ``kev_status`` from the cached CISA KEV catalogue.

        NVD's response carries no KEV flag, so this was hardcoded ``False`` on
        every result — meaning ``kev_status`` in the documented response shape
        was always wrong, including for CVEs the ``check_kev_status`` tool
        reports as KEV in the same process.

        Backed by one cached catalogue download shared across every lookup, so
        enriching a 50-CVE page costs one fetch rather than 50.
        """
        try:
            kev_ids = self._cveorg.kev_ids()
        except Exception as exc:  # pragma: no cover - defensive
            if is_programming_error(exc):
                raise
            category, retryable = categorize_exception(exc)
            logger.warning("CISA KEV enrichment failed: %s", exc)
            source = SourceHealth(
                status=SourceHealthStatus.ERROR,
                category=category,
                retryable=retryable,
            )
            for cve in cves:
                cve.kev_status = None
                cve.kev_source = source.model_copy()
            return cves

        for cve in cves:
            cve.kev_status = cve.id.upper() in kev_ids
            cve.kev_source = SourceHealth(status=SourceHealthStatus.OK, category="ok")
        return cves

    @staticmethod
    def _kev_source_status(cves: list[CVEInfo]) -> SourceStatus:
        """Summarize the per-row KEV enrichment into request diagnostics."""
        failed = next(
            (
                cve.kev_source
                for cve in cves
                if cve.kev_source.status is SourceHealthStatus.ERROR
            ),
            None,
        )
        if failed is not None:
            return SourceStatus(
                name="cisa_kev",
                status=(
                    FetchStatus.RATE_LIMITED
                    if failed.category == "rate_limited"
                    else FetchStatus.ERROR
                ),
                count=sum(cve.kev_status is True for cve in cves),
                category=failed.category,
                retryable=failed.retryable,
            )
        hits = sum(cve.kev_status is True for cve in cves)
        return SourceStatus(
            name="cisa_kev",
            status=FetchStatus.OK if hits else FetchStatus.EMPTY,
            count=hits,
        )

    @staticmethod
    def _filter_by_epss(
        cves: list[CVEInfo],
        min_epss: float,
    ) -> list[CVEInfo]:
        """Filter CVEs by minimum EPSS score.

        Note: EPSS data is not directly available from the NVD API, so
        :meth:`_enrich_epss` must be called first to populate ``epss`` on
        the CVEInfo objects. CVEs with no EPSS score are excluded.

        Args:
            cves: List of CVEInfo objects.
            min_epss: Minimum EPSS score (0--100).

        Returns:
            Filtered list of CVEs with EPSS >= *min_epss*.
        """
        if not min_epss or min_epss <= 0:
            return cves
        result = [c for c in cves if c.epss is not None and c.epss >= min_epss]
        logger.debug("EPSS filter: %d/%d CVEs retained (min_epss=%.2f)",
                     len(result), len(cves), min_epss)
        return result

    def _filter_by_poc(
        self, cves: list[CVEInfo]
    ) -> tuple[
        list[CVEInfo],
        dict[str, int],
        dict[str, tuple[bool | None, list[ExploitSource]]],
    ]:
        """Filter CVEs to only those with known PoCs on GitHub.

        Performs a lightweight GitHub search for each CVE concurrently
        using a thread pool. Check outcomes are counted so a rate-limited or
        failed GitHub is not reported as "no PoCs in the wild".

        Args:
            cves: List of CVEInfo objects.

        Returns:
            ``(kept_cves, poc_check_counts, poc_results)`` where counts use
            ``ok`` / ``empty`` / ``error`` / ``rate_limited`` and the final
            mapping reuses each retained CVE's lookup when building output.
        """
        result: list[CVEInfo] = []
        poc_results: dict[str, tuple[bool | None, list[ExploitSource]]] = {}
        # ``unknown`` = retained after rate-limit (not dropped as "no PoC").
        poc_check = {
            "ok": 0,
            "empty": 0,
            "error": 0,
            "rate_limited": 0,
            "offline": 0,
            "unknown": 0,
        }

        def _check(
            cve: CVEInfo,
        ) -> tuple[CVEInfo | None, str, tuple[bool | None, list[ExploitSource]]]:
            try:
                # Presence only: one result is sufficient and prevents each
                # bounded CVE check from spawning the client's default batch
                # of repository metadata enrichments.
                pocs = self._github.search_pocs(cve.id, limit=1)
                if pocs:
                    return cve, "ok", (True, [ExploitSource.GITHUB])
                return None, "empty", (False, [])
            except RateLimitError:
                # Keep the CVE: throttling ≠ "no public PoC". Callers see
                # poc_check.unknown / rate_limited and treat has_poc cautiously.
                return cve, "rate_limited", (None, [])
            except OfflineError:
                # Cached NVD results remain useful even when GitHub metadata
                # is not cached. Preserve the row and make PoC state unknown.
                return cve, "offline", (None, [])
            except Exception as exc:
                if is_programming_error(exc):
                    raise
                logger.debug("PoC check failed for %s: %s", cve.id, exc)
                # A failed lookup is unknown, not evidence that no PoC exists.
                # Keep the CVE so --only-with-poc preserves recall and expose
                # the degraded check in filter_stats.
                return cve, "error", (None, [])

        with ThreadPoolExecutor(max_workers=8) as executor:
            futures = {executor.submit(_check, cve): cve for cve in cves}
            for future in as_completed(futures):
                cve_result, status, poc_result = future.result()
                poc_check[status] = poc_check.get(status, 0) + 1
                if status in {"rate_limited", "offline", "error"}:
                    poc_check["unknown"] = poc_check.get("unknown", 0) + 1
                if cve_result is not None:
                    result.append(cve_result)
                    poc_results[cve_result.id] = poc_result

        logger.debug(
            "PoC filter: %d/%d CVEs have PoCs (checks=%s)",
            len(result),
            len(cves),
            poc_check,
        )
        return result, poc_check, poc_results

    # ------------------------------------------------------------------
    # Sorting
    # ------------------------------------------------------------------

    @staticmethod
    def _sort_results(cves: list[CVEInfo], sort: str) -> list[CVEInfo]:
        """Sort CVE results by the specified criterion.

        Args:
            cves: List of CVEInfo objects.
            sort: Sort mode -- ``"cve_date"``, ``"severity"``, or ``"epss"``.

        Returns:
            Sorted list of CVEs (newest/highest first).
        """
        sort_key = sort.lower().strip()

        if sort_key == "severity":
            severity_order = {
                Severity.CRITICAL: 4,
                Severity.HIGH: 3,
                Severity.MEDIUM: 2,
                Severity.LOW: 1,
                Severity.UNKNOWN: 0,
            }
            return sorted(
                cves,
                key=lambda c: (
                    c.cvss.base_score if c.cvss and c.cvss.base_score is not None else 0,
                    severity_order.get(c.cvss.severity, 0) if c.cvss else 0,
                ),
                reverse=True,
            )

        if sort_key == "epss":
            return sorted(
                cves,
                key=lambda c: c.epss if c.epss is not None else -1.0,
                reverse=True,
            )

        # Default: sort by publication date (newest first)
        def _date_key(cve: CVEInfo) -> datetime:
            if cve.publication_date and cve.publication_date != "N/A":
                try:
                    # Try ISO format. Strip tzinfo so keys never mix tz-aware and
                    # naive datetimes (sorted() would raise TypeError otherwise).
                    dt = datetime.fromisoformat(cve.publication_date.replace("Z", "+00:00"))
                    return dt.replace(tzinfo=None)
                except (ValueError, AttributeError):
                    pass
                try:
                    # Try "DD Mon YYYY" format
                    return datetime.strptime(cve.publication_date, "%d %b %Y")
                except (ValueError, AttributeError):
                    pass
            return datetime.min

        return sorted(cves, key=_date_key, reverse=True)

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _check_poc_sources(
        self, cve_id: str
    ) -> tuple[bool | None, list[ExploitSource]]:
        """Check if a CVE has known PoCs and identify the sources.

        Args:
            cve_id: The CVE identifier.

        Returns:
            Tuple of (has_poc, list of ExploitSource values).
        """
        sources: list[ExploitSource] = []

        try:
            # Presence only; do not enrich a default batch of repositories.
            github_pocs = self._github.search_pocs(cve_id, limit=1)
            if github_pocs:
                sources.append(ExploitSource.GITHUB)
        except Exception as exc:
            if is_programming_error(exc):
                raise
            logger.debug("GitHub PoC check failed for %s: %s", cve_id, exc)
            return None, []

        # Note: Additional source checks (ExploitDB, Metasploit, Nuclei)
        # can be added here by leveraging the ExploitService

        return bool(sources), sources

    def _convert_raw_cve(
        self,
        raw_cve: dict[str, Any],
        *,
        prefer_severities: list[str] | None = None,
    ) -> CVEInfo | None:
        """Convert a raw NVD CVE dictionary into a :class:`CVEInfo` model.

        Args:
            raw_cve: Raw CVE data from the NVD API.
            prefer_severities: When set, prefer a CVSS metric whose severity is
                in this list (used under severity filters so v3 CRITICAL is not
                masked by a newer v4 HIGH/MEDIUM).

        Returns:
            Populated :class:`CVEInfo` instance, or *None* if conversion fails.
        """
        try:
            cve_id = raw_cve.get("id", "")
            if not cve_id:
                return None

            # Extract description
            descriptions = raw_cve.get("descriptions", [])
            description = ""
            for desc in descriptions:
                if desc.get("lang") == "en":
                    description = desc.get("value", "")
                    break
            if not description and descriptions:
                description = descriptions[0].get("value", "")

            # Extract CVSS using the NVD client's logic
            cvss = self._nvd.extract_cvss(raw_cve, prefer_severities=prefer_severities)

            # Extract CWEs
            cwes = self._nvd.extract_cwes(raw_cve)

            # Extract references
            references: dict[str, str] = {}
            refs = raw_cve.get("references", [])
            for i, ref in enumerate(refs):
                url = ref.get("url", "")
                if url:
                    source = ref.get("source", f"ref_{i}")
                    references[source] = url

            # Extract vendor/product from CPEs — rank by description, do not
            # trust NVD's first CPE (often a downstream firmware SKU).
            affected = _affected_from_nvd(raw_cve)
            vendor, product = _pick_primary_affected(affected, description)
            affected = _prioritize_affected(affected, vendor, product)
            if vendor is None and product is None:
                ref_titles = [str(k) for k in references if k]
                vendor, product = infer_vendor_product(
                    description or None, reference_titles=ref_titles
                )
                # Surface the inferred pair on affected_products so recent rows
                # are not scalar-only when NVD has not filed CPEs yet.
                if (vendor or product) and not affected:
                    affected = [
                        AffectedProduct(
                            vendor=vendor or "N/A",
                            product=product or "N/A",
                        )
                    ]

            # Publication date
            pub_date = raw_cve.get("published")

            return CVEInfo(
                id=cve_id,
                description=description or None,
                cvss=cvss,
                epss=None,  # EPSS not available from NVD directly
                kev_status=None,  # KEV status requires separate lookup
                cwes=cwes,
                references=references,
                vendor=vendor or "N/A",
                product=product or "N/A",
                affected_products=affected,
                publication_date=pub_date,
                state=CVEState.PUBLISHED,
            )

        except Exception as exc:
            if is_programming_error(exc):
                raise
            cve_id = raw_cve.get("id", "UNKNOWN")
            logger.warning("Failed to convert raw CVE %s: %s", cve_id, exc)
            return None

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def close(self) -> None:
        """Release all underlying clients."""
        self._nvd.close()
        self._github.close()
        self._client.close()
        self._cveorg.close()

    def __enter__(self) -> RecentService:
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()
