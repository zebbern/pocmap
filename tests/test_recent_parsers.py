"""Offline native tests for RecentService pure parser/sort helpers.

Covers:
- ``_sort_results`` no longer raising ``TypeError`` on a mixed list of
  tz-aware ISO and naive publication dates (regression), plus the epss and
  severity sort orderings.
- ``_parse_since`` bounds (1h min, 365d max) and bad-format rejection.
"""

from __future__ import annotations

from dataclasses import replace
from datetime import date, datetime

import pytest

import pocmap.services.recent_service as recent_module
from pocmap.models import CVEInfo, CVSSScore, Severity
from pocmap.services.recent_service import RecentService
from pocmap.utils.http import FetchStatus, HTTPError, OfflineError, SourceStatus


def _cve(cve_id: str, *, pub: str | None = None, epss: float | None = None,
         base_score: float | None = None, severity: Severity = Severity.UNKNOWN) -> CVEInfo:
    cvss = None
    if base_score is not None or severity is not Severity.UNKNOWN:
        cvss = CVSSScore(base_score=base_score, severity=severity)
    return CVEInfo(id=cve_id, publication_date=pub, epss=epss, cvss=cvss)


# ---------------------------------------------------------------------------
# _sort_results
# ---------------------------------------------------------------------------

def test_sort_cve_date_mixed_tzaware_and_naive_does_not_raise() -> None:
    """Regression: an aware ISO key must not blow up against naive keys."""
    cves = [
        _cve("CVE-2024-0002", pub="N/A"),
        _cve("CVE-2024-0001", pub="2024-01-15T10:00:00Z"),
        _cve("CVE-2024-0003", pub="05 Jan 2024"),
    ]
    result = RecentService._sort_results(cves, "cve_date")
    # Newest first: the tz-aware ISO date (2024-01-15) leads, then 05 Jan 2024,
    # then the unparseable "N/A" (datetime.min) sinks to the bottom.
    assert [c.id for c in result] == ["CVE-2024-0001", "CVE-2024-0003", "CVE-2024-0002"]


def test_sort_epss_sinks_none_to_bottom() -> None:
    cves = [
        _cve("CVE-2024-0001", epss=None),
        _cve("CVE-2024-0002", epss=80.0),
        _cve("CVE-2024-0003", epss=10.0),
    ]
    result = RecentService._sort_results(cves, "epss")
    assert [c.id for c in result] == ["CVE-2024-0002", "CVE-2024-0003", "CVE-2024-0001"]


def test_sort_severity_orders_by_score_then_rank() -> None:
    cves = [
        _cve("CVE-2024-0001", base_score=5.0, severity=Severity.MEDIUM),
        _cve("CVE-2024-0002", base_score=9.8, severity=Severity.CRITICAL),
        _cve("CVE-2024-0003", base_score=9.8, severity=Severity.HIGH),
        _cve("CVE-2024-0004", base_score=None, severity=Severity.UNKNOWN),
    ]
    result = RecentService._sort_results(cves, "severity")
    # 9.8 CRITICAL and 9.8 HIGH tie on score -> CRITICAL rank wins; 5.0 next;
    # the None-score UNKNOWN sinks last.
    assert [c.id for c in result] == [
        "CVE-2024-0002",
        "CVE-2024-0003",
        "CVE-2024-0001",
        "CVE-2024-0004",
    ]


# ---------------------------------------------------------------------------
# _parse_since
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("value", ["1h", "24h", "7d", "365d"])
def test_parse_since_accepts_valid(value: str) -> None:
    result = RecentService._parse_since(value)
    assert isinstance(result, datetime)
    assert result.tzinfo is None


def test_parse_since_wider_window_is_older() -> None:
    # A wider window resolves strictly further into the past than a narrow one.
    # The ~364-day gap dwarfs any wall-clock drift between the two calls, so no
    # reference "now" (and no tz-aware/deprecated utcnow) is needed.
    assert RecentService._parse_since("365d") < RecentService._parse_since("1h")


@pytest.mark.parametrize("value", ["0h", "366d", "", "7", "7w", "-1d"])
def test_parse_since_rejects_invalid(value: str) -> None:
    with pytest.raises(ValueError):
        RecentService._parse_since(value)


def test_only_with_poc_reuses_filter_lookup(monkeypatch: pytest.MonkeyPatch) -> None:
    """The retained result must reuse the GitHub answer obtained by the filter."""

    class _GitHub:
        def __init__(self) -> None:
            self.calls = 0
            self.limits: list[int | None] = []

        def search_pocs(self, _cve_id: str, limit: int | None = None) -> list[object]:
            self.calls += 1
            self.limits.append(limit)
            return [object()]

    service = RecentService.__new__(RecentService)
    github = _GitHub()
    service._github = github
    service._nvd = object()
    service._cveorg = object()
    monkeypatch.setattr(
        service,
        "_fetch_recent_from_nvd",
        lambda **_kwargs: [{"id": "CVE-2024-0001"}],
    )
    monkeypatch.setattr(
        service,
        "_convert_raw_cve",
        lambda _raw, **_kwargs: CVEInfo(id="CVE-2024-0001"),
    )
    monkeypatch.setattr(service, "_enrich_epss", lambda cves, **_kwargs: cves)
    monkeypatch.setattr(service, "_enrich_kev", lambda cves: cves)

    results = service.find_recent_cves(since="24h", only_with_poc=True, limit=1)

    assert len(results) == 1
    assert results[0].has_poc is True
    assert github.calls == 1
    assert github.limits == [1]


def test_only_with_poc_retains_unknown_when_github_fails() -> None:
    class _GitHub:
        def search_pocs(self, _cve_id: str, **_kwargs: object) -> list[object]:
            raise HTTPError("github unavailable", status_code=503)

    service = RecentService.__new__(RecentService)
    service._github = _GitHub()

    kept, stats, results = service._filter_by_poc(
        [CVEInfo(id="CVE-2024-0001")]
    )

    assert [cve.id for cve in kept] == ["CVE-2024-0001"]
    assert stats["error"] == 1
    assert stats["unknown"] == 1
    assert results["CVE-2024-0001"] == (None, [])


def test_poc_check_failure_is_unknown_not_false() -> None:
    class _GitHub:
        def search_pocs(self, _cve_id: str, **_kwargs: object) -> list[object]:
            raise HTTPError("github unavailable", status_code=503)

    service = RecentService.__new__(RecentService)
    service._github = _GitHub()

    has_poc, sources = service._check_poc_sources("CVE-2024-0001")

    assert has_poc is None
    assert sources == []


def test_poc_check_offline_is_unknown_not_an_aborted_result() -> None:
    class _GitHub:
        def search_pocs(self, _cve_id: str, **_kwargs: object) -> list[object]:
            raise OfflineError("not cached")

    service = RecentService.__new__(RecentService)
    service._github = _GitHub()

    kept, stats, results = service._filter_by_poc([CVEInfo(id="CVE-2024-0001")])
    has_poc, sources = service._check_poc_sources("CVE-2024-0001")

    assert [cve.id for cve in kept] == ["CVE-2024-0001"]
    assert stats["offline"] == 1
    assert stats["unknown"] == 1
    assert results["CVE-2024-0001"] == (None, [])
    assert has_poc is None
    assert sources == []


def test_nvd_first_page_http_failure_propagates() -> None:
    class _HTTP:
        def get_json(self, *_args: object, **_kwargs: object) -> object:
            raise HTTPError("nvd down", status_code=503)

    service = RecentService.__new__(RecentService)
    service._client = _HTTP()

    with pytest.raises(HTTPError, match="nvd down"):
        service._fetch_nvd_window("start", "end", None, False, 20, 50)


@pytest.mark.parametrize("payload", [[], {}, {"totalResults": 0}])
def test_nvd_rejects_malformed_success_payload(payload: object) -> None:
    class _HTTP:
        def __init__(self) -> None:
            self.kwargs: dict[str, object] = {}

        def get_json(self, *_args: object, **kwargs: object) -> object:
            self.kwargs = kwargs
            return payload

    service = RecentService.__new__(RecentService)
    transport = _HTTP()
    service._client = transport

    with pytest.raises(HTTPError, match="invalid response payload"):
        service._fetch_nvd_window("start", "end", None, False, 20, 50)

    assert transport.kwargs["raise_on_invalid_json"] is True


@pytest.mark.parametrize(
    "payload",
    [
        {"vulnerabilities": [{"cve": {"id": "CVE-2024-0001"}}]},
        {
            "totalResults": "1",
            "vulnerabilities": [{"cve": {"id": "CVE-2024-0001"}}],
        },
        {
            "totalResults": -1,
            "vulnerabilities": [{"cve": {"id": "CVE-2024-0001"}}],
        },
        {
            "totalResults": True,
            "vulnerabilities": [{"cve": {"id": "CVE-2024-0001"}}],
        },
    ],
)
def test_nvd_first_page_requires_valid_total_results(payload: object) -> None:
    class _HTTP:
        def get_json(self, *_args: object, **_kwargs: object) -> object:
            return payload

    service = RecentService.__new__(RecentService)
    service._client = _HTTP()
    partial: list[SourceStatus] = []

    with pytest.raises(HTTPError, match="totalResults"):
        service._fetch_nvd_window(
            "start", "end", None, False, 20, 50, partial
        )

    assert partial == []


@pytest.mark.parametrize(
    "wrapper",
    [None, {}, {"cve": []}],
)
def test_nvd_first_page_rejects_malformed_vulnerability_wrapper(
    wrapper: object,
) -> None:
    class _HTTP:
        def get_json(self, *_args: object, **_kwargs: object) -> object:
            return {"totalResults": 1, "vulnerabilities": [wrapper]}

    service = RecentService.__new__(RecentService)
    service._client = _HTTP()

    with pytest.raises(HTTPError, match="vulnerability wrapper"):
        service._fetch_nvd_window("start", "end", None, False, 20, 50)


def test_nvd_later_page_failure_retains_rows_and_records_partial_status() -> None:
    class _HTTP:
        def __init__(self) -> None:
            self.calls = 0

        def get_json(self, *_args: object, **_kwargs: object) -> object:
            self.calls += 1
            if self.calls == 1:
                return {
                    "totalResults": 2,
                    "vulnerabilities": [{"cve": {"id": "CVE-2024-0001"}}],
                }
            raise HTTPError("second page down", status_code=503)

    service = RecentService.__new__(RecentService)
    service._client = _HTTP()
    partial: list[SourceStatus] = []

    rows = service._fetch_nvd_window(
        "start", "end", None, False, 1, 2, partial
    )
    status = service._nvd_source_status(rows, partial)

    assert [row["id"] for row in rows] == ["CVE-2024-0001"]
    assert status.status is FetchStatus.ERROR
    assert status.count == 1
    assert status.retryable is True


@pytest.mark.parametrize(
    "second_page",
    [
        {"vulnerabilities": [{"cve": {"id": "CVE-2024-0002"}}]},
        {
            "totalResults": "2",
            "vulnerabilities": [{"cve": {"id": "CVE-2024-0002"}}],
        },
        {"totalResults": 2, "vulnerabilities": [{}]},
    ],
)
def test_nvd_later_page_schema_failure_retains_only_valid_prior_rows(
    second_page: object,
) -> None:
    class _HTTP:
        def __init__(self) -> None:
            self.calls = 0

        def get_json(self, *_args: object, **_kwargs: object) -> object:
            self.calls += 1
            if self.calls == 1:
                return {
                    "totalResults": 2,
                    "vulnerabilities": [{"cve": {"id": "CVE-2024-0001"}}],
                }
            return second_page

    service = RecentService.__new__(RecentService)
    service._client = _HTTP()
    partial: list[SourceStatus] = []

    rows = service._fetch_nvd_window(
        "start", "end", None, False, 1, 2, partial
    )
    status = service._nvd_source_status(rows, partial)

    assert [row["id"] for row in rows] == ["CVE-2024-0001"]
    assert status.status is FetchStatus.ERROR
    assert status.count == 1
    assert status.detail


def test_nvd_fetch_seeks_newest_tail_when_total_exceeds_limit() -> None:
    class _HTTP:
        def __init__(self) -> None:
            self.start_indexes: list[int] = []

        def get_json(
            self, *_args: object, **kwargs: object
        ) -> dict[str, object]:
            params = kwargs["params"]
            assert isinstance(params, dict)
            start_index = int(params["startIndex"])
            results_per_page = int(params["resultsPerPage"])
            self.start_indexes.append(start_index)
            rows = [
                {"cve": {"id": f"CVE-2024-000{i}"}}
                for i in range(1, 6)
            ]
            return {
                "totalResults": len(rows),
                "vulnerabilities": rows[
                    start_index : start_index + results_per_page
                ],
            }

    service = RecentService.__new__(RecentService)
    transport = _HTTP()
    service._client = transport

    rows = service._fetch_nvd_window(
        "start", "end", None, False, 2, 2
    )

    assert [row["id"] for row in rows] == ["CVE-2024-0004", "CVE-2024-0005"]
    assert transport.start_indexes == [0, 3]


def test_nvd_fetch_stops_at_page_budget_and_reports_partial() -> None:
    class _HTTP:
        def __init__(self) -> None:
            self.calls = 0

        def get_json(
            self, *_args: object, **kwargs: object
        ) -> dict[str, object]:
            self.calls += 1
            params = kwargs["params"]
            assert isinstance(params, dict)
            start_index = int(params["startIndex"])
            return {
                "totalResults": 10,
                "vulnerabilities": [
                    {"cve": {"id": f"CVE-2024-{start_index + 1:04d}"}}
                ],
            }

    service = RecentService.__new__(RecentService)
    transport = _HTTP()
    service._client = transport
    partial: list[SourceStatus] = []

    rows = service._fetch_nvd_window(
        "start", "end", None, False, 1, None, partial
    )

    assert transport.calls == 2
    assert len(rows) == 2
    assert len(partial) == 1
    assert partial[0].status is FetchStatus.ERROR
    assert partial[0].category == "partial"
    assert "page budget" in (partial[0].detail or "")


@pytest.mark.parametrize("api_key", [None, "test-nvd-api-key"])
def test_nvd_fetch_uses_same_bounded_v2_page_size(
    monkeypatch: pytest.MonkeyPatch,
    api_key: str | None,
) -> None:
    service = RecentService.__new__(RecentService)
    observed: list[tuple[int, int]] = []

    def fake_window(
        _pub_start: str,
        _pub_end: str,
        _severity: str | None,
        _kev_only: bool,
        results_per_page: int,
        limit: int,
        _partial_statuses: list[SourceStatus] | None,
    ) -> list[dict[str, object]]:
        observed.append((results_per_page, limit))
        return []

    monkeypatch.setattr(
        recent_module,
        "settings",
        replace(recent_module.settings, nvd_api_key=api_key),
    )
    monkeypatch.setattr(service, "_fetch_nvd_window", fake_window)

    service._fetch_recent_from_nvd(
        pub_start=datetime(2024, 1, 1),
        pub_end=datetime(2024, 1, 2),
        limit=75,
    )

    assert observed == [(75, 75)]


def test_nvd_long_range_is_split_without_overlap_and_deduplicated(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    service = RecentService.__new__(RecentService)
    windows: list[tuple[str, str]] = []

    def fake_window(
        pub_start: str,
        pub_end: str,
        _severity: str | None,
        _kev_only: bool,
        _results_per_page: int,
        _limit: int | None,
        _partial_statuses: list[SourceStatus] | None,
    ) -> list[dict[str, object]]:
        windows.append((pub_start, pub_end))
        return [
            {"id": "CVE-2024-0001"},
            {"id": f"CVE-2024-{len(windows) + 1:04d}"},
        ]

    monkeypatch.setattr(service, "_fetch_nvd_window", fake_window)

    rows = service._fetch_recent_from_nvd(
        pub_start=datetime(2024, 1, 1),
        pub_end=datetime(2024, 5, 31),
        limit=None,
    )

    parsed = [
        (datetime.fromisoformat(start), datetime.fromisoformat(end))
        for start, end in windows
    ]
    assert len(parsed) == 2
    assert all(end - start <= recent_module._NVD_MAX_DATE_RANGE for start, end in parsed)
    assert parsed[1][0] > parsed[0][1]
    assert [row["id"] for row in rows] == [
        "CVE-2024-0001",
        "CVE-2024-0002",
        "CVE-2024-0003",
    ]


def test_find_recent_exposes_request_local_nvd_partial_health(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Feeds:
        def epss_scores(self) -> dict[str, float]:
            return {}

        def kev_ids(self) -> set[str]:
            return set()

    class _GitHub:
        def search_pocs(self, _cve_id: str, **_kwargs: object) -> list[object]:
            return []

    service = RecentService.__new__(RecentService)
    service._nvd = object()
    service._cveorg = _Feeds()
    service._github = _GitHub()

    def fake_fetch(*, partial_statuses: list[SourceStatus], **_kwargs: object) -> list[dict[str, str]]:
        partial_statuses.append(
            SourceStatus(
                name="nvd",
                status=FetchStatus.ERROR,
                category="network_error",
                retryable=True,
            )
        )
        return [{"id": "CVE-2024-0001"}]

    monkeypatch.setattr(service, "_fetch_recent_from_nvd", fake_fetch)
    monkeypatch.setattr(
        service,
        "_convert_raw_cve",
        lambda raw, **_kwargs: CVEInfo(id=raw["id"]),
    )

    result = service.find_recent_cves_with_stats(since="24h", limit=1)

    assert [row.cve_info.id for row in result.results] == ["CVE-2024-0001"]
    assert result.filter_stats["complete"] is False
    nvd = next(
        source
        for source in result.filter_stats["sources"]
        if source["source"] == "nvd"
    )
    assert nvd["status"] == "error"
    assert nvd["count"] == 1


def test_find_recent_marks_nvd_conversion_loss_incomplete(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Feeds:
        def epss_scores(self) -> dict[str, float]:
            return {}

        def kev_ids(self) -> set[str]:
            return set()

    class _GitHub:
        def search_pocs(self, _cve_id: str, **_kwargs: object) -> list[object]:
            return []

    service = RecentService.__new__(RecentService)
    service._nvd = object()
    service._cveorg = _Feeds()
    service._github = _GitHub()
    monkeypatch.setattr(
        service,
        "_fetch_recent_from_nvd",
        lambda **_kwargs: [
            {"id": "CVE-2024-0001"},
            {"id": "CVE-2024-0002"},
        ],
    )
    monkeypatch.setattr(
        service,
        "_convert_raw_cve",
        lambda raw, **_kwargs: (
            CVEInfo(id=raw["id"])
            if raw["id"] == "CVE-2024-0001"
            else None
        ),
    )

    result = service.find_recent_cves_with_stats(since="24h", limit=2)
    nvd = next(
        source
        for source in result.filter_stats["sources"]
        if source["source"] == "nvd"
    )

    assert [row.cve_info.id for row in result.results] == ["CVE-2024-0001"]
    assert result.filter_stats["complete"] is False
    assert nvd["status"] == "error"
    assert nvd["count"] == 1
    assert "could not be converted" in nvd["detail"]


def test_epss_failure_is_degraded_unless_filter_requires_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Feeds:
        def epss_scores(self) -> dict[str, float]:
            raise HTTPError("EPSS down", status_code=503)

        def kev_ids(self) -> set[str]:
            return set()

    class _GitHub:
        def search_pocs(self, _cve_id: str, **_kwargs: object) -> list[object]:
            return []

    service = RecentService.__new__(RecentService)
    service._nvd = object()
    service._cveorg = _Feeds()
    service._github = _GitHub()
    monkeypatch.setattr(
        service,
        "_fetch_recent_from_nvd",
        lambda **_kwargs: [{"id": "CVE-2024-0001"}],
    )
    monkeypatch.setattr(
        service,
        "_convert_raw_cve",
        lambda raw, **_kwargs: CVEInfo(id=raw["id"]),
    )

    optional = service.find_recent_cves_with_stats(since="24h", limit=1)

    assert optional.results[0].cve_info.epss is None
    assert optional.filter_stats["complete"] is False
    assert any(
        source["source"] == "epss" and source["status"] == "error"
        for source in optional.filter_stats["sources"]
    )
    with pytest.raises(HTTPError, match="EPSS down"):
        service.find_recent_cves_with_stats(since="24h", min_epss=50, limit=1)


@pytest.mark.parametrize(
    "query",
    [
        {"min_epss": 50.0},
        {"sort": "epss"},
        {"only_with_poc": True},
    ],
)
def test_post_processing_scans_bounded_candidates_before_output_limit(
    monkeypatch: pytest.MonkeyPatch,
    query: dict[str, object],
) -> None:
    class _Feeds:
        def epss_scores(self) -> dict[str, float]:
            return {"CVE-2024-0005": 90.0}

        def kev_ids(self) -> set[str]:
            return set()

    class _GitHub:
        def search_pocs(self, cve_id: str, **_kwargs: object) -> list[object]:
            return [object()] if cve_id == "CVE-2024-0005" else []

    service = RecentService.__new__(RecentService)
    service._nvd = object()
    service._cveorg = _Feeds()
    service._github = _GitHub()
    seen_limit: list[int | None] = []

    def fake_fetch(
        *, limit: int | None, **_kwargs: object
    ) -> list[dict[str, str]]:
        seen_limit.append(limit)
        scanned = 5 if limit is None else limit
        return [
            {"id": f"CVE-2024-000{i}"} for i in range(1, scanned + 1)
        ]

    monkeypatch.setattr(service, "_fetch_recent_from_nvd", fake_fetch)
    monkeypatch.setattr(
        service,
        "_convert_raw_cve",
        lambda raw, **_kwargs: CVEInfo(id=raw["id"]),
    )

    result = service.find_recent_cves_with_stats(
        since="24h", limit=1, **query
    )

    assert seen_limit == [recent_module._MAX_RECENT_CANDIDATES + 1]
    assert [row.cve_info.id for row in result.results] == ["CVE-2024-0005"]


def test_severity_sort_scans_bounded_candidates_before_global_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Feeds:
        def epss_scores(self) -> dict[str, float]:
            return {}

        def kev_ids(self) -> set[str]:
            return set()

    class _GitHub:
        def search_pocs(self, _cve_id: str, **_kwargs: object) -> list[object]:
            return []

    service = RecentService.__new__(RecentService)
    service._nvd = object()
    service._cveorg = _Feeds()
    service._github = _GitHub()
    seen_limit: list[int | None] = []

    def fake_fetch(
        *, limit: int | None, **_kwargs: object
    ) -> list[dict[str, str]]:
        seen_limit.append(limit)
        rows = [
            {"id": "CVE-2024-0001", "severity": "LOW"},
            {"id": "CVE-2024-9999", "severity": "CRITICAL"},
        ]
        return rows if limit is None else rows[:limit]

    def fake_convert(
        raw: dict[str, str], **_kwargs: object
    ) -> CVEInfo:
        severity = Severity(raw["severity"])
        return CVEInfo(
            id=raw["id"],
            cvss=CVSSScore(
                base_score=9.8 if severity is Severity.CRITICAL else 3.1,
                severity=severity,
            ),
        )

    monkeypatch.setattr(service, "_fetch_recent_from_nvd", fake_fetch)
    monkeypatch.setattr(service, "_convert_raw_cve", fake_convert)

    result = service.find_recent_cves_with_stats(
        since="24h", sort="severity", limit=1
    )

    assert seen_limit == [recent_module._MAX_RECENT_CANDIDATES + 1]
    assert [row.cve_info.id for row in result.results] == ["CVE-2024-9999"]


def test_find_recent_rejects_invalid_severity_before_fetch() -> None:
    service = RecentService.__new__(RecentService)

    with pytest.raises(ValueError, match="Invalid severity"):
        service.find_recent_cves(since="24h", severity=["urgent"])


def test_find_recent_deduplicates_severity_queries(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    service = RecentService.__new__(RecentService)
    observed: list[list[str] | None] = []

    def fake_fetch(
        *, severity: list[str] | None, **_kwargs: object
    ) -> list[dict[str, object]]:
        observed.append(severity)
        return []

    monkeypatch.setattr(service, "_fetch_recent_from_nvd", fake_fetch)

    service.find_recent_cves(
        since="24h",
        severity=["HIGH", "high", "HIGH"] * 50,
        limit=1,
    )

    assert observed == [["HIGH"]]


def test_find_recent_rejects_reversed_date_range_before_fetch() -> None:
    service = RecentService.__new__(RecentService)

    with pytest.raises(ValueError, match="cannot be after"):
        service.find_recent_cves(
            from_date=date(2024, 1, 2),
            to_date=date(2024, 1, 1),
        )


def test_find_recent_rejects_explicit_range_over_365_days_before_fetch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    service = RecentService.__new__(RecentService)
    fetched = False

    def fake_fetch(**_kwargs: object) -> list[dict[str, object]]:
        nonlocal fetched
        fetched = True
        return []

    monkeypatch.setattr(service, "_fetch_recent_from_nvd", fake_fetch)

    with pytest.raises(ValueError, match="Maximum allowed is 365 days"):
        service.find_recent_cves(
            from_date=date(2024, 1, 1),
            to_date=date(2025, 1, 1),
        )

    assert fetched is False


def test_full_scan_candidate_budget_keeps_newest_and_reports_partial(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Feeds:
        def epss_scores(self) -> dict[str, float]:
            return {}

        def kev_ids(self) -> set[str]:
            return set()

    class _GitHub:
        def search_pocs(self, _cve_id: str, **_kwargs: object) -> list[object]:
            return []

    service = RecentService.__new__(RecentService)
    service._nvd = object()
    service._cveorg = _Feeds()
    service._github = _GitHub()
    seen_limit: list[int | None] = []
    monkeypatch.setattr(
        recent_module, "_MAX_RECENT_CANDIDATES", 3, raising=False
    )

    def fake_fetch(
        *, limit: int | None, **_kwargs: object
    ) -> list[dict[str, str]]:
        seen_limit.append(limit)
        return [
            {
                "id": f"CVE-2024-{index:04d}",
                "published": f"2024-01-{index:02d}T00:00:00.000Z",
            }
            for index in range(1, 5)
        ]

    monkeypatch.setattr(service, "_fetch_recent_from_nvd", fake_fetch)
    monkeypatch.setattr(
        service,
        "_convert_raw_cve",
        lambda raw, **_kwargs: CVEInfo(id=raw["id"]),
    )

    result = service.find_recent_cves_with_stats(
        since="24h", sort="severity", limit=1
    )

    assert seen_limit == [4]
    assert result.filter_stats["complete"] is False
    assert result.filter_stats["candidate_truncated"] is True
    assert [row.cve_info.id for row in result.results] == ["CVE-2024-0004"]
    assert any(
        source["source"] == "nvd"
        and source["category"] == "partial"
        and "candidate budget" in source["detail"]
        for source in result.filter_stats["sources"]
    )


def test_exact_candidate_budget_is_not_reported_as_truncated(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    service = RecentService.__new__(RecentService)
    service._nvd = object()
    service._cveorg = type(
        "_Feeds",
        (),
        {"epss_scores": lambda self: {}, "kev_ids": lambda self: set()},
    )()
    service._github = type(
        "_GitHub",
        (),
        {"search_pocs": lambda self, _cve_id, **_kwargs: []},
    )()
    monkeypatch.setattr(recent_module, "_MAX_RECENT_CANDIDATES", 3)
    monkeypatch.setattr(
        service,
        "_fetch_recent_from_nvd",
        lambda **_kwargs: [
            {"id": f"CVE-2024-{index:04d}"} for index in range(1, 4)
        ],
    )
    monkeypatch.setattr(
        service,
        "_convert_raw_cve",
        lambda raw, **_kwargs: CVEInfo(id=raw["id"]),
    )

    result = service.find_recent_cves_with_stats(
        since="24h", sort="severity", limit=1
    )

    assert result.filter_stats["candidate_truncated"] is False
    assert result.filter_stats["complete"] is True


def test_only_with_poc_bounds_fanout_and_reports_skipped_candidates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Feeds:
        def epss_scores(self) -> dict[str, float]:
            return {}

        def kev_ids(self) -> set[str]:
            return set()

    class _GitHub:
        def __init__(self) -> None:
            self.calls = 0
            self.limits: list[int | None] = []

        def search_pocs(self, _cve_id: str, limit: int | None = None) -> list[object]:
            self.calls += 1
            self.limits.append(limit)
            return []

    service = RecentService.__new__(RecentService)
    service._nvd = object()
    service._cveorg = _Feeds()
    github = _GitHub()
    service._github = github
    monkeypatch.setattr(
        service,
        "_fetch_recent_from_nvd",
        lambda **_kwargs: [
            {"id": f"CVE-2024-{index:04d}"}
            for index in range(1, 151)
        ],
    )
    monkeypatch.setattr(
        service,
        "_convert_raw_cve",
        lambda raw, **_kwargs: CVEInfo(id=raw["id"]),
    )

    result = service.find_recent_cves_with_stats(
        since="24h", only_with_poc=True, limit=1
    )

    assert github.calls == 10
    assert github.limits == [1] * 10
    assert result.filter_stats["complete"] is False
    assert result.filter_stats["poc_check"]["checked"] == 10
    assert result.filter_stats["poc_check"]["skipped"] == 140


# ---------------------------------------------------------------------------
# _filter_by_epss
# ---------------------------------------------------------------------------

def test_filter_by_epss_falsy_threshold_passes_through() -> None:
    cves = [_cve("CVE-2024-0001", epss=None), _cve("CVE-2024-0002", epss=10.0)]
    # A 0/None threshold is a no-op: the input (including the None-epss CVE) is
    # returned unchanged.
    assert RecentService._filter_by_epss(cves, 0.0) is cves


def test_filter_by_epss_excludes_none_and_is_inclusive_at_boundary() -> None:
    cves = [
        _cve("CVE-2024-0001", epss=49.9),  # just below -> dropped
        _cve("CVE-2024-0002", epss=50.0),  # boundary -> retained (inclusive)
        _cve("CVE-2024-0003", epss=80.0),  # above -> retained
        _cve("CVE-2024-0004", epss=None),  # no score -> excluded
    ]
    result = RecentService._filter_by_epss(cves, 50.0)
    assert [c.id for c in result] == ["CVE-2024-0002", "CVE-2024-0003"]
