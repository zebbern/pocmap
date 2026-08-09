"""Native offline tests for :class:`pocmap.clients.cveorg_client.CVEOrgClient`.

These lock the CVE.org / CISA-KEV / EPSS parse contracts with no network I/O by
calling methods on canned dicts and seeding the in-memory caches directly. They
cover:

  * ``_extract_cvss_from_metrics`` CVSS v2 severity *derivation* (computed from
    the base score, not passed through).
  * ``_extract_cwes`` extraction paths: direct ``cweId``, ``CWE-NNN`` regex
    fallback from a description, ADP fallback when the CNA has none, and
    deterministic **first-seen** de-duplication (the ``list(dict.fromkeys(...))``
    fix — previously ``list(set(...))`` which was hash-seed dependent).
  * ``get_epss`` truncation math at source (``math.trunc(epss * 10000) / 100``).
  * ``is_kev`` case-insensitive ``cveID`` matching.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pocmap.clients.cveorg_client import CVEOrgClient
from pocmap.utils.http import HTTPError, RateLimitError


class _FakeHTTP:
    """Inert stand-in for :class:`HTTPClient`; these tests never hit it."""

    def close(self) -> None:  # pragma: no cover - trivial
        pass


def _client() -> CVEOrgClient:
    return CVEOrgClient(http_client=_FakeHTTP())  # type: ignore[arg-type]


class _SequenceHTTP:
    """Return/raise canned GET outcomes in order without touching the network."""

    def __init__(self, *outcomes: object) -> None:
        self.outcomes = list(outcomes)
        self.calls = 0
        self.call_kwargs: list[dict[str, Any]] = []

    def _next(self, kwargs: dict[str, Any]) -> Any:
        self.call_kwargs.append(kwargs)
        outcome = self.outcomes[self.calls]
        self.calls += 1
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    def get_json(self, *_args: Any, **_kwargs: Any) -> Any:
        return self._next(_kwargs)

    def get_text(self, *_args: Any, **_kwargs: Any) -> Any:
        return self._next(_kwargs)

    def close(self) -> None:
        pass


def test_get_cve_record_propagates_primary_operational_failure() -> None:
    transport = _SequenceHTTP(
        HTTPError("CVE.org unavailable", status_code=503),
        None,
    )
    client = CVEOrgClient(http_client=transport)  # type: ignore[arg-type]

    with pytest.raises(HTTPError, match="CVE.org unavailable"):
        client.get_cve_record("CVE-2024-3094")

    assert transport.calls == 1


def test_get_cve_record_propagates_fallback_operational_failure() -> None:
    transport = _SequenceHTTP(
        None,  # canonical raw record genuinely absent (404/default)
        HTTPError("CVE AWG unavailable", status_code=503),
    )
    client = CVEOrgClient(http_client=transport)  # type: ignore[arg-type]

    with pytest.raises(HTTPError, match="CVE AWG unavailable"):
        client.get_cve_record("CVE-2024-3094")

    assert transport.calls == 2


def test_get_cve_record_fetches_public_raw_record_without_authorization(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "pocmap.clients.cveorg_client.settings",
        SimpleNamespace(
            default_headers={"User-Agent": "test"},
            github_headers={"Authorization": "Bearer ghp_stale"},
        ),
    )
    transport = _SequenceHTTP(
        {
            "cveMetadata": {"cveId": "CVE-2024-3094", "state": "PUBLISHED"},
            "containers": {"cna": {}},
        }
    )
    client = CVEOrgClient(http_client=transport)  # type: ignore[arg-type]

    record = client.get_cve_record("CVE-2024-3094")

    assert record is not None
    assert "Authorization" not in transport.call_kwargs[0]["headers"]


def test_raw_reference_and_description_fetches_do_not_send_github_token(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "pocmap.clients.cveorg_client.settings",
        SimpleNamespace(
            default_headers={"User-Agent": "test"},
            github_headers={"Authorization": "Bearer ghp_stale"},
        ),
    )
    payload = {
        "containers": {
            "cna": {
                "references": [{"url": "https://vendor.example/advisory"}],
                "descriptions": [{"lang": "en", "value": "description"}],
            }
        }
    }
    transport = _SequenceHTTP(payload, payload)
    client = CVEOrgClient(http_client=transport)  # type: ignore[arg-type]

    references: dict[str, str] = {}
    client._add_cve_org_references("CVE-2024-3094", references)
    description = client.get_description("CVE-2024-3094")

    assert references["Advisories"] == "https://vendor.example/advisory"
    assert description == "description"
    assert all("Authorization" not in call["headers"] for call in transport.call_kwargs)


@pytest.mark.parametrize("metadata", [{}, {"cveId": "CVE-2024-9999"}])
def test_get_cve_record_rejects_missing_or_mismatched_record_id(
    metadata: dict[str, str],
) -> None:
    transport = _SequenceHTTP(
        {
            "cveMetadata": {**metadata, "state": "PUBLISHED"},
            "containers": {"cna": {}},
        }
    )
    client = CVEOrgClient(http_client=transport)  # type: ignore[arg-type]

    with pytest.raises(HTTPError, match="invalid record payload"):
        client.get_cve_record("CVE-2024-3094")

    assert transport.calls == 1


@pytest.mark.parametrize("state", ["", None, {"message": "not a state"}])
def test_cve_awg_rejects_invalid_state_payload(state: object) -> None:
    transport = _SequenceHTTP(None, {"state": state})
    client = CVEOrgClient(http_client=transport)  # type: ignore[arg-type]

    with pytest.raises(HTTPError, match="invalid state payload"):
        client.get_cve_record("CVE-2024-3094")


# ---------------------------------------------------------------------------
# _extract_cvss_from_metrics — CVSS v2 severity derivation thresholds
# ---------------------------------------------------------------------------


def _v2_severity(score: float) -> Any:
    record: dict[str, Any] = {}
    _client()._extract_cvss_from_metrics(
        record, {"cvssV2_0": {"baseScore": score, "vectorString": "AV:N/AC:L/Au:N/C:P/I:P/A:P"}}
    )
    return record["severity"]


def test_v2_severity_low_threshold() -> None:
    assert _v2_severity(3.9) == "LOW"


def test_v2_severity_medium_threshold() -> None:
    assert _v2_severity(6.9) == "MEDIUM"


def test_v2_severity_high_threshold() -> None:
    assert _v2_severity(7.0) == "HIGH"


def test_v3_severity_passthrough_not_derived() -> None:
    """v3.x severity is taken verbatim from ``baseSeverity`` (not recomputed)."""
    record: dict[str, Any] = {}
    _client()._extract_cvss_from_metrics(
        record,
        {"cvssV3_1": {"baseScore": 9.8, "baseSeverity": "CRITICAL", "vectorString": "V31"}},
    )
    assert record["cvss_version"] == "3.1"
    assert record["severity"] == "CRITICAL"
    assert record["base_score"] == 9.8


# ---------------------------------------------------------------------------
# _extract_cwes — direct id, regex fallback, ADP fallback, dedupe ordering
# ---------------------------------------------------------------------------


def test_extract_cwes_direct_cwe_id() -> None:
    cna = {"problemTypes": [{"descriptions": [{"cweId": "CWE-79"}]}]}
    assert _client()._extract_cwes(cna, []) == ["CWE-79"]


def test_extract_cwes_regex_from_description() -> None:
    cna = {"problemTypes": [{"descriptions": [{"description": "Classic CWE-120 buffer overflow"}]}]}
    assert _client()._extract_cwes(cna, []) == ["CWE-120"]


def test_extract_cwes_adp_fallback_when_cna_empty() -> None:
    cna = {"problemTypes": []}
    adps = [{"problemTypes": [{"descriptions": [{"cweId": "CWE-22"}]}]}]
    assert _client()._extract_cwes(cna, adps) == ["CWE-22"]


def test_extract_cwes_dedupe_preserves_first_seen_order() -> None:
    cna = {
        "problemTypes": [
            {
                "descriptions": [
                    {"cweId": "CWE-89"},
                    {"cweId": "CWE-79"},
                    {"cweId": "CWE-89"},
                ]
            }
        ]
    }
    assert _client()._extract_cwes(cna, []) == ["CWE-89", "CWE-79"]


# ---------------------------------------------------------------------------
# get_epss — truncation math at source (via seeded cache, no network)
# ---------------------------------------------------------------------------


def test_get_epss_truncates_high_score() -> None:
    client = _client()
    client._epss_cache = [{"cve": "CVE-2021-44228", "epss": "0.9753"}]
    assert client.get_epss("CVE-2021-44228") == 97.53


def test_get_epss_truncates_tiny_score() -> None:
    client = _client()
    client._epss_cache = [{"cve": "CVE-2000-0001", "epss": "0.00023"}]
    assert client.get_epss("CVE-2000-0001") == 0.02


def test_get_epss_case_insensitive_lookup() -> None:
    client = _client()
    client._epss_cache = [{"cve": "CVE-2021-44228", "epss": "0.5000"}]
    assert client.get_epss("cve-2021-44228") == 50.0


# ---------------------------------------------------------------------------
# is_kev — case-insensitive cveID matching (via seeded cache)
# ---------------------------------------------------------------------------


def test_is_kev_case_insensitive_hit() -> None:
    client = _client()
    client._kev_cache = [{"cveID": "CVE-2021-44228", "product": "Log4j"}]
    found, record = client.is_kev("cve-2021-44228")
    assert found is True
    assert record is not None
    assert record["cveID"] == "CVE-2021-44228"


def test_is_kev_miss_returns_none() -> None:
    client = _client()
    client._kev_cache = [{"cveID": "CVE-2021-44228"}]
    found, record = client.is_kev("CVE-9999-0000")
    assert found is False
    assert record is None


def test_kev_rate_limit_is_not_cached_as_an_empty_catalogue() -> None:
    """A transient throttle must be retryable, never a durable negative answer."""
    client = _client()
    responses: list[object] = [
        RateLimitError("throttled", status_code=429),
        {"count": 1, "vulnerabilities": [{"cveID": "CVE-2021-44228"}]},
    ]

    client._client = _SequenceHTTP(*responses)  # type: ignore[assignment]

    with pytest.raises(RateLimitError):
        client.is_kev("CVE-2021-44228")

    assert client._kev_cache is None
    assert client.is_kev("CVE-2021-44228")[0] is True


def test_kev_catalogue_with_no_valid_cve_ids_is_not_authoritative() -> None:
    client = CVEOrgClient(  # type: ignore[arg-type]
        http_client=_SequenceHTTP(
            {
                "count": 2,
                "vulnerabilities": [
                    {"cveID": "CVE-2021-44228"},
                    {"cveID": "error"},
                ]
            }
        )
    )

    with pytest.raises(HTTPError, match="invalid CVE record"):
        client.is_kev("CVE-2021-44228")

    assert client._kev_cache is None


@pytest.mark.parametrize(
    "payload",
    [
        {"count": "1", "vulnerabilities": [{"cveID": "CVE-2021-44228"}]},
        {"count": True, "vulnerabilities": [{"cveID": "CVE-2021-44228"}]},
        {"count": -1, "vulnerabilities": [{"cveID": "CVE-2021-44228"}]},
        {"count": 2, "vulnerabilities": [{"cveID": "CVE-2021-44228"}]},
        {
            "count": 2,
            "vulnerabilities": [
                {"cveID": "CVE-2021-44228"},
                {"cveID": "cve-2021-44228"},
            ],
        },
    ],
)
def test_kev_catalogue_count_must_match_unique_cve_ids(
    payload: dict[str, Any],
) -> None:
    client = CVEOrgClient(http_client=_SequenceHTTP(payload))  # type: ignore[arg-type]

    with pytest.raises(HTTPError, match="count"):
        client.load_kev()

    assert client._kev_cache is None


# ---------------------------------------------------------------------------
# EPSS bulk feed — indexed lookup and header handling
# ---------------------------------------------------------------------------
#
# The bulk feed had been dead: EPSS_CSV_URL pointed at a file that 404'd, so
# every score silently fell through to the per-CVE FIRST API — one HTTP request
# per CVE. These pin the two things that make the bulk path work.


def _seed_epss(client: CVEOrgClient, text: str) -> None:
    """Load *text* through the real CSV parsing path, without the network."""
    import csv as _csv

    rows = [line for line in text.splitlines() if not line.startswith("#")]
    client._epss_cache = list(_csv.DictReader(rows))
    client._epss_index = None


def test_epss_csv_metadata_comment_is_not_treated_as_the_header() -> None:
    """The feed opens with '#model_version:...'; DictReader would eat it as the header."""
    client = _client()
    _seed_epss(
        client,
        "#model_version:v2026.06.15,score_date:2026-07-30T12:03:05Z\n"
        "cve,epss,percentile\n"
        "CVE-2021-44228,0.94355,0.99943\n",
    )
    assert client.get_epss("CVE-2021-44228") == 94.35


def test_epss_lookup_is_indexed_not_scanned() -> None:
    """Scoring N CVEs must not cost N scans of a ~354k-row catalogue."""
    client = _client()
    rows = "\n".join(f"CVE-2021-{i},0.5,0.9" for i in range(1000))
    _seed_epss(client, f"cve,epss,percentile\n{rows}\n")
    index = client._ensure_epss_index()
    assert len(index) == 1000
    assert index["CVE-2021-500"] == 50.0
    # Built once and reused, not rebuilt per call.
    assert client._ensure_epss_index() is index


def test_epss_index_skips_unparseable_rows_without_losing_the_rest(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = _client()
    # An index miss falls back to the per-CVE FIRST API; stub it so this stays
    # offline and so the assertion is about the index, not about the network.
    monkeypatch.setattr(CVEOrgClient, "_get_epss_from_api", lambda self, cve: None)
    _seed_epss(
        client,
        "cve,epss,percentile\n"
        "CVE-1111-1111,not-a-number,0.5\n"
        "CVE-2021-44228,0.94355,0.99\n",
    )
    assert client._ensure_epss_index() == {"CVE-2021-44228": 94.35}
    assert client.get_epss("CVE-1111-1111") is None
    assert client.get_epss("CVE-2021-44228") == 94.35


def test_single_epss_lookup_falls_back_to_strict_api_when_bulk_feed_fails() -> None:
    transport = _SequenceHTTP(
        HTTPError("bulk unavailable", status_code=503),
        {"data": [{"cve": "CVE-2021-44228", "epss": "0.4242"}]},
    )
    client = CVEOrgClient(http_client=transport)  # type: ignore[arg-type]

    assert client.get_epss("CVE-2021-44228") == 42.42
    assert client._epss_loaded is False
    assert client._epss_index is None
    assert transport.call_kwargs[1]["raise_on_invalid_json"] is True


def test_epss_bulk_malformed_catalogue_is_not_cached_as_empty() -> None:
    client = CVEOrgClient(  # type: ignore[arg-type]
        http_client=_SequenceHTTP("<html>login</html>")
    )

    with pytest.raises(HTTPError, match="invalid schema"):
        client.epss_scores()

    assert client._epss_loaded is False
    assert client._epss_index is None


def test_epss_bulk_rejects_only_invalid_ids_and_out_of_range_scores() -> None:
    client = CVEOrgClient(  # type: ignore[arg-type]
        http_client=_SequenceHTTP(
            "cve,epss,percentile\n"
            "not-a-cve,0.5,0.9\n"
            "CVE-2021-44228,1.5,0.9\n"
            "CVE-2024-3094,nan,0.9\n"
        )
    )

    with pytest.raises(HTTPError, match="no valid scores"):
        client.epss_scores()

    assert client._epss_loaded is False


def test_epss_api_valid_empty_is_unknown_score() -> None:
    client = CVEOrgClient(  # type: ignore[arg-type]
        http_client=_SequenceHTTP({"data": []})
    )

    assert client._get_epss_from_api("CVE-2021-44228") is None


def test_epss_api_rejects_a_score_for_another_cve() -> None:
    client = CVEOrgClient(  # type: ignore[arg-type]
        http_client=_SequenceHTTP(
            {"data": [{"cve": "CVE-2024-9999", "epss": "0.99"}]}
        )
    )

    with pytest.raises(HTTPError, match="mismatched CVE"):
        client._get_epss_from_api("CVE-2021-44228")
