"""CNA placeholder handling and the NVD gap-filling fallback.

A CNA may file a record with literal ``"n/a"`` for vendor and product. Measured
across a 180-CVE sample from cvelistV5, **12%** do. pocmap used to print that
verbatim, so a CRITICAL 9.8 command injection showed "n/a / n/a" — while NVD
knew the answer (CVE-2026-26832 is ``zapolnoch:tesseract_ocr`` there).

Fully offline: both upstream clients are mocks.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock

import pytest

from pocmap.models import CVSSScore
from pocmap.services.cve_service import (
    CVEService,
    _affected_from_nvd,
    _blank_to_none,
)
from pocmap.utils.http import HTTPError, RateLimitError, ValidationError


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("n/a", None), ("N/A", None), ("na", None), ("NA", None),
        ("unknown", None), ("Unknown", None), ("not applicable", None),
        ("-", None), ("", None), ("   ", None), (None, None), (123, None),
        ("Apache", "Apache"), ("  Apache  ", "Apache"),
        ("nasa", "nasa"),        # must not be eaten by the "na" placeholder
        ("Unknown Corp", "Unknown Corp"),
    ],
)
def test_blank_to_none_collapses_only_real_placeholders(raw: Any, expected: str | None) -> None:
    assert _blank_to_none(raw) == expected


def test_affected_from_nvd_extracts_pairs_in_order_without_duplicates() -> None:
    record = {
        "configurations": [
            {"nodes": [{"cpeMatch": [
                {"criteria": "cpe:2.3:a:zapolnoch:tesseract_ocr:*:*:*:*:*:node.js:*:*"},
                {"criteria": "cpe:2.3:a:zapolnoch:tesseract_ocr:1.0:*:*:*:*:*:*:*"},
                {"criteria": "cpe:2.3:o:redhat:enterprise_linux:9:*:*:*:*:*:*:*"},
                {"criteria": "malformed"},
                {"criteria": "cpe:2.3:a:*:*:*:*:*:*:*:*:*:*"},
            ]}]}
        ]
    }
    assert [(a.vendor, a.product) for a in _affected_from_nvd(record)] == [
        ("zapolnoch", "tesseract_ocr"),
        ("redhat", "enterprise_linux"),
    ]


def _service(cveorg_record: dict[str, Any], nvd_record: dict[str, Any] | None) -> CVEService:
    cveorg = MagicMock()
    cveorg.get_cve_record.return_value = cveorg_record
    cveorg.get_epss.return_value = None
    cveorg.is_kev.return_value = (False, None)
    cveorg.get_references.return_value = {}
    cveorg.get_ransomware_usage.return_value = "N/A"
    cveorg.get_description.return_value = "desc"

    nvd = MagicMock()
    nvd.get_cve.return_value = nvd_record
    nvd.extract_cvss.return_value = CVSSScore(base_score=9.8)
    nvd.extract_cwes.return_value = ["CWE-78"]
    return CVEService(cveorg_client=cveorg, nvd_client=nvd)


_NVD = {
    "configurations": [
        {"nodes": [{"cpeMatch": [
            {"criteria": "cpe:2.3:a:zapolnoch:tesseract_ocr:*:*:*:*:*:node.js:*:*"}
        ]}]}
    ]
}


def test_na_vendor_and_product_fall_back_to_nvd() -> None:
    """The CVE-2026-26832 case: "n/a / n/a" must not reach the user."""
    svc = _service(
        {"state": "PUBLISHED", "vendor": "n/a", "affected_product": "n/a",
         "affected_products": [], "publication_date": "2026-03-25T00:00:00Z"},
        _NVD,
    )
    info = svc.get_cve_info("CVE-2026-26832")

    assert (info.vendor, info.product) == ("zapolnoch", "tesseract_ocr")
    assert [(a.vendor, a.product) for a in info.affected_products] == [
        ("zapolnoch", "tesseract_ocr")
    ]


def test_cve_org_names_win_over_nvd_cpe_slugs() -> None:
    """CVE.org is the authoritative CNA record — NVD supplements, never overwrites.

    The advisory says "Apache Software Foundation / Apache Log4j2"; NVD's CPE
    slug is "apache / log4j2". Showing the slug would be a regression.
    """
    svc = _service(
        {"state": "PUBLISHED", "vendor": "Apache Software Foundation",
         "affected_product": "Apache Log4j2",
         "affected_products": [("Apache Software Foundation", "Apache Log4j2")],
         "publication_date": "2021-12-10T00:00:00Z", "cwe": ["CWE-502"]},
        _NVD,
    )
    info = svc.get_cve_info("CVE-2021-44228")

    assert (info.vendor, info.product) == ("Apache Software Foundation", "Apache Log4j2")
    assert [(a.vendor, a.product) for a in info.affected_products] == [
        ("Apache Software Foundation", "Apache Log4j2")
    ]


def test_no_nvd_request_when_cve_org_answered_everything() -> None:
    """NVD allows 5 requests / 30s unauthenticated — do not spend one needlessly."""
    svc = _service(
        {"state": "PUBLISHED", "vendor": "Apache", "affected_product": "Log4j2",
         "affected_products": [("Apache", "Log4j2")], "cwe": ["CWE-502"],
         "publication_date": "2021-12-10T00:00:00Z",
         "base_score": 10.0, "severity": "CRITICAL", "cvss_version": "3.1"},
        _NVD,
    )
    svc.get_cve_info("CVE-2021-44228")
    svc._nvd.get_cve.assert_not_called()  # type: ignore[attr-defined]


def test_unavailable_nvd_leaves_cve_org_data_intact() -> None:
    """NVD is a supplement here; its failure must not fail the whole lookup."""
    svc = _service(
        {"state": "PUBLISHED", "vendor": "n/a", "affected_product": "n/a",
         "affected_products": [], "publication_date": "2026-03-25T00:00:00Z"},
        None,
    )
    svc._nvd.get_cve.side_effect = RuntimeError("NVD throttled")  # type: ignore[attr-defined]

    info = svc.get_cve_info("CVE-2026-26832")

    assert info.id == "CVE-2026-26832"
    assert (info.vendor, info.product) == ("N/A", "N/A")


def test_unavailable_kev_is_unknown_without_losing_the_cve() -> None:
    """A throttled enrichment is partial data, not ``False`` and not total failure."""
    svc = _service(
        {
            "state": "PUBLISHED",
            "vendor": "Apache",
            "affected_product": "Log4j2",
            "affected_products": [("Apache", "Log4j2")],
            "cwe": ["CWE-502"],
            "publication_date": "2021-12-10T00:00:00Z",
            "base_score": 10.0,
            "severity": "CRITICAL",
            "cvss_version": "3.1",
        },
        None,
    )
    svc._cveorg.is_kev.side_effect = RateLimitError("throttled", status_code=429)  # type: ignore[attr-defined]

    info = svc.get_cve_info("CVE-2021-44228")

    assert info.kev_status is None
    assert info.kev_source.status.value == "error"
    assert info.kev_source.category == "rate_limited"
    assert info.kev_source.retryable is True


def test_unavailable_epss_does_not_discard_cve_or_skip_kev() -> None:
    svc = _service(
        {
            "state": "PUBLISHED",
            "vendor": "Apache",
            "affected_product": "Log4j2",
            "affected_products": [("Apache", "Log4j2")],
            "cwe": ["CWE-502"],
            "publication_date": "2021-12-10T00:00:00Z",
            "base_score": 10.0,
            "severity": "CRITICAL",
            "cvss_version": "3.1",
        },
        None,
    )
    svc._cveorg.get_epss.side_effect = HTTPError(  # type: ignore[attr-defined]
        "FIRST EPSS bulk and API unavailable",
        status_code=503,
    )
    svc._cveorg.is_kev.return_value = (True, {"notes": ""})  # type: ignore[attr-defined]

    info = svc.get_cve_info("CVE-2021-44228")

    assert info.id == "CVE-2021-44228"
    assert info.epss is None
    assert info.epss_source.status.value == "error"
    assert info.epss_source.category == "network_error"
    assert info.epss_source.retryable is True
    assert info.kev_status is True
    assert info.kev_source.status.value == "ok"
    svc._cveorg.is_kev.assert_called_once_with("CVE-2021-44228")  # type: ignore[attr-defined]


def test_authoritative_epss_no_score_is_distinct_from_source_failure() -> None:
    svc = _service(
        {
            "state": "PUBLISHED",
            "vendor": "Apache",
            "affected_product": "Log4j2",
            "affected_products": [("Apache", "Log4j2")],
            "cwe": ["CWE-502"],
            "base_score": 10.0,
            "severity": "CRITICAL",
            "cvss_version": "3.1",
        },
        None,
    )

    info = svc.get_cve_info("CVE-2021-44228")

    assert info.epss is None
    assert info.epss_source.status.value == "ok"
    assert info.epss_source.category == "empty"
    assert info.epss_source.retryable is False


def test_dedicated_epss_lookup_does_not_fetch_the_cve_record() -> None:
    svc = _service({}, None)
    svc._cveorg.get_cve_record.side_effect = HTTPError("CVE.org unavailable")  # type: ignore[attr-defined]
    svc._cveorg.get_epss.return_value = 94.35  # type: ignore[attr-defined]

    assert svc.get_epss("cve-2021-44228") == 94.35
    svc._cveorg.get_epss.assert_called_once_with("CVE-2021-44228")  # type: ignore[attr-defined]
    svc._cveorg.get_cve_record.assert_not_called()  # type: ignore[attr-defined]


def test_dedicated_kev_lookup_does_not_fetch_the_cve_record() -> None:
    svc = _service({}, None)
    svc._cveorg.get_cve_record.side_effect = HTTPError("CVE.org unavailable")  # type: ignore[attr-defined]
    svc._cveorg.is_kev.return_value = (False, None)  # type: ignore[attr-defined]

    kev_status, source = svc.check_kev("cve-2021-44228")

    assert kev_status is False
    assert source.status.value == "ok"
    assert source.category == "ok"
    svc._cveorg.is_kev.assert_called_once_with("CVE-2021-44228")  # type: ignore[attr-defined]
    svc._cveorg.get_cve_record.assert_not_called()  # type: ignore[attr-defined]


def test_dedicated_kev_lookup_preserves_operational_source_health() -> None:
    svc = _service({}, None)
    svc._cveorg.is_kev.side_effect = RateLimitError(  # type: ignore[attr-defined]
        "throttled",
        status_code=429,
    )

    kev_status, source = svc.check_kev("CVE-2021-44228")

    assert kev_status is None
    assert source.status.value == "error"
    assert source.category == "rate_limited"
    assert source.retryable is True


def test_record_description_is_preferred_without_a_refetch() -> None:
    svc = _service(
        {
            "state": "PUBLISHED",
            "description": "Already parsed by the primary record fetch",
            "vendor": "Apache",
            "affected_product": "Log4j2",
            "affected_products": [("Apache", "Log4j2")],
            "cwe": ["CWE-502"],
            "base_score": 10.0,
            "severity": "CRITICAL",
            "cvss_version": "3.1",
        },
        None,
    )
    svc._cveorg.get_description.side_effect = HTTPError("unavailable")  # type: ignore[attr-defined]

    info = svc.get_cve_info("CVE-2021-44228")

    assert info.description == "Already parsed by the primary record fetch"
    svc._cveorg.get_description.assert_not_called()  # type: ignore[attr-defined]


def test_optional_description_failure_does_not_discard_valid_cve() -> None:
    svc = _service(
        {
            "state": "PUBLISHED",
            "vendor": "Apache",
            "affected_product": "Log4j2",
            "affected_products": [("Apache", "Log4j2")],
            "cwe": ["CWE-502"],
            "base_score": 10.0,
            "severity": "CRITICAL",
            "cvss_version": "3.1",
        },
        None,
    )
    svc._cveorg.get_description.side_effect = HTTPError("unavailable")  # type: ignore[attr-defined]

    info = svc.get_cve_info("CVE-2021-44228")

    assert info.id == "CVE-2021-44228"
    assert info.description is None


@pytest.mark.parametrize(
    "bad",
    [
        "not-a-cpe",
        "cpe:",
        "cpe:9.9:a:apache:log4j",
        "cpe:2.3:x:apache:log4j",
        "cpe:2.3:a::log4j",
        "cpe:/a:apache",
    ],
)
def test_cpe_to_cves_rejects_malformed_cpe(bad: str) -> None:
    svc = _service({}, None)
    with pytest.raises(ValidationError):
        svc.cpe_to_cves(bad)
    svc._nvd.get_cves_for_cpe.assert_not_called()  # type: ignore[attr-defined]


@pytest.mark.parametrize(
    "cpe",
    ["cpe:2.3:a:apache:log4j:2.0", "cpe:/a:apache:log4j"],
)
def test_cpe_to_cves_accepts_supported_forms_and_delegates(cpe: str) -> None:
    svc = _service({}, None)
    svc._nvd.get_cves_for_cpe.return_value = ["CVE-2021-44228"]  # type: ignore[attr-defined]
    assert svc.cpe_to_cves(cpe) == ["CVE-2021-44228"]
    svc._nvd.get_cves_for_cpe.assert_called_once_with(cpe)  # type: ignore[attr-defined]


def test_cpe_to_cves_propagates_upstream_failure() -> None:
    svc = _service({}, None)
    svc._nvd.get_cves_for_cpe.side_effect = HTTPError("NVD failed", status_code=500)  # type: ignore[attr-defined]
    with pytest.raises(HTTPError, match="NVD failed"):
        svc.cpe_to_cves("cpe:2.3:a:apache:log4j:2.0")


# ---------------------------------------------------------------------------
# The CNA's own reference list
# ---------------------------------------------------------------------------

def test_cna_references_are_labelled_by_tag_then_name_then_host() -> None:
    """pocmap synthesized NVD/CVEdetails links and dropped the real ones.

    For CVE-2026-26832 that discarded the npm package page, the exact vulnerable
    source file, and the advisory writeup — all cited by the CNA — in favour of a
    generic cvedetails URL.
    """
    from pocmap.services.cve_service import _cna_references

    out = _cna_references([
        {"url": "https://vendor.example/adv", "name": "", "tags": ["vendor-advisory"]},
        {"url": "https://example.com/c1", "name": "", "tags": ["patch", "x_refsource_CONFIRM"]},
        {"url": "https://www.npmjs.com/package/x", "name": "", "tags": []},
        {"url": "https://host/z", "name": "Upstream fix", "tags": []},
    ])

    assert out["Vendor Advisory"] == "https://vendor.example/adv"
    assert out["Patch"] == "https://example.com/c1"          # x_refsource_* ignored
    assert out["npmjs.com"] == "https://www.npmjs.com/package/x"  # no "Www.Npmjs.Com"
    assert out["Upstream Fix"] == "https://host/z"


def test_same_label_references_do_not_overwrite_each_other() -> None:
    """Two patch commits are two links, not one."""
    from pocmap.services.cve_service import _cna_references

    out = _cna_references([
        {"url": "https://example.com/commit1", "name": "", "tags": ["patch"]},
        {"url": "https://example.com/commit2", "name": "", "tags": ["patch"]},
    ])

    assert sorted(out.values()) == ["https://example.com/commit1", "https://example.com/commit2"]


def test_cna_references_skips_empty_urls_and_dedupes_identical_ones() -> None:
    from pocmap.services.cve_service import _cna_references

    out = _cna_references([
        {"url": "", "name": "", "tags": ["patch"]},
        {"url": "   ", "name": "", "tags": []},
        {"url": "https://example.com/a", "name": "", "tags": ["patch"]},
        {"url": "https://example.com/a", "name": "", "tags": ["patch"]},
    ])

    assert out == {"Patch": "https://example.com/a"}
