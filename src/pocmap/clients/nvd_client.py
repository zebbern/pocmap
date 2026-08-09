"""NVD (National Vulnerability Database) API client.

Provides typed access to the NVD REST API for retrieving CVE metadata,
CVSS scores, vector strings, and CWE identifiers.

Reference: https://nvd.nist.gov/developers/vulnerabilities
"""

from __future__ import annotations

import logging
import re
from typing import Any

from pocmap.config import NVD_API_BASE, settings
from pocmap.models import CVSSScore, CVSSVersion
from pocmap.utils.http import HTTPClient, HTTPError

logger = logging.getLogger(__name__)

_CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_NOT_FOUND = object()


def _vulnerability_records(data: Any, *, context: str) -> list[dict[str, Any]]:
    """Validate an NVD CVE response before callers treat it as authoritative."""
    if not isinstance(data, dict):
        raise HTTPError(f"Invalid NVD response schema for {context}: expected object")

    total = data.get("totalResults")
    vulnerabilities = data.get("vulnerabilities")
    if isinstance(total, bool) or not isinstance(total, int) or total < 0:
        raise HTTPError(
            f"Invalid NVD response schema for {context}: invalid totalResults"
        )
    if not isinstance(vulnerabilities, list):
        raise HTTPError(
            f"Invalid NVD response schema for {context}: vulnerabilities is not a list"
        )
    if total == 0:
        if vulnerabilities:
            raise HTTPError(
                f"Invalid NVD response schema for {context}: zero results contained rows"
            )
        return []
    if not vulnerabilities or len(vulnerabilities) > total:
        raise HTTPError(
            f"Invalid NVD response schema for {context}: inconsistent result count"
        )

    records: list[dict[str, Any]] = []
    for row in vulnerabilities:
        if not isinstance(row, dict) or not isinstance(row.get("cve"), dict):
            raise HTTPError(
                f"Invalid NVD response schema for {context}: malformed vulnerability"
            )
        record = row["cve"]
        cve_id = record.get("id")
        if not isinstance(cve_id, str) or not _CVE_ID_RE.fullmatch(cve_id):
            raise HTTPError(
                f"Invalid NVD response schema for {context}: invalid CVE identifier"
            )
        records.append(record)
    return records


class NVDClient:
    """Client for the National Vulnerability Database REST API.

    Args:
        api_key: Optional NVD API key for higher rate limits.
        http_client: Optional HTTP client instance.

    Example::

        client = NVDClient()
        cve_data = client.get_cve("CVE-2021-44228")
        cvss = client.extract_cvss(cve_data)
        print(cvss.base_score, cvss.severity)
    """

    def __init__(
        self,
        api_key: str | None = None,
        http_client: HTTPClient | None = None,
    ) -> None:
        self.api_key = api_key or settings.nvd_api_key
        self._client = http_client or HTTPClient(headers=settings.nvd_headers)
        self._base_url = NVD_API_BASE

    def get_cve(self, cve_id: str) -> dict[str, Any] | None:
        """Retrieve raw CVE data from the NVD API.

        Args:
            cve_id: The CVE identifier (e.g., ``CVE-2021-44228``).

        Returns:
            Raw CVE data dictionary, or *None* if not found.
        """
        params: dict[str, str] = {"cveId": cve_id.upper()}
        # Use a copy of headers so we can add the API key without mutating defaults
        headers = {**(settings.nvd_headers or {})}
        if self.api_key:
            # SECURITY: send API key in header instead of query string
            headers["apiKey"] = self.api_key

        try:
            data = self._client.get_json(
                self._base_url,
                headers=headers,
                params=params,
                default=None,
                raise_on_invalid_json=True,
            )
        except HTTPError as exc:
            if exc.status_code == 404:
                return None
            raise
        if data is None:  # A direct CVE lookup may legitimately be 404.
            return None

        records = _vulnerability_records(data, context=f"CVE {cve_id.upper()}")
        if not records:
            return None
        if data["totalResults"] != 1 or len(records) != 1:
            raise HTTPError(
                f"Invalid NVD response schema for CVE {cve_id.upper()}: "
                "exact ID query did not return exactly one record",
                url=self._base_url,
            )
        record = records[0]
        if record["id"].upper() != cve_id.upper():
            raise HTTPError(
                f"Invalid NVD response schema for CVE {cve_id.upper()}: "
                "response identifier did not match query",
                url=self._base_url,
            )
        return record

    def get_cves_for_cpe(self, cpe: str) -> list[str]:
        """Return CVE identifiers for a CPE, preserving upstream failures."""
        headers = {**(settings.nvd_headers or {})}
        if self.api_key:
            headers["apiKey"] = self.api_key

        data = self._client.get_json(
            self._base_url,
            headers=headers,
            params={"cpeName": cpe, "resultsPerPage": 2000},
            default=_NOT_FOUND,
            raise_on_invalid_json=True,
        )
        if data is _NOT_FOUND:
            raise HTTPError(
                "NVD CPE query returned HTTP 404",
                status_code=404,
                url=self._base_url,
            )

        records = _vulnerability_records(data, context=f"CPE {cpe}")
        if len(records) != data["totalResults"]:
            raise HTTPError(
                f"NVD response for CPE {cpe} was truncated; refusing a partial result",
                url=self._base_url,
            )
        return list(dict.fromkeys(record["id"].upper() for record in records))

    _CVSS_VERSIONS: tuple[tuple[str, str, CVSSVersion], ...] = (
        ("cvssMetricV40", "cvssData", CVSSVersion.V4_0),
        ("cvssMetricV31", "cvssData", CVSSVersion.V3_1),
        ("cvssMetricV30", "cvssData", CVSSVersion.V3_0),
        ("cvssMetricV2", "cvssData", CVSSVersion.V2_0),
    )

    def extract_cvss(
        self,
        cve_data: dict[str, Any],
        *,
        prefer_severities: list[str] | None = None,
    ) -> CVSSScore:
        """Extract CVSS scoring information from NVD CVE data.

        Tries CVSS versions in order: v4.0, v3.1, v3.0, v2.0. When
        *prefer_severities* is set (e.g. a CRITICAL filter), prefer a metric
        whose ``baseSeverity`` is in that set so a v3 CRITICAL is not hidden
        behind a newer v4 HIGH/MEDIUM band — then fall back to the newest
        available metric.

        Args:
            cve_data: Raw CVE data from :meth:`get_cve`.
            prefer_severities: Optional severity labels to prefer when present.

        Returns:
            A populated :class:`CVSSScore` instance.
        """
        metrics = cve_data.get("metrics", {})
        preferred = {s.upper() for s in prefer_severities} if prefer_severities else set()

        fallback: CVSSScore | None = None
        for version_key, cvss_key, version_enum in self._CVSS_VERSIONS:
            metric_list = metrics.get(version_key)
            if not metric_list:
                continue
            cvss_data = metric_list[0].get(cvss_key, {})
            score = CVSSScore.from_raw(
                version=version_enum.value,
                base_score=cvss_data.get("baseScore"),
                severity=cvss_data.get("baseSeverity", "UNKNOWN"),
                vector_string=cvss_data.get("vectorString"),
            )
            if fallback is None:
                fallback = score
            if preferred and score.severity.value in preferred:
                return score

        return fallback if fallback is not None else CVSSScore()

    def cvss_severity_labels(self, cve_data: dict[str, Any]) -> set[str]:
        """Return every CVSS ``baseSeverity`` label present on the NVD record."""
        metrics = cve_data.get("metrics", {})
        labels: set[str] = set()
        for version_key, cvss_key, _version_enum in self._CVSS_VERSIONS:
            metric_list = metrics.get(version_key)
            if not metric_list:
                continue
            severity = metric_list[0].get(cvss_key, {}).get("baseSeverity")
            if isinstance(severity, str) and severity:
                labels.add(severity.upper())
        return labels

    def extract_cwes(self, cve_data: dict[str, Any]) -> list[str]:
        """Extract CWE identifiers from NVD CVE data.

        Args:
            cve_data: Raw CVE data from :meth:`get_cve`.

        Returns:
            List of CWE strings (e.g., ``["CWE-79", "CWE-89"]``).
        """
        cwes: list[str] = []
        weaknesses = cve_data.get("weaknesses", [])
        for weakness in weaknesses:
            for desc in weakness.get("description", []):
                value = desc.get("value", "")
                if value.startswith("CWE-"):
                    cwes.append(value)
        return list(dict.fromkeys(cwes))

    def get_cpe_affected(self, cve_id: str) -> list[str]:
        """Retrieve affected CPE strings for a CVE.

        Args:
            cve_id: The CVE identifier.

        Returns:
            List of CPE 2.3 strings.
        """
        data = self.get_cve(cve_id)
        if not data:
            return []
        cpes: list[str] = []
        for conf in data.get("configurations", []):
            for node in conf.get("nodes", []):
                for match in node.get("cpeMatch", []):
                    criteria = match.get("criteria")
                    if criteria:
                        cpes.append(criteria)
        return cpes

    def close(self) -> None:
        """Release the underlying HTTP client."""
        self._client.close()

    def __enter__(self) -> NVDClient:
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()
