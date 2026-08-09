"""CVE.org and CISA KEV data client.

Retrieves canonical CVE records from the CVEProject cvelistV5 repository
and Known Exploited Vulnerabilities data from CISA.
"""

from __future__ import annotations

import csv
import logging
import math
import re
from collections.abc import Iterable, Mapping
from typing import Any

from pocmap.config import (
    CISA_KEV_URL,
    CVE_ORG_GIT_RAW,
    EPSS_API_URL,
    EPSS_CSV_URL,
    SHODAN_CVEDB_URL,
    settings,
)
from pocmap.utils.http import (
    HTTPClient,
    HTTPError,
    OfflineError,
    fetch_json,
    fetch_text,
    is_programming_error,
)

logger = logging.getLogger(__name__)

_MISSING_JSON = object()
_MISSING_TEXT = "__POCMAP_MISSING_EPSS_CATALOGUE__"
_CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d+$", re.IGNORECASE)


class CVEOrgClient:
    """Client for CVE.org data sources.

    Retrieves canonical CVE records, EPSS scores, and KEV status.

    Example::

        client = CVEOrgClient()
        record = client.get_cve_record("CVE-2021-44228")
        print(record.get("state"))
        epss = client.get_epss("CVE-2021-44228")
        print(epss)
    """

    def __init__(self, http_client: HTTPClient | None = None) -> None:
        self._client = http_client or HTTPClient(headers=settings.default_headers)
        self._kev_cache: list[dict[str, Any]] | None = None
        self._epss_cache: list[dict[str, str]] | None = None
        # CVE-keyed lookup indexes over the two bulk datasets above. Both feeds
        # are whole-catalogue downloads, so scoring N CVEs must not cost N scans.
        self._epss_index: dict[str, float] | None = None
        self._kev_index: dict[str, dict[str, Any]] | None = None
        # Distinguishes "loaded, and the feed was empty" from "not yet loaded",
        # since the parsed rows are released once the index exists.
        self._epss_loaded = False

    def get_cve_record(self, cve_id: str) -> dict[str, Any] | None:
        """Fetch a CVE record from the CVEProject cvelistV5 GitHub repo.

        Args:
            cve_id: The CVE identifier.

        Returns:
            Parsed CVE record dictionary, or *None* if not found.
        """
        parts = cve_id.upper().split("-")
        if len(parts) != 3:
            return None

        year = parts[1]
        seq = parts[2]
        batch = seq[:-3] + "xxx" if len(seq) >= 3 else "xxx"

        url = f"{CVE_ORG_GIT_RAW}/{year}/{batch}/{cve_id.upper()}.json"
        try:
            data = self._client.get_json(
                url,
                # Public raw content does not need a GitHub API token. A stale
                # PAT can make raw.githubusercontent.com return a misleading
                # 404, sending a published CVE down the partial AWG fallback.
                headers=settings.default_headers,
                raise_on_invalid_json=True,
            )
            if isinstance(data, dict):
                record = self._parse_record(data)
                if str(record.get("cve_id") or "").upper() == cve_id.upper():
                    return record
                raise HTTPError(
                    f"CVE.org returned an invalid record payload for {cve_id}",
                    url=url,
                )
            if data is not None:
                raise HTTPError(
                    f"CVE.org returned an invalid record payload for {cve_id}",
                    url=url,
                )
        except HTTPError:
            # Only the helper's 404/default path reaches the fallback below.
            # Transport, throttle, offline and parse failures are not absence.
            raise

        # Fallback: try the CVE AWG API for reserved/rejected states
        return self._get_cve_state_from_api(cve_id)

    def _parse_record(self, data: dict[str, Any]) -> dict[str, Any]:
        """Parse raw cvelistV5 JSON into a normalized record."""
        metadata = data.get("cveMetadata", {})
        containers = data.get("containers", {})
        cna = containers.get("cna", {})
        affected_list = cna.get("affected") or []
        # Prefer the first entry that actually names a product. CNAs may file
        # package-style records (packageName + collectionURL, no vendor/product
        # — e.g. CVE-2024-3094), and some list a placeholder first, so taking
        # affected[0] blindly reports "N/A" for a CVE that does name its target.
        affected = next(
            (a for a in affected_list if a.get("product") or a.get("packageName")),
            affected_list[0] if affected_list else {},
        )

        record: dict[str, Any] = {
            "cve_id": metadata.get("cveId", ""),
            "state": metadata.get("state", "UNKNOWN"),
            "publication_date": metadata.get("datePublished"),
            "vendor": affected.get("vendor") if affected else None,
            "affected_product": (
                (affected.get("product") or affected.get("packageName")) if affected else None
            ),
            # The CNA's own reference list — the vendor advisory, the patch
            # commit, the exact vulnerable source file. Far more actionable than
            # the synthesized NVD/CVEdetails links, and previously discarded.
            "references": [
                {
                    "url": str(r.get("url") or ""),
                    "name": str(r.get("name") or ""),
                    "tags": [str(t) for t in (r.get("tags") or [])],
                }
                for r in (cna.get("references") or [])
                if r.get("url")
            ],
            # EVERY affected entry, not just the first. A CVE normally names the
            # vulnerable component plus each distribution that shipped it, and
            # judging "does this affect X" by one pair misses the rest. Free —
            # it is already in the record we fetched.
            "affected_products": [
                (str(a.get("vendor") or ""), str(a.get("product") or a.get("packageName") or ""))
                for a in affected_list
                if (a.get("product") or a.get("packageName"))
            ],
        }

        # Handle rejected CVEs
        if record["state"] == "REJECTED":
            rejected_reasons = cna.get("rejectedReasons", [{}])
            record["rejectedReasons"] = (
                rejected_reasons[0].get("value", "") if rejected_reasons else ""
            )
            return record

        # Extract CVSS from CNA metrics
        metrics = cna.get("metrics", [])
        if metrics:
            self._extract_cvss_from_metrics(record, metrics[0])

        # Extract CVSS from ADP if CNA doesn't have it
        if record.get("base_score") is None:
            adps = containers.get("adp", [])
            for adp in adps:
                adp_metrics = adp.get("metrics", [])
                if adp_metrics:
                    self._extract_cvss_from_metrics(record, adp_metrics[0])
                    if record.get("base_score") is not None:
                        break

        # Extract CWEs
        record["cwe"] = self._extract_cwes(cna, containers.get("adp", []))

        # Extract description
        descriptions = cna.get("descriptions", [])
        if descriptions:
            record["description"] = descriptions[0].get("value", "")

        return record

    def _extract_cvss_from_metrics(
        self, record: dict[str, Any], metric: dict[str, Any]
    ) -> None:
        """Extract CVSS data from a single metrics entry."""
        for key, prefix in [
            ("cvssV4_0", "4.0"),
            ("cvssV3_1", "3.1"),
            ("cvssV3_0", "3.0"),
            ("cvssV2_0", "2.0"),
        ]:
            if key in metric:
                record["cvss_version"] = prefix
                record["vector_string"] = metric[key].get("vectorString")
                record["base_score"] = metric[key].get("baseScore")
                record["severity"] = metric[key].get("baseSeverity")
                if key == "cvssV2_0" and record.get("base_score") is not None:
                    score = float(record["base_score"])
                    if score < 4.0:
                        record["severity"] = "LOW"
                    elif score < 7.0:
                        record["severity"] = "MEDIUM"
                    else:
                        record["severity"] = "HIGH"
                return

    def _extract_cwes(
        self, cna: dict[str, Any], adps: list[dict[str, Any]]
    ) -> list[str]:
        """Extract CWE identifiers from CNA and ADP containers."""
        cwes: list[str] = []

        # Try CNA problemTypes first
        problem_types = cna.get("problemTypes", [])
        for pt in problem_types:
            for desc in pt.get("descriptions", []):
                cwe_id = desc.get("cweId")
                if cwe_id:
                    cwes.append(cwe_id)
                else:
                    desc_text = desc.get("description", "")
                    found = re.findall(r"CWE-\d+", desc_text, re.I)
                    cwes.extend(found)

        # Fallback to ADP problemTypes
        if not cwes:
            for adp in adps:
                pt = adp.get("problemTypes", [])
                for entry in pt:
                    for desc in entry.get("descriptions", []):
                        cwe_id = desc.get("cweId")
                        if cwe_id:
                            cwes.append(cwe_id)
                        else:
                            desc_text = desc.get("description", "")
                            found = re.findall(r"CWE-\d+", desc_text, re.I)
                            cwes.extend(found)

        return list(dict.fromkeys(cwes))

    def _get_cve_state_from_api(self, cve_id: str) -> dict[str, Any] | None:
        """Query the CVE AWG API to check for reserved/rejected states."""
        url = f"https://cveawg.mitre.org/api/cve-id/{cve_id.upper()}"
        try:
            data = self._client.get_json(
                url,
                headers=settings.default_headers,
                raise_on_invalid_json=True,
            )
            state = data.get("state") if isinstance(data, dict) else None
            if isinstance(state, str) and state.strip():
                return {
                    "cve_id": cve_id.upper(),
                    "state": state.strip(),
                    "publication_date": None,
                    "vendor": None,
                    "affected_product": None,
                }
            if data is not None:
                raise HTTPError(
                    f"CVE AWG returned an invalid state payload for {cve_id}",
                    url=url,
                )
        except HTTPError:
            raise
        return None

    def get_epss(self, cve_id: str) -> float | None:
        """Retrieve the EPSS score for a CVE.

        First tries the cached CSV dataset, then falls back to the FIRST API.

        Args:
            cve_id: The CVE identifier.

        Returns:
            EPSS score as a percentage (0-100), or *None* if unavailable.
        """
        try:
            index = self._ensure_epss_index()
        except Exception as exc:
            if is_programming_error(exc):
                raise
            logger.warning(
                "FIRST EPSS bulk catalogue unavailable for %s; trying API: %s",
                cve_id,
                exc,
            )
            return self._get_epss_from_api(cve_id)
        if index:
            score = index.get(cve_id.upper())
            if score is not None:
                return score

        # Fallback to FIRST API
        return self._get_epss_from_api(cve_id)

    def epss_scores(self) -> dict[str, float]:
        """Return the whole EPSS catalogue as ``{CVE-ID: score 0-100}``.

        For callers scoring a *set* of CVEs. :meth:`get_epss` falls back to a
        per-CVE API request on a miss, which is right for a single lookup and
        wrong for a hundred — it is N network calls, and it fails in offline
        mode. This is one cached bulk download and then pure dict lookups.

        Operational, schema, and empty-feed failures raise :class:`HTTPError`;
        a successful mapping can therefore be used as an authoritative bulk
        lookup without conflating an unavailable feed with missing scores.
        """
        return dict(self._ensure_epss_index())

    def kev_ids(self) -> set[str]:
        """Return every CVE ID in the CISA KEV catalogue, uppercased.

        Operational, schema, and empty-catalogue failures raise
        :class:`HTTPError`, so callers may treat membership in the returned set
        as authoritative for that successful catalogue load.
        """
        self.is_kev("CVE-0000-0000")  # forces load + index build
        return set(self._kev_index or {})

    @staticmethod
    def _build_epss_index(rows: Iterable[Mapping[str, str]]) -> dict[str, float]:
        """Fold EPSS rows into a ``{CVE-ID: score 0-100}`` mapping."""
        index: dict[str, float] = {}
        for row in rows:
            cve = str(row.get("cve", "")).strip().upper()
            if not _CVE_ID_RE.fullmatch(cve):
                continue
            try:
                score = float(row["epss"])
            except (ValueError, KeyError, TypeError):
                continue
            if not math.isfinite(score) or not 0 <= score <= 1:
                continue
            index[cve] = math.trunc(score * 10000) / 100
        return index

    def _ensure_epss_index(self) -> dict[str, float]:
        """Return the CVE-keyed EPSS index, building it on first use.

        Indexed rather than scanned: the dataset carries ~354k rows, and callers
        that score a whole result set (a package's vulnerabilities, a bulk
        report) would otherwise pay a full linear scan *per CVE*.

        Only the index is retained. Keeping the parsed rows as well costs ~120 MB
        per client for no benefit, and the MCP server holds three clients for the
        lifetime of the process, so the list is released once folded in.
        """
        if self._epss_index is None:
            if self._epss_cache:
                # Seeded directly (tests); fold it in without refetching.
                self._epss_index = self._build_epss_index(self._epss_cache)
            elif not self._epss_loaded:
                self._load_epss_cache()
        return self._epss_index if self._epss_index is not None else {}

    def _load_epss_cache(self) -> None:
        """Load EPSS data from the cached CSV straight into the index."""
        text = self._client.get_text(
            EPSS_CSV_URL,
            headers=settings.default_headers,
            default=_MISSING_TEXT,
        )
        if text == _MISSING_TEXT or not text.strip():
            raise HTTPError(
                "FIRST EPSS catalogue is missing or empty",
                status_code=404 if text == _MISSING_TEXT else None,
                url=EPSS_CSV_URL,
            )

        # The feed opens with a metadata comment
        # ("#model_version:...,score_date:..."), which DictReader would
        # otherwise consume as the header row and yield garbage keys.
        lines = [ln for ln in text.splitlines() if not ln.startswith("#")]
        reader = csv.DictReader(lines)
        fields = set(reader.fieldnames or ())
        if not {"cve", "epss"}.issubset(fields):
            raise HTTPError("FIRST EPSS catalogue has an invalid schema", url=EPSS_CSV_URL)
        index = self._build_epss_index(reader)
        if not index:
            raise HTTPError(
                "FIRST EPSS catalogue contains no valid scores",
                url=EPSS_CSV_URL,
            )

        self._epss_index = index
        # Release the parsed rows: the index is the only thing read afterwards.
        self._epss_cache = []
        self._epss_loaded = True

    def _get_epss_from_api(self, cve_id: str) -> float | None:
        """Query the FIRST EPSS API directly."""
        url = f"{EPSS_API_URL}?cve={cve_id.upper()}"
        data = self._client.get_json(
            url,
            headers=settings.default_headers,
            default=_MISSING_JSON,
            raise_on_invalid_json=True,
        )
        if data is _MISSING_JSON or not isinstance(data, dict):
            raise HTTPError("FIRST EPSS API returned an invalid payload", url=url)
        rows = data.get("data")
        if not isinstance(rows, list):
            raise HTTPError("FIRST EPSS API returned an invalid payload", url=url)
        if not rows:
            return None
        row = rows[0]
        if not isinstance(row, dict):
            raise HTTPError("FIRST EPSS API returned an invalid score row", url=url)
        response_cve = row.get("cve")
        if (
            not isinstance(response_cve, str)
            or response_cve.upper() != cve_id.upper()
        ):
            raise HTTPError("FIRST EPSS API returned a mismatched CVE row", url=url)
        try:
            epss_value = float(row["epss"])
        except (KeyError, TypeError, ValueError) as exc:
            raise HTTPError("FIRST EPSS API returned an invalid score row", url=url) from exc
        if not math.isfinite(epss_value) or not 0 <= epss_value <= 1:
            raise HTTPError("FIRST EPSS API returned an invalid score", url=url)
        return math.trunc(epss_value * 10000) / 100

    def load_kev(self) -> list[dict[str, Any]]:
        """Load and cache CISA's Known Exploited Vulnerabilities catalog.

        Returns:
            List of KEV vulnerability records.
        """
        if self._kev_cache is not None:
            return self._kev_cache

        data = self._client.get_json(
            CISA_KEV_URL,
            headers=settings.default_headers,
            default=_MISSING_JSON,
            raise_on_invalid_json=True,
        )

        vulnerabilities = data.get("vulnerabilities") if isinstance(data, dict) else None
        if not isinstance(vulnerabilities, list) or not vulnerabilities:
            # CISA's catalogue is necessarily non-empty. A 404, malformed JSON,
            # or an unexpected payload must not become "every CVE is not KEV".
            raise HTTPError("CISA KEV response did not contain a vulnerability catalogue")

        valid_vulnerabilities = [
            row
            for row in vulnerabilities
            if isinstance(row, dict)
            and isinstance(row.get("cveID"), str)
            and _CVE_ID_RE.fullmatch(row["cveID"].strip())
        ]
        if len(valid_vulnerabilities) != len(vulnerabilities):
            raise HTTPError(
                "CISA KEV response contained an invalid CVE record",
                url=CISA_KEV_URL,
            )

        catalogue_count = data.get("count")
        if (
            not isinstance(catalogue_count, int)
            or isinstance(catalogue_count, bool)
            or catalogue_count < 0
        ):
            raise HTTPError(
                "CISA KEV response contained an invalid catalogue count",
                url=CISA_KEV_URL,
            )
        unique_cve_ids = {
            str(row["cveID"]).strip().upper() for row in valid_vulnerabilities
        }
        if (
            catalogue_count != len(unique_cve_ids)
            or len(unique_cve_ids) != len(valid_vulnerabilities)
        ):
            raise HTTPError(
                "CISA KEV response count did not match unique CVE IDs",
                url=CISA_KEV_URL,
            )

        self._kev_cache = valid_vulnerabilities
        return self._kev_cache

    def is_kev(self, cve_id: str) -> tuple[bool, dict[str, Any] | None]:
        """Check whether a CVE is in the CISA KEV catalog.

        Args:
            cve_id: The CVE identifier.

        Returns:
            Tuple of (is_kev, kev_record_or_none).
        """
        kevs = self.load_kev()
        if self._kev_index is None:
            self._kev_index = {
                str(k.get("cveID", "")).upper(): k for k in kevs if k.get("cveID")
            }
        record = self._kev_index.get(cve_id.upper())
        return (True, record) if record is not None else (False, None)

    def get_ransomware_usage(self, cve_id: str) -> str:
        """Check if a CVE is known to be used in ransomware campaigns.

        Args:
            cve_id: The CVE identifier.

        Returns:
            ``"Known"``, ``"Unknown"``, or ``"N/A"``.
        """
        try:
            data = fetch_json(
                f"{SHODAN_CVEDB_URL}/{cve_id}",
                headers=settings.default_headers,
            )
            if data and "ransomware_campaign" in data:
                campaign = data["ransomware_campaign"]
                return str(campaign) if campaign else "N/A"
        except OfflineError:
            raise
        except HTTPError:
            pass
        return "N/A"

    def get_references(
        self, cve_id: str, kev_record: dict[str, Any] | None = None
    ) -> dict[str, str]:
        """Build a dictionary of reference URLs for a CVE.

        Args:
            cve_id: The CVE identifier.
            kev_record: Optional KEV record with additional references.

        Returns:
            Mapping of reference names to URLs.
        """
        from bs4 import BeautifulSoup

        refs: dict[str, str] = {
            "NVD": f"https://nvd.nist.gov/vuln/detail/{cve_id.upper()}",
            "CVEdetails": f"https://www.cvedetails.com/cve/{cve_id.upper()}",
        }

        # GitHub Security Advisory
        try:
            ghsa_url = f"https://github.com/advisories?query={cve_id.upper()}"
            resp_text = fetch_text(ghsa_url, headers=settings.default_headers)
            if resp_text:
                soup = BeautifulSoup(resp_text, "html.parser")
                ghsa_links: list[str] = []
                for row in soup.select("div.Box-row"):
                    cve_span = row.select_one("span.text-bold")
                    if cve_span and cve_span.text.strip().upper() == cve_id.upper():
                        link = row.select_one("a[href]")
                        if link:
                            ghsa_links.append("https://github.com" + str(link["href"]))
                if ghsa_links:
                    refs["GHSA"] = "\n".join(ghsa_links)
        except Exception as exc:
            if is_programming_error(exc) or isinstance(exc, OfflineError):
                raise
            logger.debug("GHSA reference lookup failed for %s: %s", cve_id, exc)

        # KEV references
        if kev_record:
            notes = kev_record.get("notes", "")
            if notes:
                found = re.findall(
                    r"https?://(?:www\.)?[-a-zA-Z0-9@:%._\+~#=]{1,256}"
                    r"\.[a-zA-Z0-9()]{1,6}\b(?:[-a-zA-Z0-9()@:%_\+.~#?&/=]*)",
                    notes,
                )
                if found:
                    # Remove NVD duplicates
                    found = [r for r in found if "nvd.nist.gov" not in r]
                    if found:
                        refs["Advisories"] = "\n".join(found)

        # CVE.org references fallback
        if len(refs) < 3:
            self._add_cve_org_references(cve_id, refs)

        return refs

    def _add_cve_org_references(
        self, cve_id: str, refs: dict[str, str]
    ) -> None:
        """Add references from CVE.org CNA container."""
        parts = cve_id.upper().split("-")
        if len(parts) != 3:
            return
        year, seq = parts[1], parts[2]
        batch = seq[:-3] + "xxx" if len(seq) >= 3 else "xxx"
        url = f"{CVE_ORG_GIT_RAW}/{year}/{batch}/{cve_id.upper()}.json"
        try:
            data = self._client.get_json(url, headers=settings.default_headers)
            if isinstance(data, dict):
                cna = data.get("containers", {}).get("cna", {})
                cna_refs = cna.get("references", [])
                if cna_refs:
                    urls = [ref["url"] for ref in cna_refs if "url" in ref]
                    if urls:
                        refs["Advisories"] = "\n".join(urls)
        except OfflineError:
            raise
        except HTTPError:
            pass

    def get_description(self, cve_id: str) -> str | None:
        """Fetch the human-readable description for a CVE.

        Args:
            cve_id: The CVE identifier.

        Returns:
            Description text, or *None* if not found.
        """
        # Try CVE.org first
        parts = cve_id.upper().split("-")
        if len(parts) == 3:
            year, seq = parts[1], parts[2]
            batch = seq[:-3] + "xxx" if len(seq) >= 3 else "xxx"
            url = f"{CVE_ORG_GIT_RAW}/{year}/{batch}/{cve_id.upper()}.json"
            try:
                data = self._client.get_json(url, headers=settings.default_headers)
                if isinstance(data, dict):
                    cna = data.get("containers", {}).get("cna", {})
                    descriptions = cna.get("descriptions", [])
                    if descriptions:
                        value = descriptions[0].get("value")
                        return value if isinstance(value, str) else None
            except OfflineError:
                raise
            except HTTPError:
                pass

        # Fallback to NVD
        try:
            data = fetch_json(
                f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id.upper()}",
                headers=settings.nvd_headers,
            )
            if data and data.get("vulnerabilities"):
                vuln = data["vulnerabilities"][0]["cve"]
                for desc in vuln.get("descriptions", []):
                    if desc.get("lang") == "en":
                        value = desc.get("value")
                        return value if isinstance(value, str) else None
        except OfflineError:
            raise
        except HTTPError:
            pass

        return None

    def close(self) -> None:
        """Release the underlying HTTP client."""
        self._client.close()

    def __enter__(self) -> CVEOrgClient:
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()
