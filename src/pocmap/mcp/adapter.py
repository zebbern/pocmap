"""Service adapter — normalizes pocmap service results into plain dicts."""

from __future__ import annotations

import logging
from contextlib import suppress
from datetime import datetime, timezone
from enum import Enum
from typing import Any, cast

from pocmap.mcp.html_report import _build_html_report
from pocmap.models import ExploitSource, LabPlatform
from pocmap.services.bb_service import BugBountyService
from pocmap.services.cve_service import CVEService
from pocmap.services.exploit_service import ExploitService
from pocmap.services.lab_service import LabService
from pocmap.services.package_service import PackageService
from pocmap.services.product_service import ProductDiscoveryService
from pocmap.services.recent_service import RecentService
from pocmap.utils.http import (
    FetchStatus,
    HTTPError,
    NotFoundError,
    OfflineError,
    RateLimitError,
    SourceStatus,
    categorize_exception,
    is_programming_error,
)
from pocmap.utils.triage import build_cve_triage

logger = logging.getLogger("pocmap-mcp")

# Maximum number of CVEs allowed in bulk report operations
MAX_CVE_BULK = 100

# Agent-usable report defaults: famous CVEs can have 2k+ GitHub index hits.
_DEFAULT_MAX_GITHUB_REPORT = 15
_REPORT_SOURCE_ORDER = (
    ExploitSource.METASPLOIT.value,
    ExploitSource.EXPLOITDB.value,
    ExploitSource.NUCLEI.value,
)

# EPSS is published to 5 decimal places, so rounding the 0-100 -> 0-1
# conversion there is lossless and keeps float noise out of the payload.
_EPSS_DP = 5


class ServiceAdapter:
    """Adapter that wraps the pocmap services and normalizes their results
    into plain, JSON-serializable dicts for the MCP tool layer."""

    def __init__(self) -> None:
        self._cve: Any = CVEService()
        self._exploit: Any = ExploitService()
        self._bb: Any = BugBountyService()
        self._lab: Any = LabService()
        self._recent: Any = RecentService()
        self._product: Any = ProductDiscoveryService()
        self._package: Any = PackageService()

    def close(self) -> None:
        """Close all services to release resources."""
        for svc_name in ("_recent", "_product", "_package", "_cve", "_exploit", "_bb", "_lab"):
            svc = getattr(self, svc_name, None)
            if svc is not None and hasattr(svc, "close"):
                with suppress(Exception):
                    svc.close()

    # -- CVE Service --

    def lookup_cve(self, cve_id: str) -> dict[str, Any]:
        """Look up CVE details. Returns normalized dict."""
        cve_id = cve_id.upper().strip()
        try:
            info = self._cve.get_cve_info(cve_id)
            return self._normalize_cve_info(info)
        except Exception as e:
            if is_programming_error(e):
                raise
            logger.warning(f"CVE lookup failed for {cve_id}: {e}")
            category, retryable = categorize_exception(e)
            if isinstance(e, NotFoundError):
                category, retryable = "not_found", False
            return {
                "error": f"CVE lookup failed ({type(e).__name__})",
                "cve_id": cve_id,
                "category": category,
                "error_type": type(e).__name__,
                "retryable": retryable,
            }

    def get_epss(self, cve_id: str) -> float | None:
        """Get EPSS score. Returns 0-1 range."""
        try:
            epss = self._cve.get_epss(cve_id)
            # CVEInfo.epss is on a 0-100 scale; normalize to a 0-1 probability.
            # Rounded to 5 dp — EPSS publishes 5, and a bare divide leaks float
            # noise (99.99 / 100 -> 0.9998999999999999) into the payload.
            return round(epss / 100.0, _EPSS_DP) if epss is not None else None
        except Exception as e:
            if is_programming_error(e):
                raise
            if isinstance(e, HTTPError):  # RateLimitError/OfflineError/network are real errors, not 'empty'
                raise
            return None

    def check_kev(self, cve_id: str) -> dict[str, Any]:
        """Check KEV status together with the source state for that answer."""
        kev_status, source = self._cve.check_kev(cve_id)
        return {
            "kev_status": kev_status if isinstance(kev_status, bool) else None,
            "source": self._normalize_source_health(
                source,
                known=isinstance(kev_status, bool),
            ),
        }

    # -- Exploit Service --

    def find_github_pocs(self, cve_id: str, limit: int = 10) -> list[dict[str, Any]]:
        """Find GitHub PoCs. Returns list of normalized dicts."""
        try:
            exploits = self._exploit.find_github_pocs(cve_id, limit=limit)
            return [self._normalize_exploit(e) for e in exploits[:limit]]
        except Exception as e:
            if is_programming_error(e):
                raise
            logger.warning(f"GitHub PoC search failed: {e}")
            return []

    def find_github_pocs_with_sources(
        self, cve_id: str, limit: int = 10
    ) -> dict[str, Any]:
        """Find GitHub PoCs and report per-source health (ERR-RESULT).

        Returns ``{"pocs": [...], "sources": [...]}`` where ``sources`` records
        whether GitHub was ``ok``/``empty``/``rate_limited``/``error`` — so a
        throttled or down GitHub can never masquerade as "no PoCs found".
        Programming bugs propagate (they are not masked as empty).
        """
        result = self._exploit.find_github_pocs_with_status(cve_id, limit=limit)
        return {
            "pocs": [self._normalize_exploit(e) for e in result.exploits],
            "sources": [s.to_dict() for s in result.sources],
        }

    def find_exploits_with_sources(self, cve_id: str) -> dict[str, Any]:
        """Find all exploits while preserving every source's outcome."""
        result = self._exploit.find_exploits_with_status(cve_id)
        return {
            "exploits": [self._normalize_exploit(e) for e in result.exploits],
            "sources": [s.to_dict() for s in result.sources],
        }

    def verify_github_pocs(self, cve_id: str, limit: int = 5) -> list[dict[str, Any]]:
        """Fetch and score the top PoCs' source (opt-in; see the tool docs).

        Rows are already plain dicts, so no normalizer is needed. Failures are
        deliberately NOT swallowed here: the common one is the operator not
        having opted in, which the agent must report rather than read as
        "no PoCs could be verified".
        """
        return cast("list[dict[str, Any]]", self._exploit.verify_github_pocs(cve_id, limit=limit))

    def get_attack_techniques(self, cve_id: str) -> dict[str, Any]:
        """Curated MITRE ATT&CK techniques for a CVE, split by mapping type."""
        techniques = self._cve.get_attack_techniques(cve_id)
        return {
            "techniques": [
                {
                    "technique_id": t.technique_id,
                    "name": t.name,
                    "mapping_type": self._enum_val(t.mapping_type, "unknown"),
                    "comment": t.comment,
                    "url": t.url,
                    "references": list(t.references),
                }
                for t in techniques
            ],
        }

    def _find_db_exploits(
        self, cve_id: str, source: ExploitSource, limit: int
    ) -> list[dict[str, Any]]:
        """Return one database source without converting failure to empty.

        ``limit`` bounds how many entries **of that source** are considered.
        It used to slice the combined db-exploit list before filtering, and
        because that list is ordered [metasploit, exploitdb, nuclei], the
        default ``limit=1`` made ``find_exploitdb_entry`` and
        ``find_nuclei_template`` return ``None`` for every CVE that happened to
        have a Metasploit module.
        """
        result = self._exploit.find_db_exploits_with_status(cve_id)
        source_name = source.value
        status = next((item for item in result.sources if item.name == source_name), None)
        if status is not None and status.status is FetchStatus.RATE_LIMITED:
            raise RateLimitError(
                f"{source_name} is rate limited",
                url=None,
            )
        if status is not None and status.status is FetchStatus.ERROR:
            detail = status.detail or f"{source_name} is unavailable"
            if status.category == "offline":
                raise OfflineError(detail)
            raise HTTPError(detail)

        matching = [e for e in result.exploits if e.source == source]
        return [self._normalize_exploit(e) for e in matching[: max(limit, 1)]]

    def _find_db_exploit(
        self, cve_id: str, source: ExploitSource, limit: int
    ) -> dict[str, Any] | None:
        """First exploit from *source*, or *None*."""
        matches = self._find_db_exploits(cve_id, source, limit)
        return matches[0] if matches else None

    def find_metasploit_module(self, cve_id: str, limit: int = 1) -> dict[str, Any] | None:
        """Find the best-ranked Metasploit module (first of :meth:`find_metasploit_modules`)."""
        modules = self.find_metasploit_modules(cve_id, limit=limit)
        return modules[0] if modules else None

    def find_metasploit_modules(self, cve_id: str, limit: int = 1) -> list[dict[str, Any]]:
        """Find Metasploit modules (all matches up to *limit*, best rank first)."""
        return self._find_db_exploits(cve_id, ExploitSource.METASPLOIT, limit)

    def find_exploitdb_entry(self, cve_id: str, limit: int = 1) -> dict[str, Any] | None:
        """Find ExploitDB entry."""
        return self._find_db_exploit(cve_id, ExploitSource.EXPLOITDB, limit)

    def find_nuclei_template(self, cve_id: str, limit: int = 1) -> dict[str, Any] | None:
        """Find Nuclei template."""
        return self._find_db_exploit(cve_id, ExploitSource.NUCLEI, limit)

    # -- Bug Bounty Service --

    def find_bug_bounty_reports(self, cve_id: str) -> list[dict[str, Any]]:
        """Find bug bounty reports."""
        reports = self._bb.find_reports(cve_id)
        return [self._normalize_bb_report(r) for r in reports]

    def find_bug_bounty_reports_with_sources(self, cve_id: str) -> dict[str, Any]:
        """Find bug bounty reports while retaining each upstream's health."""
        result = self._bb.find_reports_with_status(cve_id)
        return {
            "reports": [self._normalize_bb_report(r) for r in result.reports],
            "sources": [s.to_dict() for s in result.sources],
        }

    # -- Lab Service --

    def find_labs(self, cve_id: str) -> list[dict[str, Any]]:
        """Find practice labs."""
        labs = self._lab.find_labs(cve_id)
        return [self._normalize_lab(lab) for lab in labs]

    def find_labs_with_sources(self, cve_id: str) -> dict[str, Any]:
        """Find practice labs while retaining each upstream's health."""
        result = self._lab.find_labs_with_status(cve_id)
        return {
            "labs": [self._normalize_lab(lab) for lab in result.labs],
            "sources": [s.to_dict() for s in result.sources],
        }

    def find_docker_env_with_source(self, cve_id: str) -> dict[str, Any]:
        """Find a Vulhub environment with an authoritative source outcome."""
        result = self._lab.find_labs_with_status(cve_id)
        status = next((s for s in result.sources if s.name == "vulhub"), None)
        if status is not None and status.status is FetchStatus.RATE_LIMITED:
            raise RateLimitError("vulhub is rate limited", url=None)
        if status is not None and status.status is FetchStatus.ERROR:
            detail = status.detail or "vulhub is unavailable"
            if status.category == "offline":
                raise OfflineError(detail)
            raise HTTPError(detail)

        url = next(
            (
                lab.url
                for lab in result.labs
                if lab.platform == LabPlatform.VULHUB
            ),
            None,
        )
        return {
            "url": cast("str | None", url),
            "sources": [status.to_dict()] if status is not None else [],
        }

    def find_docker_env(self, cve_id: str) -> str | None:
        """Find Vulhub Docker environment URL."""
        return cast("str | None", self.find_docker_env_with_source(cve_id)["url"])

    # -- CPE Service --

    def cve_to_cpe(self, cve_id: str) -> list[dict[str, Any]]:
        """Convert CVE to CPEs."""
        try:
            cpes = self._cve.get_cpes(cve_id)
            return [self._normalize_cpe(c) for c in cpes]
        except Exception as e:
            if is_programming_error(e):
                raise
            if isinstance(e, HTTPError):  # RateLimitError/OfflineError/network are real errors, not 'empty'
                raise
            logger.warning(f"CPE lookup failed: {e}")
            return []

    def cpe_to_cve(self, cpe: str) -> list[str]:
        """Convert CPE to CVEs."""
        try:
            return cast("list[str]", self._cve.cpe_to_cves(cpe))
        except Exception as e:
            if is_programming_error(e):
                raise
            if isinstance(e, HTTPError):  # RateLimitError/OfflineError/network are real errors, not 'empty'
                raise
            logger.warning(f"CPE->CVE lookup failed: {e}")
            return []

    # -- Recent CVE Discovery --

    def find_recent_exploits(
        self,
        since: str = "24h",
        from_date: str = "",
        to_date: str = "",
        only_with_poc: bool = False,
        kev_only: bool = False,
        min_epss: float = 0.0,
        severity: str = "",
        sort: str = "cve_date",
        limit: int = 50,
    ) -> dict[str, Any]:
        """Find recently published CVEs with exploit/PoC intelligence.

        Args:
            since: Relative time string (1h, 24h, 7d, 30d).
            from_date: Explicit start date (YYYY-MM-DD), overrides *since*.
            to_date: Explicit end date (YYYY-MM-DD).
            only_with_poc: Only return CVEs with known PoCs.
            kev_only: Only return CISA KEV entries.
            min_epss: Minimum EPSS score (0--100).
            severity: Comma-separated severity levels.
            sort: Sort mode (cve_date, severity, epss).
            limit: Maximum results.

        Returns:
            Structured dict with query parameters and CVE results.
        """
        from datetime import date
        parsed_from = date.fromisoformat(from_date) if from_date else None
        parsed_to = date.fromisoformat(to_date) if to_date else None
        severity_list = [s.strip() for s in severity.split(",") if s.strip()] if severity else None
        recent = self._recent.find_recent_cves_with_stats(
            since=since if not parsed_from else None,
            from_date=parsed_from,
            to_date=parsed_to,
            severity=severity_list,
            kev_only=kev_only,
            min_epss=min_epss if min_epss > 0 else None,
            only_with_poc=only_with_poc,
            sort=sort,
            limit=limit,
        )
        results = recent.results
        filter_stats = recent.filter_stats
        return {
            "success": True,
            "total": len(results),
            "query": {
                "since": since,
                "from_date": from_date or None,
                "to_date": to_date or None,
                "only_with_poc": only_with_poc,
                "kev_only": kev_only,
                "min_epss": min_epss if min_epss > 0 else None,
                "severity": severity_list,
                "sort": sort,
                "limit": limit,
            },
            "filter_stats": filter_stats,
            "cves": [self._normalize_recent_result(r) for r in results],
        }

    # -- Report Generation --

    def _collect_report_entry(
        self,
        cve_id: str,
        *,
        include_github: bool = True,
        max_github: int = _DEFAULT_MAX_GITHUB_REPORT,
        min_trust_score: float = 0.0,
        include_index_repos: bool = False,
    ) -> tuple[dict[str, Any] | None, dict[str, str] | None]:
        """Build one report entry using the same exploit collection as ReportService.

        Uses :meth:`ExploitService.find_exploits_with_status` so third-party
        plugins appear and per-source health is never a silent empty. Returns
        ``(entry, None)`` on success or ``(None, error)`` when CVE lookup fails.
        """
        cve_info = self.lookup_cve(cve_id)
        if "error" in cve_info:
            return None, {
                "cve_id": str(cve_info.get("cve_id", cve_id)),
                "error": str(cve_info["error"]),
            }

        # Same aggregation path as ReportService.generate_report (find_exploits),
        # but with per-source status so agents can tell empty from rate-limited.
        sources = [
            self._normalize_epss_source(cve_info),
            self._normalize_kev_source(cve_info),
        ]
        try:
            exploit_result = self._exploit.find_exploits_with_status(cve_id)
            raw_exploits = [self._normalize_exploit(e) for e in exploit_result.exploits]
            sources.extend(s.to_dict() for s in exploit_result.sources)
        except Exception as e:
            if is_programming_error(e):
                raise
            if isinstance(e, HTTPError):
                raise
            logger.warning("Exploit collection failed for %s: %s", cve_id, e)
            raw_exploits = []
            sources.append({
                "source": "all",
                "status": "error",
                "count": 0,
                "retryable": False,
                "category": "unknown",
                "detail": f"Exploit collection failed ({type(e).__name__})",
            })

        # Triage describes source truth, not just the shaped report payload.
        # A retained hit remains a known PoC even when caller filters omit it;
        # a degraded empty aggregation is unknown rather than authoritative No.
        exploit_sources_degraded = any(
            source.get("source") not in {"epss", "cisa_kev"}
            and source.get("status") in {"error", "rate_limited"}
            for source in sources
        )
        has_public_poc: bool | None
        if raw_exploits:
            has_public_poc = True
        elif exploit_sources_degraded:
            has_public_poc = None
        else:
            has_public_poc = False

        exploits, exploit_trim = self._shape_report_exploits(
            raw_exploits,
            include_github=include_github,
            max_github=max_github,
            min_trust_score=min_trust_score,
            include_index_repos=include_index_repos,
        )

        lab_result = self.find_labs_with_sources(cve_id)
        bb_result = self.find_bug_bounty_reports_with_sources(cve_id)
        labs = lab_result["labs"]
        bb_reports = bb_result["reports"]
        sources.extend(lab_result["sources"])
        sources.extend(bb_result["sources"])
        # Deepen the CVE-only triage with exploit/lab/bb counts for reports.
        triage = build_cve_triage(
            severity=((cve_info.get("cvss") or {}).get("severity") if isinstance(cve_info, dict) else None),
            epss_score=cve_info.get("epss_score") if isinstance(cve_info, dict) else None,
            kev_status=cve_info.get("kev_status") if isinstance(cve_info, dict) else None,
            has_poc=has_public_poc,
            exploit_count=len(raw_exploits),
            lab_count=len(labs),
            bb_count=len(bb_reports),
        )
        if isinstance(cve_info, dict):
            cve_info = {**cve_info, "triage": triage}
        return {
            "cve_info": cve_info,
            "exploits": exploits,
            "labs": labs,
            "bb_reports": bb_reports,
            "sources": sources,
            "triage": triage,
            "exploit_trim": exploit_trim,
        }, None

    @staticmethod
    def _shape_report_exploits(
        exploits: list[dict[str, Any]],
        *,
        include_github: bool,
        max_github: int,
        min_trust_score: float,
        include_index_repos: bool,
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        """Cap/filter/reorder exploits so agent reports stay usable."""
        github_key = ExploitSource.GITHUB.value
        total_before = len(exploits)
        kept: list[dict[str, Any]] = []
        github_kept = 0
        dropped_index = 0
        dropped_trust = 0
        dropped_github_cap = 0
        dropped_github_disabled = 0

        def _trust(ex: dict[str, Any]) -> float:
            raw = ex.get("trust_score")
            try:
                return float(raw) if raw is not None else 0.0
            except (TypeError, ValueError):
                return 0.0

        # Rank GitHub candidates first so the cap keeps the best ones.
        non_github = [ex for ex in exploits if ex.get("source") != github_key]
        github = sorted(
            (ex for ex in exploits if ex.get("source") == github_key),
            key=lambda ex: (_trust(ex), ex.get("stars") or 0),
            reverse=True,
        )

        for ex in non_github:
            if min_trust_score > 0 and _trust(ex) < min_trust_score:
                dropped_trust += 1
                continue
            kept.append(ex)

        if not include_github:
            dropped_github_disabled = len(github)
        else:
            for ex in github:
                labels = ex.get("labels") or []
                if not include_index_repos and "index" in labels:
                    dropped_index += 1
                    continue
                if min_trust_score > 0 and _trust(ex) < min_trust_score:
                    dropped_trust += 1
                    continue
                if github_kept >= max(0, max_github):
                    dropped_github_cap += 1
                    continue
                kept.append(ex)
                github_kept += 1

        order_rank = {name: i for i, name in enumerate(_REPORT_SOURCE_ORDER)}

        def _source_rank(ex: dict[str, Any]) -> tuple[int, float, int]:
            src = str(ex.get("source") or "")
            if src == github_key:
                bucket = len(_REPORT_SOURCE_ORDER) + 1
            else:
                bucket = order_rank.get(src, len(_REPORT_SOURCE_ORDER))
            return (bucket, -_trust(ex), -(ex.get("stars") or 0))

        kept.sort(key=_source_rank)
        trim = {
            "total_before": total_before,
            "total_after": len(kept),
            "github_returned": github_kept,
            "max_github": max_github,
            "include_github": include_github,
            "include_index_repos": include_index_repos,
            "min_trust_score": min_trust_score,
            "dropped_index": dropped_index,
            "dropped_trust": dropped_trust,
            "dropped_github_cap": dropped_github_cap,
            "dropped_github_disabled": dropped_github_disabled,
        }
        return kept, trim

    def generate_json_report(
        self,
        cve_ids: list[str],
        *,
        include_github: bool = True,
        max_github: int = _DEFAULT_MAX_GITHUB_REPORT,
        min_trust_score: float = 0.0,
        include_index_repos: bool = False,
    ) -> dict[str, Any]:
        """Generate JSON report for CVE IDs."""
        if len(cve_ids) > MAX_CVE_BULK:
            return {
                "error": f"Too many CVEs requested: {len(cve_ids)} (max {MAX_CVE_BULK})",
                "category": "invalid_input",
            }
        entries: list[dict[str, Any]] = []
        errors: list[dict[str, str]] = []
        for cve_id in cve_ids:
            entry, err = self._collect_report_entry(
                cve_id,
                include_github=include_github,
                max_github=max_github,
                min_trust_score=min_trust_score,
                include_index_repos=include_index_repos,
            )
            if err is not None:
                errors.append(err)
                continue
            if entry is not None:
                entries.append(entry)

        return {
            "generated_at": datetime.now(timezone.utc).replace(tzinfo=None).isoformat() + "Z",
            "total_requested": len(cve_ids),
            "total_entries": len(entries),
            "total_errors": len(errors),
            "entries": entries,
            "errors": errors,
        }

    def generate_html_report(
        self,
        cve_ids: list[str],
        *,
        include_github: bool = True,
        max_github: int = _DEFAULT_MAX_GITHUB_REPORT,
        min_trust_score: float = 0.0,
        include_index_repos: bool = False,
    ) -> dict[str, Any]:
        """Generate HTML report for CVE IDs."""
        if len(cve_ids) > MAX_CVE_BULK:
            return {
                "error": f"Too many CVEs requested: {len(cve_ids)} (max {MAX_CVE_BULK})",
                "category": "invalid_input",
            }
        now = datetime.now(timezone.utc)

        entries: list[dict[str, Any]] = []
        errors: list[dict[str, str]] = []
        for cve_id in cve_ids:
            entry, err = self._collect_report_entry(
                cve_id,
                include_github=include_github,
                max_github=max_github,
                min_trust_score=min_trust_score,
                include_index_repos=include_index_repos,
            )
            if err is not None:
                errors.append(err)
                continue
            if entry is not None:
                entries.append(entry)

        html_output = _build_html_report(entries, errors, cve_ids, now)
        return {
            "format": "html",
            "content": html_output,
            "cve_count": len(cve_ids),
            "status": "ok",
        }

    # -- Product Discovery --

    def discover_product_cves(
        self,
        product: str,
        version: str = "",
        vendor: str = "",
        limit: int = 50,
    ) -> dict[str, Any]:
        """Discover CVEs affecting a product by name and version.

        Args:
            product: Product name (e.g., 'Apache Struts', 'Log4j').
            version: Version string (e.g., '2.x', '2.14.1').
            vendor: Optional vendor name (e.g., 'Apache').
            limit: Maximum number of CVEs to analyze.

        Returns:
            Normalized dict with confirmed_affected, possibly_affected,
            and not_enough_data CVE lists.
        """
        try:
            result = self._product.discover_by_product(
                product=product,
                version=version or None,
                vendor=vendor or None,
                limit=limit,
            )
            return self._normalize_discovery_result(result)
        except Exception as e:
            if is_programming_error(e):
                raise
            logger.warning(f"Product discovery failed: {e}")
            category, retryable = categorize_exception(e)
            return {
                "error": f"Product discovery failed ({type(e).__name__})",
                "product": product,
                "category": category,
                "error_type": type(e).__name__,
                "retryable": retryable,
            }

    # -- Package Discovery --

    def discover_package_cves(
        self,
        ecosystem: str,
        name: str,
        version: str = "",
        limit: int = 50,
    ) -> dict[str, Any]:
        """Find vulnerabilities affecting a package coordinate via OSV.

        Args:
            ecosystem: Package ecosystem (``PyPI``, ``npm``, ``Maven``, ...).
            name: Package name as the ecosystem spells it.
            version: Installed version, or "" for every known advisory.
            limit: Maximum advisories to return.

        Returns:
            Normalized dict with the query echo and a ranked vulnerability list.
        """
        try:
            result = self._package.discover_package(
                ecosystem=ecosystem,
                package=name,
                version=version or None,
                limit=limit,
            )
            return self._normalize_package_result(result)
        except Exception as e:
            if is_programming_error(e):
                raise
            logger.warning(f"Package discovery failed: {e}")
            category, retryable = categorize_exception(e)
            return {
                "error": f"Package discovery failed ({type(e).__name__}): {e}",
                "ecosystem": ecosystem,
                "package": name,
                "category": category,
                "error_type": type(e).__name__,
                "retryable": retryable,
            }

    # -- Normalizers --

    @staticmethod
    def _normalize_package_vuln(vuln: Any) -> dict[str, Any]:
        """Flatten a PackageVulnerability for the wire.

        ``epss_score`` is on the 0.0-1.0 scale to match every other MCP tool;
        the model stores 0-100.
        """
        epss = getattr(vuln, "epss", None)
        cve_ids = list(vuln.cve_ids)
        return {
            "id": vuln.id,
            "canonical_cve": cve_ids[0] if cve_ids else None,
            "cve_ids": cve_ids,
            "aliases": list(vuln.aliases),
            "summary": vuln.summary,
            "severity": ServiceAdapter._enum_val(vuln.severity, "UNKNOWN"),
            "cvss_score": vuln.cvss_score,
            "cvss_vector": vuln.cvss_vector,
            "epss_score": round(epss / 100.0, _EPSS_DP) if epss is not None else None,
            "kev_status": (
                vuln.kev_status if isinstance(vuln.kev_status, bool) else None
            ),
            "fixed_versions": list(vuln.fixed_versions),
            "introduced_versions": list(vuln.introduced_versions),
            "has_fix": bool(vuln.fixed_versions),
            "withdrawn": vuln.withdrawn,
            "published": vuln.published,
            "url": vuln.url,
        }

    @staticmethod
    def _normalize_package_result(result: Any) -> dict[str, Any]:
        """Flatten a PackageDiscoveryResult for the wire."""
        return {
            "ecosystem": result.ecosystem,
            "package": result.package,
            "version": result.version,
            "total_found": result.total_found,
            "returned": result.returned,
            "truncated": result.truncated,
            "fixable_count": result.fixable_count,
            "unfixed_count": result.unfixed_count,
            "search_sources": list(result.search_sources),
            "vulnerabilities": [
                ServiceAdapter._normalize_package_vuln(v) for v in result.vulnerabilities
            ],
        }

    @staticmethod
    def _enum_val(value: Any, default: str = "") -> str:
        """Safely extract string value from an enum or plain string."""
        if value is None:
            return default
        if isinstance(value, Enum):
            return cast("str", value.value)
        return str(value)

    @staticmethod
    def _normalize_source_health(value: Any, *, known: bool) -> dict[str, Any]:
        """Normalize optional enrichment health without inventing a verdict."""
        if isinstance(value, dict):
            return dict(value)
        model_dump = getattr(value, "model_dump", None)
        if callable(model_dump):
            return cast("dict[str, Any]", model_dump(mode="json"))
        if known:
            return {"status": "ok", "category": "ok", "retryable": False}
        return {"status": "unknown", "category": "unknown", "retryable": False}

    @staticmethod
    def _normalize_epss_source(cve_info: dict[str, Any]) -> dict[str, Any]:
        """Expose FIRST EPSS health in a report entry's sources list."""
        score = cve_info.get("epss_score")
        if isinstance(score, (int, float)) and not isinstance(score, bool):
            return SourceStatus(name="epss", status=FetchStatus.OK, count=1).to_dict()

        health = cve_info.get("epss_source")
        category = (
            str(health.get("category") or "unknown")
            if isinstance(health, dict)
            else "unknown"
        )
        retryable = bool(health.get("retryable")) if isinstance(health, dict) else False
        if isinstance(health, dict) and health.get("status") == "ok":
            return SourceStatus(name="epss", status=FetchStatus.EMPTY).to_dict()
        return SourceStatus(
            name="epss",
            status=(
                FetchStatus.RATE_LIMITED
                if category == "rate_limited"
                else FetchStatus.ERROR
            ),
            category=category,
            retryable=retryable,
        ).to_dict()

    @staticmethod
    def _normalize_kev_source(cve_info: dict[str, Any]) -> dict[str, Any]:
        """Expose KEV health in a report entry's shared ``sources`` list."""
        kev_status = cve_info.get("kev_status")
        if isinstance(kev_status, bool):
            return SourceStatus(
                name="cisa_kev",
                status=FetchStatus.OK if kev_status else FetchStatus.EMPTY,
                count=int(kev_status),
            ).to_dict()

        health = cve_info.get("kev_source")
        category = (
            str(health.get("category") or "unknown")
            if isinstance(health, dict)
            else "unknown"
        )
        retryable = bool(health.get("retryable")) if isinstance(health, dict) else False
        return SourceStatus(
            name="cisa_kev",
            status=(
                FetchStatus.RATE_LIMITED
                if category == "rate_limited"
                else FetchStatus.ERROR
            ),
            category=category,
            retryable=retryable,
        ).to_dict()

    @staticmethod
    def _normalize_cve_info(info: Any) -> dict[str, Any]:
        """Normalize CVEInfo to a plain dict with consistent field names."""
        if isinstance(info, dict):
            return info
        cvss = info.cvss if hasattr(info, "cvss") else None
        if cvss is not None and hasattr(cvss, "base_score"):
            cvss_data = {
                "version": ServiceAdapter._enum_val(cvss.version, "unknown") if hasattr(cvss, "version") else "unknown",
                "score": cvss.base_score,
                "severity": ServiceAdapter._enum_val(cvss.severity, "UNKNOWN") if hasattr(cvss, "severity") else "UNKNOWN",
                "vector_string": cvss.vector_string,
            }
        else:
            cvss_data = {"version": "unknown", "score": None, "severity": "UNKNOWN", "vector_string": None}

        cve_id = getattr(info, "id", "UNKNOWN")
        # CVEInfo.epss is on a 0-100 scale; normalize to a 0-1 probability.
        epss_raw = getattr(info, "epss", None)
        epss = round(epss_raw / 100.0, _EPSS_DP) if epss_raw is not None else None
        epss_source = ServiceAdapter._normalize_source_health(
            getattr(info, "epss_source", None),
            known=epss is not None,
        )

        kev_raw = getattr(info, "kev_status", None)
        kev = kev_raw if isinstance(kev_raw, bool) else None
        kev_source = ServiceAdapter._normalize_source_health(
            getattr(info, "kev_source", None),
            known=kev is not None,
        )

        refs = getattr(info, "references", {})
        if isinstance(refs, dict):
            ref_list = []
            for v in refs.values():
                if isinstance(v, str):
                    ref_list.extend(v.split("\n"))
                else:
                    ref_list.append(str(v))
        else:
            ref_list = list(refs) if refs else []

        # Every (vendor, product) pair the CVE is filed under. ``vendor``/
        # ``product`` above are only the first of these, so a product-scoped
        # question ("does this affect nginx?") needs the full list: a CVE
        # typically names the vulnerable component plus every distro that
        # shipped it. The verbose ``cpe_matches`` stay Python-API-only.
        affected_products = [
            {"vendor": ap.vendor, "product": ap.product}
            for ap in getattr(info, "affected_products", [])
            if getattr(ap, "vendor", None) or getattr(ap, "product", None)
        ]

        payload = {
            "id": cve_id,
            "description": getattr(info, "description", None),
            "cvss": cvss_data,
            "epss_score": epss,
            "epss_source": epss_source,
            "kev_status": kev,
            "kev_source": kev_source,
            "cwes": list(getattr(info, "cwes", [])),
            "references": ref_list,
            "vendor": getattr(info, "vendor", None),
            "product": getattr(info, "product", None),
            "affected_products": affected_products,
            "publication_date": getattr(info, "publication_date", None),
            "state": ServiceAdapter._enum_val(getattr(info, "state", "UNKNOWN"), "UNKNOWN"),
        }
        payload["triage"] = build_cve_triage(
            severity=cvss_data.get("severity"),
            epss_score=epss,
            kev_status=kev,
        )
        return payload

    @staticmethod
    def _normalize_exploit(e: Any) -> dict[str, Any]:
        """Normalize Exploit to dict."""
        if e is None:
            return {}
        if isinstance(e, dict):
            return e
        return {
            "source": ServiceAdapter._enum_val(getattr(e, "source", "unknown"), "unknown"),
            "url": getattr(e, "url", ""),
            "title": getattr(e, "title", "Untitled"),
            "language": getattr(e, "language", None),
            "stars": getattr(e, "stars", None),
            "forks": getattr(e, "forks", None),
            "rank": ServiceAdapter._enum_val(getattr(e, "rank", None)) if getattr(e, "rank", None) is not None else None,
            # Populated by Exploit.from_metasploit/from_exploitdb/from_nuclei
            # (msfconsole / searchsploit / nuclei invocations); None for GitHub
            # PoCs, which have no canonical run command.
            "command": getattr(e, "command", None),
            "labels": list(getattr(e, "labels", None) or []),
            "last_commit": getattr(e, "last_commit", None),
            "trust_score": getattr(e, "trust_score", None),
            "module_path": getattr(e, "module_path", None),
            "module_type": getattr(e, "module_type", None),
            "platform": getattr(e, "platform", None),
        }

    @staticmethod
    def _normalize_bb_report(r: Any) -> dict[str, Any]:
        """Normalize BugBountyReport to dict."""
        if isinstance(r, dict):
            return r
        return {
            "source": ServiceAdapter._enum_val(getattr(r, "source", "unknown"), "unknown"),
            "url": getattr(r, "url", ""),
            "has_poc": getattr(r, "has_poc", None),
            "title": getattr(r, "title", "Untitled"),
        }

    @staticmethod
    def _normalize_lab(lab: Any) -> dict[str, Any]:
        """Normalize LabEnvironment to dict."""
        if isinstance(lab, dict):
            return lab
        payload: dict[str, Any] = {
            "platform": ServiceAdapter._enum_val(getattr(lab, "platform", "unknown"), "unknown"),
            "name": getattr(lab, "name", "Unknown"),
            "url": getattr(lab, "url", ""),
        }
        setup = getattr(lab, "setup_instructions", None)
        if setup:
            payload["setup_instructions"] = setup
        return payload

    @staticmethod
    def _normalize_cpe(c: Any) -> dict[str, Any]:
        """Normalize CPEInfo to dict."""
        if isinstance(c, dict):
            return c
        return {
            "cpe": getattr(c, "cpe_string", getattr(c, "cpe", "")),
            "vendor": getattr(c, "vendor", None),
            "product": getattr(c, "product", None),
            "version": getattr(c, "version", None),
        }

    @staticmethod
    def _normalize_recent_result(r: Any) -> dict[str, Any]:
        """Convert a RecentExploitResult to a JSON-serializable dict.

        ``cve_info`` goes through :meth:`_normalize_cve_info` so agents see the
        same shape as ``lookup_cve`` / ``generate_json_report`` (``cvss.score``,
        ``epss_score`` 0.0–1.0, ``references`` as a list) — not the raw model
        dump (``cvss.base_score``, ``epss`` 0–100).
        """
        if isinstance(r, dict):
            cve_raw = r.get("cve_info")
            poc_sources = r.get("poc_sources") or []
            has_poc_raw = r.get("has_poc")
            return {
                "cve_info": (
                    ServiceAdapter._normalize_cve_info(cve_raw)
                    if cve_raw is not None
                    else {}
                ),
                "has_poc": has_poc_raw if isinstance(has_poc_raw, bool) else None,
                "poc_sources": [
                    ServiceAdapter._enum_val(s, str(s)) for s in poc_sources
                ],
                "discovered_at": r.get("discovered_at"),
            }

        cve_raw = getattr(r, "cve_info", None)
        poc_sources = getattr(r, "poc_sources", None) or []
        has_poc_raw = getattr(r, "has_poc", None)
        discovered = getattr(r, "discovered_at", None)
        isoformat = getattr(discovered, "isoformat", None)
        if callable(isoformat):
            discovered = isoformat()

        return {
            "cve_info": (
                ServiceAdapter._normalize_cve_info(cve_raw)
                if cve_raw is not None
                else {}
            ),
            "has_poc": has_poc_raw if isinstance(has_poc_raw, bool) else None,
            "poc_sources": [
                ServiceAdapter._enum_val(s, str(s)) for s in poc_sources
            ],
            "discovered_at": discovered,
        }

    @staticmethod
    def _normalize_discovery_result(r: Any) -> dict[str, Any]:
        """Normalize ProductDiscoveryResult to dict."""
        if isinstance(r, dict):
            return r

        vc = getattr(r, "version_constraint", None)
        vc_dict = None
        if vc is not None:
            if hasattr(vc, "model_dump"):
                vc_dict = vc.model_dump(mode="json")
            else:
                vc_dict = {
                    "major": getattr(vc, "major", None),
                    "minor": getattr(vc, "minor", None),
                    "patch": getattr(vc, "patch", None),
                    "range_op": getattr(vc, "range_op", None),
                    "raw": getattr(vc, "raw", ""),
                    "is_wildcard": getattr(vc, "is_wildcard", False),
                }

        confirmed = [
            ServiceAdapter._normalize_cve_info(c)
            for c in getattr(r, "confirmed_affected", [])
        ]
        possibly = [
            ServiceAdapter._normalize_cve_info(c)
            for c in getattr(r, "possibly_affected", [])
        ]
        unknown = [
            ServiceAdapter._normalize_cve_info(c)
            for c in getattr(r, "not_enough_data", [])
        ]

        return {
            "query": getattr(r, "query", ""),
            "normalized_vendor": getattr(r, "normalized_vendor", None),
            "normalized_product": getattr(r, "normalized_product", None),
            "version_constraint": vc_dict,
            "total_found": getattr(r, "total_found", 0),
            # ``nvd_cpe_match`` = resolved to canonical CPEs (authoritative);
            # ``nvd_keyword_search`` = unresolvable product, noisy full-text
            # fallback. Agents should weigh the latter's results accordingly.
            "search_sources": list(getattr(r, "search_sources", [])),
            "matched_cpes": list(getattr(r, "matched_cpes", [])),
            "confirmed_affected": confirmed,
            "possibly_affected": possibly,
            "not_enough_data": unknown,
            "why_empty": getattr(r, "why_empty", None),
            "summary": {
                "confirmed_count": len(confirmed),
                "possibly_count": len(possibly),
                "unknown_count": len(unknown),
            },
        }
