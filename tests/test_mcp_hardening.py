"""Hardening regression tests for the MCP server (``pocmap.mcp_server``).

Covers three security/correctness invariants added to the MCP layer:

1. The generated HTML report escapes every externally-sourced value and routes
   every ``href`` through an http(s)-only scheme guard, so a malicious CVE
   description, exploit title, or URL cannot inject markup or a ``javascript:``
   click-to-execute link (XSS).
2. A genuine "CVE not found" is reported with ``category == "not_found"`` rather
   than being mislabeled ``"unknown"``.
3. ``_format_error_json`` derives its ``(category, retryable)`` pair from
   :func:`pocmap.utils.http.categorize_exception`, so rate-limit / offline
   failures are classified with the shared taxonomy.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from threading import Barrier
from types import SimpleNamespace
from typing import Any

import pocmap.mcp_server as mcp_server
from pocmap.mcp.errors import _format_cve_text
from pocmap.mcp.resources import get_exploits_resource
from pocmap.models import Exploit, ExploitSource
from pocmap.services.exploit_service import ExploitFindResult
from pocmap.utils.http import (
    FetchStatus,
    NotFoundError,
    OfflineError,
    RateLimitError,
    SourceStatus,
    categorize_exception,
)


def _entry() -> dict[str, Any]:
    """An entry dict matching the shape produced inside ``generate_html_report``."""
    return {
        "cve_info": {
            "id": "CVE-2021-44228",
            "description": "<script>alert(1)</script>",
            "cvss": {"version": "3.1", "score": 10.0, "severity": "CRITICAL"},
            "epss_score": 0.97,
            "kev_status": True,
        },
        "exploits": [
            {
                "source": "github",
                "title": "<img src=x onerror=alert(1)>",
                "language": "Python",
                "stars": 100,
                "url": "javascript:alert(1)",
            },
            {
                "source": "github",
                "title": "safe repo",
                "language": "Go",
                "stars": 5,
                "url": "https://example.com/safe",
            },
        ],
        "labs": [
            {"platform": "vulhub", "name": "lab", "url": "javascript:alert(1)"},
        ],
        "bb_reports": [
            {"source": "hackerone", "has_poc": True, "title": "report", "url": "javascript:alert(1)"},
        ],
    }


def test_build_html_report_escapes_and_neutralizes_urls() -> None:
    html_out = mcp_server._build_html_report(
        [_entry()], [], ["CVE-2021-44228"], datetime.now(timezone.utc)
    )

    # Raw dangerous markup must not survive verbatim.
    assert "<script>alert(1)</script>" not in html_out
    assert "<img src=x onerror=alert(1)>" not in html_out
    assert "<img" not in html_out

    # javascript: never reaches an href (it is replaced by "#").
    assert 'href="javascript:' not in html_out

    # It was escaped, not silently dropped.
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_out

    # A legitimate https URL survives intact.
    assert 'href="https://example.com/safe"' in html_out


def test_unknown_kev_is_not_rendered_as_not_in_kev() -> None:
    entry = _entry()
    entry["cve_info"]["kev_status"] = None

    html_out = mcp_server._build_html_report(
        [entry], [], ["CVE-2021-44228"], datetime.now(timezone.utc)
    )
    text_out = _format_cve_text(entry["cve_info"])

    assert "KEV: unknown" in text_out
    assert "KEV: not_in_kev" not in text_out
    assert "Unknown" in html_out
    assert "Not in KEV" not in html_out


def test_exploit_resource_does_not_claim_empty_when_a_source_failed(
    monkeypatch: Any,
) -> None:
    monkeypatch.setattr(
        mcp_server._svc,
        "find_exploits_with_sources",
        lambda _cve: {
            "exploits": [],
            "sources": [
                {
                    "source": "github",
                    "status": "rate_limited",
                    "count": 0,
                    "retryable": True,
                }
            ],
        },
    )

    result = get_exploits_resource("CVE-2021-44228")

    assert "lookup incomplete" in result
    assert "No exploits found" not in result


def test_build_html_report_escapes_error_rows() -> None:
    errors = [{"cve_id": "<b>x</b>", "error": "<script>boom</script>"}]
    html_out = mcp_server._build_html_report([], errors, ["CVE-0000-0000"], datetime.now(timezone.utc))
    assert "<script>boom</script>" not in html_out
    assert "<b>x</b>" not in html_out
    assert "&lt;script&gt;boom&lt;/script&gt;" in html_out


def test_safe_url_blocks_non_http_schemes() -> None:
    assert mcp_server._safe_url("https://example.com") == "https://example.com"
    assert mcp_server._safe_url("http://example.com") == "http://example.com"
    assert mcp_server._safe_url("javascript:alert(1)") == "#"
    assert mcp_server._safe_url("data:text/html,<script>") == "#"
    assert mcp_server._safe_url("file:///etc/passwd") == "#"


def test_safe_url_malformed_ipv6_does_not_crash() -> None:
    # An unbalanced IPv6 bracket makes urlparse raise ValueError; the guard
    # must degrade to "#" instead of crashing the whole HTML report build.
    assert mcp_server._safe_url("http://[oops") == "#"


def test_lookup_cve_not_found_category(monkeypatch: Any) -> None:
    def _raise_not_found(cve_id: str) -> Any:
        raise NotFoundError(f"no such CVE: {cve_id}")

    monkeypatch.setattr(mcp_server._svc._cve, "get_cve_info", _raise_not_found)

    result = mcp_server.lookup_cve("CVE-2021-44228")
    assert result["category"] == "not_found"
    assert result["cve_id"] == "CVE-2021-44228"
    # Full MCP error envelope: error_type present, retryable False, context set.
    assert result["error_type"] == "NotFoundError"
    assert result["retryable"] is False
    assert result["context"] == "lookup_cve(CVE-2021-44228)"


def test_lookup_cve_rate_limited_envelope(monkeypatch: Any) -> None:
    def _raise_rate_limit(cve_id: str) -> Any:
        raise RateLimitError("throttled")

    monkeypatch.setattr(mcp_server._svc._cve, "get_cve_info", _raise_rate_limit)

    result = mcp_server.lookup_cve("CVE-2021-44228")
    # Full envelope routed through categorize_exception's shared taxonomy.
    assert result["category"] == "rate_limited"
    assert result["retryable"] is True
    assert result["error_type"] == "RateLimitError"
    assert result["context"] == "lookup_cve(CVE-2021-44228)"


def test_lookup_cve_non_notfound_category(monkeypatch: Any) -> None:
    def _raise_value(cve_id: str) -> Any:
        raise ValueError("bad input")

    monkeypatch.setattr(mcp_server._svc._cve, "get_cve_info", _raise_value)

    result = mcp_server.lookup_cve("CVE-2021-44228")
    assert result["category"] == "invalid_input"


def test_format_error_json_uses_shared_taxonomy() -> None:
    rate = mcp_server._format_error_json(RateLimitError("x"), "ctx")
    assert rate["category"] == "rate_limited"
    assert rate["retryable"] is True
    assert (rate["category"], rate["retryable"]) == categorize_exception(RateLimitError("x"))

    offline = mcp_server._format_error_json(OfflineError("x"), "ctx")
    assert offline["category"] == "offline"
    assert offline["retryable"] is False
    assert (offline["category"], offline["retryable"]) == categorize_exception(OfflineError("x"))


# ---------------------------------------------------------------------------
# Upstream-failure vs genuine-empty for cve_to_cpe / cpe_to_cve / KEV / EPSS.
# A throttled/offline NVD must surface the error envelope, never masquerade as
# "no CPEs" / "no CVEs" / "not in KEV" / "no EPSS" (a security false negative).
# ---------------------------------------------------------------------------


def test_cve_to_cpe_rate_limited_envelope(monkeypatch: Any) -> None:
    def _raise(cve_id: str) -> Any:
        raise RateLimitError("throttled")

    monkeypatch.setattr(mcp_server._svc._cve, "get_cpes", _raise)

    result = mcp_server.cve_to_cpe("CVE-2021-44228")
    assert result["category"] == "rate_limited"
    assert result["retryable"] is True
    assert result["error_type"] == "RateLimitError"
    assert "total_count" not in result


def test_cve_to_cpe_offline_envelope(monkeypatch: Any) -> None:
    def _raise(cve_id: str) -> Any:
        raise OfflineError("offline")

    monkeypatch.setattr(mcp_server._svc._cve, "get_cpes", _raise)

    result = mcp_server.cve_to_cpe("CVE-2021-44228")
    assert result["category"] == "offline"
    assert result["retryable"] is False


def test_cve_to_cpe_genuine_empty(monkeypatch: Any) -> None:
    monkeypatch.setattr(mcp_server._svc._cve, "get_cpes", lambda cve_id: [])

    result = mcp_server.cve_to_cpe("CVE-2021-44228")
    assert result["total_count"] == 0
    assert "error" not in result
    assert "category" not in result


def test_cpe_to_cve_rate_limited_envelope(monkeypatch: Any) -> None:
    def _raise(cpe: str) -> Any:
        raise RateLimitError("throttled")

    monkeypatch.setattr(mcp_server._svc._cve, "cpe_to_cves", _raise)

    result = mcp_server.cpe_to_cve("cpe:2.3:a:apache:log4j:2.0")
    assert result["category"] == "rate_limited"
    assert result["retryable"] is True
    assert result["error_type"] == "RateLimitError"
    assert "total_count" not in result


def test_cpe_to_cve_genuine_empty(monkeypatch: Any) -> None:
    monkeypatch.setattr(mcp_server._svc._cve, "cpe_to_cves", lambda cpe: [])

    result = mcp_server.cpe_to_cve("cpe:2.3:a:apache:log4j:2.0")
    assert result["total_count"] == 0
    assert "error" not in result


def test_check_kev_status_rate_limited_envelope(monkeypatch: Any) -> None:
    def _raise(cve_id: str) -> Any:
        raise RateLimitError("throttled")

    monkeypatch.setattr(mcp_server._svc._cve, "check_kev", _raise)

    result = mcp_server.check_kev_status("CVE-2021-44228")
    assert result["category"] == "rate_limited"
    assert result["retryable"] is True
    # A throttle must NOT be reported as "not in KEV".
    assert "kev_status" not in result


def test_check_kev_status_offline_envelope(monkeypatch: Any) -> None:
    def _raise(cve_id: str) -> Any:
        raise OfflineError("offline")

    monkeypatch.setattr(mcp_server._svc._cve, "check_kev", _raise)

    result = mcp_server.check_kev_status("CVE-2021-44228")
    assert result["category"] == "offline"
    assert "kev_status" not in result


def _unknown_kev_info() -> SimpleNamespace:
    return SimpleNamespace(
        id="CVE-2021-44228",
        description="Log4Shell",
        cvss=None,
        epss=None,
        kev_status=None,
        kev_source={
            "status": "error",
            "category": "rate_limited",
            "retryable": True,
        },
        cwes=[],
        references={},
        affected_products=[],
        vendor="Apache",
        product="Log4j2",
        publication_date="2021-12-10T00:00:00Z",
        state="PUBLISHED",
    )


def test_lookup_cve_preserves_unknown_kev_state(monkeypatch: Any) -> None:
    """Partial CVE data must not normalize ``None`` into a negative KEV verdict."""
    monkeypatch.setattr(mcp_server._svc._cve, "get_cve_info", lambda _cve: _unknown_kev_info())

    result = mcp_server.lookup_cve("CVE-2021-44228")

    assert result["kev_status"] is None
    assert result["kev_source"] == {
        "status": "error",
        "category": "rate_limited",
        "retryable": True,
    }
    assert all("KEV" not in reason for reason in result["triage"]["reasons"])


def test_check_kev_status_returns_unknown_without_negative_guidance(monkeypatch: Any) -> None:
    info = _unknown_kev_info()
    monkeypatch.setattr(
        mcp_server._svc._cve,
        "check_kev",
        lambda _cve: (None, info.kev_source),
    )

    result = mcp_server.check_kev_status("CVE-2021-44228")

    assert result["kev_status"] is None
    assert result["in_kev_catalog"] is None
    assert result["available"] is False
    assert result["source"]["category"] == "rate_limited"
    assert "unavailable" in result["recommendation"].lower()
    assert "not in kev" not in result["recommendation"].lower()


def test_adapter_check_kev_uses_the_dedicated_cisa_lookup() -> None:
    def unexpected_cve_lookup(_cve_id: str) -> SimpleNamespace:
        raise AssertionError("dedicated KEV lookup must not fetch a CVE record")

    adapter = mcp_server.ServiceAdapter.__new__(mcp_server.ServiceAdapter)
    adapter._cve = SimpleNamespace(  # type: ignore[attr-defined]
        get_cve_info=unexpected_cve_lookup,
        check_kev=lambda _cve_id: (
            False,
            {"status": "ok", "category": "ok", "retryable": False},
        ),
    )

    assert adapter.check_kev("CVE-2021-44228") == {
        "kev_status": False,
        "source": {"status": "ok", "category": "ok", "retryable": False},
    }


def test_recent_normalizer_preserves_unknown_poc() -> None:
    normalized = mcp_server.ServiceAdapter._normalize_recent_result({
        "cve_info": {"id": "CVE-2024-0001"},
        "has_poc": None,
        "poc_sources": [],
    })

    assert normalized["has_poc"] is None


def test_get_epss_score_offline_envelope(monkeypatch: Any) -> None:
    def _raise(cve_id: str) -> Any:
        raise OfflineError("offline")

    monkeypatch.setattr(mcp_server._svc._cve, "get_epss", _raise)

    result = mcp_server.get_epss_score("CVE-2021-44228")
    assert result["category"] == "offline"
    assert result["retryable"] is False
    # A cache miss must NOT be reported as "no EPSS data".
    assert "available" not in result


def test_bug_bounty_rate_limit_is_not_an_empty_success(monkeypatch: Any) -> None:
    def _raise(_cve_id: str) -> Any:
        raise RateLimitError("throttled", status_code=429)

    monkeypatch.setattr(mcp_server._svc._bb, "find_reports_with_status", _raise)

    result = mcp_server.find_bug_bounty_reports("CVE-2021-44228")

    assert result["category"] == "rate_limited"
    assert "total_count" not in result


def test_lab_rate_limit_is_not_an_empty_success(monkeypatch: Any) -> None:
    def _raise(_cve_id: str) -> Any:
        raise RateLimitError("throttled", status_code=429)

    monkeypatch.setattr(mcp_server._svc._lab, "find_labs_with_status", _raise)

    result = mcp_server.find_practice_labs("CVE-2021-44228")

    assert result["category"] == "rate_limited"
    assert "total_count" not in result


def test_vulhub_rate_limit_is_not_a_not_found_result(monkeypatch: Any) -> None:
    def _raise(_cve_id: str) -> Any:
        raise RateLimitError("throttled", status_code=429)

    monkeypatch.setattr(mcp_server._svc._lab, "find_labs_with_status", _raise)

    result = mcp_server.find_vulhub_docker("CVE-2021-44228")

    assert result["category"] == "rate_limited"
    assert "found" not in result


def test_recent_filter_stats_are_bound_to_their_request() -> None:
    """Overlapping MCP calls must not read a singleton service's last-call state."""

    class _ConcurrentRecent:
        def __init__(self) -> None:
            self.last_filter_stats: dict[str, str] = {}
            self._barrier = Barrier(2)

        def find_recent_cves(self, *, since: str, **_kwargs: object) -> list[object]:
            self.last_filter_stats = {"request": since}
            self._barrier.wait(timeout=5)
            return []

        def find_recent_cves_with_stats(
            self, *, since: str, **_kwargs: object
        ) -> SimpleNamespace:
            return SimpleNamespace(results=[], filter_stats={"request": since})

    adapter = mcp_server.ServiceAdapter.__new__(mcp_server.ServiceAdapter)
    adapter._recent = _ConcurrentRecent()

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = {
            window: pool.submit(adapter.find_recent_exploits, since=window)
            for window in ("1h", "24h")
        }
        outputs = {window: future.result(timeout=5) for window, future in futures.items()}

    assert outputs["1h"]["filter_stats"] == {"request": "1h"}
    assert outputs["24h"]["filter_stats"] == {"request": "24h"}


def test_recent_operational_failure_uses_the_standard_error_envelope(
    monkeypatch: Any,
) -> None:
    """An unavailable feed must not look like a successful empty recent query."""

    def _raise(**_kwargs: object) -> None:
        raise RateLimitError("NVD throttled", status_code=429)

    monkeypatch.setattr(
        mcp_server._svc._recent,
        "find_recent_cves_with_stats",
        _raise,
    )

    result = mcp_server.find_recent_exploits(since="24h")

    assert result["category"] == "rate_limited"
    assert result["retryable"] is True
    assert result["error_type"] == "RateLimitError"
    assert "success" not in result
    assert "total" not in result


# ---------------------------------------------------------------------------
# db-exploit lookups filter by source BEFORE applying the limit
# ---------------------------------------------------------------------------

def test_db_exploit_tools_are_not_shadowed_by_earlier_sources(
    monkeypatch: Any,
) -> None:
    """``find_db_exploits`` returns [metasploit, exploitdb, nuclei] in order.

    The default ``limit=1`` used to slice that combined list *before* filtering
    by source, so any CVE with a Metasploit module reported "no ExploitDB entry"
    and "no Nuclei template".
    """
    fake = [
        Exploit(source=ExploitSource.METASPLOIT, url="https://msf", title="msf module"),
        Exploit(source=ExploitSource.EXPLOITDB, url="https://edb", title="edb entry"),
        Exploit(source=ExploitSource.NUCLEI, url="https://nuc", title="nuclei tpl"),
    ]
    adapter = mcp_server.ServiceAdapter()
    monkeypatch.setattr(
        adapter._exploit,
        "find_db_exploits_with_status",
        lambda cve_id: ExploitFindResult(
            exploits=fake,
            sources=[
                SourceStatus("metasploit", FetchStatus.OK, 1),
                SourceStatus("exploitdb", FetchStatus.OK, 1),
                SourceStatus("nuclei", FetchStatus.OK, 1),
            ],
        ),
    )

    cve = "CVE-2021-44228"
    assert (adapter.find_metasploit_module(cve) or {}).get("title") == "msf module"
    assert (adapter.find_exploitdb_entry(cve) or {}).get("title") == "edb entry"
    assert (adapter.find_nuclei_template(cve) or {}).get("title") == "nuclei tpl"


def test_db_exploit_tools_return_none_when_their_source_is_absent(
    monkeypatch: Any,
) -> None:
    fake = [Exploit(source=ExploitSource.METASPLOIT, url="https://msf", title="msf")]
    adapter = mcp_server.ServiceAdapter()
    monkeypatch.setattr(
        adapter._exploit,
        "find_db_exploits_with_status",
        lambda cve_id: ExploitFindResult(
            exploits=fake,
            sources=[
                SourceStatus("metasploit", FetchStatus.OK, 1),
                SourceStatus("exploitdb", FetchStatus.EMPTY),
                SourceStatus("nuclei", FetchStatus.EMPTY),
            ],
        ),
    )

    assert adapter.find_exploitdb_entry("CVE-2021-44228") is None
    assert adapter.find_nuclei_template("CVE-2021-44228") is None
