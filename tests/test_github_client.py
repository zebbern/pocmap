"""Native offline regression tests for GitHubClient.search_pocs.

Covers ``src/pocmap/clients/github_client.py`` at the client layer (the
service/adapter slicing above it is exercised by ``test_ghpoc.py``). Each case
constructs :class:`GitHubClient` with a ``MagicMock`` HTTP client so no network
I/O happens.

Invariants locked in here:

  * PoCs are returned sorted by stars descending.
  * A :class:`RateLimitError` from the GitHub API PROPAGATES — a rate-limited
    GitHub must never be read as "no PoCs found".
  * An :class:`OfflineError` likewise PROPAGATES.
  * A failed index remains visible even when the other sources are empty.
  * ``_exploit_from_nomi`` returns ``None`` when ``full_name`` is missing.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock

import pytest

from pocmap.clients.github_client import DEFAULT_ENRICH_LIMIT, GitHubClient
from pocmap.models import ExploitSource
from pocmap.utils.http import FetchStatus, HTTPError, OfflineError, RateLimitError


def _nomi_repos(*star_counts: int) -> list[dict[str, Any]]:
    """Build a list of Nomi-sec repo entries with the given star counts."""
    return [
        {
            "full_name": f"user/repo{i}",
            "html_url": f"https://github.com/user/repo{i}",
            "description": "PoC",
            "stargazers_count": stars,
            "forks_count": 0,
        }
        for i, stars in enumerate(star_counts)
    ]


def _client_returning(nomi_payload: list[dict[str, Any]]) -> GitHubClient:
    """A GitHubClient whose mock returns ``nomi_payload`` for the Nomi-sec URL.

    Any subsequent per-repo metadata lookup (``/repos/...``) returns ``None``
    (the HTTP client's 404 contract), so language enrichment records "N/A".
    """
    http = MagicMock()

    def fake_get_json(url: str, **_: Any) -> Any:
        if url.endswith(".json"):
            return nomi_payload
        return None

    http.get_json.side_effect = fake_get_json
    return GitHubClient(http_client=http)


def test_search_pocs_sorted_by_stars_descending() -> None:
    client = _client_returning(_nomi_repos(5, 50))
    result = client.search_pocs("CVE-2021-44228")

    assert [ex.stars for ex in result] == [50, 5]
    assert all(ex.source == ExploitSource.GITHUB for ex in result)


def test_search_pocs_with_detail_returns_atomic_diagnostics() -> None:
    """Search diagnostics travel with their result instead of mutable client state."""
    client = _client_returning(_nomi_repos(5))

    result = client.search_pocs_with_detail("CVE-2021-44228")

    assert len(result.exploits) == 1
    assert result.detail == "Results from Nomi-sec and/or TrickestCVE indexes"
    assert result.status.status is FetchStatus.OK


def test_rate_limit_error_propagates() -> None:
    """A rate-limited GitHub must surface, not read as an empty PoC list."""
    http = MagicMock()
    http.get_json.side_effect = RateLimitError("throttled", status_code=403)
    client = GitHubClient(http_client=http)

    with pytest.raises(RateLimitError):
        client.search_pocs("CVE-2021-44228")


def test_offline_error_propagates() -> None:
    http = MagicMock()
    http.get_json.side_effect = OfflineError("offline")
    client = GitHubClient(http_client=http)

    with pytest.raises(OfflineError):
        client.search_pocs("CVE-2021-44228")


def test_http_error_falls_back_without_becoming_authoritative_empty() -> None:
    """A failed index remains unavailable when the other sources are empty."""
    http = MagicMock()

    def fake_get_json(url: str, **_: Any) -> Any:
        if url.endswith(".json"):
            raise HTTPError("nomi down", status_code=500)
        if url.rstrip("/").endswith("/search/repositories"):
            return {"total_count": 0, "incomplete_results": False, "items": []}
        return {}

    http.get_json.side_effect = fake_get_json
    http.get_text.return_value = ""
    client = GitHubClient(http_client=http)

    result = client.search_pocs_with_detail("CVE-2021-44228")

    assert result.exploits == []
    assert result.status.status is FetchStatus.ERROR
    assert "nomi_sec" in result.status.detail
    http.get_text.assert_called_once()

    with pytest.raises(HTTPError):
        client.search_pocs("CVE-2021-44228")


def test_trickest_http_failure_marks_github_discovery_degraded() -> None:
    """A dead Trickest catalogue cannot become an authoritative empty index."""
    http = MagicMock()

    def fake_get_json(url: str, **_: Any) -> Any:
        if url.endswith(".json"):
            return []
        if url.rstrip("/").endswith("/search/repositories"):
            return {"total_count": 0, "incomplete_results": False, "items": []}
        return None

    http.get_json.side_effect = fake_get_json
    http.get_text.side_effect = HTTPError("Trickest unavailable", status_code=503)

    result = GitHubClient(http_client=http).search_pocs_with_detail("CVE-2021-44228")

    assert result.exploits == []
    assert result.status.status is FetchStatus.ERROR
    assert "trickest:error" in result.status.detail


def test_readme_operational_failure_propagates_without_trying_other_branch() -> None:
    http = MagicMock()
    http.get_text.side_effect = HTTPError("raw GitHub down", status_code=503)

    with pytest.raises(HTTPError, match="raw GitHub down"):
        GitHubClient(http_client=http).get_readme("https://github.com/example/poc")

    assert http.get_text.call_count == 1


def test_readme_two_true_missing_branches_returns_empty() -> None:
    http = MagicMock()
    # HTTPClient.get_text maps a true 404 to its empty-string default.
    http.get_text.side_effect = ["", ""]

    result = GitHubClient(http_client=http).get_readme(
        "https://github.com/example/poc"
    )

    assert result == ""
    assert http.get_text.call_count == 2


def test_partial_github_results_retain_degraded_source_status() -> None:
    """A useful result does not erase that another GitHub index failed."""
    http = MagicMock()
    http.get_json.side_effect = HTTPError("nomi down", status_code=500)
    http.get_text.return_value = _TRICKEST_MD
    client = GitHubClient(http_client=http)

    result = client.search_pocs_with_detail("CVE-2021-44228", limit=1)

    assert len(result.exploits) == 1
    assert result.status.status is FetchStatus.ERROR
    assert result.status.count == 1


def test_nomi_entry_without_a_url_is_skipped() -> None:
    client = _client_returning([{"description": "no url"}, *_nomi_repos(7)])
    assert [ex.stars for ex in client.search_pocs("CVE-2021-44228")] == [7]


# ---------------------------------------------------------------------------
# TrickestCVE: bare-URL parsing, and union rather than dead fallback
# ---------------------------------------------------------------------------

# Trickest emits bare URLs under an h4. python-markdown does not autolink them,
# so requiring an <a> tag yielded zero results for every CVE.
_TRICKEST_MD = """
### CVE-2021-44228

#### Reference
- https://nvd.nist.gov/vuln/detail/CVE-2021-44228

#### Github
- https://github.com/hunter/real-poc
- https://github.com/0xor0ne/awesome-list
- https://github.com/0xfke/500-free-TryHackMe-rooms
- https://github.com/other/second-poc
"""


def _union_client(nomi: list[dict[str, Any]], markdown: str) -> GitHubClient:
    http = MagicMock()

    def fake_get_json(url: str, **_: Any) -> Any:
        return nomi if url.endswith(".json") else {}

    http.get_json.side_effect = fake_get_json
    http.get_text.return_value = markdown
    return GitHubClient(http_client=http)


def test_parse_trickest_md_reads_bare_urls() -> None:
    client = GitHubClient(http_client=MagicMock())
    assert client._parse_trickest_md(_TRICKEST_MD) == [
        "https://github.com/hunter/real-poc",
        "https://github.com/0xor0ne/awesome-list",
        "https://github.com/0xfke/500-free-TryHackMe-rooms",
        "https://github.com/other/second-poc",
    ]


def test_trickest_is_unioned_with_nomi_not_used_only_as_a_fallback() -> None:
    """A populated Nomi-sec response used to short-circuit Trickest entirely."""
    client = _union_client(_nomi_repos(100), _TRICKEST_MD)
    urls = {ex.url for ex in client.search_pocs("CVE-2021-44228")}

    assert "https://github.com/user/repo0" in urls  # from Nomi-sec
    assert "https://github.com/hunter/real-poc" in urls  # from Trickest


def test_empty_nomi_list_still_consults_trickest() -> None:
    """An empty (but successful) Nomi-sec response returned early before."""
    client = _union_client([], _TRICKEST_MD)
    urls = {ex.url for ex in client.search_pocs("CVE-2021-44228")}
    assert "https://github.com/hunter/real-poc" in urls


def test_aggregator_repos_are_filtered_out() -> None:
    client = _union_client([], _TRICKEST_MD)
    urls = {ex.url for ex in client.search_pocs("CVE-2021-44228")}

    assert "https://github.com/0xor0ne/awesome-list" not in urls
    assert "https://github.com/0xfke/500-free-TryHackMe-rooms" not in urls
    assert len(urls) == 2


def test_duplicate_repo_across_sources_is_deduped() -> None:
    nomi = [
        {
            "full_name": "hunter/real-poc",
            "html_url": "https://github.com/hunter/real-poc",
            "description": "PoC",
            "stargazers_count": 42,
            "forks_count": 3,
        }
    ]
    client = _union_client(nomi, _TRICKEST_MD)
    result = client.search_pocs("CVE-2021-44228")

    matching = [ex for ex in result if ex.url == "https://github.com/hunter/real-poc"]
    assert len(matching) == 1
    # The Nomi-sec entry wins, so its star count is preserved.
    assert matching[0].stars == 42


# ---------------------------------------------------------------------------
# The limit must be applied BEFORE per-repo enrichment
# ---------------------------------------------------------------------------

def test_limit_is_applied_before_enrichment_api_calls() -> None:
    """Enrichment costs one GitHub API call per repo against a 60/hour budget."""
    http = MagicMock()
    repo_calls: list[str] = []

    def fake_get_json(url: str, **_: Any) -> Any:
        if url.endswith(".json"):
            return _nomi_repos(*range(40))
        repo_calls.append(url)
        return {}

    http.get_json.side_effect = fake_get_json
    http.get_text.return_value = ""
    client = GitHubClient(http_client=http)

    result = client.search_pocs("CVE-2021-44228", limit=3)

    assert len(result) == 3
    assert len(repo_calls) == 3  # not 40


def test_unlimited_search_bounds_enrichment_but_returns_everything() -> None:
    """``pocmap lookup`` passes no limit; the union can be 70+ repos.

    Enriching all of them would blow the 60/hour unauthenticated budget, so the
    call is bounded — without dropping results.
    """
    http = MagicMock()
    repo_calls: list[str] = []
    markdown = "#### Github\n" + "\n".join(
        f"- https://github.com/t/poc{i}" for i in range(60)
    )

    def fake_get_json(url: str, **_: Any) -> Any:
        if url.endswith(".json"):
            return _nomi_repos(*range(9))
        repo_calls.append(url)
        full_name = url.split("/repos/", 1)[-1]
        return {
            "html_url": f"https://github.com/{full_name}",
            "language": "Python",
        }

    http.get_json.side_effect = fake_get_json
    http.get_text.return_value = markdown
    client = GitHubClient(http_client=http)

    result = client.search_pocs("CVE-2023-38408")

    assert len(result) == 69  # nothing dropped
    assert len(repo_calls) == DEFAULT_ENRICH_LIMIT  # not 69
    # Un-enriched entries are "unknown" (None), not the "N/A" of a real lookup.
    assert all(ex.language is not None for ex in result[:DEFAULT_ENRICH_LIMIT])
    assert all(ex.language is None for ex in result[DEFAULT_ENRICH_LIMIT:])


def test_trickest_only_entries_rank_below_nomi_sec_entries() -> None:
    """Trickest lists include repos that merely mention the CVE."""
    http = MagicMock()
    http.get_json.side_effect = lambda url, **_: (
        _nomi_repos(3, 1) if url.endswith(".json") else {}
    )
    http.get_text.return_value = "#### Github\n- https://github.com/t/mentions-it\n"
    client = GitHubClient(http_client=http)

    urls = [ex.url for ex in client.search_pocs("CVE-2021-44228")]
    assert urls[-1] == "https://github.com/t/mentions-it"


def test_rate_limit_during_enrichment_retains_hits_and_degrades_status() -> None:
    """Metadata throttling must not erase PoCs already found in an index."""
    http = MagicMock()
    repo_calls = 0

    def fake_get_json(url: str, **_: Any) -> Any:
        nonlocal repo_calls
        if url.endswith(".json"):
            return _nomi_repos(5, 4)
        repo_calls += 1
        raise RateLimitError("throttled", status_code=403)

    http.get_json.side_effect = fake_get_json
    http.get_text.return_value = ""
    client = GitHubClient(http_client=http)

    result = client.search_pocs_with_detail("CVE-2021-44228")

    assert len(result.exploits) == 2
    assert [exploit.stars for exploit in result.exploits] == [5, 4]
    assert all(exploit.language is None for exploit in result.exploits)
    assert result.status.status is FetchStatus.RATE_LIMITED
    assert result.status.count == 2
    assert "github_metadata" in result.status.detail
    assert repo_calls == 1


def test_http_failure_during_enrichment_retains_hits_and_degrades_status() -> None:
    http = MagicMock()
    repo_calls = 0

    def fake_get_json(url: str, **_: Any) -> Any:
        nonlocal repo_calls
        if url.endswith(".json"):
            return _nomi_repos(5, 4)
        repo_calls += 1
        raise HTTPError("metadata down", status_code=503)

    http.get_json.side_effect = fake_get_json
    http.get_text.return_value = ""
    client = GitHubClient(http_client=http)

    result = client.search_pocs_with_detail("CVE-2021-44228")

    assert len(result.exploits) == 2
    assert all(exploit.language is None for exploit in result.exploits)
    assert result.status.status is FetchStatus.ERROR
    assert "github_metadata" in result.status.detail
    assert repo_calls == 2


def test_malformed_nomi_payload_is_degraded_not_authoritative_empty() -> None:
    http = MagicMock()

    def fake_get_json(url: str, **_: Any) -> Any:
        if url.endswith(".json"):
            return {"message": "schema drift"}
        if url.rstrip("/").endswith("/search/repositories"):
            return {"total_count": 0, "incomplete_results": False, "items": []}
        return {}

    http.get_json.side_effect = fake_get_json
    http.get_text.return_value = ""
    client = GitHubClient(http_client=http)

    result = client.search_pocs_with_detail("CVE-2021-44228")

    assert result.exploits == []
    assert result.status.status is FetchStatus.ERROR
    assert "nomi_sec" in result.status.detail
    nomi_call = next(call for call in http.get_json.call_args_list if call.args[0].endswith(".json"))
    assert nomi_call.kwargs["raise_on_invalid_json"] is True


# ---------------------------------------------------------------------------
# GitHub Search API fallback when curated indexes are empty
# ---------------------------------------------------------------------------

_SEARCH_ITEM = {
    "full_name": "zebbernCVE/CVE-2026-26832",
    "html_url": "https://github.com/zebbernCVE/CVE-2026-26832",
    "description": "node-tesseract-ocr command injection PoC",
    "stargazers_count": 0,
    "forks_count": 0,
}


def _empty_index_client(
    *,
    search_payload: dict[str, Any] | Exception,
) -> tuple[GitHubClient, MagicMock]:
    """Nomi + Trickest empty; Search returns *search_payload* or raises it."""
    http = MagicMock()
    search_calls: list[dict[str, Any]] = []

    def fake_get_json(url: str, **kwargs: Any) -> Any:
        if url.endswith(".json"):
            return []
        if url.rstrip("/").endswith("/search/repositories"):
            search_calls.append({"url": url, **kwargs})
            if isinstance(search_payload, Exception):
                raise search_payload
            return search_payload
        if "/repos/" in url:
            return dict(_SEARCH_ITEM)
        return {}

    http.get_json.side_effect = fake_get_json
    http.get_text.return_value = ""
    http._search_calls = search_calls  # type: ignore[attr-defined]
    return GitHubClient(http_client=http), http


def test_github_search_fallback_when_indexes_empty() -> None:
    client, http = _empty_index_client(
        search_payload={
            "total_count": 1,
            "incomplete_results": False,
            "items": [_SEARCH_ITEM],
        }
    )
    result = client.search_pocs("CVE-2026-26832")

    assert len(result) == 1
    assert result[0].url == "https://github.com/zebbernCVE/CVE-2026-26832"
    assert http._search_calls  # type: ignore[attr-defined]
    assert http._search_calls[0]["params"]["q"] == '"CVE-2026-26832"'  # type: ignore[attr-defined]


def test_github_search_not_called_when_indexes_have_results() -> None:
    http = MagicMock()
    search_called = False

    def fake_get_json(url: str, **_: Any) -> Any:
        nonlocal search_called
        if url.endswith(".json"):
            return _nomi_repos(5)
        if "search/repositories" in url:
            search_called = True
            return {"items": [_SEARCH_ITEM]}
        return {}

    http.get_json.side_effect = fake_get_json
    http.get_text.return_value = ""
    client = GitHubClient(http_client=http)

    result = client.search_pocs("CVE-2021-44228")

    assert not search_called
    assert all("zebbernCVE" not in (ex.url or "") for ex in result)


def test_github_search_rate_limit_propagates_when_indexes_empty() -> None:
    client, _http = _empty_index_client(
        search_payload=RateLimitError("throttled", status_code=403)
    )
    with pytest.raises(RateLimitError):
        client.search_pocs("CVE-2026-26832")


def test_github_search_http_error_propagates_when_indexes_empty() -> None:
    """Search failures must not degrade to an empty-PoC success."""
    client, _http = _empty_index_client(
        search_payload=HTTPError("search down", status_code=500)
    )
    with pytest.raises(HTTPError):
        client.search_pocs("CVE-2026-26832")


def test_github_search_incomplete_results_retains_hits_and_reports_partial() -> None:
    client, _http = _empty_index_client(
        search_payload={
            "total_count": 1,
            "incomplete_results": True,
            "items": [_SEARCH_ITEM],
        }
    )

    result = client.search_pocs_with_detail("CVE-2026-26832")

    assert [exploit.url for exploit in result.exploits] == [
        "https://github.com/zebbernCVE/CVE-2026-26832"
    ]
    assert result.status.status is FetchStatus.ERROR
    assert result.status.category == "partial"
    assert result.status.retryable is True
    assert result.status.count == 1
    assert "incomplete_results=true" in result.status.detail


def test_github_search_incomplete_empty_results_are_not_authoritative_empty() -> None:
    client, _http = _empty_index_client(
        search_payload={
            "total_count": 0,
            "incomplete_results": True,
            "items": [],
        }
    )

    result = client.search_pocs_with_detail("CVE-2026-26832")

    assert result.exploits == []
    assert result.status.status is FetchStatus.ERROR
    assert result.status.category == "partial"
    assert result.status.retryable is True
    assert result.status.count == 0


@pytest.mark.parametrize("incomplete", [None, 0, 1, "false"])
def test_github_search_requires_a_boolean_incomplete_results(
    incomplete: object,
) -> None:
    payload: dict[str, object] = {"total_count": 0, "items": []}
    if incomplete is not None:
        payload["incomplete_results"] = incomplete
    client, _http = _empty_index_client(search_payload=payload)  # type: ignore[arg-type]

    result = client.search_pocs_with_detail("CVE-2026-26832")

    assert result.exploits == []
    assert result.status.status is FetchStatus.ERROR
    assert "github_search" in result.status.detail


@pytest.mark.parametrize("total_count", [None, True, -1, "0"])
def test_github_search_requires_a_nonnegative_integer_total_count(
    total_count: object,
) -> None:
    payload: dict[str, object] = {"incomplete_results": False, "items": []}
    if total_count is not None:
        payload["total_count"] = total_count
    client, _http = _empty_index_client(search_payload=payload)  # type: ignore[arg-type]

    result = client.search_pocs_with_detail("CVE-2026-26832")

    assert result.exploits == []
    assert result.status.status is FetchStatus.ERROR
    assert "github_search" in result.status.detail


def test_github_search_nonzero_total_with_no_items_is_partial_not_empty() -> None:
    client, _http = _empty_index_client(
        search_payload={
            "total_count": 3,
            "incomplete_results": False,
            "items": [],
        }
    )

    result = client.search_pocs_with_detail("CVE-2026-26832")

    assert result.exploits == []
    assert result.status.status is FetchStatus.ERROR
    assert result.status.category == "partial"
    assert result.status.retryable is True
    assert "total_count=3" in result.status.detail


@pytest.mark.parametrize("payload", [None, {}, {"message": "schema drift"}, {"items": [1]}])
def test_github_search_malformed_payload_is_degraded_not_empty(
    payload: object,
) -> None:
    client, http = _empty_index_client(search_payload=payload)  # type: ignore[arg-type]

    result = client.search_pocs_with_detail("CVE-2026-26832")

    assert result.exploits == []
    assert result.status.status is FetchStatus.ERROR
    assert "github_search" in result.status.detail
    search_call = next(
        call
        for call in http.get_json.call_args_list
        if call.args[0].rstrip("/").endswith("/search/repositories")
    )
    assert search_call.kwargs["raise_on_invalid_json"] is True


def test_github_search_retries_unauthenticated_after_401() -> None:
    """A bad MCP PAT must not wipe public Search results."""
    http = MagicMock()
    calls: list[bool] = []

    def fake_get_json(url: str, **kwargs: Any) -> Any:
        if url.endswith(".json"):
            return []
        if url.rstrip("/").endswith("/search/repositories"):
            headers = kwargs.get("headers") or {}
            authorized = bool(headers.get("Authorization"))
            calls.append(authorized)
            if authorized:
                raise HTTPError("Bad credentials", status_code=401)
            return {
                "total_count": 1,
                "incomplete_results": False,
                "items": [_SEARCH_ITEM],
            }
        return {}

    http.get_json.side_effect = fake_get_json
    http.get_text.return_value = ""
    client = GitHubClient(api_token="ghp_stale", http_client=http)

    result = client.search_pocs("CVE-2026-26832")

    assert [ex.url for ex in result] == ["https://github.com/zebbernCVE/CVE-2026-26832"]
    assert calls == [True, False]


def test_cve_id_mentioned_rejects_longer_digit_suffix() -> None:
    from pocmap.clients.github_client import cve_id_mentioned

    assert cve_id_mentioned("CVE-2026-3141", "Rat5ak/CVE-2026-31413-BPF") is False
    assert cve_id_mentioned("CVE-2026-3141", "owner/CVE-2026-3141-poc") is True
    assert cve_id_mentioned("CVE-2021-44228", "CVE-2021-44228-Scanner") is True


def test_github_search_rejects_prefix_cve_false_positives() -> None:
    """CVE-2026-3141 must not accept a CVE-2026-31413 Search hit."""
    client, _http = _empty_index_client(
        search_payload={
            "total_count": 1,
            "incomplete_results": False,
            "items": [
                {
                    "full_name": "Rat5ak/CVE-2026-31413-BPF-Container-Escape",
                    "html_url": (
                        "https://github.com/Rat5ak/CVE-2026-31413-BPF-Container-Escape"
                    ),
                    "description": "CVE-2026-31413: BPF verifier bug",
                    "stargazers_count": 1,
                    "forks_count": 0,
                }
            ]
        }
    )
    assert client.search_pocs("CVE-2026-3141") == []


def test_github_search_filters_aggregator_hits() -> None:
    client, _http = _empty_index_client(
        search_payload={
            "total_count": 2,
            "incomplete_results": False,
            "items": [
                {
                    "full_name": "nomi-sec/PoC-in-GitHub",
                    "html_url": "https://github.com/nomi-sec/PoC-in-GitHub",
                    "description": "index",
                    "stargazers_count": 9000,
                    "forks_count": 0,
                },
                _SEARCH_ITEM,
            ]
        }
    )
    urls = [ex.url for ex in client.search_pocs("CVE-2026-26832")]
    assert urls == ["https://github.com/zebbernCVE/CVE-2026-26832"]


def test_exploits_from_reference_urls_promotes_cve_named_repos() -> None:
    from pocmap.clients.github_client import exploits_from_reference_urls

    urls = [
        "https://github.com/zebbernCVE/CVE-2026-26832",
        "https://github.com/zapolnoch/node-tesseract-ocr",  # upstream, not a PoC
        "https://github.com/nomi-sec/PoC-in-GitHub",  # aggregator
        "https://nvd.nist.gov/vuln/detail/CVE-2026-26832",
        "https://github.com/researcher/my-poc/tree/main/docs",  # needs CVE in URL
        "https://github.com/lab/CVE-2026-26832-exploit",
    ]
    got = exploits_from_reference_urls(urls, "CVE-2026-26832")
    got_urls = {ex.url for ex in got}
    assert "https://github.com/zebbernCVE/CVE-2026-26832" in got_urls
    assert "https://github.com/lab/CVE-2026-26832-exploit" in got_urls
    assert "https://github.com/zapolnoch/node-tesseract-ocr" not in got_urls
    assert "https://github.com/nomi-sec/PoC-in-GitHub" not in got_urls
    # tree/blob stripped to repo root; no CVE in path and name is not poc-like
    assert "https://github.com/researcher/my-poc" not in got_urls


def test_exploits_from_reference_urls_poc_name_requires_cve_in_url() -> None:
    from pocmap.clients.github_client import exploits_from_reference_urls

    # poc in name + CVE elsewhere in the raw URL (query/fragment atypical but
    # the common case is CVE in a longer path we already handle via cve_in_path)
    got = exploits_from_reference_urls(
        ["https://github.com/alice/log4j-poc?ref=CVE-2021-44228"],
        "CVE-2021-44228",
    )
    assert [ex.url for ex in got] == ["https://github.com/alice/log4j-poc"]
