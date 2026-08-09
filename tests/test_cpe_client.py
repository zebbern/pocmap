"""Native offline regression tests for CPEDictionaryClient.

Covers ``src/pocmap/clients/cpe_client.py``. Each case constructs the client
with a ``MagicMock`` HTTP client so no network I/O happens.

Invariants locked in here:

  * ALL vendor:product pairs are returned, ranked by CPE-entry count — a
    product that changed hands (nginx: igor_sysoev -> nginx -> f5) files its
    CVEs under the newest vendor, so taking only the top hit finds nothing.
  * Exact product matches win over neighbours (``nginx_ingress_controller``).
  * A vendor hint that matches nothing is IGNORED rather than emptying the
    result, because the hint may be the alias table's guess.
  * ``RateLimitError`` / ``OfflineError`` PROPAGATE — a throttled or offline
    lookup must never read as "this product has no CPEs".
"""

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock

import pytest

import pocmap.clients.cpe_client as cpe_client_module
from pocmap.clients.cpe_client import CPEDictionaryClient
from pocmap.utils.http import HTTPError, OfflineError, RateLimitError


def _products(*cpe_names: str) -> dict[str, Any]:
    """Build an NVD CPE-dictionary payload from bare CPE names."""
    return {
        "totalResults": len(cpe_names),
        "products": [{"cpe": {"cpeName": name}} for name in cpe_names],
    }


def _client(payload: Any) -> CPEDictionaryClient:
    http = MagicMock()
    http.get_json.return_value = payload
    return CPEDictionaryClient(http_client=http)


def _raising_client(exc: Exception) -> CPEDictionaryClient:
    http = MagicMock()
    http.get_json.side_effect = exc
    return CPEDictionaryClient(http_client=http)


# ---------------------------------------------------------------------------
# Ranking and multi-vendor resolution
# ---------------------------------------------------------------------------

def test_resolve_returns_every_vendor_pair_ranked_by_entry_count() -> None:
    client = _client(
        _products(
            "cpe:2.3:a:igor_sysoev:nginx:0.1.0:*:*:*:*:*:*:*",
            "cpe:2.3:a:f5:nginx:1.20.0:*:*:*:*:*:*:*",
            "cpe:2.3:a:f5:nginx:1.20.1:*:*:*:*:*:*:*",
            "cpe:2.3:a:f5:nginx:1.21.0:*:*:*:*:*:*:*",
            "cpe:2.3:a:nginx:nginx:1.0.0:*:*:*:*:*:*:*",
            "cpe:2.3:a:nginx:nginx:1.1.0:*:*:*:*:*:*:*",
        )
    )
    assert client.resolve("nginx") == [
        ("f5", "nginx"),
        ("nginx", "nginx"),
        ("igor_sysoev", "nginx"),
    ]


def test_resolve_prefers_exact_product_over_neighbours() -> None:
    client = _client(
        _products(
            # Neighbours dominate by count but are a different product.
            "cpe:2.3:a:kubernetes:nginx_ingress_controller:1.0:*:*:*:*:*:*:*",
            "cpe:2.3:a:kubernetes:nginx_ingress_controller:1.1:*:*:*:*:*:*:*",
            "cpe:2.3:a:kubernetes:nginx_ingress_controller:1.2:*:*:*:*:*:*:*",
            "cpe:2.3:a:f5:nginx:1.20.0:*:*:*:*:*:*:*",
        )
    )
    assert client.resolve("nginx") == [("f5", "nginx")]


def test_resolve_treats_vendor_prefixed_query_as_exact() -> None:
    """"Fortinet FortiOS" must narrow to fortios, not its sibling products."""
    client = _client(
        _products(
            "cpe:2.3:o:fortinet:fortios:7.0.0:*:*:*:*:*:*:*",
            "cpe:2.3:o:fortinet:fortios_ips_engine:1.0:*:*:*:*:*:*:*",
            "cpe:2.3:o:fortinet:fortios-6k7k:6.0:*:*:*:*:*:*:*",
        )
    )
    assert client.resolve("Fortinet FortiOS") == [("fortinet", "fortios")]


# ---------------------------------------------------------------------------
# Edition variants — NVD files enterprise software under one product per edition
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "variant,query,cves_hidden",
    [
        ("confluence_server", "Confluence", 50),
        ("confluence_data_center", "Confluence", 37),
        ("nextcloud_server", "Nextcloud", 189),
        ("bitbucket_server", "Bitbucket", 3),
        ("redis_enterprise", "Redis", 0),
    ],
)
def test_edition_variants_are_included(variant: str, query: str, cves_hidden: int) -> None:
    """Matching only the bare product name is a false negative in a security tool.

    "Confluence" resolved to ``atlassian:confluence`` alone — 19 CVEs, newest
    2020 — while the editions carried the 2021-2023 RCEs. Measured across 34
    products: 7 have edition variants, hiding 280 CVEs in total.
    """
    base = query.lower()
    client = _client(
        _products(
            f"cpe:2.3:a:acme:{base}:1.0:*:*:*:*:*:*:*",
            f"cpe:2.3:a:acme:{variant}:1.0:*:*:*:*:*:*:*",
        )
    )
    assert ("acme", variant) in client.resolve(query)


@pytest.mark.parametrize(
    "neighbour,query",
    [
        ("kubernetes-client", "Kubernetes"),   # a client library
        ("nginx_agent", "nginx"),              # a separate component
        ("jira_core", "Jira"),                 # a separate component
        ("nginx_ingress_controller", "nginx"),  # a different product
        ("questions_for_confluence", "Confluence"),
    ],
)
def test_components_under_a_foreign_vendor_are_excluded(neighbour: str, query: str) -> None:
    """Vendor namespace is the boundary, and these sit outside it.

    Note the fixture puts each neighbour under a *different* vendor. The same
    names under the product's own vendor (``atlassian:jira_core``) are included
    deliberately — a vendor's own family is plausibly deployed alongside the
    product, and a visible extra CVE is cheaper than a silent miss. A foreign
    vendor's lookalike is a genuinely different product.
    """
    base = query.lower()
    client = _client(
        _products(
            f"cpe:2.3:a:acme:{base}:1.0:*:*:*:*:*:*:*",
            f"cpe:2.3:a:other:{neighbour}:1.0:*:*:*:*:*:*:*",
        )
    )
    assert client.resolve(query) == [("acme", base)]


def test_same_vendor_editions_are_included_without_an_allowlist() -> None:
    """Jira's editions are the case an enumerated suffix list could not cover.

    2.4.1 matched editions via a fixed list (`_server`, `_data_center`, ...),
    which only ever contains the suffixes someone thought of. Jira ships
    `jira_service_desk` and `jira_software_data_center`, and both were dropped.
    Vendor namespace is the structural signal instead.
    """
    client = _client(
        _products(
            "cpe:2.3:a:atlassian:jira:8.0:*:*:*:*:*:*:*",
            "cpe:2.3:a:atlassian:jira_service_desk:4.0:*:*:*:*:*:*:*",
            "cpe:2.3:a:atlassian:jira_software_data_center:8.0:*:*:*:*:*:*:*",
            "cpe:2.3:a:atlassian:jira_core:8.0:*:*:*:*:*:*:*",
        )
    )
    assert sorted(p for _v, p in client.resolve("Jira")) == [
        "jira", "jira_core", "jira_service_desk", "jira_software_data_center",
    ]


def test_foreign_vendor_lookalikes_stay_excluded() -> None:
    """A vendor's own namespace is the boundary.

    `redhat:kubernetes-client` extends the target name but belongs to someone
    else, so it is a different product — including it would attribute Red Hat's
    CVEs to Kubernetes.
    """
    client = _client(
        _products(
            "cpe:2.3:a:kubernetes:kubernetes:1.0:*:*:*:*:*:*:*",
            "cpe:2.3:a:redhat:kubernetes-client:1.0:*:*:*:*:*:*:*",
            "cpe:2.3:a:kubernetes:minikube:1.0:*:*:*:*:*:*:*",
        )
    )
    assert client.resolve("Kubernetes") == [("kubernetes", "kubernetes")]


def test_same_vendor_non_prefix_products_stay_excluded() -> None:
    """`questions_for_confluence` shares Atlassian's namespace but is an add-on."""
    client = _client(
        _products(
            "cpe:2.3:a:atlassian:confluence:7.0:*:*:*:*:*:*:*",
            "cpe:2.3:a:atlassian:confluence_server:7.0:*:*:*:*:*:*:*",
            "cpe:2.3:a:atlassian:questions_for_confluence:2.0:*:*:*:*:*:*:*",
            "cpe:2.3:a:perforce:gliffy:1.0:*:*:*:*:*:*:*",
        )
    )
    assert sorted(p for _v, p in client.resolve("Confluence")) == [
        "confluence", "confluence_server",
    ]


def test_resolve_falls_back_to_neighbours_when_nothing_matches_exactly() -> None:
    client = _client(_products("cpe:2.3:a:acme:widget_pro:1.0:*:*:*:*:*:*:*"))
    assert client.resolve("widget") == [("acme", "widget_pro")]


def test_resolve_caps_pairs_and_keeps_the_highest_ranked() -> None:
    client = _client(
        _products(*[f"cpe:2.3:a:vendor{i}:thing:1.0:*:*:*:*:*:*:*" for i in range(9)])
    )
    assert len(client.resolve("thing", max_pairs=3)) == 3


# ---------------------------------------------------------------------------
# Vendor hint is a soft filter
# ---------------------------------------------------------------------------

def test_vendor_hint_narrows_when_it_matches() -> None:
    client = _client(
        _products(
            "cpe:2.3:a:progress:moveit_transfer:2023:*:*:*:*:*:*:*",
            "cpe:2.3:a:ipswitch:moveit_transfer:2017:*:*:*:*:*:*:*",
        )
    )
    assert client.resolve("MOVEit Transfer", vendor_hint="ipswitch") == [
        ("ipswitch", "moveit_transfer")
    ]


def test_vendor_hint_is_ignored_when_it_matches_nothing() -> None:
    """A wrong hint must not empty the result — it may be an inferred guess."""
    client = _client(_products("cpe:2.3:a:f5:nginx:1.20.0:*:*:*:*:*:*:*"))
    assert client.resolve("nginx", vendor_hint="apache") == [("f5", "nginx")]


# ---------------------------------------------------------------------------
# Failure modes
# ---------------------------------------------------------------------------

def test_rate_limit_error_propagates() -> None:
    client = _raising_client(RateLimitError("429", status_code=429))
    with pytest.raises(RateLimitError):
        client.resolve("nginx")


def test_offline_error_propagates() -> None:
    client = _raising_client(OfflineError("cache miss"))
    with pytest.raises(OfflineError):
        client.resolve("nginx")


def test_generic_http_error_propagates() -> None:
    client = _raising_client(HTTPError("500", status_code=500))
    with pytest.raises(HTTPError, match="500"):
        client.resolve("nginx")


def test_blank_product_short_circuits_without_a_request() -> None:
    http = MagicMock()
    client = CPEDictionaryClient(http_client=http)
    assert client.resolve("   ") == []
    http.get_json.assert_not_called()


def test_healthy_zero_products_is_empty() -> None:
    assert _client(_products()).resolve("nginx") == []


def test_dictionary_fetch_paginates_until_total_results(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(cpe_client_module, "_RESULTS_PER_PAGE", 2)
    http = MagicMock()
    http.get_json.side_effect = [
        {
            "totalResults": 3,
            "products": [
                {"cpe": {"cpeName": "cpe:2.3:a:f5:nginx:1.0:*:*:*:*:*:*:*"}},
                {"cpe": {"cpeName": "cpe:2.3:a:f5:nginx:1.1:*:*:*:*:*:*:*"}},
            ],
        },
        {
            "totalResults": 3,
            "products": [
                {"cpe": {"cpeName": "cpe:2.3:a:nginx:nginx:1.2:*:*:*:*:*:*:*"}}
            ],
        },
    ]
    client = CPEDictionaryClient(http_client=http)

    assert client.resolve("nginx") == [("f5", "nginx"), ("nginx", "nginx")]
    assert [
        call.kwargs["params"]["startIndex"] for call in http.get_json.call_args_list
    ] == [0, 2]


@pytest.mark.parametrize(
    "payload",
    [
        None,
        {},
        {"totalResults": "1", "products": []},
        {"totalResults": 1, "products": "nope"},
        {"totalResults": 1, "products": [{"cpe": {}}]},
        {"totalResults": 1, "products": ["not-an-entry"]},
    ],
)
def test_malformed_payload_raises(payload: Any) -> None:
    with pytest.raises(HTTPError, match="schema"):
        _client(payload).resolve("nginx")
