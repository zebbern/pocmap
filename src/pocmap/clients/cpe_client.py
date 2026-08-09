"""NVD CPE dictionary client.

Resolves a human-written product name ("nginx", "Fortinet FortiOS") to the
canonical ``vendor:product`` pairs NVD actually files CVEs under, so discovery
can query by CPE instead of full-text keyword search.

Two properties of the dictionary drive the design:

* A product routinely has **several** pairs, usually because it changed hands.
  ``nginx`` resolves to ``igor_sysoev:nginx`` (0 CVEs), ``nginx:nginx`` (2) and
  ``f5:nginx`` (41) — taking only the top-ranked hit would return almost
  nothing, so every pair is searched and the results unioned.
* Keyword hits include neighbours (``nginx`` also matches
  ``nginx_ingress_controller``), so exact product-token matches are preferred
  and looser matches are only used when there is no exact hit.

Reference: https://nvd.nist.gov/developers/products
"""

from __future__ import annotations

import logging
import re
from typing import Any

from pocmap.config import NVD_CPE_API_BASE, settings
from pocmap.utils.http import HTTPClient, HTTPError

logger = logging.getLogger(__name__)

# Bounds the fan-out of the follow-up CVE queries: each resolved pair costs one
# more NVD request, and unauthenticated NVD allows only 5 requests / 30s.
DEFAULT_MAX_PAIRS = 5

# NVD caps CPE dictionary pages at 10,000. Most keywords fit in one request;
# pagination below preserves completeness for broad terms that do not.
_RESULTS_PER_PAGE = 10_000
_NOT_FOUND = object()


def _slug(value: str) -> str:
    """Collapse a name to a separator-free comparison key."""
    return re.sub(r"[^a-z0-9]+", "", value.lower())


def _is_exact_product(cpe_product: str, target: str) -> bool:
    """Whether *cpe_product* names the queried product by name.

    The query often still carries the vendor ("Fortinet FortiOS" -> target
    ``fortinetfortios``), so a trailing match counts.

    Edition variants (``confluence_server``) are *not* decided here — they need
    the vendor for context, so :meth:`CPEDictionaryClient.resolve` admits them
    separately. A bare prefix rule at this level would treat
    ``nginx_ingress_controller`` as nginx.
    """
    product_slug = _slug(cpe_product)
    if not product_slug:
        return False
    return product_slug == target or target.endswith(product_slug)


class CPEDictionaryClient:
    """Client for the NVD CPE dictionary.

    Args:
        api_key: Optional NVD API key for higher rate limits.
        http_client: Optional HTTP client instance.

    Example::

        client = CPEDictionaryClient()
        client.resolve("nginx")
        # [('f5', 'nginx'), ('nginx', 'nginx'), ('igor_sysoev', 'nginx')]
    """

    def __init__(
        self,
        api_key: str | None = None,
        http_client: HTTPClient | None = None,
    ) -> None:
        self.api_key = api_key or settings.nvd_api_key
        self._client = http_client or HTTPClient(headers=settings.nvd_headers)

    def resolve(
        self,
        product: str,
        vendor_hint: str | None = None,
        max_pairs: int = DEFAULT_MAX_PAIRS,
    ) -> list[tuple[str, str]]:
        """Resolve *product* to canonical ``(vendor, product)`` CPE pairs.

        Args:
            product: Product name as written by the caller.
            vendor_hint: Optional vendor to prefer. Applied as a *soft* filter:
                if it matches nothing, it is ignored rather than emptying the
                result, since the hint may come from the alias table's guess.
            max_pairs: Cap on returned pairs.

        Returns:
            Pairs ordered by relevance (exact product matches first, then by how
            many CPE entries back them). Empty if the product is unknown.

        Raises:
            OfflineError: Offline mode with no cached response.
            RateLimitError: NVD throttled the request.
        """
        product = product.strip()
        if not product:
            return []

        products = self._fetch(product)
        if not products:
            return []

        target = _slug(product)
        # Rank by CPE-entry count: the vendor with the most catalogued versions
        # is the one the product is actually filed under.
        counts: dict[tuple[str, str], int] = {}
        for entry in products:
            cpe_name = (entry.get("cpe") or {}).get("cpeName", "")
            parts = cpe_name.split(":")
            if len(parts) < 5 or not parts[3] or not parts[4]:
                continue
            pair = (parts[3], parts[4])
            counts[pair] = counts.get(pair, 0) + 1

        if not counts:
            return []

        exact = {p: c for p, c in counts.items() if _is_exact_product(p[1], target)}
        # Editions and same-family components live in the vendor's own
        # namespace, so admit any product that *extends* the target under a
        # vendor already known to publish it. This is what recovers
        # atlassian:jira_service_desk and atlassian:jira_software_data_center,
        # which an enumerated suffix list could only cover if someone had
        # thought of "service_desk" in advance.
        if exact:
            owners = {vendor for vendor, _ in exact}
            family = {
                p: c
                for p, c in counts.items()
                if p not in exact and p[0] in owners and _slug(p[1]).startswith(target)
            }
            if family:
                logger.debug(
                    "Including %d same-vendor product(s) for %r: %s",
                    len(family), product, [f"{v}:{n}" for v, n in family],
                )
            exact = {**exact, **family}
        # Only fall back to neighbours ("nginx_ingress_controller") when nothing
        # matches the product name outright.
        candidates = exact or counts

        if vendor_hint:
            hint = _slug(vendor_hint)
            # Same token as the product ("nginx"/"nginx") is product identity,
            # not a CPE vendor. Narrowing would keep nginx:nginx (2 CVEs) and
            # drop f5:nginx (41+) — the filing most advisories actually use.
            if hint == target:
                logger.debug(
                    "Vendor hint %r equals product %r; skipping vendor narrow",
                    vendor_hint,
                    product,
                )
            else:
                narrowed = {p: c for p, c in candidates.items() if hint in _slug(p[0])}
                if narrowed:
                    candidates = narrowed
                else:
                    logger.debug(
                        "Vendor hint %r matched no CPE vendor for %r; ignoring it",
                        vendor_hint,
                        product,
                    )

        ranked = sorted(candidates.items(), key=lambda kv: (-kv[1], kv[0]))
        pairs = [pair for pair, _count in ranked]
        if len(pairs) > max_pairs:
            logger.info(
                "CPE dictionary returned %d vendor:product pairs for %r; "
                "querying the top %d (%s) and dropping %s",
                len(pairs),
                product,
                max_pairs,
                ", ".join(f"{v}:{p}" for v, p in pairs[:max_pairs]),
                ", ".join(f"{v}:{p}" for v, p in pairs[max_pairs:]),
            )
            pairs = pairs[:max_pairs]
        return pairs

    def _fetch(self, keyword: str) -> list[dict[str, Any]]:
        """Fetch and validate every dictionary entry for *keyword*."""
        headers = {**(settings.nvd_headers or {})}
        if self.api_key:
            # SECURITY: send API key in header instead of query string
            headers["apiKey"] = self.api_key

        validated: list[dict[str, Any]] = []
        seen_names: set[str] = set()
        expected_total: int | None = None
        start_index = 0

        while True:
            params: dict[str, str | int] = {
                "keywordSearch": keyword,
                "resultsPerPage": _RESULTS_PER_PAGE,
                "startIndex": start_index,
            }
            data = self._client.get_json(
                NVD_CPE_API_BASE,
                headers=headers,
                params=params,
                default=_NOT_FOUND,
                raise_on_invalid_json=True,
            )
            if data is _NOT_FOUND:
                raise HTTPError(
                    "NVD CPE dictionary returned HTTP 404",
                    status_code=404,
                    url=NVD_CPE_API_BASE,
                )
            if not isinstance(data, dict):
                raise HTTPError(
                    "Invalid CPE dictionary response schema: expected object"
                )

            total = data.get("totalResults")
            products = data.get("products")
            if isinstance(total, bool) or not isinstance(total, int) or total < 0:
                raise HTTPError(
                    "Invalid CPE dictionary response schema: invalid totalResults"
                )
            if not isinstance(products, list):
                raise HTTPError(
                    "Invalid CPE dictionary response schema: products is not a list"
                )
            if expected_total is None:
                expected_total = total
            elif total != expected_total:
                raise HTTPError(
                    "Invalid CPE dictionary response schema: totalResults changed "
                    "during pagination"
                )
            if total == 0:
                if products:
                    raise HTTPError(
                        "Invalid CPE dictionary response schema: zero results contained rows"
                    )
                return []
            if not products:
                raise HTTPError(
                    "Invalid CPE dictionary response schema: incomplete result pages"
                )

            for entry in products:
                if not isinstance(entry, dict):
                    raise HTTPError(
                        "Invalid CPE dictionary response schema: malformed product"
                    )
                cpe = entry.get("cpe")
                cpe_name = cpe.get("cpeName") if isinstance(cpe, dict) else None
                if not isinstance(cpe_name, str):
                    raise HTTPError(
                        "Invalid CPE dictionary response schema: missing cpeName"
                    )
                parts = cpe_name.split(":")
                if (
                    len(parts) < 5
                    or parts[:2] != ["cpe", "2.3"]
                    or parts[2] not in {"a", "h", "o"}
                    or not parts[3]
                    or not parts[4]
                ):
                    raise HTTPError(
                        "Invalid CPE dictionary response schema: invalid cpeName"
                    )
                if cpe_name in seen_names:
                    raise HTTPError(
                        "Invalid CPE dictionary response schema: duplicate cpeName"
                    )
                seen_names.add(cpe_name)
                validated.append(entry)

            if len(validated) > total:
                raise HTTPError(
                    "Invalid CPE dictionary response schema: inconsistent result count"
                )
            if len(validated) == total:
                return validated
            start_index = len(validated)

    def close(self) -> None:
        """Release the underlying HTTP client."""
        self._client.close()

    def __enter__(self) -> CPEDictionaryClient:
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()
