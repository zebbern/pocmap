"""MCPServer instance, lifespan, and CLI entry point."""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import logging
import math
import os
import secrets
import threading
import time
from collections import OrderedDict, deque
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from mcp.server.lowlevel.server import CacheHint  # type: ignore[attr-defined]
from mcp.server.mcpserver import MCPServer

from pocmap import __version__
from pocmap.config import settings
from pocmap.mcp.adapter import ServiceAdapter

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("pocmap-mcp")

_svc = ServiceAdapter()

_AUTH_TOKEN_ENV = "POCMAP_MCP_AUTH_TOKEN"  # noqa: S105 - environment variable name
_RATE_LIMIT_ENV = "POCMAP_MCP_RATE_LIMIT"
_RATE_WINDOW_ENV = "POCMAP_MCP_RATE_WINDOW_SECONDS"
_MAX_RATE_PRINCIPALS = 1024


def _configured_auth_token() -> str | None:
    """Return the configured bearer token, treating an empty value as unset."""
    token = os.environ.get(_AUTH_TOKEN_ENV, settings.mcp_auth_token)
    if token is None or token == "":
        return None
    if any(char.isspace() for char in token):
        raise SystemExit(f"{_AUTH_TOKEN_ENV} must not contain whitespace")
    return token


def _is_loopback_host(host: str) -> bool:
    """Accept only explicit loopback IPs and the literal localhost name."""
    if not host or host != host.strip():
        return False
    normalized = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    if normalized != host and (":" not in normalized or host.count("[") != 1):
        return False
    if "%" in normalized:
        return False
    if normalized.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(normalized).is_loopback
    except ValueError:
        return False


def _validate_network_bind(host: str) -> None:
    """Reject non-loopback network binds unless bearer authentication is set."""
    if not _is_loopback_host(host) and _configured_auth_token() is None:
        raise SystemExit(
            f"Refusing non-loopback MCP bind {host!r}; set {_AUTH_TOKEN_ENV} first"
        )


def _positive_env_int(name: str, configured: int) -> int:
    value: str | int = os.environ.get(name, configured)
    try:
        parsed = int(value)
    except ValueError as exc:
        raise SystemExit(f"{name} must be a positive integer") from exc
    if parsed <= 0:
        raise SystemExit(f"{name} must be a positive integer")
    return parsed


class _RateLimiter:
    """Bounded, process-local sliding-window limiter keyed by principal."""

    def __init__(self, limit: int, window_seconds: int) -> None:
        self._limit = limit
        self._window_seconds = window_seconds
        self._requests: OrderedDict[str, deque[float]] = OrderedDict()
        self._lock = threading.Lock()

    def retry_after(self, principal: str) -> int | None:
        now = time.monotonic()
        cutoff = now - self._window_seconds
        with self._lock:
            timestamps = self._requests.setdefault(principal, deque())
            self._requests.move_to_end(principal)
            while timestamps and timestamps[0] <= cutoff:
                timestamps.popleft()
            if len(self._requests) > _MAX_RATE_PRINCIPALS:
                self._requests.popitem(last=False)
            if len(timestamps) >= self._limit:
                return max(1, math.ceil(self._window_seconds - (now - timestamps[0])))
            timestamps.append(now)
            return None


def _client_address(scope: dict[str, Any]) -> str:
    client = scope.get("client")
    if isinstance(client, (tuple, list)) and client and isinstance(client[0], str):
        return client[0]
    return "unknown"


def _header(scope: dict[str, Any], name: bytes) -> bytes | None:
    for key, value in scope.get("headers", []):
        if key.lower() == name:
            return value if isinstance(value, bytes) else None
    return None


def _has_valid_bearer(scope: dict[str, Any], expected_digest: bytes) -> bool:
    value = _header(scope, b"authorization")
    if value is None or len(value) < 8 or value[:6].lower() != b"bearer" or value[6:7] != b" ":
        return False
    candidate = value[7:]
    return bool(candidate) and not any(
        byte in b" \t\r\n" for byte in candidate
    ) and secrets.compare_digest(hashlib.sha256(candidate).digest(), expected_digest)


async def _plain_response(
    send: Any,
    status: int,
    body: str,
    *,
    headers: list[tuple[bytes, bytes]] | None = None,
) -> None:
    response_headers = [(b"content-type", b"text/plain; charset=utf-8")]
    if headers:
        response_headers.extend(headers)
    await send({"type": "http.response.start", "status": status, "headers": response_headers})
    await send({"type": "http.response.body", "body": body.encode("utf-8")})


class _NetworkAuthApp:
    """ASGI auth/rate-limit boundary shared by SSE and streamable HTTP."""

    def __init__(self, app: Any, token: str | None) -> None:
        self._app = app
        self._expected_digest = (
            hashlib.sha256(token.encode("utf-8")).digest() if token is not None else None
        )
        limit = _positive_env_int(_RATE_LIMIT_ENV, settings.mcp_rate_limit)
        window = _positive_env_int(
            _RATE_WINDOW_ENV, settings.mcp_rate_window_seconds
        )
        # Keep the authenticated principal outside the bounded, attacker-keyed
        # client-address store. Otherwise address churn could evict its window
        # and reset the authenticated quota.
        self._authenticated_limiter = _RateLimiter(limit, window)
        self._client_limiter = _RateLimiter(limit, window)

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self._app(scope, receive, send)
            return

        authenticated = self._expected_digest is None or _has_valid_bearer(
            scope, self._expected_digest
        )
        # A configured token represents one operator principal. Invalid
        # credentials use the client address so one attacker cannot consume
        # the authenticated principal's quota.
        configured_principal = authenticated and self._expected_digest is not None
        principal = (
            "configured-principal" if configured_principal else _client_address(scope)
        )
        limiter = (
            self._authenticated_limiter if configured_principal else self._client_limiter
        )
        retry_after = limiter.retry_after(principal)
        if retry_after is not None:
            await _plain_response(
                send,
                429,
                "Too Many Requests",
                headers=[(b"retry-after", str(retry_after).encode("ascii"))],
            )
            return

        if not authenticated:
            await _plain_response(
                send,
                401,
                "Unauthorized",
                headers=[(b"www-authenticate", b"Bearer")],
            )
            return

        await self._app(scope, receive, send)


def _network_app(transport: str, *, host: str) -> Any:
    """Build a protected network app for one of the SDK's HTTP transports."""
    _validate_network_bind(host)
    token = _configured_auth_token()
    if transport == "sse":
        app = mcp.sse_app(host=host)
    elif transport in {"http", "streamable-http"}:
        app = mcp.streamable_http_app(host=host)
    else:
        raise ValueError(f"Unknown network transport: {transport}")
    return _NetworkAuthApp(app, token)


async def _serve_network(transport: str, host: str, port: int) -> None:
    import uvicorn

    app = _network_app(transport, host=host)
    server = uvicorn.Server(
        uvicorn.Config(app, host=host, port=port, log_level=mcp.settings.log_level.lower())
    )
    await server.serve()


@asynccontextmanager
async def app_lifespan(server: MCPServer) -> AsyncIterator[dict[str, Any]]:
    """Manage application lifecycle."""
    logger.info("PocMap MCP Server starting up...")
    yield {"services": _svc}
    logger.info("PocMap MCP Server shutting down...")
    _svc.close()


mcp = MCPServer(
    "PocMap",
    instructions=(
        "You are an AI security assistant with access to the PocMap toolkit. "
        "You can look up CVE details from NVD, CVE.org, CISA KEV, and EPSS sources; "
        "find exploits and PoCs from GitHub, Metasploit, ExploitDB, and Nuclei; "
        "discover bug bounty reports from HackerOne and PentesterLand; "
        "find practice labs on Vulhub and HackTheBox; "
        "convert between CVEs and CPEs; and generate vulnerability reports. "
        "Always verify CVE IDs are in the correct format (CVE-YYYY-NNNN+) before querying. "
        "Tool routing: if the user only wants a PoC, exploit code, or GitHub repos for a "
        "known CVE, call find_github_pocs (or the matching Metasploit/ExploitDB/Nuclei "
        "tool) — do not open with generate_json_report. Use generate_json_report when they "
        "want a full assessment (severity, KEV/EPSS, all exploit sources, labs, bounty). "
        "Always read sources / error category before concluding that nothing was found."
    ),
    lifespan=app_lifespan,
    # Bind address is no longer constructor state: the 2026-07-28 protocol core
    # is stateless, so host/port belong to the transport and are passed to
    # ``run()`` by :func:`main`. STDIO (the default) takes neither.
    version=__version__,
    # Every list here is fixed at import — 22 tools, 3 prompts and 3 resource
    # templates registered by decorator, with no runtime mutation and no
    # list_changed notification anywhere. Without a hint the SDK advertises
    # ttlMs 0, i.e. "already stale", so a client re-fetches an unchanging list
    # on every reconnect. "public" because the lists do not vary by caller.
    #
    # These take effect only once a client negotiates 2026-07-28. Over STDIO
    # today the ``initialize`` handshake settles on 2025-11-25 (verified), so
    # the hints are currently inert — declared now so the behaviour is right
    # the moment a client speaks the newer revision.
    cache_hints={
        "tools/list": CacheHint(ttl_ms=3_600_000, scope="public"),
        "prompts/list": CacheHint(ttl_ms=3_600_000, scope="public"),
        "resources/templates/list": CacheHint(ttl_ms=3_600_000, scope="public"),
    },
)

def main() -> None:
    """Run the MCP server with the specified transport."""
    parser = argparse.ArgumentParser(
        description="PocMap AI MCP Server",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  pocmap-mcp                                     # STDIO transport (default)
  pocmap-mcp --transport sse                     # SSE transport on port 8000
  pocmap-mcp --transport http                    # Streamable HTTP transport
  pocmap-mcp --host 0.0.0.0 --port 9000 --transport sse  # auth token required
        """,
    )
    parser.add_argument(
        "--transport",
        choices=["stdio", "sse", "http"],
        default="stdio",
        help="Transport protocol (default: stdio)",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Host to bind to for SSE/HTTP transports (default: 127.0.0.1)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8000,
        help="Port to bind to for SSE/HTTP transports (default: 8000)",
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        help="Enable debug logging",
    )
    args = parser.parse_args()

    if args.debug:
        logging.getLogger().setLevel(logging.DEBUG)

    logger.info("Starting PocMap MCP Server with %s transport", args.transport)

    # ``--transport http`` is the user-facing spelling; the SDK calls it
    # "streamable-http". Passing the CLI value straight through raised
    # ``ValueError: Unknown transport: http``, so the documented HTTP transport
    # never actually started.
    transport = "streamable-http" if args.transport == "http" else args.transport

    if transport == "stdio":
        # STDIO has no bind address; passing host/port would be a TypeError.
        mcp.run(transport="stdio")
    else:
        # The SDK's built-in network runners construct their Starlette app
        # internally, so the auth/rate-limit boundary is served here instead.
        import anyio

        try:
            anyio.run(_serve_network, transport, args.host, args.port)
        except KeyboardInterrupt:
            # Uvicorn has already completed its graceful shutdown; suppress
            # the outer asyncio runner's traceback for a normal Ctrl+C exit.
            logger.info("MCP network server stopped")


if __name__ == "__main__":
    main()
