"""Network MCP authentication and abuse-control tests."""

from __future__ import annotations

import asyncio
import dataclasses
from typing import Any

import anyio
import pytest

import pocmap.mcp.server as mcp_server


@dataclasses.dataclass(frozen=True)
class _ASGIResponse:
    status_code: int
    headers: dict[str, str]
    text: str


def _request(
    app: Any,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    client_address: tuple[str, int] = ("127.0.0.1", 123),
) -> _ASGIResponse:
    async def run() -> _ASGIResponse:
        messages: list[dict[str, Any]] = []
        request_sent = False

        async def receive() -> dict[str, Any]:
            nonlocal request_sent
            if not request_sent:
                request_sent = True
                return {"type": "http.request", "body": b"", "more_body": False}
            return {"type": "http.disconnect"}

        async def send(message: dict[str, Any]) -> None:
            messages.append(message)

        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "GET",
            "scheme": "http",
            "path": path,
            "raw_path": path.encode("ascii"),
            "query_string": b"",
            "root_path": "",
            "headers": [
                (name.lower().encode("ascii"), value.encode("ascii"))
                for name, value in (headers or {}).items()
            ],
            "client": client_address,
            "server": ("test", 80),
        }
        await app(scope, receive, send)

        start = next(message for message in messages if message["type"] == "http.response.start")
        body = b"".join(
            message.get("body", b"")
            for message in messages
            if message["type"] == "http.response.body"
        )
        response_headers = {
            name.decode("latin-1").lower(): value.decode("latin-1")
            for name, value in start.get("headers", [])
        }
        return _ASGIResponse(
            status_code=start["status"],
            headers=response_headers,
            text=body.decode("utf-8", errors="replace"),
        )

    return asyncio.run(run())


_NON_LOOPBACK_HOSTS = ["0.0.0.0", "192.0.2.10", "example.test", "[::]"]  # noqa: S104


@pytest.mark.parametrize("host", _NON_LOOPBACK_HOSTS)
def test_non_loopback_network_bind_requires_auth_token(
    monkeypatch: pytest.MonkeyPatch, host: str
) -> None:
    monkeypatch.delenv("POCMAP_MCP_AUTH_TOKEN", raising=False)

    with pytest.raises(SystemExit, match="POCMAP_MCP_AUTH_TOKEN"):
        mcp_server._validate_network_bind(host)


def test_dotenv_backed_settings_protect_non_loopback_bind(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("POCMAP_MCP_AUTH_TOKEN", raising=False)
    monkeypatch.setattr(
        mcp_server,
        "settings",
        dataclasses.replace(mcp_server.settings, mcp_auth_token="dotenv-secret"),
    )

    app = mcp_server._network_app("http", host="0.0.0.0")  # noqa: S104

    assert _request(app, "/not-a-route").status_code == 401
    assert _request(
        app,
        "/not-a-route",
        headers={"Authorization": "Bearer dotenv-secret"},
    ).status_code != 401


@pytest.mark.parametrize(
    "host", ["127.0.0.1", "localhost", "LOCALHOST", "::1", "[::1]"]
)
def test_explicit_loopback_network_bind_does_not_require_auth_token(
    monkeypatch: pytest.MonkeyPatch, host: str
) -> None:
    monkeypatch.delenv("POCMAP_MCP_AUTH_TOKEN", raising=False)

    mcp_server._validate_network_bind(host)


def test_stdio_keeps_the_existing_sdk_runner(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}
    monkeypatch.setattr(mcp_server.mcp, "run", lambda **kwargs: seen.update(kwargs))
    monkeypatch.setattr("sys.argv", ["pocmap-mcp"])

    mcp_server.main()

    assert seen == {"transport": "stdio"}


def test_network_server_ctrl_c_exits_without_traceback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("sys.argv", ["pocmap-mcp", "--transport", "http"])

    def interrupt(*_args: object, **_kwargs: object) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(anyio, "run", interrupt)

    mcp_server.main()


@pytest.mark.parametrize("transport", ["http", "sse"])
def test_network_transport_requires_bearer_token_when_configured(
    monkeypatch: pytest.MonkeyPatch, transport: str
) -> None:
    monkeypatch.setenv("POCMAP_MCP_AUTH_TOKEN", "test-secret")
    app = mcp_server._network_app(transport, host="127.0.0.1")

    response = _request(app, "/mcp" if transport == "http" else "/sse")

    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"
    assert "test-secret" not in response.text


@pytest.mark.parametrize("transport", ["http", "sse"])
def test_network_transport_accepts_configured_bearer_token(
    monkeypatch: pytest.MonkeyPatch, transport: str
) -> None:
    monkeypatch.setenv("POCMAP_MCP_AUTH_TOKEN", "test-secret")
    app = mcp_server._network_app(transport, host="127.0.0.1")

    response = _request(
        app,
        "/not-a-route",
        headers={"Authorization": "Bearer test-secret"},
    )

    assert response.status_code != 401


def test_network_rate_limit_returns_retry_after_and_is_bounded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("POCMAP_MCP_AUTH_TOKEN", "test-secret")
    monkeypatch.setenv("POCMAP_MCP_RATE_LIMIT", "1")
    monkeypatch.setenv("POCMAP_MCP_RATE_WINDOW_SECONDS", "60")
    app = mcp_server._network_app("http", host="127.0.0.1")
    headers = {"Authorization": "Bearer test-secret"}

    first = _request(app, "/not-a-route", headers=headers)
    second = _request(app, "/not-a-route", headers=headers)

    assert first.status_code != 429
    assert second.status_code == 429
    assert second.headers["retry-after"] == "60"
    assert "test-secret" not in second.text


def test_invalid_credentials_have_a_separate_rate_limit_principal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("POCMAP_MCP_AUTH_TOKEN", "test-secret")
    monkeypatch.setenv("POCMAP_MCP_RATE_LIMIT", "1")
    app = mcp_server._network_app("http", host="127.0.0.1")

    first = _request(app, "/not-a-route", headers={"Authorization": "Bearer wrong"})
    second = _request(app, "/not-a-route", headers={"Authorization": "Bearer wrong"})
    valid = _request(app, "/not-a-route", headers={"Authorization": "Bearer test-secret"})

    assert first.status_code == 401
    assert second.status_code == 429
    assert valid.status_code != 429


def test_invalid_client_churn_cannot_evict_authenticated_principal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("POCMAP_MCP_AUTH_TOKEN", "test-secret")
    monkeypatch.setenv("POCMAP_MCP_RATE_LIMIT", "1")
    monkeypatch.setattr(mcp_server, "_MAX_RATE_PRINCIPALS", 2)
    app = mcp_server._network_app("http", host="127.0.0.1")
    valid_headers = {"Authorization": "Bearer test-secret"}

    first = _request(app, "/not-a-route", headers=valid_headers)
    _request(
        app,
        "/not-a-route",
        headers={"Authorization": "Bearer wrong"},
        client_address=("2001:db8::1", 123),
    )
    _request(
        app,
        "/not-a-route",
        headers={"Authorization": "Bearer wrong"},
        client_address=("2001:db8::2", 123),
    )
    second = _request(app, "/not-a-route", headers=valid_headers)

    assert first.status_code != 429
    assert second.status_code == 429


@pytest.mark.parametrize("variable", ["POCMAP_MCP_RATE_LIMIT", "POCMAP_MCP_RATE_WINDOW_SECONDS"])
def test_invalid_rate_limit_configuration_fails_clearly(
    monkeypatch: pytest.MonkeyPatch, variable: str
) -> None:
    monkeypatch.setenv("POCMAP_MCP_AUTH_TOKEN", "test-secret")
    monkeypatch.setenv(variable, "not-a-number")

    with pytest.raises(SystemExit, match=variable):
        mcp_server._network_app("http", host="127.0.0.1")
