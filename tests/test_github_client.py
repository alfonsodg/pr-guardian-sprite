"""Unit and contract tests for the Sprite Connector GitHub client."""

import httpx
import pytest

from pr_guardian.config import Settings
from pr_guardian.github_client import GitHubConnectorClient


@pytest.mark.asyncio
async def test_sprite_gateway_url_and_zero_credential_headers() -> None:
    """In Sprite mode, requests go to the Sprite gateway without Authorization headers."""
    captured_requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured_requests.append(request)
        if request.url.path.endswith("/pulls/5"):
            return httpx.Response(200, json={"number": 5, "title": "Test PR", "body": "Body"})
        if request.url.path.endswith("/pulls/5/files"):
            return httpx.Response(200, json=[{"filename": "a.py", "patch": "+x=1"}])
        if request.url.path.endswith("/issues/5/comments"):
            return httpx.Response(201, json={"id": 99, "html_url": "https://github.com/o/r/pull/5#issuecomment-99"})
        return httpx.Response(403, json={"error": "blocked by connector policy"})

    transport = httpx.MockTransport(handler)
    settings = Settings(
        SPRITE_GATEWAY_BASE_URL="https://api.sprites.dev/v1/gateway/github",
        SPRITE_GITHUB_CONNECTION_ID="conn-123",
        GITHUB_TOKEN="",
    )

    async with httpx.AsyncClient(transport=transport) as http_client:
        client = GitHubConnectorClient(settings=settings, http_client=http_client)
        pr = await client.get_pull_request("octocat", "hello-world", 5)
        files = await client.get_pull_request_files("octocat", "hello-world", 5)
        comment = await client.post_pr_comment("octocat", "hello-world", 5, "Audit OK")

    assert pr["title"] == "Test PR"
    assert len(files) == 1
    assert comment["id"] == 99
    assert len(captured_requests) == 3
    for req in captured_requests:
        assert str(req.url).startswith("https://api.sprites.dev/v1/gateway/github/conn-123/repos/octocat/hello-world/")
        assert "authorization" not in {k.lower() for k in req.headers}


@pytest.mark.asyncio
async def test_gateway_policy_blocks_merge_attempt() -> None:
    """Demonstrates that privileged actions like PR merge are denied by connector policy."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "PUT" and request.url.path.endswith("/merge"):
            return httpx.Response(
                403,
                json={"message": "Forbidden by Sprite Connector deny-by-default policy"},
            )
        return httpx.Response(200, json={})

    settings = Settings(
        SPRITE_GATEWAY_BASE_URL="https://api.sprites.dev/v1/gateway/github",
        SPRITE_GITHUB_CONNECTION_ID="conn-123",
    )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
        client = GitHubConnectorClient(settings=settings, http_client=http_client)
        result = await client.probe_blocked_merge("octocat", "hello-world", 5)

    assert result["blocked"] is True
    assert result["status_code"] == 403


@pytest.mark.asyncio
async def test_default_gateway_url_omits_empty_connection_id() -> None:
    """When SPRITE_GITHUB_CONNECTION_ID is empty, gateway URL omits connection segment."""
    captured: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(str(request.url))
        return httpx.Response(200, json={"number": 1, "title": "PR", "body": ""})

    settings = Settings()
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
        client = GitHubConnectorClient(settings=settings, http_client=http_client)
        await client.get_pull_request("octocat", "hello-world", 1)

    assert captured == ["https://api.sprites.dev/v1/gateway/github/repos/octocat/hello-world/pulls/1"]
