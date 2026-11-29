"""GitHub client routed through the Fly.io Sprite Connector Gateway."""

from typing import Any

import httpx

from pr_guardian.config import Settings


class GitHubConnectorClient:
    """Async GitHub API client using Sprite Connector Gateway (zero local credentials)."""

    def __init__(self, settings: Settings, http_client: httpx.AsyncClient) -> None:
        """Initialize the connector client.

        Args:
            settings: Runtime configuration with gateway base URL and connection ID.
            http_client: Shared httpx AsyncClient instance.
        """
        self._settings = settings
        self._http = http_client

    @property
    def mode(self) -> str:
        """Return active credential mode identifier."""
        if self._settings.GITHUB_TOKEN:
            return "local-token-fallback"
        return "sprite-connector-gateway"

    def _build_url(self, api_path: str) -> str:
        """Build full request URL for either Sprite Gateway or direct GitHub API."""
        clean_path = api_path.lstrip("/")
        if self._settings.GITHUB_TOKEN:
            return f"https://api.github.com/{clean_path}"
        base = self._settings.SPRITE_GATEWAY_BASE_URL.rstrip("/")
        conn = self._settings.SPRITE_GITHUB_CONNECTION_ID.strip("/")
        return f"{base}/{conn}/{clean_path}" if conn else f"{base}/{clean_path}"

    def _headers(self) -> dict[str, str]:
        """Return request headers without embedding credentials in Sprite mode."""
        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": "pr-guardian-sprite/0.1.0",
        }
        if self._settings.GITHUB_TOKEN:
            headers["Authorization"] = f"Bearer {self._settings.GITHUB_TOKEN}"
        return headers

    async def get_pull_request(self, owner: str, repo: str, pr_number: int) -> dict[str, Any]:
        """Fetch pull request metadata."""
        url = self._build_url(f"repos/{owner}/{repo}/pulls/{pr_number}")
        resp = await self._http.get(url, headers=self._headers())
        resp.raise_for_status()
        return dict(resp.json())

    async def get_pull_request_files(
        self, owner: str, repo: str, pr_number: int
    ) -> list[dict[str, Any]]:
        """Fetch changed files and patches for a pull request."""
        url = self._build_url(f"repos/{owner}/{repo}/pulls/{pr_number}/files")
        resp = await self._http.get(url, headers=self._headers())
        resp.raise_for_status()
        return list(resp.json())

    async def post_pr_comment(
        self, owner: str, repo: str, pr_number: int, body: str
    ) -> dict[str, Any]:
        """Post an audit report comment to the pull request."""
        url = self._build_url(f"repos/{owner}/{repo}/issues/{pr_number}/comments")
        resp = await self._http.post(url, headers=self._headers(), json={"body": body})
        resp.raise_for_status()
        return dict(resp.json())

    async def probe_blocked_merge(
        self, owner: str, repo: str, pr_number: int
    ) -> dict[str, Any]:
        """Attempt a privileged PR merge to verify deny-by-default gateway enforcement."""
        url = self._build_url(f"repos/{owner}/{repo}/pulls/{pr_number}/merge")
        resp = await self._http.put(url, headers=self._headers(), json={"merge_method": "squash"})
        return {
            "attempted_action": f"PUT {url}",
            "status_code": resp.status_code,
            "blocked": resp.status_code in (401, 403),
        }
