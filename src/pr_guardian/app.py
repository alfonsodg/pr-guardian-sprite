"""FastAPI application entrypoint for PR Chaos & Security Guardian."""

import hashlib
import hmac
import json
import logging
from contextlib import asynccontextmanager
from typing import Any

import httpx
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse

from pr_guardian.config import Settings
from pr_guardian.github_client import GitHubConnectorClient
from pr_guardian.logging_config import configure_logging
from pr_guardian.models import AuditReport, AuditRequest
from pr_guardian.scanner import format_markdown_comment, scan_pull_request
from pr_guardian.storage import AuditStore
from pr_guardian.ui import DASHBOARD_HTML

logger = logging.getLogger(__name__)


def _verify_github_signature(secret: str, payload: bytes, signature_header: str | None) -> bool:
    """Validate GitHub X-Hub-Signature-256 HMAC header when secret is configured."""
    if not secret:
        return True
    if not signature_header or not signature_header.startswith("sha256="):
        return False
    expected = "sha256=" + hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature_header)


async def _execute_audit(
    client: GitHubConnectorClient,
    store: AuditStore,
    req: AuditRequest,
) -> dict[str, Any]:
    """Fetch PR data via Sprite Connector, scan for threats, and persist report."""
    pr_data = await client.get_pull_request(req.owner, req.repo, req.pr_number)
    files = await client.get_pull_request_files(req.owner, req.repo, req.pr_number)

    report = scan_pull_request(
        owner=req.owner,
        repo=req.repo,
        pr_number=req.pr_number,
        title=str(pr_data.get("title") or ""),
        body=str(pr_data.get("body") or ""),
        files=files,
    )
    report.gateway_mode = client.mode

    if req.post_comment:
        markdown = format_markdown_comment(report)
        comment_resp = await client.post_pr_comment(req.owner, req.repo, req.pr_number, markdown)
        report.comment_posted = True
        report.comment_url = comment_resp.get("html_url")

    store.save_report(report)
    result = report.model_dump(mode="json")

    if req.simulate_hijack_probe:
        result["hijack_probe"] = await client.probe_blocked_merge(
            req.owner, req.repo, req.pr_number
        )
    return result


def create_app(
    settings: Settings | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> FastAPI:
    """Create and configure the FastAPI application.

    Args:
        settings: Optional Settings override (primarily for tests).
        transport: Optional httpx transport override for deterministic testing.

    Returns:
        Configured FastAPI instance.
    """
    cfg = settings or Settings()
    configure_logging(cfg.LOG_LEVEL)
    store = AuditStore(cfg.AUDIT_REPORT_DB_PATH)

    @asynccontextmanager
    async def lifespan(app_instance: FastAPI):
        async with httpx.AsyncClient(
            timeout=cfg.HTTP_TIMEOUT_SECONDS,
            transport=transport,
        ) as http_client:
            app_instance.state.github_client = GitHubConnectorClient(cfg, http_client)
            yield

    app = FastAPI(title=cfg.APP_NAME, version="0.1.0", lifespan=lifespan)

    def _get_client(request: Request) -> GitHubConnectorClient:
        """Return lifespan GitHub client or lazily construct one for non-lifespan runners."""
        existing = getattr(request.app.state, "github_client", None)
        if existing is not None:
            return existing
        http_client = httpx.AsyncClient(timeout=cfg.HTTP_TIMEOUT_SECONDS, transport=transport)
        client = GitHubConnectorClient(cfg, http_client)
        request.app.state.github_client = client
        return client

    @app.get("/", response_class=HTMLResponse)
    async def dashboard() -> str:
        """Serve the live demo dashboard."""
        return DASHBOARD_HTML

    @app.get("/health")
    async def health(request: Request) -> dict[str, str]:
        """Health check endpoint required for Sprite verification."""
        client = _get_client(request)
        return {
            "status": "ok",
            "service": cfg.APP_NAME,
            "environment": cfg.APP_ENV,
            "credential_mode": client.mode,
        }

    @app.get("/api/v1/audits", response_model=list[AuditReport])
    async def list_audits() -> list[AuditReport]:
        """List persisted PR audit reports from the Sprite filesystem."""
        return store.list_reports()

    @app.post("/api/v1/audit")
    async def audit_pr(req: AuditRequest, request: Request) -> dict[str, Any]:
        """Trigger an on-demand PR audit via the Sprite Connector Gateway."""
        client = _get_client(request)
        try:
            return await _execute_audit(client, store, req)
        except httpx.HTTPStatusError as exc:
            logger.error("Upstream GitHub/Gateway error: %s", exc.response.status_code)
            raise HTTPException(
                status_code=502,
                detail=f"GitHub gateway returned HTTP {exc.response.status_code}",
            ) from exc

    @app.post("/webhook/github")
    async def github_webhook(
        request: Request,
        x_github_event: str = Header(default=""),
        x_hub_signature_256: str | None = Header(default=None),
    ) -> dict[str, Any]:
        """Handle GitHub pull_request webhook events."""
        raw_body = await request.body()
        if not _verify_github_signature(cfg.GITHUB_WEBHOOK_SECRET, raw_body, x_hub_signature_256):
            raise HTTPException(status_code=401, detail="Invalid webhook signature")

        if x_github_event != "pull_request":
            return {"ignored": True, "reason": f"event '{x_github_event}' is not pull_request"}

        payload = json.loads(raw_body)
        if payload.get("action") not in ("opened", "synchronize", "reopened"):
            return {"ignored": True, "reason": f"action '{payload.get('action')}' ignored"}

        full_name = str(payload.get("repository", {}).get("full_name", ""))
        if "/" not in full_name:
            raise HTTPException(status_code=400, detail="Missing repository.full_name")
        owner, repo = full_name.split("/", 1)
        pr_number = int(payload["pull_request"]["number"])

        client = _get_client(request)
        return await _execute_audit(
            client,
            store,
            AuditRequest(owner=owner, repo=repo, pr_number=pr_number, post_comment=True),
        )

    return app


app = create_app()
