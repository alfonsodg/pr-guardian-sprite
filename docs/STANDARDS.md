# Development Standards

## Stack & Tooling

- **Language**: Python (latest stable, `>=3.11`)
- **Package Manager**: `uv` (mandatory)
- **Web Framework**: FastAPI + Uvicorn
- **HTTP Client**: `httpx` (async)
- **Config**: `pydantic-settings` (env-driven, no hardcoded URLs or tokens)
- **Testing**: `pytest` + `pytest-asyncio` (TDD: Red -> Green -> Refactor)
- **Linting & Formatting**: `ruff check` and `ruff format`

## Architecture & Security Principles

- **Zero-Credential Sandbox**: Inside a Fly.io Sprite, the agent never stores
  `GITHUB_TOKEN` or API keys. All GitHub calls route through the Sprite
  Connector Gateway (`SPRITE_GATEWAY_BASE_URL`).
- **Least-Privilege Policy**: The GitHub connector policy only allows `GET` on
  PR metadata/files and `POST` on PR issue comments.
- **File Size & Modularity**: Keep every module under 300 lines with a single
  clear responsibility.
- **Observability**: Structured JSON logging (`ERROR`, `WARN`, `INFO`, `DEBUG`),
  never logging secrets or raw tokens, plus `/health` endpoint.
