"""Environment-driven application configuration."""

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings loaded from environment variables or .env."""

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    APP_NAME: str = Field(default="pr-guardian-sprite")
    APP_ENV: str = Field(default="development")
    LOG_LEVEL: str = Field(default="INFO")
    PORT: int = Field(default=8080)

    SPRITE_GATEWAY_BASE_URL: str = Field(
        default="https://api.sprites.dev/v1/gateway/github",
        description="Base URL for the Fly.io Sprite Connector Gateway.",
    )
    SPRITE_GITHUB_CONNECTION_ID: str = Field(
        default="default",
        description="Connector connection ID configured at the Sprite org level.",
    )

    GITHUB_WEBHOOK_SECRET: str = Field(
        default="",
        description="Optional HMAC-SHA256 webhook secret for verifying GitHub events.",
    )
    GITHUB_TOKEN: str = Field(
        default="",
        description="Local fallback token only; must remain empty inside Fly.io Sprites.",
    )

    MAX_DIFF_BYTES: int = Field(default=250_000)
    AUDIT_REPORT_DB_PATH: str = Field(default="data/audit_history.json")
    HTTP_TIMEOUT_SECONDS: float = Field(default=15.0)
