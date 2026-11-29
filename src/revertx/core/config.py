"""Typed runtime configuration loaded exclusively from environment variables."""

from __future__ import annotations

from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class RevertXSettings(BaseSettings):
    """Application settings for RevertX loaded from environment or .env."""

    model_config = SettingsConfigDict(
        env_prefix="REVERTX_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    ledger_db_url: str = Field(
        default="sqlite+aiosqlite:///./revertx_ledger.db",
        description="Async SQLAlchemy URL for the isolated RevertX append-only ledger.",
    )
    policy_path: Path = Field(
        default=Path("policies/policy.yaml"),
        description="Path to the YAML safety policy configuration.",
    )
    telegram_bot_token: str | None = Field(
        default=None,
        description="Telegram Bot API token for human-in-the-loop approvals.",
    )
    telegram_chat_id: str | None = Field(
        default=None,
        description="Target Telegram chat ID for approval alerts.",
    )
    telegram_webhook_secret: str | None = Field(
        default=None,
        description="Expected X-Telegram-Bot-Api-Secret-Token header for webhook mode.",
    )
    telegram_allowed_user_ids: list[str] = Field(
        default_factory=list,
        description="Allowlisted Telegram user IDs permitted to approve/reject actions.",
    )
    api_token: str | None = Field(
        default=None,
        description="Bearer API token protecting HTTP gateway and dashboard endpoints.",
    )
    allowed_ips: list[str] = Field(
        default_factory=lambda: ["127.0.0.1", "::1", "testclient"],
        description="Client IP allowlist for HTTP surfaces (empty list denies all).",
    )
    trusted_proxies: list[str] = Field(
        default_factory=list,
        description="Trusted reverse-proxy IPs permitted to pass X-Forwarded-For / Forwarded.",
    )
    approval_timeout_seconds: int = Field(
        default=120,
        ge=1,
        description="Seconds before a pending approval fails closed.",
    )
    demo_db_path: Path = Field(
        default=Path("demo_store/demo_store.db"),
        description="Path to the local SQLite demo e-commerce sandbox database.",
    )
    upstream_base_url: str | None = Field(
        default=None,
        description="Base URL of the upstream REST API wrapped by http_gateway.",
    )
    allow_local_upstream: bool = Field(
        default=False,
        description="Allow http_gateway to connect to private/loopback upstreams.",
    )
    shadow_mode: bool = Field(
        default=False,
        description="Run writes in dry-run shadow mode without executing mutations.",
    )


def get_settings() -> RevertXSettings:
    """Return a fresh settings instance bound to current environment variables."""
    return RevertXSettings()
