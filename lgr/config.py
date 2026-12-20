"""Typed configuration loaded from ``LGR_``-prefixed environment variables (12-factor)."""

from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict

Effort = Literal["low", "medium", "high", "xhigh", "max"]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_prefix="LGR_", extra="ignore")

    env: Literal["dev", "test", "prod"] = "dev"
    service_name: str = "llm-guardrails"

    policy_path: str = "policies/default.yaml"

    # --- Optional LLM judge for ambiguous injection scores. "none" = heuristics only.
    judge_provider: Literal["none", "claude", "keyword"] = "none"
    claude_model: str = "claude-opus-5-5"
    judge_effort: Effort = "low"
    judge_max_tokens: int = 4096
    claude_fallbacks: bool = True  # server-side refusal fallback (beta)

    # --- Upstream for the /v1/messages proxy. "echo" is an offline stand-in.
    upstream_provider: Literal["claude", "echo"] = "echo"
    upstream_effort: Effort | None = None  # only applied when the client did not set one

    # --- Audit log: JSON lines file; empty = in-memory ring buffer only.
    audit_path: str = ""
    audit_memory_records: int = 5000

    # --- Auth. "api_key:app1|app2" entries, comma-separated; "*" = any app. Dev default only.
    api_keys: str = "dev-key:*"
    require_auth: bool = True
    max_text_chars: int = 200_000

    otel_enabled: bool = False
    otel_endpoint: str = "http://localhost:4317"

    def key_apps(self) -> dict[str, set[str]]:
        out: dict[str, set[str]] = {}
        for entry in self.api_keys.split(","):
            if ":" not in entry:
                continue
            key, apps = entry.strip().split(":", 1)
            out[key] = {a for a in apps.split("|") if a}
        return out


@lru_cache
def get_settings() -> Settings:
    return Settings()
