from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")


@dataclass(frozen=True)
class Settings:
    app_name: str = "SlopShield"
    app_version: str = "5.0.0"
    public_base_url: str = os.getenv("PUBLIC_BASE_URL", "http://127.0.0.1:8000").rstrip("/")
    db_path: Path = Path(os.getenv("SLOPSHIELD_DB_PATH", str(BASE_DIR / "slopshield.db")))

    # Gemini API (current Interactions API)
    gemini_api_key: str = os.getenv("GEMINI_API_KEY", "").strip()
    gemini_model: str = os.getenv("GEMINI_MODEL", "gemini-4-hydrogen").strip()

    # Optional free OpenAI-compatible LLM (e.g., SiliconFlow / DeepSeek / Qwen / Groq)
    llm_api_key: str = os.getenv("LLM_API_KEY", "").strip()
    llm_base_url: str = os.getenv("LLM_BASE_URL", "https://api.siliconflow.cn/v1").rstrip("/")
    llm_model: str = os.getenv("LLM_MODEL", "deepseek-ai/DeepSeek-V3").strip()
    llm_fallback_model: str = os.getenv("LLM_FALLBACK_MODEL", "Qwen/Qwen2.5-7B-Instruct").strip()

    # Optional GitHub PAT for higher public API quota
    github_token: str = os.getenv("GITHUB_TOKEN", "").strip()

    # Luxor Agent Cloud sandbox
    luxor_api_key: str = os.getenv("LUXOR_API_KEY", "").strip()
    luxor_cli_path: str = os.getenv("LUXOR_CLI_PATH", "luxor").strip()

    # Merry Shipmas telemetry (official fetch_users_ping.py spec)
    ms_project_id: str = os.getenv("MS_PROJECT_ID", "slopshield").strip()
    ms_telemetry_endpoint: str = os.getenv(
        "MS_USERS_ENDPOINT",
        os.getenv("MS_TELEMETRY_ENDPOINT", "https://app.merryshipmas.com/api/v1/public/users"),
    ).strip()
    ms_ingest_key: str = os.getenv(
        "MS_INGEST_KEY",
        os.getenv("MS_FETCH_HMAC_SECRET", ""),
    ).strip()
    ms_fetch_hmac_secret: str = ms_ingest_key

    # Guardrails & budgets (strictly under Fetch.ai 20s SLA)
    scan_timeout_seconds: float = float(os.getenv("SCAN_TIMEOUT_SECONDS", "14"))
    llm_timeout_seconds: float = float(os.getenv("LLM_TIMEOUT_SECONDS", "9"))
    # AI triage runs in the background after the deterministic report is returned,
    # so it can afford a much longer budget (DeepSeek-V3 measured at 11-17s).
    llm_background_timeout_seconds: float = float(os.getenv("LLM_BACKGROUND_TIMEOUT_SECONDS", "30"))
    rate_limit_per_hour: int = int(os.getenv("RATE_LIMIT_PER_HOUR", "25"))
    cache_ttl_seconds: int = int(os.getenv("CACHE_TTL_SECONDS", "3600"))
    registry_cache_ttl_seconds: int = int(os.getenv("REGISTRY_CACHE_TTL_SECONDS", "86400"))


settings = Settings()
