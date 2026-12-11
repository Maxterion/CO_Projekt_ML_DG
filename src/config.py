"""Ladowanie i walidacja konfiguracji Azure AI Language ze zmiennych srodowiskowych."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

from src.models import AzureConfigurationError

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"
SAMPLE_OUTPUTS_DIR = PROJECT_ROOT / "sample_outputs"
DEFAULT_CACHE_PATH = PROJECT_ROOT / ".cache" / "triage_cache.json"
DEFAULT_USAGE_PATH = PROJECT_ROOT / ".cache" / "f0_usage.json"
F0_MONTHLY_RECORD_LIMIT = 5000

_PLACEHOLDER_KEYS = {
    "",
    "wklej-tutaj-swoj-klucz-api",
    "your-api-key",
    "changeme",
}
_PLACEHOLDER_ENDPOINTS = {
    "",
    "https://twoj-zasob.cognitiveservices.azure.com/",
}


@dataclass(frozen=True)
class AzureLanguageSettings:
    """Konfiguracja uslugi Azure AI Language (REST API)."""

    endpoint: str
    api_key: str
    region: str = "norwayeast"
    api_version: str = "2023-04-01"
    enable_pii_check: bool = True
    timeout_seconds: float = 20.0
    max_retries: int = 3
    enable_cache: bool = True

    @property
    def is_configured(self) -> bool:
        return (
            self.endpoint.strip() not in _PLACEHOLDER_ENDPOINTS
            and self.api_key.strip() not in _PLACEHOLDER_KEYS
            and self.endpoint.startswith("https://")
        )

    def validate(self) -> None:
        if self.endpoint.strip() in _PLACEHOLDER_ENDPOINTS:
            raise AzureConfigurationError(
                "Brak poprawnego AZURE_LANGUAGE_ENDPOINT w pliku .env."
            )
        if not self.endpoint.startswith("https://"):
            raise AzureConfigurationError(
                "AZURE_LANGUAGE_ENDPOINT musi zaczynać się od https://."
            )
        if self.api_key.strip() in _PLACEHOLDER_KEYS:
            raise AzureConfigurationError(
                "Brak klucza AZURE_LANGUAGE_KEY w pliku .env."
            )

    @staticmethod
    def estimate_cost_usd(text_records_used: int) -> float:
        """Wariant F0 Azure AI Language obejmuje 5000 rekordow tekstowych/mies. za $0.00."""
        _ = text_records_used
        return 0.0


def _parse_bool(raw: str | None, default: bool) -> bool:
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "tak", "on"}


def _parse_float(raw: str | None, default: float) -> float:
    if not raw:
        return default
    try:
        return float(raw)
    except ValueError:
        return default


def _parse_int(raw: str | None, default: int) -> int:
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def load_settings(env_path: Path | None = None) -> AzureLanguageSettings:
    """Wczytuje konfiguracje z .env (jesli istnieje) oraz ze zmiennych srodowiskowych."""
    target_env = env_path or (PROJECT_ROOT / ".env")
    if target_env.exists():
        load_dotenv(dotenv_path=target_env, override=False)

    return AzureLanguageSettings(
        endpoint=os.getenv("AZURE_LANGUAGE_ENDPOINT", "").strip(),
        api_key=os.getenv("AZURE_LANGUAGE_KEY", "").strip(),
        region=os.getenv("AZURE_LANGUAGE_REGION", "norwayeast").strip(),
        api_version=os.getenv("AZURE_LANGUAGE_API_VERSION", "2023-04-01").strip(),
        enable_pii_check=_parse_bool(os.getenv("ENABLE_PII_CHECK"), True),
        timeout_seconds=_parse_float(os.getenv("AZURE_TIMEOUT_SECONDS"), 20.0),
        max_retries=max(0, _parse_int(os.getenv("AZURE_MAX_RETRIES"), 3)),
        enable_cache=_parse_bool(os.getenv("ENABLE_RESPONSE_CACHE"), True),
    )
