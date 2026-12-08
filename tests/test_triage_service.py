"""Testy jednostkowe klienta AzureLanguageTriageClient z zamockowanym HTTP API Azure."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import requests

from src.azure_language_client import AzureLanguageTriageClient
from src.config import DATA_DIR, AzureLanguageSettings
from src.models import AzureAuthError, AzureRateLimitError, TicketInput
from src.retry_cache import ResponseCache, retry_with_backoff


class _FakeResponse:
    def __init__(self, status_code: int, payload: dict[str, Any] | None = None, text: str = "") -> None:
        self.status_code = status_code
        self._payload = payload or {}
        self.text = text

    @property
    def ok(self) -> bool:
        return 200 <= self.status_code < 300

    def json(self) -> dict[str, Any]:
        return self._payload


def _make_settings(max_retries: int = 2, enable_pii_check: bool = True) -> AzureLanguageSettings:
    return AzureLanguageSettings(
        endpoint="https://mock-lang.cognitiveservices.azure.com/",
        api_key="mock-key-123",
        region="norwayeast",
        max_retries=max_retries,
        enable_pii_check=enable_pii_check,
        enable_cache=True,
    )


def test_azure_language_hybrid_triage_and_cache(tmp_path: Path) -> None:
    calls: list[str] = []

    class _FakeSession:
        def post(self, url: str, headers=None, json=None, timeout=None):
            kind = json["kind"]
            calls.append(kind)
            if kind == "SentimentAnalysis":
                return _FakeResponse(
                    200,
                    {
                        "results": {
                            "documents": [
                                {
                                    "id": "1",
                                    "sentiment": "negative",
                                    "confidenceScores": {"positive": 0.02, "neutral": 0.18, "negative": 0.80},
                                }
                            ],
                            "errors": [],
                        }
                    },
                )
            if kind == "KeyPhraseExtraction":
                return _FakeResponse(
                    200,
                    {
                        "results": {
                            "documents": [
                                {"id": "1", "keyPhrases": ["dział księgowości", "Comarch ERP Optima", "HTTP 503"]}
                            ],
                            "errors": [],
                        }
                    },
                )
            if kind == "EntityRecognition":
                return _FakeResponse(
                    200,
                    {
                        "results": {
                            "documents": [
                                {
                                    "id": "1",
                                    "entities": [
                                        {"text": "503", "category": "Quantity", "subcategory": "Number"},
                                        {"text": "Comarch ERP Optima", "category": "Product"},
                                    ],
                                }
                            ],
                            "errors": [],
                        }
                    },
                )
            return _FakeResponse(200, {"results": {"documents": [{"id": "1", "entities": []}], "errors": []}})

    cache = ResponseCache(tmp_path / "cache.json")
    client = AzureLanguageTriageClient(
        _make_settings(),
        session=_FakeSession(),  # type: ignore[arg-type]
        cache=cache,
        data_dir=DATA_DIR,
    )
    ticket = TicketInput(
        ticket_id="INC-TEST-1",
        title="Cały dział księgowości nie ma dostępu do Comarch ERP Optima",
        description="Od 9:00 pojawia się HTTP 503 dla wszystkich 15 osób.",
        department="Księgowość",
    )

    res1 = client.analyze_ticket(ticket, variant="azure_language_sla_hybrid", use_cache=True)
    assert res1.category == "Awaria krytyczna"
    assert res1.priority == "Krytyczny"
    assert res1.azure_sentiment == "negative"
    assert res1.known_incident_match is True
    assert res1.sla_target_hours == 1
    assert res1.text_records_used == 4
    assert res1.cache_hit is False
    assert len(calls) == 4

    # Drugie wywolanie trafia w cache bez zapytan HTTP
    res2 = client.analyze_ticket(ticket, variant="azure_language_sla_hybrid", use_cache=True)
    assert res2.cache_hit is True
    assert len(calls) == 4


def test_invalid_api_key_raises_readable_auth_error_without_retry(tmp_path: Path) -> None:
    calls = {"n": 0}

    class _AuthFailSession:
        def post(self, url: str, headers=None, json=None, timeout=None):
            calls["n"] += 1
            return _FakeResponse(401, text="Unauthorized")

    client = AzureLanguageTriageClient(
        _make_settings(max_retries=3),
        session=_AuthFailSession(),  # type: ignore[arg-type]
        cache=ResponseCache(tmp_path / "cache.json"),
        data_dir=DATA_DIR,
    )
    ticket = TicketInput("T-401", "Brak dostępu", "Nie mogę się zalogować.")
    with pytest.raises(AzureAuthError, match="401/403"):
        client.analyze_ticket(ticket, variant="azure_language_standard", use_cache=False)
    assert calls["n"] == 1


def test_retry_with_backoff_recovers_on_transient_rate_limit() -> None:
    attempts = {"count": 0}
    sleeps: list[float] = []

    def flaky():
        attempts["count"] += 1
        if attempts["count"] < 3:
            raise requests.Timeout("timeout")
        return "ok"

    out = retry_with_backoff(
        flaky,
        max_retries=3,
        base_delay_seconds=0.5,
        retryable_exceptions=(requests.Timeout,),
        sleep_fn=sleeps.append,
    )
    assert out == "ok"
    assert attempts["count"] == 3
    assert len(sleeps) == 2
    assert sleeps[1] >= sleeps[0]


def test_rate_limit_exhausted_raises_readable_error(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr("src.retry_cache.time.sleep", lambda _s: None)

    class _Always429:
        def post(self, url: str, headers=None, json=None, timeout=None):
            return _FakeResponse(429, text="Too many requests")

    client = AzureLanguageTriageClient(
        _make_settings(max_retries=1),
        session=_Always429(),  # type: ignore[arg-type]
        cache=ResponseCache(tmp_path / "cache.json"),
        data_dir=DATA_DIR,
    )
    ticket = TicketInput("T-429", "Problem sieci", "Brak połączenia z Wi-Fi.")
    with pytest.raises(AzureRateLimitError, match="429"):
        client.analyze_ticket(ticket, variant="azure_language_standard", use_cache=False)
