"""Testy jednostkowe klienta AzureLanguageTriageClient (Batch API, Retry-After, cache cloud_nlp, ITIL 2D, PII)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import requests

from src.azure_language_client import AzureLanguageTriageClient
from src.config import DATA_DIR, AzureLanguageSettings
from src.models import AzureAuthError, AzureRateLimitError, AzureServiceError, TicketInput
from src.pii import filter_and_redact_pii
from src.retry_cache import (
    F0UsageTracker,
    ResponseCache,
    count_azure_text_records,
    parse_retry_after_seconds,
    retry_with_backoff,
)


class _FakeResponse:
    def __init__(
        self,
        status_code: int,
        payload: dict[str, Any] | None = None,
        text: str = "",
        headers: dict[str, str] | None = None,
    ) -> None:
        self.status_code = status_code
        self._payload = payload or {}
        self.text = text
        self.headers = headers or {}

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


def test_azure_language_hybrid_triage_and_shared_cloud_nlp_cache(tmp_path: Path) -> None:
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
    assert res1.ticket_type == "Incydent"
    assert res1.azure_sentiment == "negative"
    assert res1.known_incident_match is True
    assert res1.sla_target_hours == 1
    assert res1.text_records_used == 4
    assert res1.cache_hit is False
    assert len(calls) == 4

    # Drugie wywolanie (nawet dla innego wariantu!) wspoldzieli cache cloud_nlp i zuzywa 0 rekordow F0
    res2 = client.analyze_ticket(ticket, variant="azure_language_standard", use_cache=True)
    assert res2.cache_hit is True
    assert res2.text_records_used == 0
    assert len(calls) == 4


def test_batch_api_chunks_documents_by_azure_limits(tmp_path: Path) -> None:
    """Weryfikuje ze 7 zgloszen leci w 1 paczce po 7 dla Sentiment/KeyPhrases i 2 paczkach (5+2) dla NER/PII."""
    batch_Log: list[tuple[str, int]] = []

    class _BatchSession:
        def post(self, url: str, headers=None, json=None, timeout=None):
            kind = json["kind"]
            docs_in = json["analysisInput"]["documents"]
            batch_Log.append((kind, len(docs_in)))
            docs_out = []
            for d in docs_in:
                did = d["id"]
                if kind == "SentimentAnalysis":
                    docs_out.append({"id": did, "sentiment": "neutral", "confidenceScores": {"neutral": 0.9}})
                elif kind == "KeyPhraseExtraction":
                    docs_out.append({"id": did, "keyPhrases": [" Jira ", "raporty"]})
                else:
                    docs_out.append({"id": did, "entities": []})
            return _FakeResponse(200, {"results": {"documents": docs_out, "errors": []}})

    client = AzureLanguageTriageClient(
        _make_settings(),
        session=_BatchSession(),  # type: ignore[arg-type]
        cache=ResponseCache(tmp_path / "batch_cache.json"),
        data_dir=DATA_DIR,
    )
    tickets = [
        TicketInput(f"B-{i}", f"Prośba o dostęp nr {i} w Jira", "Proszę o nadanie uprawnień w wolnej chwili.")
        for i in range(7)
    ]
    results = client.analyze_tickets_batch(tickets, variant="azure_language_sla_hybrid", use_cache=True)
    assert len(results) == 7
    assert all(r.ticket_type == "Wniosek usługowy" for r in results)
    assert all(r.priority == "Niski" for r in results)
    # 1x Sentiment(7), 1x KeyPhrases(7), 2x NER(5+2), 2x PII(5+2) = 6 zapytan zamiast 28!
    assert len(batch_Log) == 6
    assert ("SentimentAnalysis", 7) in batch_Log
    assert ("EntityRecognition", 5) in batch_Log
    assert ("EntityRecognition", 2) in batch_Log


def test_itil_service_request_and_no_false_negative_error_code_from_usr_id(tmp_path: Path) -> None:
    class _NeutralSession:
        def post(self, url: str, headers=None, json=None, timeout=None):
            kind = json["kind"]
            if kind == "SentimentAnalysis":
                return _FakeResponse(200, {"results": {"documents": [{"id": "1", "sentiment": "neutral", "confidenceScores": {"neutral": 0.9}}], "errors": []}})
            if kind == "KeyPhraseExtraction":
                return _FakeResponse(200, {"results": {"documents": [{"id": "1", "keyPhrases": ["konto USR-204", "Adobe Creative Cloud"]}], "errors": []}})
            return _FakeResponse(200, {"results": {"documents": [{"id": "1", "entities": [{"text": "USR-204", "category": "PersonType", "confidenceScore": 0.65}]}], "errors": []}})

    client = AzureLanguageTriageClient(
        _make_settings(),
        session=_NeutralSession(),  # type: ignore[arg-type]
        cache=ResponseCache(tmp_path / "cache.json"),
        data_dir=DATA_DIR,
    )
    ticket = TicketInput(
        "INC-006",
        "Prośba o instalację Adobe Creative Cloud na nowym laptopie",
        "Konto USR-204 potrzebuje instalacji pakietu Adobe Creative Cloud na laptopie w wolnym terminie.",
    )
    res = client.analyze_ticket(ticket, variant="azure_language_sla_hybrid", use_cache=False)
    assert res.category == "Oprogramowanie"
    assert res.ticket_type == "Wniosek usługowy"
    assert res.priority == "Niski"
    assert res.entities.error_code == ""
    assert res.pii_detected is False


def test_active_polish_pii_redaction_masks_sensitive_data_and_ignores_noise() -> None:
    raw_text = (
        "Pracownik Jan Kowalski (konto USR-204, PESEL 92051412345, tel. +48 601 234 567, "
        "jan.kowalski@firma.pl) podał hasło: Tajne123! na stanowisku konsultanta."
    )
    azure_pii = [
        {"text": "Jan Kowalski", "category": "Person", "confidenceScore": 0.96, "offset": 10, "length": 12},
        {"text": "USR-204", "category": "Person", "confidenceScore": 0.90},
        {"text": "konsultanta", "category": "PersonType", "confidenceScore": 0.95},
    ]
    red = filter_and_redact_pii(raw_text, azure_pii)
    assert red.detected is True
    assert "Person" in red.categories
    assert "PLNationalID" in red.categories
    assert "PhoneNumber" in red.categories
    assert "Email" in red.categories
    assert "Secret" in red.categories
    assert "PersonType" not in red.categories
    assert "[OSOBA]" in red.redacted_text
    assert "[PESEL]" in red.redacted_text
    assert "[TELEFON]" in red.redacted_text
    assert "[EMAIL]" in red.redacted_text
    assert "[HASŁO_UKRYTE]" in red.redacted_text
    assert "USR-204" in red.redacted_text
    assert "92051412345" not in red.redacted_text
    assert "Tajne123!" not in red.redacted_text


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


def test_retry_with_backoff_respects_retry_after_header() -> None:
    assert parse_retry_after_seconds({"Retry-After": "7"}) == 7.0
    assert parse_retry_after_seconds({"x-ms-retry-after-ms": "2500"}) == 2.5

    sleeps: list[float] = []
    attempts = {"n": 0}

    class _HintedError(Exception):
        def __init__(self, hint: float) -> None:
            super().__init__("rate limited")
            self.retry_after_seconds = hint

    def flaky():
        attempts["n"] += 1
        if attempts["n"] == 1:
            raise _HintedError(6.5)
        return "done"

    out = retry_with_backoff(
        flaky,
        max_retries=2,
        base_delay_seconds=0.5,
        retryable_exceptions=(_HintedError,),
        sleep_fn=sleeps.append,
    )
    assert out == "done"
    assert len(sleeps) == 1
    assert sleeps[0] >= 6.5


def test_rate_limit_exhausted_raises_readable_error(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr("src.retry_cache.time.sleep", lambda _s: None)

    class _Always429:
        def post(self, url: str, headers=None, json=None, timeout=None):
            return _FakeResponse(429, text="Too many requests", headers={"Retry-After": "1"})

    client = AzureLanguageTriageClient(
        _make_settings(max_retries=1),
        session=_Always429(),  # type: ignore[arg-type]
        cache=ResponseCache(tmp_path / "cache.json"),
        data_dir=DATA_DIR,
    )
    ticket = TicketInput("T-429", "Problem sieci", "Brak połączenia z Wi-Fi.")
    with pytest.raises(AzureRateLimitError, match="429"):
        client.analyze_ticket(ticket, variant="azure_language_standard", use_cache=False)


def test_partial_batch_document_error_raises_and_does_not_cache(tmp_path: Path) -> None:
    class _PartialErrorSession:
        def post(self, url: str, headers=None, json=None, timeout=None):
            return _FakeResponse(
                200,
                {
                    "results": {
                        "documents": [{"id": "0", "sentiment": "neutral", "confidenceScores": {}}],
                        "errors": [{"id": "1", "error": {"message": "Invalid document text"}}],
                    }
                },
            )

    cache = ResponseCache(tmp_path / "cache.json")
    client = AzureLanguageTriageClient(
        _make_settings(),
        session=_PartialErrorSession(),  # type: ignore[arg-type]
        cache=cache,
        data_dir=DATA_DIR,
    )
    tickets = [
        TicketInput("B-0", "Poprawne zgłoszenie", "Opis problemu z VPN."),
        TicketInput("B-1", "Drugie zgłoszenie", "Opis drugiego problemu."),
    ]
    with pytest.raises(AzureServiceError, match="id=1"):
        client.analyze_tickets_batch(tickets, use_cache=True)
    assert len(cache) == 0


def test_pii_regex_does_not_false_positive_on_guids_bitlocker_or_hex() -> None:
    technical_text = (
        "Identyfikator sesji d50d8886-7e35-4e23-8891-84d2616ed18d, "
        "klucz BitLocker 123-456-789-012, serwer 192.168.123.105, kod 0x12345678901."
    )
    red = filter_and_redact_pii(technical_text, None)
    assert red.detected is False
    assert red.redacted_text == technical_text


def test_pii_scrubs_key_phrases_and_summary_in_hybrid_result(tmp_path: Path) -> None:
    class _PiiLeakSession:
        def post(self, url: str, headers=None, json=None, timeout=None):
            kind = json["kind"]
            if kind == "SentimentAnalysis":
                return _FakeResponse(200, {"results": {"documents": [{"id": "1", "sentiment": "negative", "confidenceScores": {"negative": 0.8}}], "errors": []}})
            if kind == "KeyPhraseExtraction":
                return _FakeResponse(200, {"results": {"documents": [{"id": "1", "keyPhrases": ["Pracownik Jan Kowalski", "SAP GUI"]}], "errors": []}})
            if kind == "EntityRecognition":
                return _FakeResponse(200, {"results": {"documents": [{"id": "1", "entities": [{"text": "SAP GUI", "category": "Product"}]}], "errors": []}})
            return _FakeResponse(
                200,
                {
                    "results": {
                        "documents": [
                            {
                                "id": "1",
                                "entities": [{"text": "Jan Kowalski", "category": "Person", "confidenceScore": 0.95}],
                            }
                        ],
                        "errors": [],
                    }
                },
            )

    client = AzureLanguageTriageClient(
        _make_settings(),
        session=_PiiLeakSession(),  # type: ignore[arg-type]
        cache=ResponseCache(tmp_path / "cache.json"),
        data_dir=DATA_DIR,
    )
    t = TicketInput("T-LEAK", "Problem z SAP GUI", "Pracownik Jan Kowalski nie może uruchomić SAP GUI.")
    res = client.analyze_ticket(t, variant="azure_language_sla_hybrid", use_cache=False)
    assert res.pii_detected is True
    assert "Jan Kowalski" not in res.summary
    assert "Jan Kowalski" not in " ".join(res.azure_key_phrases)
    assert "[OSOBA]" in res.summary


def test_persistent_f0_usage_tracker_counts_real_calls_and_ignores_cache_hits(tmp_path: Path) -> None:
    assert count_azure_text_records("Krótki opis") == 1
    assert count_azure_text_records("a" * 1000) == 1
    assert count_azure_text_records("a" * 1001) == 2
    assert count_azure_text_records("a" * 2500) == 3

    class _OkSession:
        def post(self, url: str, headers=None, json=None, timeout=None):
            kind = json["kind"]
            docs = json["analysisInput"]["documents"]
            if kind == "SentimentAnalysis":
                return _FakeResponse(
                    200,
                    {"results": {"documents": [{"id": d["id"], "sentiment": "neutral", "confidenceScores": {}} for d in docs], "errors": []}},
                )
            if kind == "KeyPhraseExtraction":
                return _FakeResponse(
                    200,
                    {"results": {"documents": [{"id": d["id"], "keyPhrases": ["VPN"]} for d in docs], "errors": []}},
                )
            return _FakeResponse(
                200,
                {"results": {"documents": [{"id": d["id"], "entities": []} for d in docs], "errors": []}},
            )

    usage_file = tmp_path / "f0_usage.json"
    tracker = F0UsageTracker(usage_file, monthly_limit=5000)
    settings = _make_settings()
    client = AzureLanguageTriageClient(
        settings,
        session=_OkSession(),  # type: ignore[arg-type]
        cache=ResponseCache(tmp_path / "cache.json"),
        usage_tracker=tracker,
        data_dir=DATA_DIR,
    )

    # 1. Pierwsze wywolanie dla tekstu >1000 znakow (2 rekordy na zadanie x 4 zadania = 8 rekordow F0)
    long_desc = "Problem z połączeniem VPN. " * 45  # > 1000 znakow
    t_long = TicketInput("T-LONG", "Brak VPN", long_desc)
    res1 = client.analyze_ticket(t_long, use_cache=True)
    assert res1.text_records_used == 8

    # Nowa instancja F0UsageTracker czyta trwaly stan z dysku (symulacja F5 / restartu serwera)
    reloaded_tracker = F0UsageTracker(usage_file, monthly_limit=5000)
    summary1 = reloaded_tracker.get_monthly_summary(endpoint=settings.endpoint)
    assert summary1["text_records_used"] == 8
    assert summary1["http_requests"] == 4
    assert summary1["by_task"]["SentimentAnalysis"] == 2

    # 2. Trafienie w cache nie podbija licznika F0 (+0)
    res2 = client.analyze_ticket(t_long, use_cache=True)
    assert res2.cache_hit is True
    assert res2.text_records_used == 0
    assert reloaded_tracker.get_monthly_summary(endpoint=settings.endpoint)["text_records_used"] == 8

    # 3. Izolacja innego zasobu oraz reset licznika
    other_summary = reloaded_tracker.get_monthly_summary(endpoint="https://other-res.cognitiveservices.azure.com/")
    assert other_summary["text_records_used"] == 0

    reloaded_tracker.reset_monthly_usage(endpoint=settings.endpoint)
    assert reloaded_tracker.get_monthly_summary(endpoint=settings.endpoint)["text_records_used"] == 0


