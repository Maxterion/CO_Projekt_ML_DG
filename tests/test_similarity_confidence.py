"""Testy jednostkowe wskaznika pewnosci klasyfikacji oraz detekcji duplikatow TF-IDF."""

from __future__ import annotations

from pathlib import Path

from src.azure_language_client import AzureLanguageTriageClient
from src.config import DATA_DIR, AzureLanguageSettings
from src.data_loader import filter_results
from src.models import ExtractedEntities, TicketInput, TriageResult
from src.retry_cache import ResponseCache
from src.similarity import (
    analyze_queue_duplicates,
    annotate_queue_duplicates,
    detect_duplicate_pairs,
    find_similar_in_queue,
)


class _SimpleResponse:
    def __init__(self, payload: dict) -> None:
        self.status_code = 200
        self.ok = True
        self.text = ""
        self.headers: dict[str, str] = {}
        self._payload = payload

    def json(self) -> dict:
        return self._payload


class _MockNlpSession:
    def post(self, url: str, headers=None, json=None, timeout=None):
        kind = json["kind"]
        docs = json["analysisInput"]["documents"]
        if kind == "SentimentAnalysis":
            return _SimpleResponse(
                {"results": {"documents": [{"id": d["id"], "sentiment": "negative", "confidenceScores": {"negative": 0.75}} for d in docs], "errors": []}}
            )
        if kind == "KeyPhraseExtraction":
            return _SimpleResponse(
                {"results": {"documents": [{"id": d["id"], "keyPhrases": [d["text"][:30]]} for d in docs], "errors": []}}
            )
        return _SimpleResponse(
            {"results": {"documents": [{"id": d["id"], "entities": []} for d in docs], "errors": []}}
        )


def test_confidence_score_separates_clear_and_ambiguous_tickets(tmp_path: Path) -> None:
    settings = AzureLanguageSettings(
        endpoint="https://mock-lang.cognitiveservices.azure.com/",
        api_key="mock-key",
        region="norwayeast",
    )
    client = AzureLanguageTriageClient(
        settings,
        session=_MockNlpSession(),  # type: ignore[arg-type]
        cache=ResponseCache(tmp_path / "cache.json"),
        data_dir=DATA_DIR,
    )

    clear_ticket = TicketInput(
        "C-1",
        "Błąd 503 w Comarch ERP Optima w całym dziale",
        "Od rana cały dział księgowości nie może otworzyć Comarch ERP Optima z powodu błędu HTTP 503.",
    )
    vague_ticket = TicketInput(
        "C-2",
        "Dziwne zachowanie stanowiska po przeprowadzce",
        "Od rana wszystko reaguje inaczej niż wczoraj i trudno określić źródło utrudnień.",
    )

    res_clear = client.analyze_ticket(clear_ticket, use_cache=False)
    res_vague = client.analyze_ticket(vague_ticket, use_cache=False)

    assert res_clear.confidence_score >= 0.85
    assert res_clear.needs_human_review is False

    assert res_vague.confidence_score < 0.65
    assert res_vague.needs_human_review is True


def test_tfidf_duplicate_detection_handles_polish_inflection_and_filters() -> None:
    t1 = TriageResult(
        ticket_id="INC-A1",
        title="Błąd 503 w Comarch ERP Optima w całym dziale",
        department="Finanse",
        variant="azure_language_sla_hybrid",
        category="Awaria krytyczna",
        priority="Krytyczny",
        entities=ExtractedEntities(system_name="Comarch ERP Optima", error_code="503"),
        summary="Awaria Comarch ERP Optima 503",
        suggested_action="Restart IIS",
        draft_reply="Pracujemy.",
        azure_key_phrases=["Comarch ERP Optima", "HTTP 503", "dział finansów"],
        redacted_text="Błąd 503 w Comarch ERP Optima w całym dziale. Żaden pracownik nie może uruchomić faktur w Comarch ERP Optima, komunikat HTTP 503.",
    )
    t2_dup = TriageResult(
        ticket_id="INC-A2",
        title="Brak dostępu do faktur w Optimie - komunikat 503",
        department="Księgowość",
        variant="azure_language_sla_hybrid",
        category="Awaria krytyczna",
        priority="Krytyczny",
        entities=ExtractedEntities(system_name="Comarch ERP Optima", error_code="503"),
        summary="Nie działa fakturowanie Comarch ERP Optima 503",
        suggested_action="Restart IIS",
        draft_reply="Pracujemy.",
        azure_key_phrases=["fakturowanie w Optimie", "błąd 503", "Comarch ERP"],
        redacted_text="Brak dostępu do faktur w Optimie - komunikat 503. Pracownicy księgowości otrzymują HTTP 503 przy otwieraniu Comarch ERP Optima.",
    )
    t3_other = TriageResult(
        ticket_id="INC-B1",
        title="Pęknięta matryca w laptopie Dell Latitude 5430",
        department="Logistyka",
        variant="azure_language_sla_hybrid",
        category="Sprzęt",
        priority="Wysoki",
        entities=ExtractedEntities(device="laptop Dell Latitude 5430"),
        summary="Uszkodzony ekran laptopa",
        suggested_action="Serwis",
        draft_reply="Pracujemy.",
        azure_key_phrases=["pęknięta matryca", "Dell Latitude 5430"],
        redacted_text="Pęknięta matryca w laptopie Dell Latitude 5430. Laptop spadł z biurka i ekran jest czarny.",
    )

    annotated = annotate_queue_duplicates([t1, t2_dup, t3_other], threshold=0.45)
    assert annotated[0].duplicate_of == ""
    assert annotated[1].duplicate_of == "INC-A1"
    assert annotated[1].similarity_score >= 0.45
    assert annotated[2].duplicate_of == ""

    pairs = detect_duplicate_pairs([t1, t2_dup, t3_other], threshold=0.45)
    assert len(pairs) == 1
    assert pairs[0]["primary_ticket_id"] == "INC-A1"
    assert pairs[0]["duplicate_ticket_id"] == "INC-A2"

    combo_annotated, combo_pairs = analyze_queue_duplicates([t1, t2_dup, t3_other], threshold=0.45)
    assert combo_annotated == annotated
    assert combo_pairs == pairs

    only_dups = filter_results(annotated, only_duplicates=True)
    assert [r.ticket_id for r in only_dups] == ["INC-A2"]

    live_probe = TriageResult(
        ticket_id="LIVE-99",
        title="HTTP 503 przy otwieraniu Comarch ERP Optima",
        department="Księgowość",
        variant="azure_language_sla_hybrid",
        category="Awaria krytyczna",
        priority="Krytyczny",
        entities=ExtractedEntities(system_name="Comarch ERP Optima", error_code="503"),
        summary="Comarch ERP Optima zwraca 503",
        suggested_action="Restart",
        draft_reply="OK",
        redacted_text="HTTP 503 przy otwieraniu Comarch ERP Optima dla zespołu księgowości.",
    )
    sim_matches = find_similar_in_queue(live_probe, [t1, t3_other], threshold=0.38)
    assert len(sim_matches) == 1
    assert sim_matches[0]["ticket_id"] == "INC-A1"
