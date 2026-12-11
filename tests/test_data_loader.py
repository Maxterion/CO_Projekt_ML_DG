"""Testy jednostkowe dla wczytywania, walidacji, filtrowania i eksportu danych (w tym maskowania PII)."""

from __future__ import annotations

import json

from pathlib import Path

import pytest

from src.config import DATA_DIR
from src.data_loader import (
    export_results_csv_bytes,
    export_results_json_bytes,
    filter_results,
    load_eval_dataframe,
    load_tickets_csv,
    results_to_dataframe,
)
from src.models import AppInputError, ExtractedEntities, ToolCallRecord, TriageResult


def _sample_result(
    ticket_id: str,
    category: str,
    priority: str,
    known_incident: bool = False,
    system_name: str = "VPN",
    ticket_type: str = "Incydent",
    pii_detected: bool = False,
    title: str | None = None,
    redacted_text: str = "",
) -> TriageResult:
    return TriageResult(
        ticket_id=ticket_id,
        title=title or f"Zgłoszenie {ticket_id}",
        department="IT",
        variant="azure_language_sla_hybrid",
        category=category,
        priority=priority,
        ticket_type=ticket_type,
        entities=ExtractedEntities(system_name=system_name),
        summary="Krótkie podsumowanie",
        suggested_action="Sprawdź logi",
        draft_reply="Pracujemy nad zgłoszeniem.",
        known_incident_match=known_incident,
        pii_detected=pii_detected,
        pii_categories=["Email"] if pii_detected else [],
        redacted_text=redacted_text,
    )


def test_load_demo_csv_has_at_least_50_records() -> None:
    tickets = load_tickets_csv(DATA_DIR / "tickets_demo.csv")
    assert len(tickets) >= 50
    assert tickets[0].ticket_id == "INC-001"


def test_load_eval_csv_has_at_least_30_records() -> None:
    df = load_eval_dataframe(DATA_DIR / "tickets_eval.csv")
    assert len(df) >= 30
    assert df.iloc[0]["ticket_id"] == "EVAL-01"


def test_load_empty_csv_raises_app_input_error() -> None:
    with pytest.raises(AppInputError, match="pusty"):
        load_tickets_csv(b"")


def test_load_missing_columns_raises_app_input_error() -> None:
    bad_csv = "id,tytul\n1,Cos nie dziala\n".encode("utf-8")
    with pytest.raises(AppInputError, match="Brak wymaganych kolumn"):
        load_tickets_csv(bad_csv)


def test_load_empty_description_row_raises_app_input_error() -> None:
    bad_csv = "ticket_id,title,description\nT-1,Brak sieci,\n".encode("utf-8")
    with pytest.raises(AppInputError, match="Opis zgłoszenia nie może być pusty"):
        load_tickets_csv(bad_csv)


def test_filter_and_export_results_with_pii_masking() -> None:
    items = [
        _sample_result("T-1", "Sieć i VPN", "Wysoki", known_incident=True, system_name="Cisco AnyConnect"),
        _sample_result(
            "T-2",
            "Dostępy i konta",
            "Niski",
            ticket_type="Wniosek usługowy",
            pii_detected=True,
            title="Konto dla jan.kowalski@firma.pl",
            redacted_text="Konto dla [EMAIL]. Opis.",
        ),
        _sample_result("T-3", "Awaria krytyczna", "Krytyczny", known_incident=True, system_name="Comarch ERP"),
    ]
    filtered = filter_results(items, categories=["Sieć i VPN", "Awaria krytyczna"], only_known_incidents=True)
    assert [r.ticket_id for r in filtered] == ["T-1", "T-3"]

    by_type = filter_results(items, ticket_types=["Wniosek usługowy"], only_pii=True)
    assert [r.ticket_id for r in by_type] == ["T-2"]

    by_search = filter_results(items, search_query="Comarch")
    assert [r.ticket_id for r in by_search] == ["T-3"]

    csv_masked = export_results_csv_bytes(items, mask_pii=True).decode("utf-8-sig")
    assert "[EMAIL]" in csv_masked
    assert "jan.kowalski@firma.pl" not in csv_masked

    json_parsed = json.loads(export_results_json_bytes(items, mask_pii=True).decode("utf-8"))
    assert len(json_parsed) == 3
    assert json_parsed[1]["title"] == "Konto dla [EMAIL]"


def test_empty_results_dataframe_and_csv_export_keep_schema() -> None:
    df_empty = results_to_dataframe([])
    assert "ticket_id" in df_empty.columns
    assert "ticket_type" in df_empty.columns
    assert df_empty.empty
    csv_header = export_results_csv_bytes([]).decode("utf-8-sig")
    assert "ticket_id,title,department" in csv_header


def test_load_eval_dataframe_supports_cp1250_and_strips_whitespace(tmp_path: Path) -> None:
    cp1250_csv = (
        " ticket_id , title , description , expected_category , expected_priority \n"
        " E-01 , Błąd myszki , Kółko w myszce nie działa , Sprzęt , Średni \n"
    ).encode("cp1250")
    p = tmp_path / "eval_cp1250.csv"
    p.write_bytes(cp1250_csv)
    df = load_eval_dataframe(p)
    assert len(df) == 1
    assert df.iloc[0]["expected_category"] == "Sprzęt"
    assert df.iloc[0]["expected_priority"] == "Średni"


def test_pii_masking_handles_dots_in_title_and_scrubs_phrases_and_entities() -> None:
    res = TriageResult(
        ticket_id="T-PII",
        title="Problem u p. Jan Kowalski na stacji",
        department="Kadry",
        variant="azure_language_sla_hybrid",
        category="Dostępy i konta",
        priority="Średni",
        entities=ExtractedEntities(system_name="SAP GUI"),
        summary="Frazy: Jan Kowalski, SAP GUI.",
        suggested_action="Sprawdź konto",
        draft_reply="Pracujemy.",
        pii_detected=True,
        pii_categories=["Person"],
        redacted_text="Problem u p. [OSOBA] na stacji. Opis problemu.",
        azure_key_phrases=["Jan Kowalski", "SAP GUI"],
        azure_entities=[{"text": "Jan Kowalski", "category": "Person"}],
        tool_calls=[
            ToolCallRecord(
                tool_name="azure_ai_language_analyze",
                arguments={},
                result={"key_phrases": ["Jan Kowalski", "SAP GUI"]},
            )
        ],
    )
    csv_text = export_results_csv_bytes([res], mask_pii=True).decode("utf-8-sig")
    json_text = export_results_json_bytes([res], mask_pii=True).decode("utf-8")
    parsed = json.loads(json_text)[0]

    assert parsed["title"] == "Problem u p. [OSOBA] na stacji"
    assert "Jan Kowalski" not in csv_text
    assert "Jan Kowalski" not in json_text
    assert "[OSOBA]" in parsed["summary"]
    assert parsed["azure_key_phrases"][0] == "[OSOBA]"

