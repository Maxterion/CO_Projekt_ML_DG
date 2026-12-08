"""Testy jednostkowe dla wczytywania, walidacji, filtrowania i eksportu danych."""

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
)
from src.models import AppInputError, ExtractedEntities, TriageResult


def _sample_result(
    ticket_id: str,
    category: str,
    priority: str,
    known_incident: bool = False,
    system_name: str = "VPN",
) -> TriageResult:
    return TriageResult(
        ticket_id=ticket_id,
        title=f"Zgłoszenie {ticket_id}",
        department="IT",
        variant="foundry_few_shot_tools",
        category=category,
        priority=priority,
        entities=ExtractedEntities(system_name=system_name),
        summary="Krótkie podsumowanie",
        suggested_action="Sprawdź logi",
        draft_reply="Pracujemy nad zgłoszeniem.",
        known_incident_match=known_incident,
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


def test_filter_and_export_results() -> None:
    items = [
        _sample_result("T-1", "Sieć i VPN", "Wysoki", known_incident=True, system_name="Cisco AnyConnect"),
        _sample_result("T-2", "Sprzęt", "Niski", known_incident=False, system_name=""),
        _sample_result("T-3", "Awaria krytyczna", "Krytyczny", known_incident=True, system_name="Comarch ERP"),
    ]
    filtered = filter_results(items, categories=["Sieć i VPN", "Awaria krytyczna"], only_known_incidents=True)
    assert [r.ticket_id for r in filtered] == ["T-1", "T-3"]

    by_search = filter_results(items, search_query="Comarch")
    assert [r.ticket_id for r in by_search] == ["T-3"]

    csv_bytes = export_results_csv_bytes(filtered)
    assert b"T-1" in csv_bytes and b"T-3" in csv_bytes

    json_parsed = json.loads(export_results_json_bytes(filtered).decode("utf-8"))
    assert len(json_parsed) == 2
    assert json_parsed[0]["ticket_id"] == "T-1"
